//! The ID token check: an RS256 JWS (RFC 7515) verified against the profile's JWKS (RFC 7517), then the
//! OpenID Connect claims the sign-in depends on: issuer, audience, expiry, nonce and subject.
//!
//! Only RS256 is accepted, so a token can't choose `none` or an HMAC keyed by a public key. A failure's
//! reason is a fixed phrase: it never repeats the token or a claim's value.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Map, Value};

use crate::pkce::same;
use crate::rsa::PublicKey;

/// How far a token's `exp` and `nbf` may be off the caller's clock, in seconds.
pub const LEEWAY_SECS: i64 = 60;

/// The largest token read, in bytes.
const MAX_TOKEN: usize = 16 * 1024;

/// What the token must say.
#[derive(Clone, Copy)]
pub struct Expect<'a> {
    /// The issuer the token's `iss` must equal.
    pub issuer: &'a str,
    /// The client id the token was issued to.
    pub audience: &'a str,
    /// The nonce the authorize request sent; None on a refresh, which sends none.
    pub nonce: Option<&'a str>,
    /// The subject of the account being refreshed; None on a first sign-in.
    pub subject: Option<&'a str>,
    /// The current time, in Unix seconds.
    pub now: i64,
}

/// What a sign-in keeps from a verified token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Claims {
    /// The account the token names (`sub`), never empty.
    pub subject: String,
}

/// Verifies `token` against the key set `jwks` and what `expect` says it must claim.
///
/// # Errors
///
/// The first check that failed, as a fixed phrase that repeats nothing from the token.
pub fn verify(token: &str, jwks: &Value, expect: &Expect<'_>) -> Result<Claims, &'static str> {
    if token.len() > MAX_TOKEN {
        return Err("the ID token is too long");
    }
    let mut parts = token.split('.');
    let (Some(header), Some(payload), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("the ID token is not a signed JWT");
    };
    let header = object(header).ok_or("the ID token's header is not a JSON object")?;
    if header.get("alg").and_then(Value::as_str) != Some("RS256") {
        return Err("the ID token is not signed with RS256");
    }
    if header.contains_key("crit") {
        return Err("the ID token names critical extensions");
    }
    let signature = URL_SAFE_NO_PAD
        .decode(signature)
        .map_err(|_| "the ID token's signature is not base64url")?;
    let key = key_for(jwks, header.get("kid").and_then(Value::as_str))?;
    let signing_input = &token[..header_and_payload_len(token)];
    if !key.verify(signing_input.as_bytes(), &signature) {
        return Err("the ID token's signature does not verify against the provider's keys");
    }
    let claims = object(payload).ok_or("the ID token's claims are not a JSON object")?;
    check(&claims, expect)
}

/// The length of header.payload, the signing input.
fn header_and_payload_len(token: &str) -> usize {
    token.rfind('.').unwrap_or(0)
}

fn object(part: &str) -> Option<Map<String, Value>> {
    let bytes = URL_SAFE_NO_PAD.decode(part).ok()?;
    match serde_json::from_slice(&bytes).ok()? {
        Value::Object(object) => Some(object),
        _ => None,
    }
}

/// The RSA signing key for kid in a JWKS: kty RSA, use sig or unset, alg RS256 or unset. A token with no
/// kid takes the set's only such key.
fn key_for(jwks: &Value, kid: Option<&str>) -> Result<PublicKey, &'static str> {
    let keys = jwks
        .get("keys")
        .and_then(Value::as_array)
        .ok_or("the provider's JWKS has no keys")?;
    let usable = |key: &&Value| {
        key.get("kty").and_then(Value::as_str) == Some("RSA")
            && key
                .get("use")
                .and_then(Value::as_str)
                .is_none_or(|u| u == "sig")
            && key
                .get("alg")
                .and_then(Value::as_str)
                .is_none_or(|a| a == "RS256")
    };
    let mut candidates = keys
        .iter()
        .filter(usable)
        .filter(|key| kid.is_none() || key.get("kid").and_then(Value::as_str) == kid);
    let key = candidates
        .next()
        .ok_or("no key in the provider's JWKS matches the ID token")?;
    if kid.is_none() && candidates.next().is_some() {
        return Err("the ID token names no key and the provider's JWKS has several");
    }
    let field = |name: &str| {
        key.get(name)
            .and_then(Value::as_str)
            .and_then(|v| URL_SAFE_NO_PAD.decode(v).ok())
    };
    let (Some(n), Some(e)) = (field("n"), field("e")) else {
        return Err("the provider's key is not a valid RSA JWK");
    };
    PublicKey::new(&n, &e)
}

fn check(claims: &Map<String, Value>, expect: &Expect<'_>) -> Result<Claims, &'static str> {
    if claims.get("iss").and_then(Value::as_str) != Some(expect.issuer) {
        return Err("the ID token's issuer is not the profile's");
    }
    let audience_ok = match claims.get("aud") {
        Some(Value::String(aud)) => aud == expect.audience,
        Some(Value::Array(auds)) => {
            let listed = auds.iter().any(|aud| aud.as_str() == Some(expect.audience));
            let azp_ok = auds.len() == 1
                || claims.get("azp").and_then(Value::as_str) == Some(expect.audience);
            listed && azp_ok
        }
        _ => false,
    };
    if !audience_ok {
        return Err("the ID token was not issued to this client");
    }
    let Some(expires) = claims.get("exp").and_then(Value::as_i64) else {
        return Err("the ID token has no expiry");
    };
    if expect.now >= expires.saturating_add(LEEWAY_SECS) {
        return Err("the ID token has expired");
    }
    if let Some(not_before) = claims.get("nbf").and_then(Value::as_i64)
        && expect.now.saturating_add(LEEWAY_SECS) < not_before
    {
        return Err("the ID token is not valid yet");
    }
    if let Some(nonce) = expect.nonce
        && !claims
            .get("nonce")
            .and_then(Value::as_str)
            .is_some_and(|claimed| same(claimed, nonce))
    {
        return Err("the ID token's nonce is not this sign-in's");
    }
    let subject = claims
        .get("sub")
        .and_then(Value::as_str)
        .filter(|sub| !sub.is_empty())
        .ok_or("the ID token names no subject")?;
    if let Some(expected) = expect.subject
        && subject != expected
    {
        return Err("the ID token names another account");
    }
    Ok(Claims {
        subject: subject.to_owned(),
    })
}
