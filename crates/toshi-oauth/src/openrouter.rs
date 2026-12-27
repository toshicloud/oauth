//! OpenRouter's PKCE key flow, the built-in `openrouter` profile ([`profile::openrouter`]): the authorize
//! URL names only `callback_url` and the S256 challenge, so the sign-in's CSPRNG `state` is bound into the
//! loopback path (`/callback/<state>`, RFC 8252 section 8.9) instead of a query parameter, and the code is
//! traded at `POST /api/v1/auth/keys` for an API key that neither expires nor refreshes.
//!
//! No code, verifier or key appears in an error this module builds.

use serde_json::{Value, json};

use crate::callback::pasted_path;
use crate::error::ErrorContext;
use crate::host::{Header, HttpRequest, OAuthHost};
use crate::pkce::same;
use crate::profile::{self, Profile};
use crate::record::OAuthRecord;
use crate::request::CompleteRequest;
use crate::time::rfc3339;
use crate::url;

/// Whether profile runs this flow.
pub(crate) fn is(profile: &Profile) -> bool {
    profile.id == profile::OPENROUTER
}

/// The loopback path of the sign-in begun with state: the profile's path, then the state.
pub(crate) fn callback_path(profile: &Profile, state: &str) -> String {
    format!("{}/{state}", profile.loopback.path.trim_end_matches('/'))
}

/// The authorize URL: the callback, and the S256 challenge of the sign-in's verifier.
pub(crate) fn authorize_url(profile: &Profile, redirect_uri: &str, challenge: &str) -> String {
    let separator = if profile.authorize_url.contains('?') {
        '&'
    } else {
        '?'
    };
    let query = url::pairs(&[
        ("callback_url", redirect_uri),
        ("code_challenge", challenge),
        ("code_challenge_method", "S256"),
    ]);
    format!("{}{separator}{query}", profile.authorize_url)
}

/// The callback's code checked against the sign-in begun with state, traded for the API key. A path the
/// caller names (a pasted redirect URL's, or `callback_path`) must be this sign-in's loopback path,
/// and a `state` parameter, when the callback carries one, its state.
pub(crate) fn key(
    host: &dyn OAuthHost,
    state: &str,
    profile: &Profile,
    verifier: &str,
    query: &str,
    request: &CompleteRequest,
) -> Result<(String, Option<String>), String> {
    let expected = callback_path(profile, state);
    let paths = [
        pasted_path(&request.callback_query),
        Some(request.callback_path.trim()).filter(|path| !path.is_empty()),
    ];
    if paths
        .into_iter()
        .flatten()
        .any(|path| !same(path, &expected))
    {
        return Err(
            "the callback's path is not this sign-in's, so nothing was exchanged".to_owned(),
        );
    }
    let pairs =
        url::parse_query(query).map_err(|()| "the callback's query is malformed".to_owned())?;
    let single =
        |name: &str| url::single(&pairs, name).map_err(|()| format!("the callback repeats {name}"));
    if single("state")?.is_some_and(|returned| !same(returned, state)) {
        return Err(
            "the callback's state does not match this sign-in, so nothing was exchanged".to_owned(),
        );
    }
    if let Some(code) = single("error")? {
        if code == "access_denied" {
            return Err(
                "the sign-in was declined in the browser, so nothing was exchanged".to_owned(),
            );
        }
        return Err(format!(
            "the provider ended the sign-in with {}, so nothing was exchanged",
            url::token(code)
        ));
    }
    let code = single("code")?
        .filter(|code| !code.is_empty())
        .ok_or("the callback carries no authorization code")?;
    let key = exchange(host, &profile.token_url, code, verifier)?;
    let plan = probe_plan(host, &profile.token_url, &key);
    Ok((key, plan))
}

/// `POST <token_url>` with the code and the verifier as JSON; the answer's `key`.
fn exchange(
    host: &dyn OAuthHost,
    token_url: &str,
    code: &str,
    verifier: &str,
) -> Result<String, String> {
    let body = json!({ "code": code, "code_verifier": verifier, "code_challenge_method": "S256" });
    let request = HttpRequest::post(token_url, "application/json", body.to_string());
    let answer = host
        .fetch(request)
        .map_err(|reason| format!("the key endpoint could not be reached: {reason}"))?;
    if !answer.is_success() {
        return Err(format!("the key endpoint answered HTTP {}", answer.status));
    }
    let answer: Value = serde_json::from_slice(&answer.body)
        .map_err(|_| "the key endpoint answered, but not with JSON".to_owned())?;
    answer
        .get("key")
        .and_then(Value::as_str)
        .filter(|key| !key.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| "the key endpoint answered with no key".to_owned())
}

/// The key-info URL: `GET <origin>/api/v1/auth/key` on the token URL's origin, or `None` when the token
/// URL names no scheme and authority.
pub(crate) fn key_info_url(token_url: &str) -> Option<String> {
    let (scheme, rest) = token_url.split_once("://")?;
    let authority = rest.split('/').next().unwrap_or_default();
    if scheme.is_empty() || authority.is_empty() {
        return None;
    }
    Some(format!("{scheme}://{authority}/api/v1/auth/key"))
}

/// The key's tier from `GET <origin>/api/v1/auth/key`, best-effort: any failure (an unreachable endpoint,
/// a non-2xx answer, malformed JSON, a missing field) is `None`, never a failed sign-in, and the key is
/// never named in an error.
fn probe_plan(host: &dyn OAuthHost, token_url: &str, key: &str) -> Option<String> {
    let mut request = HttpRequest::get(&key_info_url(token_url)?);
    request
        .headers
        .push(Header::new("authorization", format!("Bearer {key}")));
    let answer = host.fetch(request).ok()?;
    if !answer.is_success() {
        return None;
    }
    let answer: Value = serde_json::from_slice(&answer.body).ok()?;
    match answer
        .get("data")
        .and_then(|data| data.get("is_free_tier"))
        .and_then(Value::as_bool)
    {
        Some(true) => Some("free".to_owned()),
        Some(false) => Some("paid".to_owned()),
        None => None,
    }
}

/// The record of key: a bearer token with no expiry, no refresh token and no ID token.
pub(crate) fn record(
    profile: &Profile,
    context: &ErrorContext,
    key: String,
    plan: Option<String>,
    now: i64,
) -> OAuthRecord {
    OAuthRecord {
        method: profile.method().to_owned(),
        profile: profile.id.clone(),
        provider_id: context.provider_id.clone(),
        account_id: context.account_id.clone(),
        client_id: profile.client_id.clone(),
        subject: String::new(),
        account_key: String::new(),
        access_token: key,
        token_type: "Bearer".to_owned(),
        refresh_token: None,
        id_token: None,
        expires_at: None,
        scopes: profile.scopes.clone(),
        required_scopes: profile.required_scopes.clone(),
        token_url: profile.token_url.clone(),
        resource: None,
        issuer: None,
        jwks_url: None,
        saved_at: rfc3339(now),
        plan,
    }
}
