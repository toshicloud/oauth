//! The stored record of one signed-in account, and the token endpoint's answer it is built from.

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::{ErrorContext, OAuthError};
use crate::profile::{CHATGPT, DEVICE_CODE, OAUTH};
use crate::url::is_https;

/// The record [`complete`](crate::OAuthService::complete) returns, for the application to store as a secret;
/// [`refresh`](crate::OAuthService::refresh) returns its successor, and [`apply`](crate::OAuthService::apply)
/// reads it. It holds what a refresh needs without the profile: the token URL, the issued client id,
/// the resource, and where the ID token's keys are.
///
/// `Debug` hides the three tokens. No error this crate builds holds one.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthRecord {
    /// The method that wrote it: `chatgpt`, `oauth` or `device_code`.
    pub method: String,
    /// The profile it was signed in with.
    pub profile: String,
    /// The provider the account belongs to, as the application names it.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub provider_id: String,
    /// The application's label for the account.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub account_id: String,
    /// The client the tokens were issued to: for a dynamic profile, the id the provider issued, never the
    /// registration placeholder.
    pub client_id: String,
    /// The ID token's `sub`, when the profile checks one.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub subject: String,
    /// `<client_id>:<subject>`, the key that tells one account from another, when there is a subject.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub account_key: String,
    /// The bearer token requests carry.
    pub access_token: String,
    /// Always `Bearer`: `apply` places no other kind.
    pub token_type: String,
    /// The refresh token, when the provider issued one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    /// The verified ID token, which a returning sign-in sends as `id_token_hint`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id_token: Option<String>,
    /// When the access token expires, RFC 3339 UTC; absent when the provider gave no lifetime.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    /// The scopes granted.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// The scopes a refresh must still grant.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_scopes: Vec<String>,
    /// Where a refresh is sent.
    pub token_url: String,
    /// The RFC 8707 resource the token requests name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    /// The issuer a refreshed ID token must name; set together with `jwks_url`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// Where the ID token's signing keys are.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks_url: Option<String>,
    /// When the sign-in or the last refresh saved it, RFC 3339 UTC.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub saved_at: String,
    /// The key tier the provider reported (`free` or `paid`), when it reported one; never a secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan: Option<String>,
}

impl OAuthRecord {
    /// Reads a stored record.
    ///
    /// # Errors
    ///
    /// [`OAuthError::Unauthenticated`] for a record this crate didn't write or can't use. The message never
    /// holds a token.
    pub fn from_json(record: &Map<String, Value>) -> Result<Self, OAuthError> {
        let text = |name: &str| record.get(name).and_then(Value::as_str).unwrap_or("");
        let context = context(text("provider_id"), text("account_id"), text("method"));
        let parsed: Self = serde_json::from_value(Value::Object(record.clone())).map_err(|_| {
            context.unauthenticated(
                "the record is not an OAuth record: a field is missing or of the wrong type",
            )
        })?;
        parsed
            .validate()
            .map_err(|reason| context.unauthenticated(reason))?;
        Ok(parsed)
    }

    /// Checks that the record is one this crate can refresh and apply.
    pub(crate) fn validate(&self) -> Result<(), &'static str> {
        if self.method != CHATGPT && self.method != OAUTH && self.method != DEVICE_CODE {
            return Err("the record belongs to another auth method");
        }
        if self.access_token.is_empty() {
            return Err("the record has no access token");
        }
        if !self.token_type.eq_ignore_ascii_case("bearer") {
            return Err("the record's token is not a bearer token");
        }
        if self.client_id.is_empty() || !is_https(&self.token_url) {
            return Err("the record names no client or token URL");
        }
        if self.issuer.is_some() != self.jwks_url.is_some() {
            return Err(
                "the record names an ID token issuer without its keys, or keys without an issuer",
            );
        }
        if self.jwks_url.as_deref().is_some_and(|url| !is_https(url)) {
            return Err("the record's ID token keys are not at a public https URL");
        }
        Ok(())
    }

    /// Who an error about this record is about.
    pub(crate) fn context(&self) -> ErrorContext {
        context(&self.provider_id, &self.account_id, &self.method)
    }

    /// The record as a JSON object, tokens included, for the application's secret store.
    pub fn to_json(&self) -> Map<String, Value> {
        match serde_json::to_value(self) {
            Ok(Value::Object(map)) => map,
            _ => Map::new(),
        }
    }
}

fn context(provider_id: &str, account_id: &str, method: &str) -> ErrorContext {
    let method = match method {
        CHATGPT => CHATGPT,
        DEVICE_CODE => DEVICE_CODE,
        _ => OAUTH,
    };
    ErrorContext {
        provider_id: provider_id.to_owned(),
        account_id: account_id.to_owned(),
        method,
    }
}

impl fmt::Debug for OAuthRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let hidden = |token: &Option<String>| token.as_ref().map(|_| "<redacted>");
        f.debug_struct("OAuthRecord")
            .field("method", &self.method)
            .field("profile", &self.profile)
            .field("provider_id", &self.provider_id)
            .field("account_id", &self.account_id)
            .field("client_id", &self.client_id)
            .field("subject", &self.subject)
            .field("access_token", &"<redacted>")
            .field("token_type", &self.token_type)
            .field("refresh_token", &hidden(&self.refresh_token))
            .field("id_token", &hidden(&self.id_token))
            .field("expires_at", &self.expires_at)
            .field("scopes", &self.scopes)
            .field("token_url", &self.token_url)
            .field("saved_at", &self.saved_at)
            .field("plan", &self.plan)
            .finish_non_exhaustive()
    }
}

/// A token endpoint's successful answer (RFC 6749 section 5.1). `Debug` hides the tokens.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Grant {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub id_token: Option<String>,
    /// Seconds the access token lives, when the answer says.
    pub expires_in: Option<i64>,
    /// The granted scopes, when the answer lists them; otherwise those asked for (RFC 6749 section 3.3).
    pub scope: Option<Vec<String>>,
}

impl Grant {
    /// Reads a 2xx answer's body. Refuses one with no access token, a token that isn't a bearer token, or a
    /// lifetime that isn't a positive number.
    pub fn parse(body: &[u8]) -> Result<Grant, &'static str> {
        let Ok(Value::Object(body)) = serde_json::from_slice::<Value>(body) else {
            return Err("the token endpoint's answer is not a JSON object");
        };
        let text = |name: &str| {
            body.get(name)
                .and_then(Value::as_str)
                .filter(|v| !v.is_empty())
                .map(str::to_owned)
        };
        let access_token =
            text("access_token").ok_or("the token endpoint's answer has no access token")?;
        if body
            .get("token_type")
            .is_some_and(|t| !t.as_str().is_some_and(|t| t.eq_ignore_ascii_case("bearer")))
        {
            return Err("the token endpoint issued a token that is not a bearer token");
        }
        let expires_in = match body.get("expires_in") {
            None | Some(Value::Null) => None,
            Some(Value::Number(n)) => Some(
                n.as_i64()
                    .or_else(|| n.as_f64().map(|f| f as i64))
                    .ok_or("the token's lifetime is not a number")?,
            ),
            Some(Value::String(s)) => Some(
                s.parse::<i64>()
                    .map_err(|_| "the token's lifetime is not a number")?,
            ),
            Some(_) => return Err("the token's lifetime is not a number"),
        };
        if expires_in.is_some_and(|seconds| seconds <= 0) {
            return Err("the token endpoint issued a token that has already expired");
        }
        let scope =
            text("scope").map(|scope| scope.split_whitespace().map(str::to_owned).collect());
        Ok(Grant {
            access_token,
            refresh_token: text("refresh_token"),
            id_token: text("id_token"),
            expires_in,
            scope,
        })
    }
}

impl fmt::Debug for Grant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Grant")
            .field("access_token", &"<redacted>")
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "<redacted>"),
            )
            .field("id_token", &self.id_token.as_ref().map(|_| "<redacted>"))
            .field("expires_in", &self.expires_in)
            .field("scope", &self.scope)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{Grant, OAuthRecord};

    fn record() -> serde_json::Value {
        json!({
            "method": "oauth", "profile": "acme", "client_id": "toshi", "access_token": "at-canary", "token_type": "Bearer",
            "refresh_token": "rt-canary", "id_token": "it-canary", "token_url": "https://id.acme.example/token",
        })
    }

    #[test]
    fn debug_hides_every_token() {
        let parsed = OAuthRecord::from_json(record().as_object().expect("an object"))
            .expect("a valid record");
        let shown = format!("{parsed:?}");
        for canary in ["at-canary", "rt-canary", "it-canary"] {
            assert!(!shown.contains(canary), "{canary} leaked into {shown}");
        }
        assert!(shown.contains("<redacted>"));
        let grant = Grant::parse(
            br#"{"access_token":"at-canary","refresh_token":"rt-canary","id_token":"it-canary"}"#,
        )
        .expect("a grant");
        let shown = format!("{grant:?}");
        assert!(!shown.contains("canary"), "{shown}");
    }

    #[test]
    fn a_record_this_method_cannot_use_is_refused() {
        let refused = |change: fn(&mut serde_json::Value)| {
            let mut value = record();
            change(&mut value);
            OAuthRecord::from_json(value.as_object().expect("an object")).is_err()
        };
        assert!(refused(|r| r["method"] = json!("api_key")));
        assert!(refused(|r| r["access_token"] = json!("")));
        assert!(refused(|r| r["token_type"] = json!("DPoP")));
        assert!(refused(
            |r| r["token_url"] = json!("http://id.acme.example/token")
        ));
        assert!(refused(|r| r["issuer"] = json!("https://id.acme.example")));
        assert!(refused(|r| {
            r["issuer"] = json!("https://id.acme.example");
            r["jwks_url"] = json!("https://169.254.169.254/jwks");
        }));
        assert!(
            !refused(|r| r["token_type"] = json!("bearer")),
            "the harmless twin: bearer in any case"
        );
    }

    #[test]
    fn a_grant_reads_its_fields_and_refuses_unusable_answers() {
        let grant = Grant::parse(br#"{"access_token":"a","token_type":"bearer","expires_in":"3600","scope":"openid  email"}"#).expect("a grant");
        assert_eq!(grant.expires_in, Some(3600));
        assert_eq!(
            grant.scope,
            Some(vec!["openid".to_owned(), "email".to_owned()])
        );
        assert!(Grant::parse(br#"{"token_type":"Bearer"}"#).is_err());
        assert!(Grant::parse(br#"{"access_token":"a","token_type":"mac"}"#).is_err());
        assert!(Grant::parse(br#"{"access_token":"a","expires_in":0}"#).is_err());
        assert!(Grant::parse(br#"{"access_token":"a","expires_in":"soon"}"#).is_err());
        assert!(Grant::parse(b"not json").is_err());
    }
}
