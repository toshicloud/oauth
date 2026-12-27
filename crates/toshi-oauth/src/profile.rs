//! An OAuth profile: the data a sign-in runs on. It deserializes from JSON, so an application can keep its
//! profiles in configuration. Two are built in: [`chatgpt`], with the published Sign in with ChatGPT
//! parameters, and [`openrouter`].

use std::collections::BTreeMap;
use std::fmt;

use serde::de::Error as _;
use serde::{Deserialize, Deserializer};

use crate::url::is_https;

/// The built-in profile's id, and the method id its records carry.
pub const CHATGPT: &str = "chatgpt";

/// The built-in OpenRouter profile's id ([`openrouter`]); its records carry the `oauth` method.
pub const OPENROUTER: &str = "openrouter";

/// The method id for every other PKCE browser profile.
pub const OAUTH: &str = "oauth";

/// The method id for RFC 8628 device-code profiles.
pub const DEVICE_CODE: &str = "device_code";

/// Which OAuth 2.0 flow a profile runs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowKind {
    /// The authorization-code flow with S256 PKCE on a loopback redirect.
    #[default]
    Pkce,
    /// The RFC 8628 device authorization flow.
    DeviceCode,
}

/// The authorize parameters the flow writes itself, which a profile's `params` may not set.
const RESERVED: [&str; 11] = [
    "response_type",
    "client_id",
    "redirect_uri",
    "scope",
    "state",
    "nonce",
    "code_challenge",
    "code_challenge_method",
    "id_token_hint",
    "login_hint",
    "ext_agent_host_id",
];

/// The authorize parameters only a first registration sends: a returning sign-in with a saved client id
/// leaves them out.
pub(crate) const REGISTRATION_ONLY: [&str; 1] = ["agent_name_hint"];

/// How the profile gets its client id.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClientKind {
    /// The profile's `client_id` is the client.
    #[default]
    Static,
    /// The profile's `client_id` only asks the provider to register one: the callback returns the issued
    /// id, which the record keeps and a returning sign-in sends. The placeholder itself is never saved.
    Dynamic,
}

/// Where the callback lands on this machine.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Loopback {
    /// The redirect URI's absolute path, `/callback` unless the profile says otherwise.
    #[serde(default = "default_path")]
    pub path: String,
    /// The port the provider's registration expects. The listen request asks for it, and the host falls
    /// back to one it picks; the redirect URI always names the one it bound.
    #[serde(default, deserialize_with = "port")]
    pub preferred_port: Option<u16>,
}

impl Default for Loopback {
    fn default() -> Self {
        Loopback {
            path: default_path(),
            preferred_port: None,
        }
    }
}

fn default_path() -> String {
    "/callback".to_owned()
}

/// A TCP port, 1 to 65535. Some JSON carriers hold every number as a double, so 1455 may arrive as 1455.0: a
/// whole double reads, a fraction, a negative or 0 is refused.
fn port<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<u16>, D::Error> {
    let Some(number) = Option::<f64>::deserialize(deserializer)? else {
        return Ok(None);
    };
    if number.fract() == 0.0 && (1.0..=65_535.0).contains(&number) {
        // In range and whole, so the cast is exact.
        Ok(Some(number as u16))
    } else {
        Err(D::Error::custom(
            "the preferred port is not a whole number from 1 to 65535",
        ))
    }
}

/// Where an ID token's signing keys are, and the issuer it must name.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdTokenCheck {
    /// The https URL of the provider's JSON Web Key Set.
    pub jwks_url: String,
    /// The `iss` the token must carry.
    pub issuer: String,
}

/// A profile the flow refuses to run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileError {
    /// The offending field, as a path such as `settings.profile.token_url`.
    pub field: String,
    /// Why it was refused.
    pub reason: &'static str,
}

impl fmt::Display for ProfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.field, self.reason)
    }
}

impl std::error::Error for ProfileError {}

/// One OAuth profile. Unknown fields are refused, so a profile can't carry a client secret or a setting
/// the flow would silently ignore.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    /// The profile's name, which its records carry.
    pub id: String,
    /// The authorization endpoint; empty for a device-code profile.
    #[serde(default)]
    pub authorize_url: String,
    /// The RFC 8628 device authorization endpoint.
    #[serde(default)]
    pub device_authorization_url: Option<String>,
    /// Which flow the profile runs.
    #[serde(default)]
    pub flow: FlowKind,
    /// The token endpoint.
    pub token_url: String,
    /// The scopes to ask for.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// Extra authorize parameters; `resource` also rides on the token requests (RFC 8707).
    #[serde(default)]
    pub params: BTreeMap<String, String>,
    /// How the profile gets its client id.
    #[serde(default)]
    pub client: ClientKind,
    /// The client id, or the registration placeholder of a dynamic client.
    #[serde(default)]
    pub client_id: String,
    /// Where the callback lands.
    #[serde(default)]
    pub loopback: Loopback,
    /// The ID token check; without one, no ID token is read.
    #[serde(default)]
    pub id_token: Option<IdTokenCheck>,
    /// The scopes a grant must include, each one of `scopes`.
    #[serde(default)]
    pub required_scopes: Vec<String>,
}

impl Profile {
    /// Whether this profile runs the RFC 8628 device-code flow by default.
    pub fn is_device_code(&self) -> bool {
        self.flow == FlowKind::DeviceCode
            || (self.authorize_url.is_empty() && self.device_authorization_url.is_some())
    }

    /// The method id records from this profile carry.
    pub fn method(&self) -> &'static str {
        if self.id == CHATGPT {
            CHATGPT
        } else if self.is_device_code() {
            DEVICE_CODE
        } else {
            OAUTH
        }
    }

    /// The RFC 8707 resource the token requests name, from the profile's `resource` parameter.
    pub fn resource(&self) -> Option<&str> {
        self.params.get("resource").map(String::as_str)
    }

    /// Checks that the flow can run this profile safely.
    ///
    /// # Errors
    ///
    /// The first field that is missing or unsafe, such as an endpoint that is not a public https URL.
    pub fn validate(&self) -> Result<(), ProfileError> {
        let bad = |field: &str, reason: &'static str| {
            Err(ProfileError {
                field: format!("settings.profile.{field}"),
                reason,
            })
        };
        if self.id.is_empty() {
            return bad("id", "the profile has no id");
        }
        if self.id == OPENROUTER
            && let Some(field) = self.openrouter_mismatch()
        {
            return bad(
                field,
                "a profile with the openrouter id differs from the built-in openrouter profile",
            );
        }
        if self.is_device_code() {
            match self.device_authorization_url.as_deref() {
                Some(url) if is_https(url) && !url.contains('?') => {}
                _ => {
                    return bad(
                        "device_authorization_url",
                        "the device authorization URL is not an https URL without a query",
                    );
                }
            }
            if !self.authorize_url.is_empty() && !is_https(&self.authorize_url) {
                return bad("authorize_url", "the authorize URL is not an https URL");
            }
        } else {
            if !is_https(&self.authorize_url) {
                return bad("authorize_url", "the authorize URL is not an https URL");
            }
            if let Some(url) = self.device_authorization_url.as_deref()
                && (!is_https(url) || url.contains('?'))
            {
                return bad(
                    "device_authorization_url",
                    "the device authorization URL is not an https URL without a query",
                );
            }
        }
        if !is_https(&self.token_url) || self.token_url.contains('?') {
            return bad(
                "token_url",
                "the token URL is not an https URL without a query",
            );
        }
        if self.client_id.is_empty() {
            return bad("client_id", "the profile names no client id");
        }
        if self
            .scopes
            .iter()
            .any(|scope| scope.is_empty() || scope.contains(char::is_whitespace))
        {
            return bad("scopes", "a scope is empty or holds a space");
        }
        if self
            .required_scopes
            .iter()
            .any(|scope| !self.scopes.contains(scope))
        {
            return bad(
                "required_scopes",
                "a required scope is not one the profile asks for",
            );
        }
        if self
            .params
            .keys()
            .any(|name| RESERVED.contains(&name.as_str()))
        {
            return bad("params", "a parameter names one the flow sets itself");
        }
        let path = &self.loopback.path;
        if !path.starts_with('/') || path.contains(['?', '#']) || path.contains(char::is_whitespace)
        {
            return bad("loopback.path", "the loopback path is not an absolute path");
        }
        if let Some(check) = &self.id_token {
            if !is_https(&check.jwks_url) {
                return bad("id_token.jwks_url", "the JWKS URL is not an https URL");
            }
            if check.issuer.is_empty() {
                return bad("id_token.issuer", "the ID token check names no issuer");
            }
        }
        Ok(())
    }

    /// The first security-relevant field in which this profile differs from the built-in [`openrouter`]
    /// one. The `openrouter` id selects the key-only exchange, which checks no ID token and no scopes, so
    /// a profile under that id may differ only in its preferred port.
    fn openrouter_mismatch(&self) -> Option<&'static str> {
        let canonical = openrouter();
        [
            (
                "authorize_url",
                self.authorize_url != canonical.authorize_url,
            ),
            ("token_url", self.token_url != canonical.token_url),
            ("flow", self.flow != canonical.flow),
            ("client", self.client != canonical.client),
            ("client_id", self.client_id != canonical.client_id),
            (
                "device_authorization_url",
                self.device_authorization_url.is_some(),
            ),
            ("id_token", self.id_token.is_some()),
            ("scopes", !self.scopes.is_empty()),
            ("required_scopes", !self.required_scopes.is_empty()),
            ("params", !self.params.is_empty()),
            (
                "loopback.path",
                self.loopback.path != canonical.loopback.path,
            ),
        ]
        .into_iter()
        .find_map(|(field, differs)| differs.then_some(field))
    }
}

/// Sign in with ChatGPT as OpenAI publishes it for open-source and locally hosted apps: dynamic client
/// registration through `dynamic_agent_client`, the plan scope `chatgpt.tokens.use.direct` as a required
/// grant, the Responses API as the RFC 8707 resource, and the ID token checked against OpenAI's keys.
///
/// The `agent_name_hint` parameter names the application a registration is for: set it to your own.
pub fn chatgpt() -> Profile {
    let params = [
        ("agent_name_hint", "Toshi Agent"),
        ("resource", "https://api.openai.com/v1"),
    ];
    Profile {
        id: CHATGPT.to_owned(),
        authorize_url: "https://auth.openai.com/api/accounts/authorize".to_owned(),
        device_authorization_url: None,
        flow: FlowKind::Pkce,
        token_url: "https://auth.openai.com/api/accounts/oauth/token".to_owned(),
        scopes: [
            "openid",
            "profile",
            "email",
            "offline_access",
            "resource.invoke",
            "chatgpt.tokens.use.direct",
        ]
        .map(str::to_owned)
        .to_vec(),
        params: params
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
        client: ClientKind::Dynamic,
        client_id: "dynamic_agent_client".to_owned(),
        loopback: Loopback {
            path: "/auth/callback".to_owned(),
            preferred_port: Some(1455),
        },
        id_token: Some(IdTokenCheck {
            jwks_url: "https://auth.openai.com/.well-known/jwks.json".to_owned(),
            issuer: "https://auth.openai.com".to_owned(),
        }),
        required_scopes: vec!["chatgpt.tokens.use.direct".to_owned()],
    }
}

/// OpenRouter's PKCE key flow: a static client, no scopes, and the sign-in's state bound into the
/// loopback path; the code is traded at `token_url` for an API key instead of an access token.
pub fn openrouter() -> Profile {
    Profile {
        id: OPENROUTER.to_owned(),
        authorize_url: "https://openrouter.ai/auth".to_owned(),
        device_authorization_url: None,
        flow: FlowKind::Pkce,
        token_url: "https://openrouter.ai/api/v1/auth/keys".to_owned(),
        scopes: Vec::new(),
        params: BTreeMap::new(),
        client: ClientKind::Static,
        client_id: OPENROUTER.to_owned(),
        loopback: Loopback::default(),
        id_token: None,
        required_scopes: Vec::new(),
    }
}

/// The built-in profile named `id`.
pub fn builtin(id: &str) -> Option<Profile> {
    match id {
        CHATGPT => Some(chatgpt()),
        OPENROUTER => Some(openrouter()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{ClientKind, builtin, chatgpt};

    #[test]
    fn the_chatgpt_profile_is_valid_and_carries_the_published_values() {
        let profile = chatgpt();
        assert_eq!(profile.validate(), Ok(()));
        assert_eq!(profile.method(), "chatgpt");
        assert_eq!(profile.client, ClientKind::Dynamic);
        assert_eq!(profile.client_id, "dynamic_agent_client");
        assert_eq!(profile.loopback.path, "/auth/callback");
        assert_eq!(profile.loopback.preferred_port, Some(1455));
        assert_eq!(
            profile.scopes.join(" "),
            "openid profile email offline_access resource.invoke chatgpt.tokens.use.direct"
        );
        assert_eq!(profile.resource(), Some("https://api.openai.com/v1"));
        assert_eq!(
            profile.params.get("agent_name_hint").map(String::as_str),
            Some("Toshi Agent")
        );
        assert_eq!(builtin("chatgpt"), Some(profile));
        assert_eq!(builtin("other"), None);
    }

    #[test]
    fn a_profile_that_would_run_unsafely_is_refused() {
        let field = |change: fn(&mut super::Profile)| {
            let mut profile = chatgpt();
            change(&mut profile);
            profile.validate().err().map(|error| error.field)
        };
        assert_eq!(
            field(|p| p.authorize_url = "http://auth.example/authorize".into()).as_deref(),
            Some("settings.profile.authorize_url")
        );
        assert_eq!(
            field(|p| p.token_url = "https://auth.example/token?x=1".into()).as_deref(),
            Some("settings.profile.token_url")
        );
        assert_eq!(
            field(|p| p.client_id.clear()).as_deref(),
            Some("settings.profile.client_id")
        );
        assert_eq!(
            field(|p| p.scopes.push("a b".into())).as_deref(),
            Some("settings.profile.scopes")
        );
        assert_eq!(
            field(|p| p.scopes.retain(|s| s != "chatgpt.tokens.use.direct")).as_deref(),
            Some("settings.profile.required_scopes")
        );
        assert_eq!(
            field(|p| {
                p.params.insert("state".into(), "fixed".into());
            })
            .as_deref(),
            Some("settings.profile.params")
        );
        assert_eq!(
            field(|p| p.loopback.path = "auth".into()).as_deref(),
            Some("settings.profile.loopback.path")
        );
        assert_eq!(
            field(|p| {
                if let Some(c) = p.id_token.as_mut() {
                    c.jwks_url = "http://keys".into()
                }
            })
            .as_deref(),
            Some("settings.profile.id_token.jwks_url")
        );
        assert_eq!(
            field(|p| p.loopback.path = "/auth/callback".into()),
            None,
            "the harmless twin passes"
        );
    }

    #[test]
    fn a_contributed_profile_reads_with_defaults_and_refuses_unknown_fields() {
        let profile: super::Profile = serde_json::from_value(serde_json::json!({
            "id": "acme", "authorize_url": "https://id.acme.example/authorize", "token_url": "https://id.acme.example/token",
            "client_id": "toshi", "scopes": ["openid"],
        }))
        .expect("a minimal profile reads");
        assert_eq!(profile.client, ClientKind::Static);
        assert_eq!(profile.loopback.path, "/callback");
        assert_eq!(profile.method(), "oauth");
        assert_eq!(profile.validate(), Ok(()));
        let secret = serde_json::from_value::<super::Profile>(serde_json::json!({
            "id": "acme", "authorize_url": "https://a.example/a", "token_url": "https://a.example/t", "client_secret": "x",
        }));
        assert!(secret.is_err(), "a client secret is not a profile field");
    }

    #[test]
    fn a_preferred_port_reads_as_a_whole_number_or_a_whole_double() {
        let read = |port: serde_json::Value| {
            serde_json::from_value::<super::Loopback>(serde_json::json!({ "preferred_port": port }))
                .ok()
                .map(|l| l.preferred_port)
        };
        assert_eq!(read(serde_json::json!(1455)), Some(Some(1455)));
        assert_eq!(read(serde_json::json!(1455.0)), Some(Some(1455)));
        assert_eq!(read(serde_json::json!(65_535.0)), Some(Some(65_535)));
        assert_eq!(read(serde_json::Value::Null), Some(None));
        for bad in [
            serde_json::json!(0),
            serde_json::json!(-1.0),
            serde_json::json!(65_536),
            serde_json::json!(1455.5),
            serde_json::json!("1455"),
        ] {
            assert_eq!(read(bad.clone()), None, "{bad}");
        }
        let absent =
            serde_json::from_value::<super::Loopback>(serde_json::json!({})).expect("reads");
        assert_eq!(absent.preferred_port, None);
    }
}
