//! What a sign-in is begun and completed with, as typed requests and as the JSON settings they read from.

use std::fmt;
use std::time::Duration;

use serde_json::{Map, Value};

use crate::callback;
use crate::error::{ErrorContext, OAuthError};
use crate::profile::{self, Profile};

/// The largest whole number a double holds without rounding, 2^53 - 1.
const MAX_SAFE_INTEGER: f64 = 9_007_199_254_740_991.0;

/// What [`OAuthService::begin`](crate::OAuthService::begin) starts. `Debug` hides the ID token.
#[derive(Clone)]
pub struct BeginRequest {
    /// The provider to sign in to, as the application names it; never empty.
    pub provider_id: String,
    /// The application's label for the account, which the record carries.
    pub account_id: String,
    /// The profile to run.
    pub profile: Profile,
    /// Runs the device-code flow on a profile that supports it beside the browser one.
    pub device_code: bool,
    /// The client id a returning account's record holds.
    pub client_id: Option<String>,
    /// The returning account's ID token, which a saved dynamic client id needs beside it.
    pub id_token_hint: Option<String>,
    /// The account name to suggest to the provider.
    pub login_hint: Option<String>,
    /// This machine's stable `urn:uuid:` id, which a dynamic registration needs.
    pub host_id: Option<String>,
    /// Whether to open the authorize URL. A headless caller shows it instead.
    pub open_browser: bool,
    /// How long to wait for the callback, at most and by default [`WAIT_MS`](crate::WAIT_MS).
    pub timeout: Option<Duration>,
    /// The wait between device-code polls, in place of the one the provider asks for.
    pub poll_interval: Option<Duration>,
}

impl BeginRequest {
    /// A first sign-in to `provider_id` with `profile`, which opens the browser.
    pub fn new(provider_id: impl Into<String>, profile: Profile) -> Self {
        Self {
            provider_id: provider_id.into(),
            account_id: String::new(),
            profile,
            device_code: false,
            client_id: None,
            id_token_hint: None,
            login_hint: None,
            host_id: None,
            open_browser: true,
            timeout: None,
            poll_interval: None,
        }
    }

    /// Reads the request from JSON settings: `profile` (a built-in profile's id, or a whole profile),
    /// `account_id`, `method` (`device_code` picks that flow), `client_id`, `id_token_hint`, `login_hint`,
    /// `ext_agent_host_id`, `headless`, `open_browser`, `timeout_ms` and `poll_sleep_ms`. Any other setting,
    /// or one of another type, is ignored; a whole number may arrive as a double.
    ///
    /// # Errors
    ///
    /// [`OAuthError::InvalidArgument`] when the provider is empty or the profile doesn't read.
    pub fn from_json(provider_id: &str, settings: &Map<String, Value>) -> Result<Self, OAuthError> {
        let context = begin_context(provider_id, text(settings, "account_id"));
        check_provider(&context)?;
        let profile =
            resolve(settings).map_err(|reason| context.invalid(reason, "settings.profile"))?;
        let given = |name: &str| {
            Some(text(settings, name))
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
        };
        let flag = |name: &str| settings.get(name).and_then(Value::as_bool);
        let millis = |name: &str| {
            settings
                .get(name)
                .and_then(whole_number)
                .map(Duration::from_millis)
        };
        Ok(Self {
            account_id: context.account_id,
            device_code: text(settings, "method") == profile::DEVICE_CODE,
            client_id: given("client_id"),
            id_token_hint: given("id_token_hint"),
            login_hint: given("login_hint"),
            host_id: given("ext_agent_host_id"),
            open_browser: flag("headless") != Some(true) && flag("open_browser") != Some(false),
            timeout: millis("timeout_ms"),
            poll_interval: millis("poll_sleep_ms"),
            ..Self::new(provider_id, profile)
        })
    }
}

impl fmt::Debug for BeginRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BeginRequest")
            .field("provider_id", &self.provider_id)
            .field("account_id", &self.account_id)
            .field("profile", &self.profile.id)
            .field("device_code", &self.device_code)
            .field("client_id", &self.client_id)
            .field(
                "id_token_hint",
                &self.id_token_hint.as_ref().map(|_| "<redacted>"),
            )
            .field("open_browser", &self.open_browser)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

/// A begun sign-in: what to show the user. `Debug` hides the authorize URL's query, and
/// a device code's user code and page.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignIn {
    /// The user signs in at `url`, which redirects to the loopback listener.
    Browser {
        /// The authorize URL. Complete the sign-in with it.
        url: String,
    },
    /// The user enters `user_code` at `verification_uri`.
    Device {
        /// The code to enter. Complete the sign-in with it.
        user_code: String,
        /// The https page to enter it at.
        verification_uri: String,
    },
}

impl fmt::Debug for SignIn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Browser { url } => f
                .debug_struct("Browser")
                .field("url", &url.split('?').next().unwrap_or(""))
                .finish_non_exhaustive(),
            // The page's path or query may hold the user code.
            Self::Device { .. } => f
                .debug_struct("Device")
                .field("user_code", &"<redacted>")
                .field("verification_uri", &"<redacted>")
                .finish(),
        }
    }
}

/// Which begun sign-in [`OAuthService::complete`](crate::OAuthService::complete) finishes, and the callback
/// when the application already has it. `Debug` shows only the provider and the account.
///
/// Name the sign-in by `url`, `state`, `callback_query` or, for a device-code one, `user_code`.
#[derive(Clone, Default)]
pub struct CompleteRequest {
    /// The provider the sign-in began for; empty takes the begun one's.
    pub provider_id: String,
    /// The account label for the record; empty takes the begun one's.
    pub account_id: String,
    /// The authorize URL `begin` returned.
    pub url: String,
    /// The sign-in's state, in place of `url`.
    pub state: String,
    /// The user code of a device-code sign-in.
    pub user_code: String,
    /// The callback's query, when the application received it itself; `None` waits on the listener.
    pub query: Option<String>,
    /// A callback the user pasted: the whole redirect URL, a path with its query, or the query alone. It is
    /// read in place of `query`.
    pub callback_query: String,
    /// The path the callback arrived on, checked when a profile binds its state into the path.
    pub callback_path: String,
}

impl CompleteRequest {
    /// Finishes the sign-in `begin` answered with.
    pub fn new(sign_in: &SignIn) -> Self {
        match sign_in {
            SignIn::Browser { url } => Self {
                url: url.clone(),
                ..Self::default()
            },
            SignIn::Device { user_code, .. } => Self {
                user_code: user_code.clone(),
                ..Self::default()
            },
        }
    }

    /// Reads the request from a JSON object whose members are named as the fields are.
    pub fn from_json(input: &Map<String, Value>) -> Self {
        let given = |name: &str| text(input, name).to_owned();
        Self {
            provider_id: given("provider_id"),
            account_id: given("account_id"),
            url: given("url"),
            state: given("state"),
            user_code: given("user_code"),
            query: input
                .get("query")
                .and_then(Value::as_str)
                .map(str::to_owned),
            callback_query: given("callback_query"),
            callback_path: given("callback_path"),
        }
    }
}

impl fmt::Debug for CompleteRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompleteRequest")
            .field("provider_id", &self.provider_id)
            .field("account_id", &self.account_id)
            .finish_non_exhaustive()
    }
}

pub(crate) fn begin_context(provider_id: &str, account_id: &str) -> ErrorContext {
    ErrorContext {
        provider_id: provider_id.to_owned(),
        account_id: account_id.to_owned(),
        method: profile::OAUTH,
    }
}

pub(crate) fn check_provider(context: &ErrorContext) -> Result<(), OAuthError> {
    if context.provider_id.is_empty() {
        return Err(context.invalid("Begin needs the provider to sign in to", "provider_id"));
    }
    Ok(())
}

/// The profile the settings name: an object is a whole profile, a string a built-in one.
fn resolve(settings: &Map<String, Value>) -> Result<Profile, &'static str> {
    match settings.get("profile") {
        Some(Value::String(id)) => profile::builtin(id).ok_or("no built-in OAuth profile has this id"),
        Some(value @ Value::Object(_)) => {
            serde_json::from_value(value.clone()).map_err(|_| "the profile is not an OAuth profile: a field is missing, unknown or of the wrong type")
        }
        _ => Err("Begin needs the OAuth profile to run, by id or as an object"),
    }
}

/// A non-negative whole number. Some JSON carriers hold every number as a double, so `5000` may arrive as
/// `5000.0`; a fraction or a negative is `None`.
pub(crate) fn whole_number(value: &Value) -> Option<u64> {
    let number = value.as_number()?;
    if !number.is_f64() {
        return number.as_u64();
    }
    // In range and whole, so the cast is exact.
    number
        .as_f64()
        .filter(|n| n.fract() == 0.0 && (0.0..=MAX_SAFE_INTEGER).contains(n))
        .map(|n| n as u64)
}

fn text<'a>(object: &'a Map<String, Value>, name: &str) -> &'a str {
    object.get(name).and_then(Value::as_str).unwrap_or("")
}

/// The state that names the sign-in `request` completes.
pub(crate) fn state_of(request: &CompleteRequest) -> Option<String> {
    let state = if request.state.is_empty() {
        callback::state_of(&request.url)
            .or_else(|| callback::pasted_state(request.callback_query.trim()))
    } else {
        Some(request.state.clone())
    };
    state.filter(|state| !state.is_empty())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::whole_number;

    #[test]
    fn a_whole_number_reads_from_an_integer_or_a_whole_double() {
        assert_eq!(whole_number(&json!(5000)), Some(5000));
        assert_eq!(whole_number(&json!(5000.0)), Some(5000));
        assert_eq!(whole_number(&json!(0)), Some(0));
        for bad in [
            json!(-1),
            json!(-1.0),
            json!(1.5),
            json!(1e300),
            json!("5000"),
            json!(null),
        ] {
            assert_eq!(whole_number(&bad), None, "{bad}");
        }
    }
}
