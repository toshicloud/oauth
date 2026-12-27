//! The sign-in state machine.
//!
//! - `begin` checks the profile, starts the loopback listener, makes a fresh `state`, `nonce` and S256 PKCE
//!   pair, opens the authorize URL in the browser and returns it, and keeps the sign-in in memory for
//!   [`PENDING_TTL_SECS`].
//! - `complete` takes that sign-in by its state (once: a second `complete` finds nothing), reads the
//!   callback, checks its `state` before anything else, stops on an `error` without exchanging, exchanges
//!   the code, checks the granted scopes and the ID token, and returns the record.
//! - `refresh` trades the record's refresh token for its successor, one token request per refresh token at a
//!   time ([`crate::flight`]).
//! - `apply` puts the access token on a request as `Authorization: Bearer`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::Value;

use crate::error::{ErrorContext, OAuthError};
use crate::flight::{Flights, Key};
use crate::host::{Header, HttpRequest, OAuthHost};
use crate::jwt::{self, Expect};
use crate::pkce::{challenge, same, sha256};
use crate::profile::{ClientKind, Profile, REGISTRATION_ONLY};
use crate::record::{Grant, OAuthRecord};
use crate::request::{self, BeginRequest, CompleteRequest, SignIn};
use crate::time::{now_secs, parse_rfc3339, rfc3339};
use crate::{Clock, Random, callback, openrouter, profile, url};

mod device;

/// How long a begun sign-in waits to be completed, in seconds.
pub const PENDING_TTL_SECS: i64 = 600;

/// How many begun sign-ins are kept at once; a new one past it drops the oldest.
pub const PENDING_MAX: usize = 8;

/// How long `complete` waits for the browser's callback, in milliseconds, unless the request asks for less.
pub const WAIT_MS: u32 = 300_000;

/// Signs accounts in and keeps their tokens fresh. It holds the begun sign-ins and the running refreshes, so
/// an application shares one between its threads; the side effects go through the [`OAuthHost`] each call
/// is given.
pub struct OAuthService {
    clock: Clock,
    random: Random,
    pending: Mutex<HashMap<String, Pending>>,
    pending_device: Mutex<HashMap<String, PendingDevice>>,
    flights: Flights<Result<OAuthRecord, OAuthError>>,
}

/// A begun device-code sign-in, by its user code. It holds the device code, so it is never printed.
struct PendingDevice {
    device_code: String,
    interval_secs: u64,
    poll_interval: Option<Duration>,
    profile: Profile,
    provider_id: String,
    account_id: String,
    expires: i64,
}

/// A begun browser sign-in, by its state. It holds the PKCE verifier and the nonce, so it is never printed.
struct Pending {
    verifier: String,
    nonce: String,
    redirect_uri: String,
    port: u16,
    wait: Duration,
    profile: Profile,
    provider_id: String,
    account_id: String,
    /// A returning sign-in's saved client id.
    saved_client: Option<String>,
    expires: i64,
}

trait Expires {
    fn expires(&self) -> i64;
}

impl Expires for Pending {
    fn expires(&self) -> i64 {
        self.expires
    }
}

impl Expires for PendingDevice {
    fn expires(&self) -> i64 {
        self.expires
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Keeps a begun sign-in under key, dropping the expired ones and, past the cap, the oldest.
fn keep<T: Expires>(pending: &Mutex<HashMap<String, T>>, key: String, begun: T, now: i64) {
    let mut map = lock(pending);
    map.retain(|_, kept| kept.expires() > now);
    while map.len() >= PENDING_MAX {
        let Some(oldest) = map
            .iter()
            .min_by_key(|(_, kept)| kept.expires())
            .map(|(key, _)| key.clone())
        else {
            break;
        };
        map.remove(&oldest);
    }
    map.insert(key, begun);
}

/// The sign-in begun under key, removed so it completes at most once.
fn take<T: Expires>(pending: &Mutex<HashMap<String, T>>, key: &str, now: i64) -> Option<T> {
    let mut map = lock(pending);
    map.retain(|_, kept| kept.expires() > now);
    map.remove(key)
}

impl OAuthService {
    /// A service on the system clock and the operating system's random source.
    pub fn new() -> Self {
        Self::with(
            Arc::new(now_secs),
            Arc::new(|buffer: &mut [u8]| {
                getrandom::fill(buffer)
                    .map_err(|e| format!("the system's random source failed: {e}"))
            }),
        )
    }

    /// A service on `clock` and `random`, for a test that fixes them. Outside a test, `random` must be
    /// cryptographically secure: the state, the nonce and the PKCE verifier come from it.
    pub fn with(clock: Clock, random: Random) -> Self {
        Self {
            clock,
            random,
            pending: Mutex::new(HashMap::new()),
            pending_device: Mutex::new(HashMap::new()),
            flights: Flights::new(),
        }
    }

    /// How many callers wait on a running refresh, for a test that must know they joined.
    #[cfg(test)]
    pub(crate) fn refreshes_waiting(&self) -> usize {
        self.flights.waiting()
    }

    /// Begins a sign-in and returns what to show the user.
    ///
    /// # Errors
    ///
    /// [`OAuthError::InvalidArgument`] for a request that can't run safely, before any host call, and
    /// [`OAuthError::FlowFailed`] when the listener, the random source or the device endpoint fails.
    pub fn begin(&self, host: &dyn OAuthHost, request: BeginRequest) -> Result<SignIn, OAuthError> {
        let mut context = request::begin_context(&request.provider_id, &request.account_id);
        request::check_provider(&context)?;
        let profile = request.profile;
        profile
            .validate()
            .map_err(|error| context.invalid(error.reason, error.field))?;
        if profile.is_device_code()
            || (request.device_code && profile.device_authorization_url.is_some())
        {
            context.method = profile::DEVICE_CODE;
            return self.begin_device(host, profile, &context, request.poll_interval);
        }
        context.method = profile.method();
        let saved = request.client_id.as_deref().unwrap_or("");
        let id_token_hint = request.id_token_hint.as_deref().unwrap_or("");
        // A returning sign-in carries the account's last record: one another static client wrote is ignored.
        let foreign =
            profile.client == ClientKind::Static && !saved.is_empty() && saved != profile.client_id;
        let saved_client = match profile.client {
            ClientKind::Static if foreign && id_token_hint.is_empty() => {
                return Err(context.invalid(
                    "settings.client_id is not the profile's client",
                    "settings.client_id",
                ));
            }
            ClientKind::Static => None,
            ClientKind::Dynamic if saved.is_empty() => None,
            ClientKind::Dynamic if saved == profile.client_id || !is_client_id(saved) => {
                let reason = "settings.client_id is not a client id the provider issued: the registration placeholder is never saved";
                return Err(context.invalid(reason, "settings.client_id"));
            }
            ClientKind::Dynamic => Some(saved.to_owned()),
        };
        let host_id = request.host_id.as_deref().unwrap_or("");
        if profile.client == ClientKind::Dynamic && !is_host_id(host_id) {
            let reason = "a dynamic registration needs this machine's stable ext_agent_host_id, a urn:uuid: id";
            return Err(context.invalid(reason, "settings.ext_agent_host_id"));
        }
        let id_token_hint = if foreign { "" } else { id_token_hint };
        if saved_client.is_some() && id_token_hint.is_empty() {
            let reason = "a returning sign-in with a saved client id sends the account's ID token as id_token_hint";
            return Err(context.invalid(reason, "settings.id_token_hint"));
        }
        let login_hint = request.login_hint.as_deref().unwrap_or("");
        let longest = Duration::from_millis(u64::from(WAIT_MS));
        let wait = request
            .timeout
            .filter(|wait| !wait.is_zero())
            .unwrap_or(longest)
            .min(longest);

        let mut secrets = [0u8; 96];
        (self.random)(&mut secrets).map_err(|reason| context.flow(reason))?;
        let state = URL_SAFE_NO_PAD.encode(&secrets[..32]);
        let nonce = URL_SAFE_NO_PAD.encode(&secrets[32..64]);
        let verifier = URL_SAFE_NO_PAD.encode(&secrets[64..]);
        let path = if openrouter::is(&profile) {
            openrouter::callback_path(&profile, &state)
        } else {
            profile.loopback.path.clone()
        };
        let port = host
            .loopback_listen(&path, profile.loopback.preferred_port)
            .map_err(|reason| {
                context.flow(format!("the loopback listener could not start: {reason}"))
            })?;
        if port == 0 {
            return Err(context.flow("the loopback listener reported no port"));
        }
        let challenge = challenge(&verifier);
        let redirect_uri = format!("http://127.0.0.1:{port}{path}");
        let client_id = saved_client
            .clone()
            .unwrap_or_else(|| profile.client_id.clone());
        let scope = profile.scopes.join(" ");

        let mut params: Vec<(&str, &str)> = vec![
            ("response_type", "code"),
            ("client_id", &client_id),
            ("redirect_uri", &redirect_uri),
        ];
        if !scope.is_empty() {
            params.push(("scope", &scope));
        }
        params.extend([
            ("state", state.as_str()),
            ("nonce", &nonce),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ]);
        for (name, value) in &profile.params {
            if saved_client.is_none() || !REGISTRATION_ONLY.contains(&name.as_str()) {
                params.push((name, value));
            }
        }
        if profile.client == ClientKind::Dynamic {
            params.push(("ext_agent_host_id", host_id));
        }
        if !id_token_hint.is_empty() {
            params.push(("id_token_hint", id_token_hint));
        }
        if !login_hint.is_empty() {
            params.push(("login_hint", login_hint));
        }
        let separator = if profile.authorize_url.contains('?') {
            '&'
        } else {
            '?'
        };
        let authorize = if openrouter::is(&profile) {
            openrouter::authorize_url(&profile, &redirect_uri, &challenge)
        } else {
            format!(
                "{}{separator}{}",
                profile.authorize_url,
                url::pairs(&params)
            )
        };

        let now = (self.clock)();
        let pending = Pending {
            verifier,
            nonce,
            redirect_uri,
            port,
            wait,
            profile,
            provider_id: context.provider_id,
            account_id: context.account_id,
            saved_client,
            expires: now + PENDING_TTL_SECS,
        };
        keep(&self.pending, state, pending, now);
        // The answer carries the URL as well, so a client can show it when no browser opened: a failed
        // launch doesn't end the sign-in. A headless caller shows it, or pastes the callback to complete.
        if request.open_browser {
            let _ = host.open_browser(&authorize);
        }
        Ok(SignIn::Browser { url: authorize })
    }

    /// Finishes a begun sign-in and returns the account's record. A sign-in completes at most once, whether
    /// or not it succeeds.
    ///
    /// # Errors
    ///
    /// [`OAuthError::InvalidArgument`] when the request names no sign-in, [`OAuthError::FlowFailed`] when the
    /// callback, the exchange, the scopes or the ID token fail a check, and [`OAuthError::Cancelled`].
    pub fn complete(
        &self,
        host: &dyn OAuthHost,
        request: &CompleteRequest,
    ) -> Result<OAuthRecord, OAuthError> {
        let mut context = request::begin_context(&request.provider_id, &request.account_id);
        if !request.user_code.is_empty() && request.state.is_empty() && request.url.is_empty() {
            context.method = profile::DEVICE_CODE;
            return self.complete_device(host, &request.user_code, context);
        }
        let Some(state) = request::state_of(request) else {
            return Err(context.invalid(
                "Complete needs the URL Begin returned, or its state",
                "input.url",
            ));
        };
        let now = (self.clock)();
        let Some(pending) = take(&self.pending, &state, now) else {
            return Err(context.flow("no sign-in waits for this state: it completed already, it expired, or it began in another process"));
        };
        context.method = pending.profile.method();
        adopt(&mut context, &pending.provider_id, &pending.account_id)?;
        // A callback the user pasted (headless): a redirect URL, a path with its query, or the query alone.
        let pasted = request.callback_query.trim();
        let query = match &request.query {
            _ if !pasted.is_empty() => callback::pasted_query(pasted).to_owned(),
            Some(query) => query.clone(),
            None => host
                .loopback_wait(pending.port, pending.wait)
                .map_err(|reason| {
                    context.flow(format!("the browser sign-in did not call back: {reason}"))
                })?,
        };
        let now = (self.clock)();
        if openrouter::is(&pending.profile) {
            let (key, plan) = openrouter::key(
                host,
                &state,
                &pending.profile,
                &pending.verifier,
                &query,
                request,
            )
            .map_err(|reason| context.flow(reason))?;
            return Ok(openrouter::record(
                &pending.profile,
                &context,
                key,
                plan,
                (self.clock)().max(now),
            ));
        }
        self.exchange_code(host, &state, &pending, &query, &context, now)
    }

    /// Trades the record's refresh token for the record that replaces it. Store the answer in its place: the
    /// provider may have revoked the old token. Threads that refresh the same token at the same time share one
    /// request and one answer.
    ///
    /// # Errors
    ///
    /// [`OAuthError::Unauthenticated`], which says whether to retry or to sign in again.
    pub fn refresh(
        &self,
        host: &dyn OAuthHost,
        record: &OAuthRecord,
    ) -> Result<OAuthRecord, OAuthError> {
        let context = record.context();
        record
            .validate()
            .map_err(|reason| context.unauthenticated(reason))?;
        let Some(refresh_token) = &record.refresh_token else {
            return Err(context.sign_in_again("the record has no refresh token:"));
        };
        let now = (self.clock)();
        let abandoned =
            || Err(context.unauthenticated("the refresh this one joined was abandoned: try again"));
        let work = || refreshed(host, record, refresh_token, &self.clock, now, &context);
        self.flights.run(
            flight_key(record, refresh_token),
            now,
            work,
            Result::is_ok,
            abandoned,
        )
    }

    /// Puts the record's access token on a request as its only `Authorization` header. It calls no host.
    ///
    /// # Errors
    ///
    /// [`OAuthError::Unauthenticated`] when the token has expired or the record can't be used; the headers
    /// are then unchanged.
    pub fn apply(&self, record: &OAuthRecord, headers: &mut Vec<Header>) -> Result<(), OAuthError> {
        let context = record.context();
        record
            .validate()
            .map_err(|reason| context.unauthenticated(reason))?;
        if let Some(expires_at) = &record.expires_at {
            match parse_rfc3339(expires_at) {
                Some(expires) if (self.clock)() < expires => {}
                // The time parsed, so it is safe to show.
                Some(_) => return Err(context.unauthenticated(format!("the access token expired at {expires_at}: the record is refreshed before it is applied"))),
                None => return Err(context.unauthenticated("the record's expiry is not an RFC 3339 time")),
            }
        }
        headers.retain(|header| !header.name.eq_ignore_ascii_case("authorization"));
        headers.push(Header::new(
            "authorization",
            format!("Bearer {}", record.access_token),
        ));
        Ok(())
    }

    /// The callback's query, checked against the begun sign-in, then the code exchanged and the answer
    /// checked.
    fn exchange_code(
        &self,
        host: &dyn OAuthHost,
        state: &str,
        pending: &Pending,
        query: &str,
        context: &ErrorContext,
        now: i64,
    ) -> Result<OAuthRecord, OAuthError> {
        let fail = |reason: &str| context.flow(reason);
        let pairs =
            url::parse_query(query).map_err(|()| fail("the callback's query is malformed"))?;
        let single = |name: &str| {
            url::single(&pairs, name).map_err(|()| fail(&format!("the callback repeats {name}")))
        };
        // The state first: nothing in a callback that doesn't carry this sign-in's state is read.
        if !single("state")?.is_some_and(|returned| same(returned, state)) {
            return Err(fail(
                "the callback's state does not match this sign-in, so nothing was exchanged",
            ));
        }
        if let Some(code) = single("error")? {
            if code == "access_denied" {
                return Err(fail(
                    "the sign-in was declined in the browser, so nothing was exchanged",
                ));
            }
            return Err(fail(&format!(
                "the provider ended the sign-in with {}, so nothing was exchanged",
                url::token(code)
            )));
        }
        let profile = &pending.profile;
        if let (Some(issuer), Some(check)) = (single("iss")?, &profile.id_token)
            && issuer != check.issuer
        {
            return Err(fail("the callback names another issuer than the profile's"));
        }
        let code = single("code")?
            .filter(|code| !code.is_empty())
            .ok_or_else(|| fail("the callback carries no authorization code"))?;
        let returned_client = single("client_id")?;
        let client_id = match (profile.client, &pending.saved_client, returned_client) {
            (ClientKind::Static, _, Some(returned)) if returned != profile.client_id => {
                return Err(fail("the callback names another client than the profile's"));
            }
            (ClientKind::Static, _, _) => profile.client_id.clone(),
            (ClientKind::Dynamic, Some(saved), Some(returned)) if returned != saved => {
                return Err(fail("the callback names another client than the saved one"));
            }
            (ClientKind::Dynamic, Some(saved), _) => saved.clone(),
            (ClientKind::Dynamic, None, Some(issued))
                if issued != profile.client_id && is_client_id(issued) =>
            {
                issued.to_owned()
            }
            (ClientKind::Dynamic, None, _) => {
                return Err(fail(
                    "the callback carries no client id the provider issued for this registration",
                ));
            }
        };

        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", pending.redirect_uri.as_str()),
            ("client_id", client_id.as_str()),
            ("code_verifier", pending.verifier.as_str()),
        ];
        if let Some(resource) = profile.resource() {
            form.push(("resource", resource));
        }
        let grant = token_request(host, &profile.token_url, &form)
            .map_err(|failure| fail(&format!("the token endpoint {}", failure.reason)))?;
        let finish_now = (self.clock)().max(now);
        granted(
            host,
            profile,
            grant,
            client_id,
            Some(&pending.nonce),
            context,
            finish_now,
        )
    }
}

impl Default for OAuthService {
    fn default() -> Self {
        Self::new()
    }
}

/// Fills in the begun sign-in's provider and account, refusing a request that names another provider.
fn adopt(
    context: &mut ErrorContext,
    provider_id: &str,
    account_id: &str,
) -> Result<(), OAuthError> {
    if context.provider_id.is_empty() {
        provider_id.clone_into(&mut context.provider_id);
    } else if context.provider_id != provider_id {
        return Err(context.flow("the sign-in began for another provider"));
    }
    if context.account_id.is_empty() {
        account_id.clone_into(&mut context.account_id);
    }
    Ok(())
}

/// The record of a first grant, once its scopes and its ID token pass the profile's checks.
fn granted(
    host: &dyn OAuthHost,
    profile: &Profile,
    grant: Grant,
    client_id: String,
    nonce: Option<&str>,
    context: &ErrorContext,
    now: i64,
) -> Result<OAuthRecord, OAuthError> {
    let scopes = grant.scope.unwrap_or_else(|| profile.scopes.clone());
    if let Some(missing) = profile
        .required_scopes
        .iter()
        .find(|scope| !scopes.contains(scope))
    {
        return Err(context.flow(format!(
            "the sign-in did not grant {missing}, which the {} profile requires",
            profile.id
        )));
    }
    let (subject, id_token) = match &profile.id_token {
        Some(check) => {
            let token = grant
                .id_token
                .ok_or_else(|| context.flow("the token endpoint returned no ID token"))?;
            let keys = jwks(host, &check.jwks_url).map_err(|reason| context.flow(reason))?;
            let expect = Expect {
                issuer: &check.issuer,
                audience: &client_id,
                nonce,
                subject: None,
                now,
            };
            let claims =
                jwt::verify(&token, &keys, &expect).map_err(|reason| context.flow(reason))?;
            (claims.subject, Some(token))
        }
        None => (String::new(), None),
    };
    let account_key = if subject.is_empty() {
        String::new()
    } else {
        format!("{client_id}:{subject}")
    };
    Ok(OAuthRecord {
        method: context.method.to_owned(),
        profile: profile.id.clone(),
        provider_id: context.provider_id.clone(),
        account_id: context.account_id.clone(),
        client_id,
        subject,
        account_key,
        access_token: grant.access_token,
        token_type: "Bearer".to_owned(),
        refresh_token: grant.refresh_token,
        id_token,
        expires_at: grant
            .expires_in
            .map(|seconds| rfc3339(now.saturating_add(seconds))),
        scopes,
        required_scopes: profile.required_scopes.clone(),
        token_url: profile.token_url.clone(),
        resource: profile.resource().map(str::to_owned),
        issuer: profile.id_token.as_ref().map(|check| check.issuer.clone()),
        jwks_url: profile
            .id_token
            .as_ref()
            .map(|check| check.jwks_url.clone()),
        saved_at: rfc3339(now),
        plan: None,
    })
}

/// The record's successor: access token, rotated refresh token, expiry and scopes replaced together.
fn refreshed(
    host: &dyn OAuthHost,
    record: &OAuthRecord,
    refresh_token: &str,
    clock: &Clock,
    now: i64,
    context: &ErrorContext,
) -> Result<OAuthRecord, OAuthError> {
    let mut form = vec![
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token),
        ("client_id", record.client_id.as_str()),
    ];
    if let Some(resource) = &record.resource {
        form.push(("resource", resource));
    }
    let grant = token_request(host, &record.token_url, &form).map_err(|failure| {
        if failure.code.as_deref() == Some("invalid_grant") {
            return context.sign_in_again("the provider refused the refresh token (invalid_grant): it was revoked or has expired, so");
        }
        OAuthError::Unauthenticated {
            message: format!("the token endpoint {}", failure.reason),
            retryable: failure.transient,
            sign_in_again: false,
            context: context.clone(),
        }
    })?;
    let finish_now = clock().max(now);
    let scopes = grant.scope.unwrap_or_else(|| record.scopes.clone());
    if let Some(missing) = record
        .required_scopes
        .iter()
        .find(|scope| !scopes.contains(scope))
    {
        return Err(context.sign_in_again(format_args!("the refresh no longer grants {missing}:")));
    }
    let id_token = match (grant.id_token, &record.issuer, &record.jwks_url) {
        (Some(token), Some(issuer), Some(jwks_url)) => {
            let keys = jwks(host, jwks_url).map_err(|reason| context.unauthenticated(reason))?;
            let subject = Some(record.subject.as_str()).filter(|subject| !subject.is_empty());
            let expect = Expect {
                issuer,
                audience: &record.client_id,
                nonce: None,
                subject,
                now: finish_now,
            };
            jwt::verify(&token, &keys, &expect)
                .map_err(|reason| context.unauthenticated(reason))?;
            Some(token)
        }
        _ => record.id_token.clone(),
    };
    Ok(OAuthRecord {
        access_token: grant.access_token,
        refresh_token: grant.refresh_token.or_else(|| record.refresh_token.clone()),
        expires_at: grant
            .expires_in
            .map(|seconds| rfc3339(finish_now.saturating_add(seconds))),
        scopes,
        id_token,
        saved_at: rfc3339(finish_now),
        plan: None,
        ..record.clone()
    })
}

/// Why a token request failed, without the provider's text.
struct TokenFailure {
    reason: String,
    /// The answer's `error` code, when it names one.
    code: Option<String>,
    /// Whether trying again may work: the host or the network failed, or the provider answered 429 or 5xx.
    transient: bool,
}

/// A form-encoded POST with no credential of its own: the form is the credential.
fn form_request(url: &str, form: &[(&str, &str)]) -> HttpRequest {
    HttpRequest::post(url, "application/x-www-form-urlencoded", url::pairs(form))
}

/// An error answer's `error` code, when it is short enough to show.
fn error_code(body: &[u8]) -> Option<String> {
    let body: Value = serde_json::from_slice(body).ok()?;
    body.get("error")
        .and_then(Value::as_str)
        .map(|code| url::token(code).to_owned())
}

/// "answered HTTP 400 (invalid_grant)", for a message.
fn answered(status: u16, code: Option<&str>) -> String {
    match code {
        Some(code) => format!("answered HTTP {status} ({code})"),
        None => format!("answered HTTP {status}"),
    }
}

fn token_request(
    host: &dyn OAuthHost,
    token_url: &str,
    form: &[(&str, &str)],
) -> Result<Grant, TokenFailure> {
    let answer = host
        .fetch(form_request(token_url, form))
        .map_err(|reason| TokenFailure {
            reason: format!("could not be reached: {reason}"),
            code: None,
            transient: true,
        })?;
    if answer.is_success() {
        return Grant::parse(&answer.body).map_err(|reason| TokenFailure {
            reason: format!("answered, but {reason}"),
            code: None,
            transient: false,
        });
    }
    let code = error_code(&answer.body);
    Err(TokenFailure {
        reason: answered(answer.status, code.as_deref()),
        code,
        transient: answer.status == 429 || answer.status >= 500,
    })
}

/// The JWKS at url.
fn jwks(host: &dyn OAuthHost, jwks_url: &str) -> Result<Value, String> {
    let host_name = url::host_of(jwks_url);
    let answer = host.fetch(HttpRequest::get(jwks_url)).map_err(|reason| {
        format!("the ID token's keys at {host_name} could not be fetched: {reason}")
    })?;
    if answer.status != 200 {
        return Err(format!(
            "the ID token's keys at {host_name} answered HTTP {}",
            answer.status
        ));
    }
    serde_json::from_slice(&answer.body)
        .map_err(|_| format!("the ID token's keys at {host_name} are not JSON"))
}

/// A client id a provider may issue: 1 to 128 ASCII letters, digits and _.-:
fn is_client_id(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b':'))
}

/// A stable machine id: urn:uuid: and 36 hex digits and hyphens.
fn is_host_id(id: &str) -> bool {
    id.strip_prefix("urn:uuid:").is_some_and(|uuid| {
        uuid.len() == 36 && uuid.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
    })
}

/// The flight key of a refresh: the token URL, the client and the refresh token, digested.
fn flight_key(record: &OAuthRecord, refresh_token: &str) -> Key {
    sha256(
        [
            record.token_url.as_str(),
            record.client_id.as_str(),
            refresh_token,
        ]
        .join("\u{0}")
        .as_bytes(),
    )
}
