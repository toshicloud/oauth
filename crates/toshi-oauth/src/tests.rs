//! The flow's behaviour over a `MockHost` that plays the loopback listener, the browser and the provider (its
//! token endpoint and its JWKS), with a clock the test moves and a random source that never repeats. Each
//! refusal sits beside a harmless twin that passes.

pub(crate) mod keys;
mod openrouter;
mod support;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde_json::{Map, Value, json};

use crate::flight::KEEP_SECS;
use crate::jwt::{self, Expect};
use crate::pkce::challenge;
use crate::time::rfc3339;
use crate::{
    BeginRequest, CompleteRequest, Header, HostError, HttpRequest, HttpResponse, OAuthError,
    OAuthRecord, OAuthService, PENDING_MAX, PENDING_TTL_SECS, Profile, SignIn, WAIT_MS, url,
};
use keys::{KEY, OPENSSL_JWS};
use support::{MockHost, clock, random};

const NOW: i64 = 1_795_000_000;
const ISSUER: &str = "https://issuer.test";
const JWKS_URL: &str = "https://issuer.test/jwks";
const TOKEN_URL: &str = "https://issuer.test/token";
const AUTHORIZE_URL: &str = "https://issuer.test/authorize";
const CLIENT: &str = "client-1";
const SUBJECT: &str = "user-1";
const PORT: u64 = 49_152;
const PROVIDER: &str = "example";
const HOST_ID: &str = "urn:uuid:0f8fad5b-d9cb-469f-a165-70867728950e";

const CHATGPT_ISSUER: &str = "https://auth.openai.com";
const CHATGPT_JWKS: &str = "https://auth.openai.com/.well-known/jwks.json";
const CHATGPT_SCOPES: &str =
    "openid profile email offline_access resource.invoke chatgpt.tokens.use.direct";
/// The client id the provider issues a ChatGPT registration.
const ISSUED: &str = "app_issued_7Qx";

// Canaries: none of them may appear in an error.
const ACCESS: &str = "at-canary-5f2a";
const REFRESH: &str = "rt-canary-9c1b";
const ACCESS_2: &str = "at-canary-2-81e0";
const REFRESH_2: &str = "rt-canary-2-3d44";
const CODE: &str = "code-canary-77d0";
const PROVIDER_TEXT: &str = "desc-canary-c0de";

const INVALID: &str = "INVALID_ARGUMENT";
const UNAUTHENTICATED: &str = "UNAUTHENTICATED";
const FLOW: &str = "FLOW_FAILED";

type Form = BTreeMap<String, String>;

/// The service over a `MockHost` whose listener binds PORT and whose browser opens.
struct Rig {
    auth: OAuthService,
    host: MockHost,
    now: Arc<AtomicI64>,
}

impl Rig {
    fn new() -> Rig {
        let now = Arc::new(AtomicI64::new(NOW));
        let host = MockHost::default();
        host.answer("LoopbackListen", |_| Ok(json!({ "port": PORT })));
        host.answer("OpenBrowser", |_| Ok(json!({})));
        Rig {
            auth: OAuthService::with(clock(&now), random()),
            host,
            now,
        }
    }

    fn host(&self) -> &MockHost {
        &self.host
    }

    /// One of the service's calls, in JSON.
    fn call(&self, rpc: &str, params: Value) -> Value {
        support::call(&self.auth, &self.host, rpc, &params)
    }

    fn advance(&self, seconds: i64) {
        self.now.fetch_add(seconds, Ordering::SeqCst);
    }

    /// The parameters of every host call of this name so far.
    fn sent(&self, rpc: &str) -> Vec<Value> {
        self.host()
            .calls()
            .into_iter()
            .filter(|call| call.name == rpc)
            .map(|call| call.params)
            .collect()
    }

    /// The forms of every request to a token endpoint so far.
    fn token_forms(&self) -> Vec<Form> {
        self.sent("HttpFetch")
            .iter()
            .filter(|params| is_token_url(&params["request"]["url"]))
            .map(|params| form_of(&params["request"]))
            .collect()
    }

    /// The provider answers token requests with token(form), and its JWKS with KEY as kid k1.
    fn provider(&self, token: impl Fn(&Form) -> (u64, Value) + Send + Sync + 'static) {
        serve(self.host(), token);
    }

    fn begin(&self, settings: Value) -> Value {
        self.call(
            "Begin",
            json!({ "providerId": PROVIDER, "settings": settings }),
        )
    }

    fn begun(&self, settings: Value) -> Begun {
        Begun::from(&self.begin(settings))
    }

    fn complete(&self, begun: &Begun, query: &str) -> Value {
        self.call(
            "Complete",
            json!({ "input": { "url": begun.url, "query": query } }),
        )
    }

    /// A whole sign-in with the example profile: its record.
    fn signed_in(&self) -> Value {
        let begun = self.begun(settings());
        self.provider(answers(grant(&id_token(&claims(
            ISSUER,
            CLIENT,
            begun.get("nonce"),
        )))));
        ok(&self.complete(&begun, &begun.callback(&[("iss", ISSUER)])))["record"].clone()
    }
}

fn is_token_url(url: &Value) -> bool {
    url.as_str().is_some_and(|url| url.ends_with("/token"))
}

fn serve(host: &MockHost, token: impl Fn(&Form) -> (u64, Value) + Send + Sync + 'static) {
    let jwks = json!({ "keys": [KEY.jwk("k1")] });
    host.answer("HttpFetch", move |params| {
        let request = &params["request"];
        let (status, body) = match request["url"].as_str() {
            Some(JWKS_URL | CHATGPT_JWKS) => (200, jwks.clone()),
            _ => token(&form_of(request)),
        };
        Ok(json!({ "response": { "status": status, "body": STANDARD.encode(body.to_string()) } }))
    });
}

fn answers(grant: Value) -> impl Fn(&Form) -> (u64, Value) + Send + Sync + 'static {
    move |_| (200, grant.clone())
}

fn form_of(request: &Value) -> Form {
    let body = STANDARD
        .decode(request["body"].as_str().unwrap_or(""))
        .expect("a base64 body");
    url::parse_query(std::str::from_utf8(&body).expect("a UTF-8 body"))
        .expect("a form")
        .into_iter()
        .collect()
}

/// What `Begin` returned: the authorize URL and its query.
struct Begun {
    url: String,
    query: Form,
}

impl Begun {
    fn from(response: &Value) -> Begun {
        let url = response["begin"]["browser"]["url"]
            .as_str()
            .unwrap_or_else(|| panic!("Begin returned no URL: {response}"))
            .to_owned();
        let query = url::parse_query(url::query_of(&url))
            .expect("a query")
            .into_iter()
            .collect();
        Begun { url, query }
    }

    fn get(&self, name: &str) -> &str {
        self.query.get(name).map_or("", String::as_str)
    }

    /// The callback's query: the code, this sign-in's state, then extra.
    fn callback(&self, extra: &[(&str, &str)]) -> String {
        let mut pairs = vec![("code", CODE), ("state", self.get("state"))];
        pairs.extend_from_slice(extra);
        url::pairs(&pairs)
    }
}

fn profile() -> Value {
    json!({
        "id": "example",
        "authorize_url": AUTHORIZE_URL,
        "token_url": TOKEN_URL,
        "scopes": ["openid", "offline_access", "api.read"],
        "client_id": CLIENT,
        "id_token": { "jwks_url": JWKS_URL, "issuer": ISSUER },
        "required_scopes": ["api.read"],
    })
}

fn settings() -> Value {
    json!({ "profile": profile() })
}

fn chatgpt_settings() -> Value {
    json!({ "profile": "chatgpt", "ext_agent_host_id": HOST_ID })
}

fn claims(issuer: &str, audience: &str, nonce: &str) -> Value {
    json!({ "iss": issuer, "sub": SUBJECT, "aud": audience, "iat": NOW, "exp": NOW + 3600, "nonce": nonce })
}

fn id_token(claims: &Value) -> String {
    id_token_with(
        &json!({ "alg": "RS256", "kid": "k1", "typ": "JWT" }),
        claims,
    )
}

fn id_token_with(header: &Value, claims: &Value) -> String {
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    );
    let signature = KEY.sign(input.as_bytes());
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature))
}

fn grant(id_token: &str) -> Value {
    json!({
        "access_token": ACCESS,
        "token_type": "Bearer",
        "refresh_token": REFRESH,
        "id_token": id_token,
        "expires_in": 3600,
        "scope": "openid offline_access api.read",
    })
}

/// A record as an application stores it, for the example profile with no ID token check.
fn stored() -> Value {
    json!({
        "method": "oauth",
        "profile": "example",
        "provider_id": PROVIDER,
        "client_id": CLIENT,
        "access_token": ACCESS,
        "token_type": "Bearer",
        "refresh_token": REFRESH,
        "expires_at": rfc3339(NOW + 3600),
        "scopes": ["openid", "offline_access", "api.read"],
        "required_scopes": ["api.read"],
        "token_url": TOKEN_URL,
        "saved_at": rfc3339(NOW),
    })
}

fn rotated() -> Value {
    json!({ "access_token": ACCESS_2, "refresh_token": REFRESH_2, "token_type": "bearer", "expires_in": 3600 })
}

fn ok(response: &Value) -> &Value {
    assert!(
        response.get("error").is_none_or(Value::is_null),
        "refused: {response}"
    );
    response
}

/// The response's error, checked for kind and for every canary; its message.
fn refused(response: &Value, kind: &str) -> String {
    assert_eq!(response["error"]["kind"], kind, "{response}");
    assert_no_secret(response);
    response["error"]["message"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

fn assert_no_secret(value: &Value) {
    let text = value.to_string();
    for secret in [ACCESS, REFRESH, ACCESS_2, REFRESH_2, CODE, PROVIDER_TEXT] {
        assert!(!text.contains(secret), "{secret} leaked into {value}");
    }
}

fn wait_for(what: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !what() {
        assert!(Instant::now() < deadline, "timed out");
        thread::yield_now();
    }
}

// --- Begin ---

#[test]
fn begin_opens_an_s256_authorize_url_on_the_loopback_redirect() {
    let rig = Rig::new();
    let begun = rig.begun(settings());
    assert!(
        begun.url.starts_with("https://issuer.test/authorize?"),
        "{}",
        begun.url
    );
    assert_eq!(begun.get("response_type"), "code");
    assert_eq!(begun.get("client_id"), CLIENT);
    assert_eq!(
        begun.get("redirect_uri"),
        format!("http://127.0.0.1:{PORT}/callback")
    );
    assert_eq!(begun.get("scope"), "openid offline_access api.read");
    assert_eq!(begun.get("code_challenge_method"), "S256");
    for name in ["state", "nonce", "code_challenge"] {
        assert_eq!(begun.get(name).len(), 43, "{name} is 32 bytes in base64url");
    }
    for name in [
        "ext_agent_host_id",
        "id_token_hint",
        "login_hint",
        "code_verifier",
    ] {
        assert!(!begun.query.contains_key(name), "{name} in {}", begun.url);
    }
    assert_eq!(rig.sent("LoopbackListen"), [json!({ "path": "/callback" })]);
    assert_eq!(rig.sent("OpenBrowser"), [json!({ "url": begun.url })]);
}

#[test]
fn the_challenge_of_rfc_7636s_verifier_is_its_published_s256_value() {
    // RFC 7636 Appendix B.
    assert_eq!(
        challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    );
}

#[test]
fn a_verifier_one_character_off_answers_another_challenge() {
    assert_ne!(
        challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXl"),
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    );
}

#[test]
fn each_begin_draws_its_own_state_nonce_and_verifier() {
    let rig = Rig::new();
    let (a, b) = (rig.begun(settings()), rig.begun(settings()));
    for name in ["state", "nonce", "code_challenge"] {
        assert_ne!(a.get(name), b.get(name), "{name}");
    }
    assert_ne!(a.get("state"), a.get("nonce"));
}

#[test]
fn begin_refuses_a_profile_it_cannot_run_safely() {
    let with = |change: Value| {
        let mut profile = profile();
        if let (Some(profile), Some(change)) = (profile.as_object_mut(), change.as_object()) {
            profile.extend(change.clone());
        }
        json!({ "profile": profile })
    };
    let cases = [
        (json!({}), "settings.profile"),
        (json!({ "profile": "github" }), "settings.profile"),
        (with(json!({ "client_secret": "s" })), "settings.profile"),
        (
            with(json!({ "authorize_url": "http://issuer.test/authorize" })),
            "settings.profile.authorize_url",
        ),
        (
            with(json!({ "token_url": "https://issuer.test/token?x=1" })),
            "settings.profile.token_url",
        ),
        (
            with(json!({ "client_id": "" })),
            "settings.profile.client_id",
        ),
        (
            with(json!({ "params": { "state": "fixed" } })),
            "settings.profile.params",
        ),
        (
            with(json!({ "params": { "redirect_uri": "https://evil.test" } })),
            "settings.profile.params",
        ),
        (
            with(json!({ "required_scopes": ["admin"] })),
            "settings.profile.required_scopes",
        ),
        (
            with(json!({ "loopback": { "path": "callback" } })),
            "settings.profile.loopback.path",
        ),
        (
            with(
                json!({ "id_token": { "jwks_url": "http://issuer.test/jwks", "issuer": ISSUER } }),
            ),
            "settings.profile.id_token.jwks_url",
        ),
        (
            json!({ "profile": profile(), "client_id": "client-2" }),
            "settings.client_id",
        ),
    ];
    for (settings, field) in cases {
        let rig = Rig::new();
        let response = rig.begin(settings.clone());
        refused(&response, INVALID);
        assert_eq!(response["error"]["field"], field, "{settings}: {response}");
        assert!(
            rig.host().calls().is_empty(),
            "{settings}: a refused Begin calls the host"
        );
    }
    let rig = Rig::new();
    let response = rig.call("Begin", json!({ "settings": settings() }));
    assert_eq!(response["error"]["field"], "provider_id", "{response}");
    // The harmless twin: a profile with a param of its own and its own loopback path.
    ok(&Rig::new().begin(with(
        json!({ "params": { "audience": "api" }, "loopback": { "path": "/cb" } }),
    )));
}

#[test]
fn a_browser_that_does_not_open_leaves_the_sign_in_running() {
    let rig = Rig::new();
    rig.host()
        .answer("OpenBrowser", |_| Err(HostError::new("no display")));
    let begun = rig.begun(settings());
    rig.provider(answers(grant(&id_token(&claims(
        ISSUER,
        CLIENT,
        begun.get("nonce"),
    )))));
    ok(&rig.complete(&begun, &begun.callback(&[])));
}

#[test]
fn a_listener_that_cannot_start_ends_the_begin() {
    let rig = Rig::new();
    rig.host()
        .answer("LoopbackListen", |_| Err(HostError::new("address in use")));
    refused(&rig.begin(settings()), FLOW);
    let rig = Rig::new();
    rig.host().answer("LoopbackListen", |_| Ok(json!({})));
    refused(&rig.begin(settings()), FLOW);
    assert!(rig.sent("OpenBrowser").is_empty());
}

// --- Complete ---

#[test]
fn complete_exchanges_the_code_with_the_verifier_and_returns_the_record() {
    let rig = Rig::new();
    let begun = rig.begun(settings());
    rig.provider(answers(grant(&id_token(&claims(
        ISSUER,
        CLIENT,
        begun.get("nonce"),
    )))));
    let response = rig.complete(&begun, &begun.callback(&[("iss", ISSUER)]));
    let record = &ok(&response)["record"];
    for (field, value) in [
        ("method", json!("oauth")),
        ("profile", json!("example")),
        ("provider_id", json!(PROVIDER)),
        ("client_id", json!(CLIENT)),
        ("subject", json!(SUBJECT)),
        ("account_key", json!("client-1:user-1")),
        ("access_token", json!(ACCESS)),
        ("refresh_token", json!(REFRESH)),
        ("token_type", json!("Bearer")),
        ("expires_at", json!(rfc3339(NOW + 3600))),
        ("saved_at", json!(rfc3339(NOW))),
        ("scopes", json!(["openid", "offline_access", "api.read"])),
        ("required_scopes", json!(["api.read"])),
        ("token_url", json!(TOKEN_URL)),
        ("issuer", json!(ISSUER)),
        ("jwks_url", json!(JWKS_URL)),
    ] {
        assert_eq!(record[field], value, "{field}");
    }
    assert!(
        record["id_token"]
            .as_str()
            .is_some_and(|token| token.split('.').count() == 3)
    );

    let forms = rig.token_forms();
    assert_eq!(forms.len(), 1, "one code exchange");
    let form = &forms[0];
    assert_eq!(form["grant_type"], "authorization_code");
    assert_eq!(form["code"], CODE);
    assert_eq!(form["redirect_uri"], begun.get("redirect_uri"));
    assert_eq!(form["client_id"], CLIENT);
    assert_eq!(form["code_verifier"].len(), 43);
    assert_eq!(
        challenge(&form["code_verifier"]),
        begun.get("code_challenge"),
        "the verifier answers the challenge"
    );
    assert!(
        !form.contains_key("resource") && !form.contains_key("client_secret"),
        "{form:?}"
    );
    let verifier = form["code_verifier"].clone();
    assert!(
        !record.to_string().contains(&verifier) && !record.to_string().contains(CODE),
        "the record keeps no code or verifier"
    );

    let fetches = rig.sent("HttpFetch");
    let exchange = fetches
        .iter()
        .find(|params| is_token_url(&params["request"]["url"]))
        .expect("the exchange");
    assert_eq!(
        exchange.as_object().map(Map::len),
        Some(1),
        "no credential and no provider: {exchange}"
    );
    assert_eq!(exchange["request"]["method"], "POST");
    assert!(
        exchange["request"]["headers"]
            .to_string()
            .contains("application/x-www-form-urlencoded")
    );
    assert!(
        fetches
            .iter()
            .any(|params| params["request"]["url"] == JWKS_URL),
        "the ID token's keys were fetched"
    );

    let parsed = OAuthRecord::from_json(record.as_object().expect("an object")).expect("a record");
    let shown = format!("{parsed:?}");
    for secret in [ACCESS, REFRESH, record["id_token"].as_str().unwrap_or("-")] {
        assert!(!shown.contains(secret), "Debug shows a token: {shown}");
    }
}

#[test]
fn a_callback_with_another_state_exchanges_nothing() {
    let rig = Rig::new();
    let begun = rig.begun(settings());
    rig.provider(answers(grant(&id_token(&claims(
        ISSUER,
        CLIENT,
        begun.get("nonce"),
    )))));
    let forged = url::pairs(&[("code", CODE), ("state", "forged-state-of-another-sign-in")]);
    assert!(refused(&rig.complete(&begun, &forged), FLOW).contains("state"));
    // The sign-in is spent: even the right callback now finds nothing to complete.
    refused(&rig.complete(&begun, &begun.callback(&[])), FLOW);
    // No state, and the state twice.
    let missing = rig.begun(settings());
    refused(
        &rig.complete(&missing, &url::pairs(&[("code", CODE)])),
        FLOW,
    );
    let twice = rig.begun(settings());
    refused(
        &rig.complete(&twice, &twice.callback(&[("state", twice.get("state"))])),
        FLOW,
    );
    assert!(
        rig.sent("HttpFetch").is_empty(),
        "no exchange on a state that does not match"
    );
    // The twin: this sign-in's own state exchanges.
    let begun = rig.begun(settings());
    rig.provider(answers(grant(&id_token(&claims(
        ISSUER,
        CLIENT,
        begun.get("nonce"),
    )))));
    ok(&rig.complete(&begun, &begun.callback(&[])));
}

/// Provider text that is not a short code: it shows as "unknown".
const PROVIDER_TEXT_LONG: &str = "desc-canary-c0de<script>";

#[test]
fn a_declined_or_failed_callback_exchanges_nothing_and_shows_no_provider_text() {
    let rig = Rig::new();
    let begun = rig.begun(settings());
    let declined = url::pairs(&[
        ("state", begun.get("state")),
        ("error", "access_denied"),
        ("error_description", PROVIDER_TEXT),
    ]);
    assert!(refused(&rig.complete(&begun, &declined), FLOW).contains("declined"));
    let begun = rig.begun(settings());
    let failed = url::pairs(&[
        ("state", begun.get("state")),
        ("error", "server_error"),
        ("error_description", PROVIDER_TEXT),
    ]);
    assert!(refused(&rig.complete(&begun, &failed), FLOW).contains("server_error"));
    let begun = rig.begun(settings());
    let odd = url::pairs(&[("state", begun.get("state")), ("error", PROVIDER_TEXT_LONG)]);
    assert!(refused(&rig.complete(&begun, &odd), FLOW).contains("unknown"));
    let begun = rig.begun(settings());
    refused(
        &rig.complete(&begun, &url::pairs(&[("state", begun.get("state"))])),
        FLOW,
    );
    assert!(rig.sent("HttpFetch").is_empty());
}

#[test]
fn a_sign_in_completes_once_and_not_after_it_expires() {
    let rig = Rig::new();
    let begun = rig.begun(settings());
    rig.provider(answers(grant(&id_token(&claims(
        ISSUER,
        CLIENT,
        begun.get("nonce"),
    )))));
    ok(&rig.complete(&begun, &begun.callback(&[])));
    assert!(
        refused(&rig.complete(&begun, &begun.callback(&[])), FLOW).contains("no sign-in waits")
    );
    assert_eq!(rig.token_forms().len(), 1, "a code is exchanged once");

    let late = rig.begun(settings());
    rig.advance(PENDING_TTL_SECS);
    refused(&rig.complete(&late, &late.callback(&[])), FLOW);
    // The twin: a second before the deadline completes.
    let in_time = rig.begun(settings());
    rig.provider(answers(grant(&id_token(&claims(
        ISSUER,
        CLIENT,
        in_time.get("nonce"),
    )))));
    rig.advance(PENDING_TTL_SECS - 1);
    ok(&rig.complete(&in_time, &in_time.callback(&[])));
}

#[test]
fn past_the_cap_a_new_begin_drops_the_oldest() {
    let rig = Rig::new();
    let first = rig.begun(settings());
    rig.advance(1);
    let second = rig.begun(settings());
    for _ in 2..=PENDING_MAX {
        rig.advance(1);
        rig.begun(settings());
    }
    refused(&rig.complete(&first, &first.callback(&[])), FLOW);
    rig.provider(answers(grant(&id_token(&claims(
        ISSUER,
        CLIENT,
        second.get("nonce"),
    )))));
    ok(&rig.complete(&second, &second.callback(&[])));
}

#[test]
fn a_callback_from_another_issuer_or_client_is_refused() {
    let rig = Rig::new();
    for extra in [[("iss", "https://evil.test")], [("client_id", "client-2")]] {
        let begun = rig.begun(settings());
        refused(&rig.complete(&begun, &begun.callback(&extra)), FLOW);
    }
    assert!(rig.sent("HttpFetch").is_empty());
    let begun = rig.begun(settings());
    rig.provider(answers(grant(&id_token(&claims(
        ISSUER,
        CLIENT,
        begun.get("nonce"),
    )))));
    ok(&rig.complete(
        &begun,
        &begun.callback(&[("iss", ISSUER), ("client_id", CLIENT)]),
    ));
}

#[test]
fn complete_finds_the_sign_in_by_its_url_or_state_for_its_own_provider() {
    let rig = Rig::new();
    let begun = rig.begun(settings());
    let response = rig.call("Complete", json!({ "input": { "provider_id": "another", "url": begun.url, "query": begun.callback(&[]) } }));
    refused(&response, FLOW);
    refused(
        &rig.call("Complete", json!({ "input": { "query": "code=x" } })),
        INVALID,
    );
    let begun = rig.begun(settings());
    rig.provider(answers(grant(&id_token(&claims(
        ISSUER,
        CLIENT,
        begun.get("nonce"),
    )))));
    ok(&rig.call(
        "Complete",
        json!({ "input": { "state": begun.get("state"), "query": begun.callback(&[]) } }),
    ));
}

#[test]
fn complete_waits_on_the_loopback_listener_when_no_query_is_passed() {
    let rig = Rig::new();
    let begun = rig.begun(settings());
    let callback = begun.callback(&[]);
    rig.host()
        .answer("LoopbackWait", move |_| Ok(json!({ "query": callback })));
    rig.provider(answers(grant(&id_token(&claims(
        ISSUER,
        CLIENT,
        begun.get("nonce"),
    )))));
    ok(&rig.call("Complete", json!({ "input": { "url": begun.url } })));
    let short = rig.begun(json!({ "profile": profile(), "timeout_ms": 5000 }));
    rig.host()
        .answer("LoopbackWait", |_| Err(HostError::new("timed out")));
    refused(
        &rig.call("Complete", json!({ "input": { "url": short.url } })),
        FLOW,
    );
    assert_eq!(
        rig.sent("LoopbackWait"),
        [
            json!({ "port": PORT, "timeoutMs": WAIT_MS }),
            json!({ "port": PORT, "timeoutMs": 5000 })
        ]
    );
}

#[test]
fn a_token_endpoint_refusal_names_its_code_and_not_its_text() {
    let cases = [
        (
            400,
            json!({ "error": "invalid_grant", "error_description": PROVIDER_TEXT }),
            "HTTP 400 (invalid_grant)",
        ),
        (503, json!({ "message": PROVIDER_TEXT }), "HTTP 503"),
        (
            200,
            json!({ "access_token": ACCESS, "token_type": "mac" }),
            "not a bearer token",
        ),
        (200, json!({ "token_type": "Bearer" }), "no access token"),
        (
            200,
            json!({ "access_token": ACCESS, "expires_in": 0 }),
            "already expired",
        ),
    ];
    for (status, body, says) in cases {
        let rig = Rig::new();
        let begun = rig.begun(settings());
        rig.provider(move |_| (status, body.clone()));
        let message = refused(&rig.complete(&begun, &begun.callback(&[])), FLOW);
        assert!(message.contains(says), "{message}");
    }
}

#[test]
fn a_grant_without_a_required_scope_is_refused() {
    let rig = Rig::new();
    let begun = rig.begun(settings());
    let mut narrow = grant(&id_token(&claims(ISSUER, CLIENT, begun.get("nonce"))));
    narrow["scope"] = json!("openid offline_access");
    rig.provider(answers(narrow));
    assert!(refused(&rig.complete(&begun, &begun.callback(&[])), FLOW).contains("api.read"));
    // The twin: an answer that lists no scope granted those asked for.
    let begun = rig.begun(settings());
    let mut silent = grant(&id_token(&claims(ISSUER, CLIENT, begun.get("nonce"))));
    silent.as_object_mut().map(|grant| grant.remove("scope"));
    rig.provider(answers(silent));
    let response = rig.complete(&begun, &begun.callback(&[]));
    assert_eq!(
        ok(&response)["record"]["scopes"],
        json!(["openid", "offline_access", "api.read"])
    );
}

fn without(mut claims: Value, name: &str) -> Value {
    claims.as_object_mut().map(|claims| claims.remove(name));
    claims
}

#[test]
fn an_id_token_that_fails_any_check_is_refused() {
    type Make = fn(&str) -> String;
    let cases: [(&str, Make); 11] = [
        ("another issuer", |nonce| {
            id_token(&claims("https://evil.test", CLIENT, nonce))
        }),
        ("another audience", |nonce| {
            id_token(&claims(ISSUER, "client-2", nonce))
        }),
        ("another nonce", |_| {
            id_token(&claims(ISSUER, CLIENT, "n-other"))
        }),
        ("no nonce", |nonce| {
            id_token(&without(claims(ISSUER, CLIENT, nonce), "nonce"))
        }),
        ("no subject", |nonce| {
            id_token(&without(claims(ISSUER, CLIENT, nonce), "sub"))
        }),
        ("expired past the leeway", |nonce| {
            let mut claims = claims(ISSUER, CLIENT, nonce);
            claims["exp"] = json!(NOW - jwt::LEEWAY_SECS);
            id_token(&claims)
        }),
        ("alg none", |nonce| {
            let part = |value: Value| URL_SAFE_NO_PAD.encode(value.to_string());
            format!(
                "{}.{}.",
                part(json!({ "alg": "none" })),
                part(claims(ISSUER, CLIENT, nonce))
            )
        }),
        ("HS256", |nonce| {
            id_token_with(
                &json!({ "alg": "HS256", "kid": "k1" }),
                &claims(ISSUER, CLIENT, nonce),
            )
        }),
        ("an unknown kid", |nonce| {
            id_token_with(
                &json!({ "alg": "RS256", "kid": "k2" }),
                &claims(ISSUER, CLIENT, nonce),
            )
        }),
        ("a critical extension", |nonce| {
            id_token_with(
                &json!({ "alg": "RS256", "kid": "k1", "crit": ["exp"] }),
                &claims(ISSUER, CLIENT, nonce),
            )
        }),
        ("a changed claim", |nonce| {
            let token = id_token(&claims(ISSUER, CLIENT, nonce));
            let mut parts: Vec<String> = token.split('.').map(str::to_owned).collect();
            let mut changed = claims(ISSUER, CLIENT, nonce);
            changed["sub"] = json!("user-2");
            parts[1] = URL_SAFE_NO_PAD.encode(changed.to_string());
            parts.join(".")
        }),
    ];
    for (case, make) in cases {
        let rig = Rig::new();
        let begun = rig.begun(settings());
        rig.provider(answers(grant(&make(begun.get("nonce")))));
        let message = refused(&rig.complete(&begun, &begun.callback(&[])), FLOW);
        assert!(message.contains("ID token"), "{case}: {message}");
    }
    // The twins: inside the leeway an expired token still passes, and a kid-less token takes the only key.
    let rig = Rig::new();
    let begun = rig.begun(settings());
    let mut late = claims(ISSUER, CLIENT, begun.get("nonce"));
    late["exp"] = json!(NOW - jwt::LEEWAY_SECS + 1);
    rig.provider(answers(grant(&id_token_with(
        &json!({ "alg": "RS256" }),
        &late,
    ))));
    ok(&rig.complete(&begun, &begun.callback(&[])));
}

#[test]
fn a_jws_openssl_signed_verifies_and_its_claims_are_checked() {
    let jwks = json!({ "keys": [KEY.jwk("k1")] });
    let expect = |nonce, subject| Expect {
        issuer: ISSUER,
        audience: CLIENT,
        nonce,
        subject,
        now: NOW,
    };
    let subject =
        jwt::verify(OPENSSL_JWS, &jwks, &expect(Some("n0"), None)).map(|claims| claims.subject);
    assert_eq!(subject, Ok(SUBJECT.to_owned()));
    assert!(
        jwt::verify(OPENSSL_JWS, &jwks, &expect(Some("n1"), None)).is_err(),
        "another nonce"
    );
    assert!(
        jwt::verify(OPENSSL_JWS, &jwks, &expect(None, Some("user-2"))).is_err(),
        "another account"
    );
    assert!(
        jwt::verify(OPENSSL_JWS, &jwks, &expect(None, Some(SUBJECT))).is_ok(),
        "a refresh's check"
    );
    assert!(
        jwt::verify(
            OPENSSL_JWS,
            &json!({ "keys": [] }),
            &expect(Some("n0"), None)
        )
        .is_err()
    );
    // A kid-less token needs exactly one usable key.
    let kidless = id_token_with(&json!({ "alg": "RS256" }), &claims(ISSUER, CLIENT, "n0"));
    assert!(jwt::verify(&kidless, &jwks, &expect(Some("n0"), None)).is_ok());
    assert!(
        jwt::verify(
            &kidless,
            &json!({ "keys": [KEY.jwk("k1"), KEY.jwk("k2")] }),
            &expect(Some("n0"), None)
        )
        .is_err()
    );
    // An audience list names this client, and with other members an azp names it too.
    let listed = |aud: Value, azp: Option<&str>| {
        let mut claims = claims(ISSUER, CLIENT, "n0");
        claims["aud"] = aud;
        if let Some(azp) = azp {
            claims["azp"] = json!(azp);
        }
        jwt::verify(&id_token(&claims), &jwks, &expect(Some("n0"), None)).is_ok()
    };
    assert!(listed(json!([CLIENT]), None));
    assert!(listed(json!([CLIENT, "other"]), Some(CLIENT)));
    assert!(!listed(json!([CLIENT, "other"]), None));
    assert!(!listed(json!(["other"]), None));
}

// --- Refresh ---

#[test]
fn refresh_rotates_the_tokens_and_keeps_the_account() {
    let rig = Rig::new();
    let record = rig.signed_in();
    rig.advance(1800);
    rig.provider(|_| (200, rotated()));
    let response = rig.call("Refresh", json!({ "record": record }));
    let next = &ok(&response)["record"];
    assert_eq!(next["access_token"], ACCESS_2);
    assert_eq!(next["refresh_token"], REFRESH_2);
    assert_eq!(next["expires_at"], json!(rfc3339(NOW + 1800 + 3600)));
    assert_eq!(next["saved_at"], json!(rfc3339(NOW + 1800)));
    for kept in [
        "method",
        "profile",
        "provider_id",
        "client_id",
        "subject",
        "account_key",
        "id_token",
        "scopes",
        "token_url",
        "issuer",
        "jwks_url",
    ] {
        assert_eq!(next[kept], record[kept], "{kept}");
    }
    let form = rig.token_forms().pop().expect("a refresh request");
    let expected: Form = [
        ("grant_type", "refresh_token"),
        ("refresh_token", REFRESH),
        ("client_id", CLIENT),
    ]
    .map(|(k, v)| (k.to_owned(), v.to_owned()))
    .into();
    assert_eq!(form, expected);
}

#[test]
fn refresh_samples_fresh_clock_after_token_exchange() {
    let rig = Rig::new();
    let now = Arc::clone(&rig.now);
    rig.provider(move |_| {
        // Simulate a slow token endpoint taking 12 seconds before replying.
        now.fetch_add(12, Ordering::SeqCst);
        (200, rotated())
    });
    let response = rig.call("Refresh", json!({ "record": stored() }));
    let next = &ok(&response)["record"];
    assert_eq!(next["saved_at"], json!(rfc3339(NOW + 12)));
    assert_eq!(next["expires_at"], json!(rfc3339(NOW + 12 + 3600)));
}

#[test]
fn a_refresh_that_returns_no_refresh_token_keeps_the_old_one() {
    let rig = Rig::new();
    rig.provider(|_| (200, json!({ "access_token": ACCESS_2 })));
    let response = rig.call("Refresh", json!({ "record": stored() }));
    let next = &ok(&response)["record"];
    assert_eq!(next["access_token"], ACCESS_2);
    assert_eq!(next["refresh_token"], REFRESH);
    assert!(
        next.get("expires_at").is_none(),
        "no lifetime given, so no expiry kept: {next}"
    );
}

#[test]
fn a_refresh_the_provider_refuses_asks_for_a_new_sign_in() {
    let rig = Rig::new();
    rig.provider(|_| {
        (
            400,
            json!({ "error": "invalid_grant", "error_description": PROVIDER_TEXT }),
        )
    });
    let response = rig.call("Refresh", json!({ "record": stored() }));
    let message = refused(&response, UNAUTHENTICATED);
    assert!(
        message.contains("invalid_grant") && message.ends_with("sign in again"),
        "{message}"
    );
    assert_eq!(response["error"]["signInAgain"], true, "{response}");
    assert!(
        response["error"]
            .get("retryable")
            .is_none_or(|retryable| retryable == false),
        "{response}"
    );
    assert_eq!(response["error"]["authMethod"], "oauth");

    let rig = Rig::new();
    rig.provider(|_| (503, json!({})));
    let response = rig.call("Refresh", json!({ "record": stored() }));
    refused(&response, UNAUTHENTICATED);
    assert_eq!(
        response["error"]["retryable"], true,
        "a 5xx may pass: {response}"
    );
    assert_eq!(response["error"]["signInAgain"], false, "{response}");

    // A record that cannot refresh sends nothing.
    let rig = Rig::new();
    let mut foreign = stored();
    foreign["method"] = json!("api_key");
    for record in [without(stored(), "refresh_token"), foreign, json!({})] {
        refused(
            &rig.call("Refresh", json!({ "record": record })),
            UNAUTHENTICATED,
        );
    }
    assert!(rig.sent("HttpFetch").is_empty());
}

#[test]
fn a_refreshed_id_token_must_name_the_same_account() {
    let rig = Rig::new();
    let record = rig.signed_in();
    let mut other = claims(ISSUER, CLIENT, "");
    other["sub"] = json!("user-2");
    let mut answer = rotated();
    answer["id_token"] = json!(id_token(&other));
    rig.provider(answers(answer));
    assert!(
        refused(
            &rig.call("Refresh", json!({ "record": record })),
            UNAUTHENTICATED
        )
        .contains("another account")
    );
    // The twin: the same account's new ID token replaces the old one.
    let same = id_token(&claims(ISSUER, CLIENT, ""));
    let mut answer = rotated();
    answer["id_token"] = json!(same);
    rig.provider(answers(answer));
    let response = rig.call("Refresh", json!({ "record": record }));
    assert_eq!(ok(&response)["record"]["id_token"], json!(same));
}

// --- Device-code flow (RFC 8628) ---

#[test]
fn device_code_flow_begins_polls_past_pending_and_slow_down_and_returns_record() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let device_profile = json!({
        "id": "acme-device",
        "device_authorization_url": "https://auth.acme.test/device/code",
        "token_url": "https://auth.acme.test/oauth/token",
        "flow": "device_code",
        "client_id": CLIENT,
        "scopes": ["openid", "offline_access"],
        "required_scopes": ["openid"],
    });
    let rig = Rig::new();
    let polls = std::sync::Arc::new(AtomicUsize::new(0));
    let polls_in = std::sync::Arc::clone(&polls);
    rig.host().answer("HttpFetch", move |params| {
        let url = params["request"]["url"].as_str().unwrap_or("");
        let (status, body) = if url == "https://auth.acme.test/device/code" {
            (
                200u64,
                json!({
                    "device_code": "secret-device-code-xyz",
                    "user_code": "WDJB-MJHT",
                    "verification_uri": "https://auth.acme.test/activate",
                    "expires_in": 600,
                    "interval": 1,
                }),
            )
        } else {
            assert_eq!(url, "https://auth.acme.test/oauth/token");
            let n = polls_in.fetch_add(1, Ordering::SeqCst);
            match n {
                0 => (400, json!({ "error": "authorization_pending" })),
                1 => (400, json!({ "error": "slow_down" })),
                _ => (
                    200,
                    json!({
                        "access_token": ACCESS,
                        "token_type": "Bearer",
                        "refresh_token": REFRESH,
                        "expires_in": 3600,
                        "scope": "openid offline_access",
                    }),
                ),
            }
        };
        Ok(json!({ "response": { "status": status, "body": STANDARD.encode(body.to_string()) } }))
    });

    let begun = rig.call(
        "Begin",
        json!({
            "providerId": "acme",
            "settings": {
                "profile": device_profile,
                "account_id": "acme@work",
                "poll_sleep_ms": 0,
            }
        }),
    );
    let device = &ok(&begun)["begin"]["device"];
    assert_eq!(device["userCode"], "WDJB-MJHT");
    assert_eq!(device["verificationUri"], "https://auth.acme.test/activate");
    assert!(
        !begun.to_string().contains("secret-device-code-xyz"),
        "device_code must never leak into Begin response"
    );

    let completed = rig.call(
        "Complete",
        json!({
            "input": {
                "user_code": "WDJB-MJHT",
                "provider_id": "acme",
                "account_id": "acme@work",
            }
        }),
    );
    let record = &ok(&completed)["record"];
    assert_eq!(record["method"], "device_code");
    assert_eq!(record["access_token"], ACCESS);
    assert_eq!(record["refresh_token"], REFRESH);
    assert_eq!(polls.load(Ordering::SeqCst), 3);

    // Apply and Refresh work on device_code records cleanly.
    let applied = rig.call(
        "Apply",
        json!({
            "record": record,
            "request": { "method": "POST", "url": "https://api.acme.test/v1/chat", "headers": [] }
        }),
    );
    let headers = ok(&applied)["request"]["headers"].as_array().unwrap();
    assert!(
        headers
            .iter()
            .any(|h| h["name"] == "authorization" && h["value"] == format!("Bearer {ACCESS}"))
    );

    // Replaying Complete for the already-consumed user_code fails without calling token endpoint.
    let replay = rig.call(
        "Complete",
        json!({ "input": { "user_code": "WDJB-MJHT", "provider_id": "acme" } }),
    );
    refused(&replay, "FLOW_FAILED");
    assert!(!replay.to_string().contains("secret-device-code-xyz"));
}

/// A refresh on auth from another thread, over host.
fn refresh_on(
    auth: &Arc<OAuthService>,
    host: &MockHost,
    record: Value,
) -> thread::JoinHandle<Value> {
    let (auth, host) = (Arc::clone(auth), host.clone());
    thread::spawn(move || support::call(&auth, &host, "Refresh", &json!({ "record": record })))
}

#[test]
fn concurrent_refreshes_of_one_token_share_one_token_request() {
    let now = Arc::new(AtomicI64::new(NOW));
    let auth = Arc::new(OAuthService::with(clock(&now), random()));
    let host = MockHost::default();
    let (release, gate) = mpsc::channel::<()>();
    let gate = Mutex::new(gate);
    let exchanges = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&exchanges);
    host.answer("HttpFetch", move |_| {
        counted.fetch_add(1, Ordering::SeqCst);
        let _ = gate
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .recv_timeout(Duration::from_secs(10));
        Ok(json!({ "response": { "status": 200, "body": STANDARD.encode(rotated().to_string()) } }))
    });
    let leader = refresh_on(&auth, &host, stored());
    wait_for(|| exchanges.load(Ordering::SeqCst) == 1);
    let follower = refresh_on(&auth, &host, stored());
    wait_for(|| auth.refreshes_waiting() == 1);
    release.send(()).expect("the leader waits on the gate");
    drop(release);
    let (led, followed) = (
        leader.join().expect("the leader"),
        follower.join().expect("the follower"),
    );
    assert_eq!(led["record"]["access_token"], ACCESS_2);
    assert_eq!(led, followed, "both callers get the one successor");
    assert_eq!(
        exchanges.load(Ordering::SeqCst),
        1,
        "one token request for both"
    );

    // A replay of the rotated-away token gets the same successor, and the provider never sees it again.
    now.fetch_add(KEEP_SECS - 1, Ordering::SeqCst);
    assert_eq!(
        refresh_on(&auth, &host, stored()).join().expect("a replay"),
        led
    );
    assert_eq!(exchanges.load(Ordering::SeqCst), 1);
    // The twin: past the window the token goes to the provider, which decides.
    now.fetch_add(1, Ordering::SeqCst);
    refresh_on(&auth, &host, stored())
        .join()
        .expect("a late replay");
    assert_eq!(exchanges.load(Ordering::SeqCst), 2);
}

#[test]
fn refreshes_of_different_tokens_do_not_share_and_failures_are_not_kept() {
    let rig = Rig::new();
    let failing = Arc::new(AtomicUsize::new(1));
    let fail = Arc::clone(&failing);
    rig.provider(move |_| {
        if fail.fetch_sub(1, Ordering::SeqCst) == 1 {
            (503, json!({}))
        } else {
            (200, rotated())
        }
    });
    refused(
        &rig.call("Refresh", json!({ "record": stored() })),
        UNAUTHENTICATED,
    );
    // The failure is not kept: the same token tries again, and this time the provider answers.
    ok(&rig.call("Refresh", json!({ "record": stored() })));
    let mut other = stored();
    other["refresh_token"] = json!("rt-other");
    ok(&rig.call("Refresh", json!({ "record": other })));
    assert_eq!(rig.token_forms().len(), 3);
}

// --- Apply ---

fn chat_request() -> Value {
    json!({
        "method": "POST",
        "url": "https://api.example.com/v1/responses",
        "headers": [
            { "name": "content-type", "value": "application/json" },
            { "name": "Authorization", "value": "Bearer caller-set" },
        ],
        "body": "eyJtb2RlbCI6Im0ifQ==",
    })
}

fn header<'a>(request: &'a Value, name: &str) -> Vec<&'a str> {
    request["headers"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|header| {
            header["name"]
                .as_str()
                .is_some_and(|n| n.eq_ignore_ascii_case(name))
        })
        .filter_map(|header| header["value"].as_str())
        .collect()
}

#[test]
fn apply_puts_the_access_token_on_the_request_as_its_only_authorization() {
    let rig = Rig::new();
    let response = rig.call(
        "Apply",
        json!({ "record": stored(), "request": chat_request() }),
    );
    let request = &ok(&response)["request"];
    assert_eq!(
        header(request, "authorization"),
        [format!("Bearer {ACCESS}")]
    );
    assert_eq!(header(request, "content-type"), ["application/json"]);
    for kept in ["method", "url", "body"] {
        assert_eq!(request[kept], chat_request()[kept], "{kept}");
    }
    assert!(rig.host().calls().is_empty(), "Apply calls no host");
}

#[test]
fn an_expired_or_foreign_record_is_not_applied() {
    let rig = Rig::new();
    rig.advance(3599);
    ok(&rig.call(
        "Apply",
        json!({ "record": stored(), "request": chat_request() }),
    ));
    rig.advance(1);
    let message = refused(
        &rig.call(
            "Apply",
            json!({ "record": stored(), "request": chat_request() }),
        ),
        UNAUTHENTICATED,
    );
    assert!(message.contains(&rfc3339(NOW + 3600)), "{message}");
    // A record with no expiry applies whenever.
    ok(&rig.call(
        "Apply",
        json!({ "record": without(stored(), "expires_at"), "request": chat_request() }),
    ));
    // An expiry that can't be read never counts as unexpired, however far off it looks.
    for expiry in [
        "soon",
        "",
        "2099-02-31T00:00:00Z",
        "2099-02-29T00:00:00Z",
        "2099-01-01T00:00:00+25:00",
        "2099-01-01T00:00:00+00:60",
    ] {
        let mut unreadable = stored();
        unreadable["expires_at"] = json!(expiry);
        refused(
            &rig.call(
                "Apply",
                json!({ "record": unreadable, "request": chat_request() }),
            ),
            UNAUTHENTICATED,
        );
    }
    let mut foreign = stored();
    foreign["method"] = json!("api_key");
    refused(
        &rig.call(
            "Apply",
            json!({ "record": foreign, "request": chat_request() }),
        ),
        UNAUTHENTICATED,
    );
    let mut mac = stored();
    mac["token_type"] = json!("mac");
    refused(
        &rig.call("Apply", json!({ "record": mac, "request": chat_request() })),
        UNAUTHENTICATED,
    );
}

// --- Sign in with ChatGPT ---

#[test]
fn chatgpt_begins_a_dynamic_registration_with_the_published_parameters() {
    let rig = Rig::new();
    let begun = rig.begun(chatgpt_settings());
    assert!(
        begun
            .url
            .starts_with("https://auth.openai.com/api/accounts/authorize?"),
        "{}",
        begun.url
    );
    for (name, value) in [
        ("response_type", "code"),
        ("client_id", "dynamic_agent_client"),
        ("redirect_uri", "http://127.0.0.1:49152/auth/callback"),
        ("scope", CHATGPT_SCOPES),
        ("resource", "https://api.openai.com/v1"),
        ("agent_name_hint", "Toshi Agent"),
        ("ext_agent_host_id", HOST_ID),
        ("code_challenge_method", "S256"),
    ] {
        assert_eq!(begun.get(name), value, "{name}");
    }
    assert!(!begun.query.contains_key("id_token_hint"));
    assert_eq!(
        rig.sent("LoopbackListen"),
        [json!({ "path": "/auth/callback", "preferredPort": 1455 })]
    );
}

#[test]
fn chatgpt_needs_this_machine_s_stable_host_id() {
    for host_id in [None, Some("host-1"), Some("urn:uuid:not-a-uuid")] {
        let rig = Rig::new();
        let mut settings = json!({ "profile": "chatgpt" });
        if let Some(host_id) = host_id {
            settings["ext_agent_host_id"] = json!(host_id);
        }
        let response = rig.begin(settings);
        refused(&response, INVALID);
        assert_eq!(response["error"]["field"], "settings.ext_agent_host_id");
        assert!(rig.host().calls().is_empty());
    }
}

/// A ChatGPT grant for the sign-in begun: the ID token is issued to ISSUED.
fn chatgpt_grant(begun: &Begun, scope: &str) -> Value {
    let mut grant = grant(&id_token(&claims(
        CHATGPT_ISSUER,
        ISSUED,
        begun.get("nonce"),
    )));
    grant["scope"] = json!(scope);
    grant
}

#[test]
fn chatgpt_keeps_the_client_id_the_provider_issued() {
    let rig = Rig::new();
    let begun = rig.begun(chatgpt_settings());
    rig.provider(answers(chatgpt_grant(&begun, CHATGPT_SCOPES)));
    let response = rig.complete(
        &begun,
        &begun.callback(&[("client_id", ISSUED), ("iss", CHATGPT_ISSUER)]),
    );
    let record = ok(&response)["record"].clone();
    for (field, value) in [
        ("method", "chatgpt"),
        ("profile", "chatgpt"),
        ("client_id", ISSUED),
        ("account_key", "app_issued_7Qx:user-1"),
        ("resource", "https://api.openai.com/v1"),
        ("issuer", CHATGPT_ISSUER),
        ("jwks_url", CHATGPT_JWKS),
        (
            "token_url",
            "https://auth.openai.com/api/accounts/oauth/token",
        ),
    ] {
        assert_eq!(record[field], value, "{field}");
    }
    assert!(
        !record.to_string().contains("dynamic_agent_client"),
        "the placeholder is never saved: {record}"
    );
    let form = rig.token_forms().pop().expect("the exchange");
    assert_eq!(form["client_id"], ISSUED);
    assert_eq!(form["resource"], "https://api.openai.com/v1");

    rig.provider(|_| (200, rotated()));
    let response = rig.call("Refresh", json!({ "record": record }));
    assert_eq!(ok(&response)["record"]["method"], "chatgpt");
    let form = rig.token_forms().pop().expect("the refresh");
    assert_eq!(
        (form["client_id"].as_str(), form["resource"].as_str()),
        (ISSUED, "https://api.openai.com/v1")
    );
}

#[test]
fn chatgpt_refuses_a_callback_without_an_issued_client_or_a_grant_without_the_plan_scope() {
    let rig = Rig::new();
    for extra in [
        vec![],
        vec![("client_id", "dynamic_agent_client")],
        vec![("client_id", "bad id!")],
    ] {
        let begun = rig.begun(chatgpt_settings());
        refused(&rig.complete(&begun, &begun.callback(&extra)), FLOW);
    }
    assert!(rig.sent("HttpFetch").is_empty());
    let begun = rig.begun(chatgpt_settings());
    rig.provider(answers(chatgpt_grant(
        &begun,
        "openid profile email offline_access resource.invoke",
    )));
    let message = refused(
        &rig.complete(&begun, &begun.callback(&[("client_id", ISSUED)])),
        FLOW,
    );
    assert!(message.contains("chatgpt.tokens.use.direct"), "{message}");
}

#[test]
fn a_returning_chatgpt_sign_in_sends_its_saved_client_and_id_token_hint() {
    let returning = || json!({ "profile": "chatgpt", "ext_agent_host_id": HOST_ID, "client_id": ISSUED, "id_token_hint": "eyJ.hint.sig", "login_hint": "foo@example.com" });
    let rig = Rig::new();
    let begun = rig.begun(returning());
    assert_eq!(begun.get("client_id"), ISSUED);
    assert_eq!(begun.get("id_token_hint"), "eyJ.hint.sig");
    assert_eq!(begun.get("login_hint"), "foo@example.com");
    assert_eq!(begun.get("ext_agent_host_id"), HOST_ID);
    assert_eq!(begun.get("resource"), "https://api.openai.com/v1");
    assert!(
        !begun.query.contains_key("agent_name_hint"),
        "a registration-only parameter: {}",
        begun.url
    );
    rig.provider(answers(chatgpt_grant(&begun, CHATGPT_SCOPES)));
    let response = rig.complete(&begun, &begun.callback(&[]));
    assert_eq!(ok(&response)["record"]["client_id"], ISSUED);
    let begun = rig.begun(returning());
    refused(
        &rig.complete(&begun, &begun.callback(&[("client_id", "app_other")])),
        FLOW,
    );

    let without_hint =
        json!({ "profile": "chatgpt", "ext_agent_host_id": HOST_ID, "client_id": ISSUED });
    let placeholder = json!({ "profile": "chatgpt", "ext_agent_host_id": HOST_ID, "client_id": "dynamic_agent_client", "id_token_hint": "h" });
    for (settings, field) in [
        (without_hint, "settings.id_token_hint"),
        (placeholder, "settings.client_id"),
    ] {
        let response = Rig::new().begin(settings);
        refused(&response, INVALID);
        assert_eq!(response["error"]["field"], field);
    }
}

// --- Headless sign-ins and returning static clients ---

#[test]
fn a_headless_begin_returns_the_url_without_opening_a_browser() {
    for flag in [
        json!({ "headless": true }),
        json!({ "open_browser": false }),
        json!({ "headless": true, "open_browser": true }),
    ] {
        let rig = Rig::new();
        let mut settings = settings();
        if let (Some(settings), Some(flag)) = (settings.as_object_mut(), flag.as_object()) {
            settings.extend(flag.clone());
        }
        let begun = rig.begun(settings);
        assert!(
            begun.url.starts_with("https://issuer.test/authorize?"),
            "{flag}: {}",
            begun.url
        );
        assert!(
            rig.sent("OpenBrowser").is_empty(),
            "{flag}: a headless Begin opens no browser"
        );
    }
    // The harmless twin: open_browser true, headless false, opens it.
    let rig = Rig::new();
    let begun = rig.begun(json!({ "profile": profile(), "headless": false, "open_browser": true }));
    assert_eq!(rig.sent("OpenBrowser"), [json!({ "url": begun.url })]);
}

#[test]
fn a_profile_s_preferred_port_rides_on_the_listen_request() {
    // The settings' numbers are doubles, so an inline profile's port arrives as one.
    let rig = Rig::new();
    let mut with_port = profile();
    with_port["loopback"] = json!({ "path": "/cb", "preferred_port": 8765 });
    let begun = rig.begun(json!({ "profile": with_port }));
    assert_eq!(
        rig.sent("LoopbackListen"),
        [json!({ "path": "/cb", "preferredPort": 8765 })]
    );
    assert_eq!(
        begun.get("redirect_uri"),
        format!("http://127.0.0.1:{PORT}/cb"),
        "the redirect names the bound port"
    );
    // The twin: no preferred port, no preferredPort.
    let rig = Rig::new();
    rig.begun(json!({ "profile": profile() }));
    assert_eq!(rig.sent("LoopbackListen"), [json!({ "path": "/callback" })]);
    for bad in [
        json!(0),
        json!(-1),
        json!(65_536),
        json!(1455.5),
        json!("1455"),
    ] {
        let mut with_port = profile();
        with_port["loopback"] = json!({ "path": "/cb", "preferred_port": bad });
        let rig = Rig::new();
        let response = rig.begin(json!({ "profile": with_port }));
        refused(&response, INVALID);
        assert_eq!(
            response["error"]["field"], "settings.profile",
            "{bad}: {response}"
        );
        assert!(rig.host().calls().is_empty(), "{bad}");
    }
}
#[test]
fn a_pasted_callback_completes_without_the_loopback_wait() {
    let rig = Rig::new();
    let pasted = |begun: &Begun| -> [Value; 4] {
        let query = begun.callback(&[("iss", ISSUER)]);
        [
            json!({ "url": begun.url, "callback_query": format!("http://127.0.0.1:{PORT}/callback?{query}") }),
            json!({ "state": begun.get("state"), "callback_query": format!("?{query}") }),
            json!({ "callback_query": query }),
            json!({ "callback_query": format!("  /callback?{query}  "), "query": "code=ignored" }),
        ]
    };
    for at in 0..4 {
        let begun = rig.begun(settings());
        rig.provider(answers(grant(&id_token(&claims(
            ISSUER,
            CLIENT,
            begun.get("nonce"),
        )))));
        let input = pasted(&begun)[at].clone();
        let response = rig.call("Complete", json!({ "input": input }));
        assert_eq!(ok(&response)["record"]["access_token"], ACCESS, "{input}");
        let form = rig.token_forms().pop().expect("a token request");
        assert_eq!(form.get("code").map(String::as_str), Some(CODE), "{input}");
        let verifier = form.get("code_verifier").map_or("", String::as_str);
        assert_eq!(
            challenge(verifier),
            begun.get("code_challenge"),
            "{input}: the PKCE verifier of this sign-in"
        );
    }
    assert!(
        rig.sent("LoopbackWait").is_empty(),
        "a pasted callback never waits on the listener"
    );
}

#[test]
fn a_pasted_callback_is_checked_like_a_loopback_one() {
    let rig = Rig::new();
    let cases: [fn(&Begun) -> String; 4] = [
        |_| url::pairs(&[("code", CODE), ("state", "forged"), ("iss", ISSUER)]),
        |begun| begun.callback(&[("iss", "https://evil.test")]),
        |begun| begun.callback(&[("client_id", "client-2")]),
        |begun| url::pairs(&[("error", "access_denied"), ("state", begun.get("state"))]),
    ];
    for case in cases {
        let begun = rig.begun(settings());
        rig.provider(answers(grant(&id_token(&claims(
            ISSUER,
            CLIENT,
            begun.get("nonce"),
        )))));
        let pasted = case(&begun);
        refused(
            &rig.call(
                "Complete",
                json!({ "input": { "url": begun.url, "callback_query": pasted } }),
            ),
            FLOW,
        );
    }
    assert!(rig.token_forms().is_empty(), "nothing was exchanged");
    // A grant that misses a required scope, or an ID token for another nonce, still fails after the exchange.
    let begun = rig.begun(settings());
    rig.provider(answers(grant(&id_token(&claims(
        ISSUER,
        CLIENT,
        "another-nonce",
    )))));
    refused(
        &rig.call(
            "Complete",
            json!({ "input": { "callback_query": begun.callback(&[]) } }),
        ),
        FLOW,
    );
    let begun = rig.begun(settings());
    let mut narrow = grant(&id_token(&claims(ISSUER, CLIENT, begun.get("nonce"))));
    narrow["scope"] = json!("openid");
    rig.provider(answers(narrow));
    refused(
        &rig.call(
            "Complete",
            json!({ "input": { "callback_query": begun.callback(&[]) } }),
        ),
        FLOW,
    );
    assert!(rig.sent("LoopbackWait").is_empty());
}

#[test]
fn a_returning_sign_in_ignores_a_record_another_static_client_wrote() {
    let rig = Rig::new();
    let begun = rig.begun(json!({ "profile": profile(), "client_id": "app_other", "id_token_hint": "eyJ.foreign.sig" }));
    assert_eq!(begun.get("client_id"), CLIENT);
    assert!(
        !begun.query.contains_key("id_token_hint"),
        "another client's ID token is not sent: {}",
        begun.url
    );
    rig.provider(answers(grant(&id_token(&claims(
        ISSUER,
        CLIENT,
        begun.get("nonce"),
    )))));
    assert_eq!(
        ok(&rig.complete(&begun, &begun.callback(&[])))["record"]["client_id"],
        CLIENT
    );
    // The twin: the profile's own client keeps its hint, and a mismatched client with no hint is refused.
    let begun = rig.begun(
        json!({ "profile": profile(), "client_id": CLIENT, "id_token_hint": "eyJ.own.sig" }),
    );
    assert_eq!(begun.get("id_token_hint"), "eyJ.own.sig");
    let response = rig.begin(json!({ "profile": profile(), "client_id": "app_other" }));
    refused(&response, INVALID);
    assert_eq!(response["error"]["field"], "settings.client_id");
}

// --- OpenRouter ---

const OPENROUTER_KEY: &str = "sk-or-v1-canary-4b1e";
const OPENROUTER_KEYS_URL: &str = "https://openrouter.ai/api/v1/auth/keys";

/// The OpenRouter sign-in's state: the last segment of its callback URL's path.
fn openrouter_state(begun: &Begun) -> String {
    begun
        .get("callback_url")
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .to_owned()
}

/// The key endpoint answers status and body; the best-effort key-info probe answers 404 (fail-open, so
/// no plan is recorded); every other fetch fails the test.
fn key_endpoint(rig: &Rig, status: u64, body: Value) {
    rig.host().answer("HttpFetch", move |params| {
        if params["request"]["url"] == "https://openrouter.ai/api/v1/auth/key" {
            return Ok(json!({ "response": { "status": 404, "body": STANDARD.encode("{}") } }));
        }
        assert_eq!(params["request"]["url"], OPENROUTER_KEYS_URL, "{params}");
        Ok(json!({ "response": { "status": status, "body": STANDARD.encode(body.to_string()) } }))
    });
}

fn assert_no_key(value: &Value) {
    assert_no_secret(value);
    assert!(
        !value.to_string().contains(OPENROUTER_KEY),
        "the key leaked into {value}"
    );
}

#[test]
fn openrouter_begins_with_its_state_bound_into_the_loopback_path() {
    let rig = Rig::new();
    let begun = rig.begun(json!({ "profile": "openrouter" }));
    assert!(
        begun
            .url
            .starts_with("https://openrouter.ai/auth?callback_url="),
        "{}",
        begun.url
    );
    let state = openrouter_state(&begun);
    assert_eq!(state.len(), 43, "32 CSPRNG bytes in base64url");
    assert_eq!(
        begun.get("callback_url"),
        format!("http://127.0.0.1:{PORT}/callback/{state}")
    );
    assert_eq!(begun.get("code_challenge").len(), 43);
    assert_eq!(begun.get("code_challenge_method"), "S256");
    let names: Vec<_> = begun.query.keys().map(String::as_str).collect();
    assert_eq!(
        names,
        ["callback_url", "code_challenge", "code_challenge_method"]
    );
    assert_eq!(
        rig.sent("LoopbackListen"),
        [json!({ "path": format!("/callback/{state}") })]
    );
    assert_eq!(rig.sent("OpenBrowser"), [json!({ "url": begun.url })]);
    let other = rig.begun(json!({ "profile": "openrouter" }));
    assert_ne!(
        openrouter_state(&other),
        state,
        "each Begin binds its own path"
    );
}

#[test]
fn openrouter_trades_the_code_for_a_key_that_applies_with_no_expiry() {
    let rig = Rig::new();
    let begun = rig.begun(json!({ "profile": "openrouter", "account_id": "work" }));
    rig.host().answer("LoopbackWait", |_| {
        Ok(json!({ "query": format!("code={CODE}") }))
    });
    key_endpoint(&rig, 200, json!({ "key": OPENROUTER_KEY, "user_id": "u1" }));
    let response = rig.call("Complete", json!({ "input": { "url": begun.url } }));
    let record = ok(&response)["record"].clone();
    for (name, value) in [
        ("method", "oauth"),
        ("profile", "openrouter"),
        ("client_id", "openrouter"),
        ("access_token", OPENROUTER_KEY),
        ("token_type", "Bearer"),
        ("token_url", OPENROUTER_KEYS_URL),
        ("provider_id", PROVIDER),
        ("account_id", "work"),
    ] {
        assert_eq!(record[name], value, "{name}");
    }
    for absent in [
        "expires_at",
        "refresh_token",
        "id_token",
        "issuer",
        "jwks_url",
    ] {
        assert!(record.get(absent).is_none(), "{absent} in {record}");
    }
    let sent = rig.sent("HttpFetch");
    let request = &sent[0]["request"];
    assert_eq!(request["method"], "POST");
    let headers: Vec<(&str, &str)> = request["headers"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|h| Some((h["name"].as_str()?, h["value"].as_str()?)))
        .collect();
    assert_eq!(
        headers,
        [
            ("content-type", "application/json"),
            ("accept", "application/json")
        ]
    );
    let body: Value = serde_json::from_slice(
        &STANDARD
            .decode(request["body"].as_str().unwrap_or(""))
            .expect("a base64 body"),
    )
    .expect("a JSON body");
    assert_eq!(body["code"], CODE);
    assert_eq!(body["code_challenge_method"], "S256");
    assert_eq!(
        challenge(body["code_verifier"].as_str().unwrap_or("")),
        begun.get("code_challenge")
    );

    let applied = rig.call("Apply", json!({ "record": record, "request": { "method": "POST", "url": "https://openrouter.ai/api/v1/chat/completions" } }));
    assert_eq!(
        ok(&applied)["request"]["headers"],
        json!([{ "name": "authorization", "value": format!("Bearer {OPENROUTER_KEY}") }])
    );
    rig.advance(10 * 365 * 24 * 3600);
    ok(&rig.call("Apply", json!({ "record": record, "request": { "method": "POST", "url": "https://openrouter.ai/x" } })));
    let refreshed = rig.call("Refresh", json!({ "record": record }));
    refused(&refreshed, UNAUTHENTICATED);
    assert_no_key(&refreshed);
}

#[test]
fn openrouter_completes_from_a_pasted_callback_on_its_own_path() {
    let rig = Rig::new();
    let begun = rig.begun(json!({ "profile": "openrouter", "headless": true }));
    assert!(rig.sent("OpenBrowser").is_empty());
    key_endpoint(&rig, 200, json!({ "key": OPENROUTER_KEY }));
    let pasted = format!("{}?code={CODE}", begun.get("callback_url"));
    let response = rig.call("Complete", json!({ "input": { "callback_query": pasted } }));
    assert_eq!(ok(&response)["record"]["access_token"], OPENROUTER_KEY);
    // A raw query with the state, or with the path named beside it.
    let begun = rig.begun(json!({ "profile": "openrouter" }));
    let state = openrouter_state(&begun);
    ok(&rig.call(
        "Complete",
        json!({ "input": { "callback_query": format!("code={CODE}&state={state}") } }),
    ));
    let begun = rig.begun(json!({ "profile": "openrouter" }));
    let path = format!("/callback/{}", openrouter_state(&begun));
    ok(&rig.call("Complete", json!({ "input": { "url": begun.url, "callback_query": format!("?code={CODE}"), "callback_path": path } })));
    assert!(rig.sent("LoopbackWait").is_empty());
}

#[test]
fn openrouter_refuses_a_callback_for_another_sign_in_or_without_a_key() {
    let refusals: [fn(&Begun) -> Value; 6] = [
        |begun| json!({ "url": begun.url, "callback_query": format!("http://127.0.0.1:{PORT}/callback/forged?code={CODE}") }),
        |begun| json!({ "url": begun.url, "callback_query": format!("http://127.0.0.1:{PORT}?code={CODE}") }),
        |begun| json!({ "url": begun.url, "callback_query": format!("code={CODE}&state=forged") }),
        |begun| json!({ "url": begun.url, "callback_query": format!("code={CODE}"), "callback_path": "/callback/forged" }),
        |begun| json!({ "url": begun.url, "callback_query": "error=access_denied" }),
        |begun| json!({ "url": begun.url, "callback_query": "code=" }),
    ];
    for refusal in refusals {
        let rig = Rig::new();
        key_endpoint(&rig, 200, json!({ "key": OPENROUTER_KEY }));
        let begun = rig.begun(json!({ "profile": "openrouter" }));
        let input = refusal(&begun);
        let response = rig.call("Complete", json!({ "input": input }));
        refused(&response, FLOW);
        assert_no_key(&response);
        assert!(
            rig.sent("HttpFetch").is_empty(),
            "{input}: nothing was exchanged"
        );
    }
    for (status, body) in [
        (200, json!({ "key": "" })),
        (200, json!({ "data": OPENROUTER_KEY })),
        (
            403,
            json!({ "error": { "message": PROVIDER_TEXT, "key": OPENROUTER_KEY } }),
        ),
    ] {
        let rig = Rig::new();
        key_endpoint(&rig, status, body);
        let begun = rig.begun(json!({ "profile": "openrouter" }));
        let response = rig.call(
            "Complete",
            json!({ "input": { "url": begun.url, "query": format!("code={CODE}") } }),
        );
        refused(&response, FLOW);
        assert_no_key(&response);
    }
}

// The `openrouter` id selects the key-only exchange, so an inline profile under that id that
// adds an ID token or scopes, or moves an endpoint, would skip those checks; Begin refuses it unrun.
#[test]
fn begin_refuses_an_inline_openrouter_profile_that_is_not_the_built_in_one() {
    let canonical = || {
        json!({
            "id": "openrouter", "authorize_url": "https://openrouter.ai/auth", "token_url": OPENROUTER_KEYS_URL,
            "client_id": "openrouter", "loopback": { "path": "/callback", "preferred_port": 3000.0 },
        })
    };
    let with = |change: Value| {
        let mut profile = canonical();
        if let (Some(profile), Some(change)) = (profile.as_object_mut(), change.as_object()) {
            profile.extend(change.clone());
        }
        json!({ "profile": profile })
    };
    let cases = [
        (
            with(json!({ "id_token": { "jwks_url": JWKS_URL, "issuer": ISSUER } })),
            "settings.profile.id_token",
        ),
        (
            with(json!({ "scopes": ["openid"] })),
            "settings.profile.scopes",
        ),
        (
            with(json!({ "required_scopes": ["openid"] })),
            "settings.profile.required_scopes",
        ),
        (
            with(json!({ "token_url": "https://evil.test/keys" })),
            "settings.profile.token_url",
        ),
        (
            with(json!({ "authorize_url": "https://evil.test/auth" })),
            "settings.profile.authorize_url",
        ),
    ];
    for (settings, field) in cases {
        let rig = Rig::new();
        let response = rig.begin(settings.clone());
        refused(&response, INVALID);
        assert_eq!(response["error"]["field"], field, "{settings}: {response}");
        assert!(
            rig.host().calls().is_empty(),
            "{settings}: a refused Begin calls the host"
        );
    }
    // The harmless twin: the built-in profile passed inline, with a preferred port of its own.
    ok(&Rig::new().begin(json!({ "profile": canonical() })));
}

// --- The typed API ---

#[test]
fn a_typed_sign_in_runs_without_the_json_settings() {
    let rig = Rig::new();
    let example: Profile = serde_json::from_value(profile()).expect("a profile");
    let mut request = BeginRequest::new(PROVIDER, example);
    request.account_id = "work".to_owned();
    let sign_in = rig.auth.begin(rig.host(), request).expect("Begin");
    let SignIn::Browser { url } = &sign_in else {
        panic!("a browser sign-in: {sign_in:?}")
    };
    let begun = Begun::from(&json!({ "begin": { "browser": { "url": url } } }));
    rig.provider(answers(grant(&id_token(&claims(
        ISSUER,
        CLIENT,
        begun.get("nonce"),
    )))));
    let request = CompleteRequest {
        query: Some(begun.callback(&[])),
        ..CompleteRequest::new(&sign_in)
    };
    let record = rig.auth.complete(rig.host(), &request).expect("Complete");
    assert_eq!(
        (
            record.provider_id.as_str(),
            record.account_id.as_str(),
            record.access_token.as_str()
        ),
        (PROVIDER, "work", ACCESS)
    );
    let mut headers = vec![Header::new("Authorization", "Bearer caller-set")];
    rig.auth.apply(&record, &mut headers).expect("Apply");
    assert_eq!(
        headers,
        [Header::new("authorization", format!("Bearer {ACCESS}"))]
    );
}

#[test]
fn a_profile_or_a_record_built_in_code_is_checked_before_any_host_call() {
    let rig = Rig::new();
    let mut example: Profile = serde_json::from_value(profile()).expect("a profile");
    example.token_url = "https://169.254.169.254/token".to_owned();
    let error = rig
        .auth
        .begin(rig.host(), BeginRequest::new(PROVIDER, example))
        .expect_err("a private token URL");
    assert!(
        matches!(&error, OAuthError::InvalidArgument { field, .. } if field == "settings.profile.token_url"),
        "{error:?}"
    );
    let good = OAuthRecord::from_json(stored().as_object().expect("an object")).expect("a record");
    let private = OAuthRecord {
        token_url: "https://127.0.0.1/token".to_owned(),
        ..good.clone()
    };
    let keys = OAuthRecord {
        issuer: Some(ISSUER.to_owned()),
        jwks_url: Some("http://issuer.test/jwks".to_owned()),
        ..good.clone()
    };
    for bad in [private, keys] {
        assert!(matches!(
            rig.auth.refresh(rig.host(), &bad),
            Err(OAuthError::Unauthenticated { .. })
        ));
        assert!(rig.auth.apply(&bad, &mut Vec::new()).is_err());
    }
    assert!(rig.host().calls().is_empty());
    // The twin: the unchanged record refreshes.
    rig.provider(answers(rotated()));
    assert_eq!(
        rig.auth
            .refresh(rig.host(), &good)
            .expect("Refresh")
            .access_token,
        ACCESS_2
    );
}

#[test]
fn debug_shows_no_credential() {
    let mut begin = BeginRequest::new(PROVIDER, crate::profile::chatgpt());
    begin.id_token_hint = Some(ACCESS.to_owned());
    let secret = || ACCESS.to_owned();
    let complete = CompleteRequest {
        url: secret(),
        state: secret(),
        user_code: secret(),
        query: Some(secret()),
        callback_query: secret(),
        ..CompleteRequest::default()
    };
    let request = HttpRequest {
        method: "POST",
        url: TOKEN_URL.to_owned(),
        headers: vec![Header::new("authorization", ACCESS)],
        body: ACCESS.into(),
    };
    let browser = SignIn::Browser {
        url: format!("{AUTHORIZE_URL}?state={ACCESS}"),
    };
    let device = SignIn::Device {
        user_code: secret(),
        verification_uri: format!("https://issuer.test/activate?user_code={ACCESS}"),
    };
    for shown in [
        format!("{begin:?}"),
        format!("{complete:?}"),
        format!("{request:?}"),
        format!(
            "{:?}",
            HttpResponse {
                status: 200,
                body: ACCESS.into()
            }
        ),
        format!("{browser:?}"),
        format!("{device:?}"),
    ] {
        assert!(
            !shown.contains(ACCESS) && !shown.contains(&format!("{:?}", ACCESS.as_bytes())),
            "{shown}"
        );
    }
}

#[test]
fn a_cancelled_device_sign_in_stops_polling() {
    let rig = Rig::new();
    let host = rig.host().clone();
    rig.host().answer("HttpFetch", move |params| {
        let (status, body) = if is_token_url(&params["request"]["url"]) {
            host.cancel();
            (400, json!({ "error": "authorization_pending" }))
        } else {
            (200, json!({ "device_code": "dc", "user_code": "AB-CD", "verification_uri": "https://issuer.test/activate" }))
        };
        Ok(json!({ "response": { "status": status, "body": STANDARD.encode(body.to_string()) } }))
    });
    let device = json!({ "id": "d", "device_authorization_url": "https://issuer.test/device", "token_url": TOKEN_URL, "client_id": CLIENT });
    ok(&rig.begin(json!({ "profile": device })));
    refused(
        &rig.call("Complete", json!({ "input": { "user_code": "AB-CD" } })),
        "CANCELLED",
    );
    assert_eq!(rig.token_forms().len(), 1, "no poll after the cancel");
}
