//! OpenRouter's `is_free_tier` key-tier probe: derived from the token URL's origin, sent with the new
//! key as a bearer token, and fail-open, so a probe that fails, answers non-2xx or omits the field never
//! refuses a sign-in and never names the key.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::AtomicI64;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};

use super::support::{self, MockHost, clock, random};
use crate::openrouter::key_info_url;
use crate::{HostError, OAuthService, url};

const KEY: &str = "sk-or-test-key";
const KEYS_URL: &str = "https://openrouter.ai/api/v1/auth/keys";
const KEY_INFO_URL: &str = "https://openrouter.ai/api/v1/auth/key";
const CODE: &str = "code-1";
const PROVIDER: &str = "example";
const PORT: u64 = 49_152;
const NOW: i64 = 1_795_000_000;

/// How the key-info endpoint answers the probe.
#[derive(Clone, Copy)]
enum Probe {
    Free,
    Paid,
    ServerError,
    Unavailable,
    Missing,
}

struct Rig {
    auth: OAuthService,
    host: MockHost,
}

impl Rig {
    fn new() -> Rig {
        let host = MockHost::default();
        host.answer("LoopbackListen", |_| Ok(json!({ "port": PORT })));
        host.answer("OpenBrowser", |_| Ok(json!({})));
        Rig {
            auth: OAuthService::with(clock(&Arc::new(AtomicI64::new(NOW))), random()),
            host,
        }
    }

    fn call(&self, rpc: &str, params: Value) -> Value {
        support::call(&self.auth, &self.host, rpc, &params)
    }

    /// The callback URL of one begun OpenRouter sign-in.
    fn callback_url(&self) -> String {
        let response = self.call(
            "Begin",
            json!({ "providerId": PROVIDER, "settings": { "profile": "openrouter" } }),
        );
        let authorize = response["begin"]["browser"]["url"]
            .as_str()
            .expect("Begin returned no URL");
        let query: BTreeMap<String, String> = url::parse_query(url::query_of(authorize))
            .expect("a query")
            .into_iter()
            .collect();
        query
            .get("callback_url")
            .cloned()
            .expect("the callback URL")
    }

    /// One whole sign-in: the key endpoint exchanges the code for KEY, the key-info endpoint answers
    /// `probe`, and the record `Complete` returned comes back.
    fn complete_openrouter(&self, probe: Probe) -> Value {
        let callback_url = self.callback_url();
        self.host.answer("HttpFetch", move |params| {
            let answer = |status: u64, body: Value| Ok(json!({ "response": { "status": status, "body": STANDARD.encode(body.to_string()) } }));
            match params["request"]["url"].as_str().unwrap_or_default() {
                KEYS_URL => answer(200, json!({ "key": KEY })),
                KEY_INFO_URL => match probe {
                    Probe::Free => answer(200, json!({ "data": { "is_free_tier": true } })),
                    Probe::Paid => answer(200, json!({ "data": { "is_free_tier": false } })),
                    Probe::Missing => answer(200, json!({})),
                    Probe::ServerError => answer(500, json!({ "error": "unavailable" })),
                    Probe::Unavailable => Err(HostError::new("key info unavailable")),
                },
                other => panic!("unexpected fetch {other}"),
            }
        });
        let response = self.call(
            "Complete",
            json!({ "input": { "callback_query": format!("{callback_url}?code={CODE}") } }),
        );
        assert!(
            response.get("error").is_none_or(Value::is_null),
            "refused: {response}"
        );
        response["record"].clone()
    }

    /// The probe request: a GET of the key-info URL carrying the key as a bearer token.
    fn key_info_request(&self) -> Value {
        self.host
            .calls()
            .into_iter()
            .map(|call| call.params)
            .find(|params| params["request"]["url"] == KEY_INFO_URL)
            .expect("the key-info probe was sent")
    }
}

/// Past its access token, nothing in the record may name the key.
fn assert_key_only_as_access_token(record: &Value) {
    let mut without_token = record.clone();
    without_token
        .as_object_mut()
        .expect("a record object")
        .remove("access_token");
    assert!(
        !without_token.to_string().contains(KEY),
        "the key leaked into {without_token}"
    );
}

#[test]
fn key_info_url_uses_the_token_urls_origin() {
    assert_eq!(
        key_info_url("https://openrouter.ai/api/v1/auth/keys"),
        Some(KEY_INFO_URL.to_owned())
    );
    assert_eq!(
        key_info_url("https://proxy.example:8443/v1/auth/keys"),
        Some("https://proxy.example:8443/api/v1/auth/key".to_owned())
    );
    assert_eq!(key_info_url(""), None);
    assert_eq!(key_info_url("openrouter.ai/api/v1/auth/keys"), None);
    assert_eq!(key_info_url("://openrouter.ai/api/v1/auth/keys"), None);
    assert_eq!(key_info_url("https:///api/v1/auth/keys"), None);
}

#[test]
fn a_free_tier_key_records_the_free_plan() {
    let rig = Rig::new();
    let record = rig.complete_openrouter(Probe::Free);
    assert_eq!(record["access_token"], KEY);
    assert_eq!(record["plan"], "free");
    let request = rig.key_info_request();
    assert_eq!(request["request"]["method"], "GET");
    let authorization = request["request"]["headers"]
        .as_array()
        .expect("headers")
        .iter()
        .find(|header| header["name"] == "authorization")
        .expect("an authorization header");
    assert_eq!(authorization["value"], format!("Bearer {KEY}"));
}

#[test]
fn a_paid_key_records_the_paid_plan() {
    let record = Rig::new().complete_openrouter(Probe::Paid);
    assert_eq!(record["access_token"], KEY);
    assert_eq!(record["plan"], "paid");
}

#[test]
fn a_failed_probe_still_signs_in_without_a_plan_or_a_leaked_key() {
    for probe in [Probe::ServerError, Probe::Unavailable] {
        let record = Rig::new().complete_openrouter(probe);
        assert_eq!(record["access_token"], KEY);
        assert!(record.get("plan").is_none(), "no plan recorded: {record}");
        assert_key_only_as_access_token(&record);
    }
}

#[test]
fn a_probe_without_is_free_tier_signs_in_without_a_plan() {
    let record = Rig::new().complete_openrouter(Probe::Missing);
    assert_eq!(record["access_token"], KEY);
    assert!(record.get("plan").is_none(), "no plan recorded: {record}");
}
