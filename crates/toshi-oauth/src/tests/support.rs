//! What the behaviour tests share: a scripted [`OAuthHost`] that records its calls as JSON, the service's
//! four calls over a JSON envelope (the shape an application with a JSON RPC would wrap them in), a clock the
//! test moves and a random source that never repeats.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Map, Value, json};

use crate::{
    BeginRequest, Clock, CompleteRequest, Header, HostError, HttpRequest, HttpResponse, OAuthError,
    OAuthHost, OAuthRecord, OAuthService, Random, SignIn,
};

pub(crate) fn clock(now: &Arc<AtomicI64>) -> Clock {
    let now = Arc::clone(now);
    Arc::new(move || now.load(Ordering::SeqCst))
}

/// Bytes that differ on every call and at every offset.
pub(crate) fn random() -> Random {
    let calls = Arc::new(AtomicU8::new(1));
    Arc::new(move |buffer: &mut [u8]| {
        let seed = calls.fetch_add(1, Ordering::SeqCst);
        for (at, byte) in buffer.iter_mut().enumerate() {
            *byte = (at as u8).wrapping_mul(37) ^ seed.wrapping_mul(101);
        }
        Ok(())
    })
}

type Answer = Arc<dyn Fn(&Value) -> Result<Value, HostError> + Send + Sync>;

/// One recorded host call.
#[derive(Clone, Debug)]
pub(crate) struct Call {
    pub name: &'static str,
    pub params: Value,
}

/// A host whose calls are answered by the closures a test sets.
#[derive(Clone, Default)]
pub(crate) struct MockHost {
    answers: Arc<Mutex<HashMap<&'static str, Answer>>>,
    calls: Arc<Mutex<Vec<Call>>>,
    cancelled: Arc<AtomicBool>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl MockHost {
    pub(crate) fn answer(
        &self,
        name: &'static str,
        answer: impl Fn(&Value) -> Result<Value, HostError> + Send + Sync + 'static,
    ) {
        lock(&self.answers).insert(name, Arc::new(answer));
    }

    pub(crate) fn calls(&self) -> Vec<Call> {
        lock(&self.calls).clone()
    }

    pub(crate) fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }

    fn call(&self, name: &'static str, params: Value) -> Result<Value, HostError> {
        lock(&self.calls).push(Call {
            name,
            params: params.clone(),
        });
        let answer = lock(&self.answers).get(name).cloned();
        answer.ok_or_else(|| HostError::new(format!("the test answers no {name}")))?(&params)
    }
}

impl OAuthHost for MockHost {
    fn fetch(&self, request: HttpRequest) -> Result<HttpResponse, HostError> {
        let mut sent = json!({ "method": request.method, "url": request.url, "headers": to_json(&request.headers) });
        if !request.body.is_empty() {
            sent["body"] = json!(STANDARD.encode(&request.body));
        }
        let answer = self.call("HttpFetch", json!({ "request": sent }))?;
        let response = &answer["response"];
        Ok(HttpResponse {
            status: response["status"]
                .as_u64()
                .and_then(|status| u16::try_from(status).ok())
                .expect("a status"),
            body: STANDARD
                .decode(response["body"].as_str().unwrap_or(""))
                .expect("a base64 body"),
        })
    }

    fn loopback_listen(&self, path: &str, preferred_port: Option<u16>) -> Result<u16, HostError> {
        let mut params = json!({ "path": path });
        if let Some(port) = preferred_port {
            params["preferredPort"] = json!(port);
        }
        let answer = self.call("LoopbackListen", params)?;
        Ok(answer["port"]
            .as_u64()
            .and_then(|port| u16::try_from(port).ok())
            .unwrap_or(0))
    }

    fn loopback_wait(&self, port: u16, timeout: Duration) -> Result<String, HostError> {
        let timeout_ms = u64::try_from(timeout.as_millis()).expect("a short wait");
        let answer = self.call(
            "LoopbackWait",
            json!({ "port": port, "timeoutMs": timeout_ms }),
        )?;
        Ok(answer["query"].as_str().unwrap_or("").to_owned())
    }

    fn open_browser(&self, url: &str) -> Result<(), HostError> {
        self.call("OpenBrowser", json!({ "url": url })).map(|_| ())
    }

    fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }
}

fn to_json(headers: &[Header]) -> Value {
    headers
        .iter()
        .map(|header| json!({ "name": header.name, "value": header.value }))
        .collect()
}

/// One of the service's calls, named and answered in JSON. A refusal is the answer's `error`.
pub(crate) fn call(auth: &OAuthService, host: &MockHost, rpc: &str, params: &Value) -> Value {
    let object = |name: &str| {
        as_doubles(&params[name])
            .as_object()
            .cloned()
            .unwrap_or_default()
    };
    let answer = match rpc {
        "Begin" => begin(
            auth,
            host,
            params["providerId"].as_str().unwrap_or(""),
            &object("settings"),
        ),
        "Complete" => auth
            .complete(host, &CompleteRequest::from_json(&object("input")))
            .map(record),
        "Refresh" => OAuthRecord::from_json(&object("record"))
            .and_then(|stored| auth.refresh(host, &stored))
            .map(record),
        "Apply" => apply(auth, &object("record"), params["request"].clone()),
        other => panic!("no call named {other}"),
    };
    answer.unwrap_or_else(|error| json!({ "error": detail(&error) }))
}

/// `value` with every number a double, as a JSON carrier without integers delivers it.
fn as_doubles(value: &Value) -> Value {
    match value {
        Value::Number(number) => json!(number.as_f64()),
        Value::Array(items) => items.iter().map(as_doubles).collect(),
        Value::Object(fields) => Value::Object(
            fields
                .iter()
                .map(|(name, value)| (name.clone(), as_doubles(value)))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn record(record: OAuthRecord) -> Value {
    json!({ "record": record.to_json() })
}

fn begin(
    auth: &OAuthService,
    host: &MockHost,
    provider_id: &str,
    settings: &Map<String, Value>,
) -> Result<Value, OAuthError> {
    Ok(
        match auth.begin(host, BeginRequest::from_json(provider_id, settings)?)? {
            SignIn::Browser { url } => json!({ "begin": { "browser": { "url": url } } }),
            SignIn::Device {
                user_code,
                verification_uri,
            } => {
                json!({ "begin": { "device": { "userCode": user_code, "verificationUri": verification_uri } } })
            }
        },
    )
}

fn apply(
    auth: &OAuthService,
    stored: &Map<String, Value>,
    mut request: Value,
) -> Result<Value, OAuthError> {
    let listed = request["headers"].as_array().cloned().unwrap_or_default();
    let mut headers: Vec<Header> = listed
        .iter()
        .map(|h| {
            Header::new(
                h["name"].as_str().unwrap_or(""),
                h["value"].as_str().unwrap_or(""),
            )
        })
        .collect();
    auth.apply(&OAuthRecord::from_json(stored)?, &mut headers)?;
    request["headers"] = to_json(&headers);
    Ok(json!({ "request": request }))
}

fn detail(error: &OAuthError) -> Value {
    let mut detail = json!({ "message": error.message() });
    if let Some(context) = error.context() {
        detail["providerId"] = json!(context.provider_id);
        detail["accountId"] = json!(context.account_id);
        detail["authMethod"] = json!(context.method);
    }
    match error {
        OAuthError::InvalidArgument { field, .. } => {
            detail["kind"] = json!("INVALID_ARGUMENT");
            detail["field"] = json!(field);
        }
        OAuthError::Unauthenticated {
            retryable,
            sign_in_again,
            ..
        } => {
            detail["kind"] = json!("UNAUTHENTICATED");
            detail["retryable"] = json!(retryable);
            detail["signInAgain"] = json!(sign_in_again);
        }
        OAuthError::FlowFailed { .. } => detail["kind"] = json!("FLOW_FAILED"),
        OAuthError::Cancelled => detail["kind"] = json!("CANCELLED"),
    }
    detail
}
