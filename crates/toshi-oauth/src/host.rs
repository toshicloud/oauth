//! What the flow needs from the application around it.

use std::fmt;
use std::time::Duration;

/// The side effects of a sign-in, which the application supplies: HTTP, the loopback listener and the
/// browser. The crate itself opens no socket and starts no process.
///
/// Storage is not among them. [`complete`](crate::OAuthService::complete) and
/// [`refresh`](crate::OAuthService::refresh) return an [`OAuthRecord`](crate::OAuthRecord), and the
/// application keeps it.
pub trait OAuthHost {
    /// Sends one request and returns the answer, whatever its status.
    ///
    /// Every URL passed here is https and names a public host, but a name can still resolve to a private
    /// address: check the address connected to, don't follow redirects, and bound the time and the size of
    /// the answer. The request and the answer hold credentials, so log neither.
    ///
    /// # Errors
    ///
    /// When no answer came back.
    fn fetch(&self, request: HttpRequest) -> Result<HttpResponse, HostError>;

    /// Starts a one-shot listener for `path` on `127.0.0.1` and returns its port. `preferred_port` is the
    /// one the provider's registration expects: try it first, then fall back to any free one.
    ///
    /// # Errors
    ///
    /// When no listener could start.
    fn loopback_listen(&self, path: &str, preferred_port: Option<u16>) -> Result<u16, HostError>;

    /// Waits for the browser to call the listener on `port` back and returns the callback's query string.
    ///
    /// # Errors
    ///
    /// When `timeout` passes or the call is cancelled first.
    fn loopback_wait(&self, port: u16, timeout: Duration) -> Result<String, HostError>;

    /// Opens `url` in the user's browser. A failure doesn't end the sign-in, since the caller gets the URL
    /// too.
    ///
    /// # Errors
    ///
    /// When no browser opened.
    fn open_browser(&self, url: &str) -> Result<(), HostError>;

    /// Whether the caller gave up. A device-code sign-in asks between polls.
    fn is_cancelled(&self) -> bool {
        false
    }
}

/// A host call that failed. The message is repeated in [`OAuthError`](crate::OAuthError), so it must hold no
/// part of the request or the answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostError(String);

impl HostError {
    /// An error with this message.
    pub fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl fmt::Display for HostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.0.is_empty() {
            "the host call failed"
        } else {
            &self.0
        })
    }
}

impl std::error::Error for HostError {}

/// One HTTP header. `Debug` hides the value.
#[derive(Clone, PartialEq, Eq)]
pub struct Header {
    /// The name, matched without regard to case.
    pub name: String,
    /// The value.
    pub value: String,
}

impl Header {
    /// A header from its name and value.
    pub fn new(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
        }
    }
}

impl fmt::Debug for Header {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Header")
            .field("name", &self.name)
            .field("value", &"<redacted>")
            .finish()
    }
}

/// A request for [`OAuthHost::fetch`]. `Debug` hides the header values and the body.
#[derive(Clone, PartialEq, Eq)]
pub struct HttpRequest {
    /// `GET` or `POST`.
    pub method: &'static str,
    /// The https URL.
    pub url: String,
    /// The headers to send.
    pub headers: Vec<Header>,
    /// The body; empty for a `GET`.
    pub body: Vec<u8>,
}

impl HttpRequest {
    pub(crate) fn get(url: &str) -> Self {
        Self {
            method: "GET",
            url: url.to_owned(),
            headers: vec![Header::new("accept", "application/json")],
            body: Vec::new(),
        }
    }

    pub(crate) fn post(url: &str, content_type: &str, body: String) -> Self {
        let headers = vec![
            Header::new("content-type", content_type),
            Header::new("accept", "application/json"),
        ];
        Self {
            method: "POST",
            url: url.to_owned(),
            headers,
            body: body.into_bytes(),
        }
    }
}

impl fmt::Debug for HttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpRequest")
            .field("method", &self.method)
            .field("url", &self.url)
            .field("headers", &self.headers)
            .field("body", &format_args!("<{} bytes>", self.body.len()))
            .finish()
    }
}

/// An answer from [`OAuthHost::fetch`]. `Debug` hides the body.
#[derive(Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// The status code.
    pub status: u16,
    /// The body, decoded from any transfer or content encoding.
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub(crate) fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

impl fmt::Debug for HttpResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpResponse")
            .field("status", &self.status)
            .field("body", &format_args!("<{} bytes>", self.body.len()))
            .finish()
    }
}
