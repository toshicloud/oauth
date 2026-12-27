//! OAuth 2.0 sign-ins for native applications: the authorization-code flow with S256 PKCE on a loopback
//! redirect (RFC 8252, RFC 7636), the device authorization flow (RFC 8628), OpenID Connect ID tokens checked
//! with RS256, and single-flight refresh.
//!
//! [`OAuthService`] runs the flow and opens no socket itself: the application supplies HTTP, the loopback
//! listener and the browser as an [`OAuthHost`].
//!
//! - [`begin`](OAuthService::begin) checks the [`Profile`], starts the listener, and returns the URL or the
//!   code to show the user as a [`SignIn`].
//! - [`complete`](OAuthService::complete) checks the callback, its `state` first, exchanges the code, checks
//!   the granted scopes and the ID token, and returns an [`OAuthRecord`] to store.
//! - [`refresh`](OAuthService::refresh) returns the record's successor, with one token request per refresh
//!   token however many threads ask at the same time.
//! - [`apply`](OAuthService::apply) puts the access token on a request, unless it has expired.
//!
//! No token, code, verifier or free text a provider wrote appears in an [`OAuthError`], and `Debug` on the
//! types that carry them redacts them.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod callback;
mod error;
mod flight;
mod host;
pub mod jwt;
mod openrouter;
pub mod pkce;
pub mod profile;
mod record;
mod request;
mod rsa;
mod service;
mod time;
mod url;

use std::sync::Arc;

/// A source of the current time, in Unix seconds.
pub type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

/// A source of random bytes: it fills the buffer, or says why it can't.
pub type Random = Arc<dyn Fn(&mut [u8]) -> Result<(), String> + Send + Sync>;

pub use error::{ErrorContext, OAuthError};
pub use host::{Header, HostError, HttpRequest, HttpResponse, OAuthHost};
pub use profile::{ClientKind, Profile, ProfileError};
pub use record::OAuthRecord;
pub use request::{BeginRequest, CompleteRequest, SignIn};
pub use service::{OAuthService, PENDING_MAX, PENDING_TTL_SECS, WAIT_MS};

#[cfg(test)]
mod tests;

#[cfg(doctest)]
#[doc = include_str!("../../../README.md")]
mod readme_doctests {}
