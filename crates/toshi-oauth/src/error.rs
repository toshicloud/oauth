//! Why a call was refused. No message holds a token, a code, a PKCE verifier or free text a provider wrote.

use std::fmt;

/// Who and what an error is about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ErrorContext {
    /// The provider being signed in to; empty when the caller named none.
    pub provider_id: String,
    /// The application's label for the account; empty when the caller named none.
    pub account_id: String,
    /// The method that ran: `oauth`, `chatgpt` or `device_code`.
    pub method: &'static str,
}

/// A refused call.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum OAuthError {
    /// The request can't run as given; nothing was sent.
    InvalidArgument {
        /// The offending field, as a path such as `settings.profile.token_url`.
        field: String,
        /// What is wrong with it.
        message: String,
        /// Who and what the error is about.
        context: ErrorContext,
    },
    /// The stored record can't be used or refreshed.
    Unauthenticated {
        /// Why not.
        message: String,
        /// Whether the same call may work later: the network failed, or the provider answered 429 or 5xx.
        retryable: bool,
        /// Whether only a new sign-in helps. The message then ends in "sign in again", so an application can
        /// append how.
        sign_in_again: bool,
        /// Who and what the error is about.
        context: ErrorContext,
    },
    /// The sign-in failed; it has to begin again.
    FlowFailed {
        /// What went wrong.
        message: String,
        /// Who and what the error is about.
        context: ErrorContext,
    },
    /// [`OAuthHost::is_cancelled`](crate::OAuthHost::is_cancelled) ended the call.
    Cancelled,
}

impl OAuthError {
    /// The message, without who it is about.
    pub fn message(&self) -> &str {
        match self {
            Self::InvalidArgument { message, .. }
            | Self::Unauthenticated { message, .. }
            | Self::FlowFailed { message, .. } => message,
            Self::Cancelled => "the call was cancelled",
        }
    }

    /// Who and what the error is about; `None` for a cancelled call.
    pub fn context(&self) -> Option<&ErrorContext> {
        match self {
            Self::InvalidArgument { context, .. }
            | Self::Unauthenticated { context, .. }
            | Self::FlowFailed { context, .. } => Some(context),
            Self::Cancelled => None,
        }
    }
}

impl fmt::Display for OAuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for OAuthError {}

impl ErrorContext {
    pub(crate) fn invalid(
        &self,
        message: impl Into<String>,
        field: impl Into<String>,
    ) -> OAuthError {
        OAuthError::InvalidArgument {
            field: field.into(),
            message: message.into(),
            context: self.clone(),
        }
    }

    pub(crate) fn flow(&self, message: impl Into<String>) -> OAuthError {
        OAuthError::FlowFailed {
            message: message.into(),
            context: self.clone(),
        }
    }

    pub(crate) fn unauthenticated(&self, message: impl Into<String>) -> OAuthError {
        OAuthError::Unauthenticated {
            message: message.into(),
            retryable: false,
            sign_in_again: false,
            context: self.clone(),
        }
    }

    /// An [`OAuthError::Unauthenticated`] whose message is `reason` followed by "sign in again".
    pub(crate) fn sign_in_again(&self, reason: impl fmt::Display) -> OAuthError {
        OAuthError::Unauthenticated {
            message: format!("{reason} sign in again"),
            retryable: false,
            sign_in_again: true,
            context: self.clone(),
        }
    }
}
