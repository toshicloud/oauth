//! The device authorization flow (RFC 8628).

use super::*;

/// The most polls one sign-in sends.
const MAX_POLL_ATTEMPTS: usize = 360;

impl OAuthService {
    /// Asks the device authorization endpoint for a code pair, keeps the device code in memory only, and
    /// returns the user code with the page to enter it at.
    pub(super) fn begin_device(
        &self,
        host: &dyn OAuthHost,
        profile: Profile,
        context: &ErrorContext,
        poll_interval: Option<Duration>,
    ) -> Result<SignIn, OAuthError> {
        let Some(device_url) = profile.device_authorization_url.as_deref() else {
            return Err(context.invalid(
                "device_code flow requires device_authorization_url on the profile",
                "settings.profile.device_authorization_url",
            ));
        };
        let scope = profile.scopes.join(" ");
        let mut form: Vec<(&str, &str)> = vec![("client_id", profile.client_id.as_str())];
        if !scope.is_empty() {
            form.push(("scope", &scope));
        }
        if let Some(resource) = profile.resource() {
            form.push(("resource", resource));
        }
        let answer = host
            .fetch(form_request(device_url, &form))
            .map_err(|reason| {
                context.flow(format!(
                    "the device authorization endpoint could not be reached: {reason}"
                ))
            })?;
        if !answer.is_success() {
            let shown = answered(answer.status, error_code(&answer.body).as_deref());
            return Err(context.flow(format!("the device authorization endpoint {shown}")));
        }
        let parsed: Value = serde_json::from_slice(&answer.body)
            .map_err(|_| context.flow("the device authorization endpoint returned non-JSON"))?;
        let text = |name: &str| {
            parsed
                .get(name)
                .and_then(Value::as_str)
                .filter(|text| !text.is_empty())
                .map(str::to_owned)
        };
        let page = |name: &str| text(name).filter(|page| url::is_https(page));
        let (Some(device_code), Some(user_code), Some(verification_uri)) = (
            text("device_code"),
            text("user_code"),
            page("verification_uri_complete").or_else(|| page("verification_uri")),
        ) else {
            return Err(context.flow("the device authorization response is missing device_code, user_code, or an https verification_uri"));
        };
        let number = |name: &str| parsed.get(name).and_then(request::whole_number);
        let expires_in = number("expires_in")
            .unwrap_or(PENDING_TTL_SECS as u64)
            .clamp(30, 1800) as i64;
        let interval_secs = number("interval").unwrap_or(5).clamp(1, 60);
        let now = (self.clock)();
        let pending = PendingDevice {
            device_code,
            interval_secs,
            poll_interval,
            profile,
            provider_id: context.provider_id.clone(),
            account_id: context.account_id.clone(),
            expires: now.saturating_add(expires_in),
        };
        keep(&self.pending_device, user_code.clone(), pending, now);
        Ok(SignIn::Device {
            user_code,
            verification_uri,
        })
    }

    /// Polls the token endpoint until the user approves, declines or runs out of time, then checks the grant
    /// as a browser sign-in's is checked. This flow has no nonce.
    pub(super) fn complete_device(
        &self,
        host: &dyn OAuthHost,
        user_code: &str,
        mut context: ErrorContext,
    ) -> Result<OAuthRecord, OAuthError> {
        let Some(pending) = take(&self.pending_device, user_code, (self.clock)()) else {
            return Err(context.flow("no device sign-in waits for this user code: it completed already, expired, or began in another process"));
        };
        adopt(&mut context, &pending.provider_id, &pending.account_id)?;
        let profile = &pending.profile;
        let mut form = vec![
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ("device_code", pending.device_code.as_str()),
            ("client_id", profile.client_id.as_str()),
        ];
        if let Some(resource) = profile.resource() {
            form.push(("resource", resource));
        }
        let mut interval_secs = pending.interval_secs;
        let mut attempts = 0;
        let grant = loop {
            if host.is_cancelled() {
                return Err(OAuthError::Cancelled);
            }
            if (self.clock)() >= pending.expires || attempts >= MAX_POLL_ATTEMPTS {
                return Err(context.flow("the device code expired before sign-in completed"));
            }
            attempts += 1;
            let failure = match token_request(host, &profile.token_url, &form) {
                Ok(grant) => break grant,
                Err(failure) => failure,
            };
            match failure.code.as_deref() {
                Some("authorization_pending") => {}
                Some("slow_down") => interval_secs = interval_secs.saturating_add(5).min(60),
                Some("expired_token") => {
                    return Err(context.flow("the device code expired before sign-in completed"));
                }
                Some("access_denied") => {
                    return Err(
                        context.flow("the device sign-in was declined, so nothing was saved")
                    );
                }
                _ => return Err(context.flow(format!("the token endpoint {}", failure.reason))),
            }
            if !sleep(
                host,
                pending
                    .poll_interval
                    .unwrap_or(Duration::from_secs(interval_secs)),
            ) {
                return Err(OAuthError::Cancelled);
            }
        };
        granted(
            host,
            profile,
            grant,
            profile.client_id.clone(),
            None,
            &context,
            (self.clock)(),
        )
    }
}

/// Sleeps in short steps; false once the host says the call was cancelled.
fn sleep(host: &dyn OAuthHost, total: Duration) -> bool {
    let mut remaining = total;
    while !remaining.is_zero() {
        if host.is_cancelled() {
            return false;
        }
        let wait = remaining.min(Duration::from_millis(50));
        std::thread::sleep(wait);
        remaining = remaining.saturating_sub(wait);
    }
    !host.is_cancelled()
}
