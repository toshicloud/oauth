# toshicloud/oauth (`toshi-oauth`)

OAuth 2.0 sign-ins for native applications in Rust: the authorization-code flow
with S256 PKCE on a loopback redirect, the device authorization flow, OpenID
Connect ID tokens verified with RS256, and single-flight refresh.

The crate decides what to send and what to trust. It opens no socket and starts
no process: your application supplies HTTP, the loopback listener and the
browser through one small trait, `OAuthHost`. It is synchronous and enforces
`#![forbid(unsafe_code)]`.

## API

`OAuthService` holds the begun sign-ins and the running refreshes. Share one
between threads.

| Call | Does | Returns |
| --- | --- | --- |
| `begin` | Checks the profile, starts the listener, draws a fresh `state`, `nonce` and PKCE verifier, opens the browser | `SignIn`: a URL, or a device code to show |
| `complete` | Checks the callback, exchanges the code (or polls, for a device code), checks the scopes and the ID token | `OAuthRecord` to store as a secret |
| `refresh` | Trades the refresh token, once however many threads ask | The record that replaces it |
| `apply` | Sets `Authorization: Bearer` on a request's headers, unless the token has expired | |

- `Profile` describes a provider: its endpoints, scopes, client id, loopback path
  and ID-token check. It deserializes from JSON and refuses unknown fields.
  `profile::chatgpt()` and `profile::openrouter()` are built in. The `chatgpt`
  profile's `agent_name_hint` parameter names the registering application, so set
  it to yours.
- `BeginRequest` and `CompleteRequest` are plain structs. `from_json` reads them
  from settings that arrive as JSON.
- `OAuthError` says whether the request was wrong, the sign-in failed, or the
  record can't be used, and whether to retry or sign in again.
- `jwt::verify` and `pkce::challenge` are usable on their own.

## The host

| `OAuthHost` method | Your application |
| --- | --- |
| `fetch` | Sends one HTTPS request and returns the status and the body |
| `loopback_listen` | Listens on `127.0.0.1` for the callback path and returns the port |
| `loopback_wait` | Returns the callback's query string |
| `open_browser` | Opens the authorize URL |
| `is_cancelled` | Says whether to stop polling (optional; never, by default) |

Storage is not in the trait: `complete` and `refresh` return the record, and you
keep it. The page the browser shows after the callback is the listener's too.

## Usage

```toml
[dependencies]
toshi-oauth = "0.1"
```

Begin a sign-in:

```rust
use std::time::Duration;
use toshi_oauth::{
    BeginRequest, HostError, HttpRequest, HttpResponse, OAuthHost, OAuthService, Profile, SignIn,
};

struct App;

impl OAuthHost for App {
    fn fetch(&self, _request: HttpRequest) -> Result<HttpResponse, HostError> {
        Err(HostError::new("send it with your HTTP client"))
    }

    fn loopback_listen(&self, _path: &str, preferred: Option<u16>) -> Result<u16, HostError> {
        Ok(preferred.unwrap_or(49152)) // the port your listener bound
    }

    fn loopback_wait(&self, _port: u16, _timeout: Duration) -> Result<String, HostError> {
        Err(HostError::new("return the callback's query string"))
    }

    fn open_browser(&self, _url: &str) -> Result<(), HostError> {
        Ok(())
    }
}

let profile: Profile = serde_json::from_str(
    r#"{
        "id": "acme",
        "authorize_url": "https://id.acme.example/authorize",
        "token_url": "https://id.acme.example/token",
        "client_id": "my-app",
        "scopes": ["openid", "offline_access"],
        "id_token": {
            "issuer": "https://id.acme.example",
            "jwks_url": "https://id.acme.example/jwks"
        }
    }"#,
)
.unwrap();

let service = OAuthService::new();
let sign_in = service.begin(&App, BeginRequest::new("acme", profile)).unwrap();
let SignIn::Browser { url } = sign_in else { unreachable!() };
assert!(url.starts_with("https://id.acme.example/authorize?response_type=code&client_id=my-app"));
```

Finish it, then use and refresh the record:

```rust,no_run
use toshi_oauth::{CompleteRequest, Header, OAuthError, OAuthHost, OAuthService, SignIn};

fn finish(host: &dyn OAuthHost, service: &OAuthService, sign_in: &SignIn) -> Result<(), OAuthError> {
    let record = service.complete(host, &CompleteRequest::new(sign_in))?;

    let mut headers = vec![Header::new("accept", "application/json")];
    service.apply(&record, &mut headers)?;

    // Later: store the new record in place of the old one.
    let _record = service.refresh(host, &record)?;
    Ok(())
}
```

## Security properties

- **PKCE S256 on every browser sign-in.** The `state`, the `nonce` and the
  verifier are 32 bytes each from the operating system's random source.
- **`state` first, compared in constant time.** Nothing else in a callback is read
  until it matches. A begun sign-in completes at most once and expires after ten
  minutes. The `openrouter` profile's provider returns no `state`, so there it is
  bound into the loopback path.
- **ID tokens accept RS256 only**, verified with `ring` against the profile's
  JWKS, with RSA keys of 2048 to 8192 bits. The issuer, audience, expiry
  and subject are checked, with the nonce on a browser sign-in, and a refreshed
  token must name the same account.
- **Endpoints must be public https URLs.** `toshi-egress-policy` refuses
  loopback, private, link-local and metadata addresses in a profile or a record.
  That covers the URL as written: a public name can still resolve to a private
  address, so your `fetch` must check the address it connects to and must not
  follow redirects.
- **Loopback redirects only**, always to `127.0.0.1` on the port you bound.
- **No secrets in errors or `Debug`.** Provider text appears only as a short
  error code. An `OAuthRecord` serializes with its tokens, so store it as a
  secret.
- **One refresh per token.** Concurrent refreshes in a process share one request,
  and a replay within a minute gets the same answer, so a rotated token is not
  sent twice. Between processes, hold your own lock around `refresh`.

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option (`Apache-2.0 OR MIT`).
