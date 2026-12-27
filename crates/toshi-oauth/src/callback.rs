//! A browser sign-in's callback: one the user pasted (a whole redirect URL, a path with its query, or the
//! query alone), and the `state` it carries.

use crate::url;

/// Whether pasted text is a redirect URL or a path rather than a bare query.
fn is_location(pasted: &str) -> bool {
    pasted.starts_with("http://") || pasted.starts_with("https://") || pasted.starts_with('/')
}

/// The query of a pasted callback, without its leading ? or any #.
pub(crate) fn pasted_query(pasted: &str) -> &str {
    let pasted = pasted.trim();
    if is_location(pasted) {
        return url::query_of(pasted);
    }
    let query = pasted.split('#').next().unwrap_or("");
    query.strip_prefix('?').unwrap_or(query)
}

/// The path of a pasted callback, when it is a URL or a path; an http(s) URL with no path has the empty
/// path, so a check against the expected one fails rather than being skipped.
pub(crate) fn pasted_path(pasted: &str) -> Option<&str> {
    let pasted = pasted.trim();
    let rest = match pasted
        .strip_prefix("http://")
        .or_else(|| pasted.strip_prefix("https://"))
    {
        Some(rest) => rest.find(['/', '?', '#']).map_or("", |at| &rest[at..]),
        None if pasted.starts_with('/') => pasted,
        None => return None,
    };
    rest.split(['?', '#']).next()
}

/// The last segment of a loopback path that carries its sign-in's state, as `/callback/<state>` does.
fn path_state(path: &str) -> Option<String> {
    path.rsplit_once('/')
        .map(|(_, state)| state)
        .filter(|state| !state.is_empty())
        .map(str::to_owned)
}

/// The state of a pasted callback: its `state` parameter, else the last segment of its path.
pub(crate) fn pasted_state(pasted: &str) -> Option<String> {
    let pairs = url::parse_query(pasted_query(pasted)).ok()?;
    match url::single(&pairs, "state").ok()? {
        Some(state) => Some(state.to_owned()),
        None => path_state(pasted_path(pasted)?),
    }
}

/// The state in an authorize URL: its `state` parameter, else the last path segment of its
/// `callback_url`, where a profile that binds the state into the loopback path carries it.
pub(crate) fn state_of(authorize: &str) -> Option<String> {
    let pairs = url::parse_query(url::query_of(authorize)).ok()?;
    if let Some(state) = url::single(&pairs, "state").ok()? {
        return Some(state.to_owned());
    }
    path_state(pasted_path(url::single(&pairs, "callback_url").ok()??)?)
}

#[cfg(test)]
mod tests {
    use super::{pasted_path, pasted_query, pasted_state, state_of};

    #[test]
    fn a_pasted_callback_reads_as_a_url_a_path_or_a_bare_query() {
        for pasted in [
            "http://127.0.0.1:1455/auth/callback?code=c&state=s#f",
            "/auth/callback?code=c&state=s",
            "?code=c&state=s",
            " code=c&state=s ",
        ] {
            assert_eq!(pasted_query(pasted), "code=c&state=s", "{pasted}");
            assert_eq!(pasted_state(pasted).as_deref(), Some("s"), "{pasted}");
        }
        assert_eq!(
            pasted_path("http://127.0.0.1:1455/auth/callback?code=c"),
            Some("/auth/callback")
        );
        assert_eq!(
            pasted_path("http://127.0.0.1:1455?code=c"),
            Some(""),
            "a URL without a path has the empty one"
        );
        assert_eq!(pasted_path("code=c"), None);
        assert_eq!(
            pasted_state("http://127.0.0.1:1/callback/abc?code=c").as_deref(),
            Some("abc")
        );
        assert_eq!(pasted_state("code=c"), None);
        assert_eq!(
            pasted_state("state=a&state=b"),
            None,
            "a repeated state is no state"
        );
    }

    #[test]
    fn the_state_of_an_authorize_url_is_its_parameter_or_its_callback_path() {
        assert_eq!(
            state_of("https://a.example/auth?state=s1&x=1").as_deref(),
            Some("s1")
        );
        let url = "https://openrouter.ai/auth?callback_url=http%3A%2F%2F127.0.0.1%3A1%2Fcallback%2Fs2&code_challenge=c";
        assert_eq!(state_of(url).as_deref(), Some("s2"));
        assert_eq!(state_of("https://a.example/auth?x=1"), None);
    }
}
