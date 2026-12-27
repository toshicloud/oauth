//! The S256 PKCE challenge, and the digest and compare the flow shares.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::digest::{SHA256, digest};

/// The S256 challenge of `verifier` (RFC 7636 section 4.2).
pub fn challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(sha256(verifier.as_bytes()))
}

pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    let mut out = [0; 32];
    out.copy_from_slice(digest(&SHA256, data).as_ref());
    out
}

/// Whether a and b are the same text, comparing every byte so the time taken doesn't show where they differ.
pub(crate) fn same(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |diff, (x, y)| diff | (x ^ y))
            == 0
}

#[cfg(test)]
mod tests {
    use super::same;

    #[test]
    fn same_text_matches_and_any_difference_does_not() {
        assert!(same("", "") && same("state-1", "state-1"));
        for other in ["", "state-", "state-2", "Xtate-1", "state-11"] {
            assert!(!same("state-1", other), "{other}");
        }
    }
}
