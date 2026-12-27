//! The URL pieces an OAuth flow writes and reads: percent-encoding for the authorize URL and the
//! form-encoded token request (RFC 3986 unreserved characters pass, everything else is %XX), and the
//! callback's query string.

/// value with every byte outside RFC 3986's unreserved set as %XX.
pub(crate) fn encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Pairs as name=value&…, each side encoded.
pub(crate) fn pairs(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(name, value)| format!("{}={}", encode(name), encode(value)))
        .collect::<Vec<_>>()
        .join("&")
}

/// A query string (with or without its leading ?) as decoded pairs, + read as a space. A malformed escape
/// or text that isn't UTF-8 refuses the whole string.
pub(crate) fn parse_query(query: &str) -> Result<Vec<(String, String)>, ()> {
    let query = query.strip_prefix('?').unwrap_or(query);
    query
        .split('&')
        .filter(|part| !part.is_empty())
        .map(|part| {
            let (name, value) = part.split_once('=').unwrap_or((part, ""));
            Ok((decode(name)?, decode(value)?))
        })
        .collect()
}

fn decode(text: &str) -> Result<String, ()> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' => {
                let hex = bytes.get(i + 1..i + 3).ok_or(())?;
                let hex = std::str::from_utf8(hex).map_err(|_| ())?;
                out.push(u8::from_str_radix(hex, 16).map_err(|_| ())?);
                i += 2;
            }
            byte => out.push(byte),
        }
        i += 1;
    }
    String::from_utf8(out).map_err(|_| ())
}

/// The one value of name in pairs: None when absent, Err when it appears more than once, which RFC 6749
/// forbids for every parameter it defines.
pub(crate) fn single<'a>(pairs: &'a [(String, String)], name: &str) -> Result<Option<&'a str>, ()> {
    let mut found = pairs
        .iter()
        .filter(|(key, _)| key == name)
        .map(|(_, value)| value.as_str());
    let first = found.next();
    if found.next().is_some() {
        return Err(());
    }
    Ok(first)
}

/// The query of a URL, between ? and any #.
pub(crate) fn query_of(url: &str) -> &str {
    let url = url.split('#').next().unwrap_or("");
    url.split_once('?').map_or("", |(_, query)| query)
}

/// Whether url is an absolute https URL with a globally reachable host, no user part, no fragment,
/// no backslashes, and no whitespace or control characters, the only kind a profile may name.
pub(crate) fn is_https(url: &str) -> bool {
    toshi_egress_policy::is_strict_public_https_url(url)
}

/// The host of an https URL, for a message.
pub(crate) fn host_of(url: &str) -> &str {
    let rest = url.strip_prefix("https://").unwrap_or(url);
    rest.split(['/', '?', ':']).next().unwrap_or("")
}

/// A value from a provider as the short token an error may show: only ASCII letters, digits and _.-,
/// at most 64 of them, else "unknown". An error never repeats free text a provider sent.
pub(crate) fn token(value: &str) -> &str {
    let ok = !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
    if ok { value } else { "unknown" }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::{encode, host_of, is_https, pairs, parse_query, query_of, single, token};
    use toshi_egress_policy::{AddressClass, classify};

    #[test]
    fn values_encode_outside_the_unreserved_set() {
        assert_eq!(
            encode("a b/c?d=e&f~g.h_i-j"),
            "a%20b%2Fc%3Fd%3De%26f~g.h_i-j"
        );
        assert_eq!(encode("é"), "%C3%A9");
        assert_eq!(
            pairs(&[("scope", "openid email"), ("x", "")]),
            "scope=openid%20email&x="
        );
    }

    #[test]
    fn a_query_decodes_and_round_trips() {
        let query = format!("?{}", pairs(&[("state", "s/1+2"), ("code", "c d")]));
        let parsed = parse_query(&query).expect("a valid query");
        assert_eq!(single(&parsed, "state"), Ok(Some("s/1+2")));
        assert_eq!(single(&parsed, "code"), Ok(Some("c d")));
        assert_eq!(single(&parsed, "error"), Ok(None));
        assert_eq!(parse_query("a=1+2").expect("plus is a space")[0].1, "1 2");
    }

    #[test]
    fn a_repeated_parameter_or_a_bad_escape_is_refused() {
        let parsed = parse_query("state=a&state=b").expect("parses");
        assert_eq!(single(&parsed, "state"), Err(()));
        assert!(parse_query("state=%zz").is_err());
        assert!(parse_query("state=%4").is_err());
        assert!(parse_query("state=%ff").is_err(), "not UTF-8");
    }

    #[test]
    fn only_a_plain_https_url_counts_as_https() {
        assert!(is_https("https://auth.example.com/authorize?x=1"));
        assert!(is_https("https://1.1.1.1/authorize"));
        assert!(is_https("https://[2606:4700:4700::1111]/authorize"));
        assert!(!is_https("http://auth.example.com/authorize"));
        assert!(!is_https("https:///authorize"));
        assert!(!is_https("https://foo@example.com/authorize"));
        assert!(!is_https("https://auth.example.com/a#frag"));
        for bad in [
            "https://localhost/authorize",
            "https://LOCALHOST:443/authorize",
            "https://sub.localhost/authorize",
            "https://sub.localhost./authorize",
            "https://printer.local/authorize",
            "https://127.0.0.1/authorize",
            "https://127.1/authorize",
            "https://2130706433/authorize",
            "https://0x7f.0.0.1/authorize",
            "https://10.0.0.1/authorize",
            "https://172.16.0.1/authorize",
            "https://192.168.1.1/authorize",
            "https://169.254.169.254/latest/meta-data",
            "https://[::1]/authorize",
            "https://[fe80::1]/authorize",
            "https://[fc00::1]/authorize",
            "https://[::ffff:127.0.0.1]/authorize",
            "https://[2002:7f00:0001::1]/authorize",
            "https://[2002:a9fe:a9fe::1]/authorize",
            "https://%31%32%37.0.0.1/authorize",
            "https://127\u{3002}0\u{3002}0\u{3002}1/authorize",
            "https://localhost\u{ff0e}/authorize",
            "https://auth.example.com:0/authorize",
            "https://[2606:4700:4700::1111]:0/authorize",
            "https://auth.example.com:+443/authorize",
            "https://-bad.example.com/authorize",
            "https://bad..example.com/authorize",
            "https://auth.example.com../authorize",
            "https://auth.example.com\\@evil.example/authorize",
            "https://auth.example.com/authorize\x00",
            "https://auth.example.com/authorize\r\nX-Inject: 1",
        ] {
            assert!(!is_https(bad), "must reject {bad:?}");
        }
        let cgnat_meta = format!(
            "https://{}/latest/meta-data",
            std::net::Ipv4Addr::new(100, 100, 100, 200)
        );
        assert!(!is_https(&cgnat_meta), "must reject CGNAT metadata address");
        assert_eq!(
            host_of("https://auth.example.com:443/x"),
            "auth.example.com"
        );
        assert_eq!(query_of("https://a.example/p?x=1&y=2#f"), "x=1&y=2");
        assert_eq!(query_of("https://a.example/p"), "");
    }

    #[test]
    fn ip_literals_follow_the_shared_egress_table() {
        // Embedded-IPv4 IPv6 literals are refused outright.
        for bad in [
            "https://[3fff::1]/oauth",
            "https://[5f00::1]/oauth",
            "https://[2001:1::3]/oauth",
            "https://[64:ff9b::127.0.0.1]/oauth",
            "https://[64:ff9b::1.1.1.1]/oauth",
            "https://[64:ff9b:1::127.0.0.1]/oauth",
            "https://[::ffff:169.254.169.254]/oauth",
            "https://[::ffff:1.1.1.1]/oauth",
            "https://[::ffff:0:1.1.1.1]/oauth",
            "https://[2001:0:4136:e378:8000:63bf:3fff:fdd2]/oauth",
            "https://192.88.99.1/oauth",
            "https://169.254.170.2/oauth",
            "https://[fd00:ec2::254]/oauth",
        ] {
            assert!(!is_https(bad), "must reject {bad:?}");
        }
        assert!(!is_https(&format!(
            "https://{}/oauth",
            Ipv4Addr::new(100, 100, 100, 200)
        )));
        for (good, ip) in [
            (
                "https://1.1.1.1/oauth",
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            ),
            (
                "https://8.8.8.8/oauth",
                IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            ),
            (
                "https://192.0.0.9/oauth",
                IpAddr::V4(Ipv4Addr::new(192, 0, 0, 9)),
            ),
            (
                "https://192.0.0.10/oauth",
                IpAddr::V4(Ipv4Addr::new(192, 0, 0, 10)),
            ),
            (
                "https://[2606:4700:4700::1111]/oauth",
                IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
            ),
        ] {
            assert_eq!(classify(ip), AddressClass::Public, "{ip} is public");
            assert!(is_https(good), "must accept {good:?}");
        }
    }

    #[test]
    fn provider_text_shows_only_as_a_short_token() {
        assert_eq!(token("invalid_grant"), "invalid_grant");
        assert_eq!(token("<script>"), "unknown");
        assert_eq!(token(&"a".repeat(65)), "unknown");
    }
}
