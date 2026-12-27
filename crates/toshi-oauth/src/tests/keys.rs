//! A fixed 2048-bit RSA key, made once with openssl for these tests and used nowhere else, and a JWS openssl
//! signed with it.

use std::sync::LazyLock;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::rand::SystemRandom;
use ring::signature::{RSA_PKCS1_SHA256, RsaKeyPair};

/// The key as big-endian hex, encoded as PKCS#1 DER for `ring` signing.
pub(crate) struct Key {
    n: &'static [&'static str],
    d: &'static [&'static str],
    p: &'static [&'static str],
    q: &'static [&'static str],
    dp: &'static [&'static str],
    dq: &'static [&'static str],
    qinv: &'static [&'static str],
}

static KEY_PAIR: LazyLock<RsaKeyPair> = LazyLock::new(|| {
    let der = der_sequence(&[
        der_integer(&[0]),
        der_integer(&hex(KEY.n)),
        der_integer(&[1, 0, 1]),
        der_integer(&hex(KEY.d)),
        der_integer(&hex(KEY.p)),
        der_integer(&hex(KEY.q)),
        der_integer(&hex(KEY.dp)),
        der_integer(&hex(KEY.dq)),
        der_integer(&hex(KEY.qinv)),
    ]);
    RsaKeyPair::from_der(&der).expect("a PKCS#1 RSA private key")
});

fn der_length(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
}

fn der_integer(bytes: &[u8]) -> Vec<u8> {
    let start = bytes
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(bytes.len().saturating_sub(1));
    let trimmed = &bytes[start..];
    let needs_pad = trimmed.first().is_some_and(|&b| b & 0x80 != 0);
    let len = trimmed.len() + usize::from(needs_pad);
    let mut out = Vec::with_capacity(4 + len);
    out.push(0x02);
    der_length(len, &mut out);
    if needs_pad {
        out.push(0x00);
    }
    out.extend_from_slice(trimmed);
    out
}

fn der_sequence(items: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = items.iter().map(Vec::len).sum();
    let mut out = Vec::with_capacity(4 + total);
    out.push(0x30);
    der_length(total, &mut out);
    for item in items {
        out.extend_from_slice(item);
    }
    out
}

fn hex(parts: &[&str]) -> Vec<u8> {
    let text: String = parts.concat();
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
        .collect()
}

impl Key {
    pub(crate) fn n(&self) -> Vec<u8> {
        hex(self.n)
    }

    pub(crate) fn e(&self) -> Vec<u8> {
        vec![1, 0, 1]
    }

    /// The RS256 signature of input, signed via `ring`.
    pub(crate) fn sign(&self, input: &[u8]) -> Vec<u8> {
        let mut sig = vec![0; KEY_PAIR.public().modulus_len()];
        KEY_PAIR
            .sign(&RSA_PKCS1_SHA256, &SystemRandom::new(), input, &mut sig)
            .expect("RS256 sign");
        sig
    }

    /// The key as one JWK in a JWKS, with kid.
    pub(crate) fn jwk(&self, kid: &str) -> serde_json::Value {
        serde_json::json!({ "kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256", "n": URL_SAFE_NO_PAD.encode(self.n()), "e": "AQAB" })
    }
}

pub(crate) const KEY: Key = Key {
    n: &[
        "c5e8dabd1347231ee8e726d743f80c06d57b8cb35c72d1a47048bd73bb97c5d36da48f048fad6bdff8d124fa6bf8f0dd",
        "2b9616cf366a4f6debaa8fdfb4cb08aebee169e48c6fcc9d17405a1d8610e6f5082c3c35edd7df59b4e15b344461f266",
        "3ab0611cb6787da263d5ea834781292660fc0ef2c4e359ef0a00c4204b2366296750fd494ee94ac3fee46ae44733d589",
        "9005413835e0a3c4e6039db98ab708773b8b474eebe4d0704e6907dc0596548a9e5e99f767550a2d6bc82a21cbcd8545",
        "dfef028a7cad40e19dcd69df2309a96de9b57638dcd6b4a08041cbcbda58af5ac54569da3edd22582552a26387b3de5b",
        "9e0f9008e2052c6f232b8f317bd4b605",
    ],
    d: &[
        "1757d9c5076b129768bd2af5a50cb2ce738bb912c6cabc337b12f9559740d59294921e545966091d47c9d364be2b84ad",
        "71a0a85c147d01956380a0abb0356a76c208f06686b2011e5e49b6d758a2d1bb0115c69c4dcb728ab02d0c86e3b1f1d7",
        "6100c0d3942a2e1763532df0021517f770e50a165466c48acf513bd0db4bf796a1266968c12097d0e76c5096450baff3",
        "735be9e58ef4e2701e2ed52b75b4a72a4530dbeab85b70d39a63f66b0e458ba60c7dbef8a0222891fee19d6b17040fc5",
        "2a1b487309b6f1bbdc610ce30852f21afe52b58cf5ab059664a38407a15f4874d1e4e00cd470299d7ca2a7b6caa94928",
        "7acfebb0f678169ebe3de9fdd668e059",
    ],
    p: &[
        "fcbf2a205d8cc7cb4c205795d58d32633ff207ad4fc8dcf674f9ad6335c458504a258576c95f25837247357eb76cebfc",
        "11bfcb6557804da975914b7b3d14c59bb387eeff860e9236b6ae3eba8667e1fa4edbf0c315e0a2ee47fc9da4eaf4cb02",
        "f74c20197a1bff88e4b31738d6854feb16bad28aa1c05b05cdc02759ac4acdbf",
    ],
    q: &[
        "c874fe707596c47eb7c26b50607f53a122db7aab6463a2dfa467f2c73bf93770c8a012ee2ea34d4ccb7485e521a1b1d3",
        "a0d435e2b33537d73ce684264fb191b9149bfae4821cbf22306a09f4d0e476c760e74d6f93b211ea0c7ddb0e0ce6a57b",
        "6d7a94dfaf31eee4817688454e6c18597acc9c14cc854b969c3417600b31753b",
    ],
    dp: &[
        "cabe21f1c2793a8f96aa5ef7bf4d3b3d283f62ef209014c7d27fb2196238f54a",
        "ba9fac96e3e3e1f8b643eee28e0adea5de2b06e26d356b96e2cb414c436c1533",
        "d7e8d3cbbf6292e136db4150689e8e4436dbf11edcbecc93edc4f34426816514",
        "2501b8c21714bc7fb84cfcf4c8083a5a6f6a3f979b36ed0d13c5ef0adccd488b",
    ],
    dq: &[
        "96f48bbb92c1d3fd7d529acfefab530630a2c9b1122b7a3722aee9042264dddc402953b82c44ebec5df6c4f2352e7824",
        "dfa38f64c601d8a86d03471736c288f3b0d279d0e52ed2bce36aa74ec69495e235565a592107633836e9fc318b8391b0",
        "ee53f692b07350eca195eaaf0e8c9695a3c53bf0e9c7a391aad60b9857358a8b",
    ],
    qinv: &[
        "9195bb0e413e0619e537341ba0aa50181ac439f19ca2a79811f3725724ab2c8ea8843904c59e79f94d376efa7a62db3d",
        "de24a155ca8a92d18d1298f071e72b220acd0af0610d8c8aed5afed4f49c42b75b97ffa76f4a41ccb65c53096325bde7",
        "cebc74944615346e3d8ca8b908b98f5eba100afa1a36b49b155abca1b9a1c3d4",
    ],
};

/// A JWS `openssl dgst -sha256 -sign` made with KEY: kid k1, iss https://issuer.test, sub user-1, aud
/// client-1, exp 4102444800, nonce n0.
pub(crate) const OPENSSL_JWS: &str = concat!(
    "eyJhbGciOiJSUzI1NiIsImtpZCI6ImsxIiwidHlwIjoiSldUIn0.eyJpc3MiOiJodHRwczovL2lzc3Vlci50ZXN0Iiwic3Vi",
    "IjoidXNlci0xIiwiYXVkIjoiY2xpZW50LTEiLCJleHAiOjQxMDI0NDQ4MDAsIm5vbmNlIjoibjAifQ.ZKMgPA8gEJ_TMnpZq",
    "s3d7SShEPDMR8ahZCJd3uT6uJxPehvksx-lVtz6lrqYiCKu5b0ufjhgIUOlh9jnQMjTcLgmHtAKhoK-we6KkAd9x6dEpgJHh",
    "LaJSfLAXmXiLr5wjXV2tXqOReap3aKmiE1goZwFDs109G-CCM5NOXj5VUAUSo-DbJsyxNtSwW1SiNYw8aYz-gItVcdpa1X_b",
    "r4jrJ7340h8UIYtS4BZZdnfnhZZg36MAOduDdlA9ZPPR6QMVzz9zQU0WZQOQub9P3zU3NbCIeWzHsOuzBye4TCo0bi0UXdD2",
    "qZpAtbI1VyBMCE4uZCE-sYTY7OJ2gwnJc2BEA",
);

/// OPENSSL_JWS's signing input and signature.
pub(crate) fn signed_by_openssl() -> (String, Vec<u8>) {
    let (input, signature) = OPENSSL_JWS.rsplit_once('.').expect("a JWS");
    (
        input.to_owned(),
        URL_SAFE_NO_PAD.decode(signature).expect("base64url"),
    )
}
