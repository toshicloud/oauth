//! RSASSA-PKCS1-v1_5 with SHA-256 (RFC 8017 section 8.2.2), the RS256 check an ID token's signature takes.
//!
//! Backed by `ring`'s `RsaPublicKeyComponents` rather than the pure-Rust `rsa` crate (`RUSTSEC-2023-0071`). Key strength is checked eagerly when constructing [`PublicKey`] so weak
//! moduli or invalid exponents fail before verification.

use ring::signature::{RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents};

/// The smallest modulus a key may have, in bits.
pub(crate) const MIN_BITS: usize = 2048;
/// The largest, which bounds the work one token can ask for.
pub(crate) const MAX_BITS: usize = 8192;

/// An RSA public key validated for RS256 verification.
#[derive(Clone)]
pub(crate) struct PublicKey {
    /// The big-endian modulus, without leading zeros.
    n: Vec<u8>,
    /// The big-endian exponent, without leading zeros.
    e: Vec<u8>,
    /// The modulus's length in bytes, the expected length of a signature.
    size: usize,
}

impl PublicKey {
    /// A key from its big-endian modulus and exponent, refusing a modulus outside 2048 to 8192 bits, an even
    /// modulus, and an exponent that is even, below 3, or longer than 64 bits.
    pub(crate) fn new(modulus: &[u8], exponent: &[u8]) -> Result<PublicKey, &'static str> {
        let modulus = strip(modulus);
        let exponent = strip(exponent);
        let bits = bit_length(modulus);
        if !(MIN_BITS..=MAX_BITS).contains(&bits) {
            return Err("the key's modulus is not 2048 to 8192 bits");
        }
        if modulus.last().is_some_and(|byte| byte & 1 == 0) {
            return Err("the key's modulus is even");
        }
        if exponent.is_empty()
            || exponent.last().is_some_and(|byte| byte & 1 == 0)
            || (exponent.len() == 1 && exponent[0] < 3)
        {
            return Err("the key's exponent is not an odd number of 3 or more");
        }
        if exponent.len() > 8 {
            return Err("the key's exponent is longer than 64 bits");
        }
        Ok(PublicKey {
            n: modulus.to_vec(),
            e: exponent.to_vec(),
            size: modulus.len(),
        })
    }

    /// Whether `signature` is this key's RSASSA-PKCS1-v1_5 SHA-256 signature of `message`.
    pub(crate) fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        if signature.len() != self.size {
            return false;
        }
        RsaPublicKeyComponents {
            n: &self.n,
            e: &self.e,
        }
        .verify(&RSA_PKCS1_2048_8192_SHA256, message, signature)
        .is_ok()
    }
}

fn strip(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(bytes.len());
    &bytes[start..]
}

fn bit_length(bytes: &[u8]) -> usize {
    match bytes.first() {
        Some(first) => bytes.len() * 8 - first.leading_zeros() as usize,
        None => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::PublicKey;
    use crate::tests::keys::{KEY, signed_by_openssl};

    #[test]
    fn signing_with_ring_and_verifying_round_trips() {
        let key = PublicKey::new(&KEY.n(), &KEY.e()).expect("a 2048-bit key");
        let message = b"eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1c2VyLTEifQ";
        let sig = KEY.sign(message);
        assert!(key.verify(message, &sig));
        assert!(!key.verify(b"tampered", &sig));
    }

    #[test]
    fn a_signature_openssl_made_verifies_and_a_changed_one_does_not() {
        let (input, signature) = signed_by_openssl();
        let key = PublicKey::new(&KEY.n(), &KEY.e()).expect("a 2048-bit key");
        assert!(key.verify(input.as_bytes(), &signature));
        let mut flipped = signature.clone();
        flipped[100] ^= 1;
        assert!(!key.verify(input.as_bytes(), &flipped));
        assert!(!key.verify(format!("{input}x").as_bytes(), &signature));
        assert!(!key.verify(input.as_bytes(), &signature[1..]));
    }

    /// A signature checks only against its own key: a leading-zero modulus is stripped to the same key, while
    /// another modulus, or the signature truncated or padded, is refused.
    #[test]
    fn a_signature_verifies_only_under_its_key_and_length() {
        let message = b"eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1c2VyLTEifQ";
        let sig = KEY.sign(message);
        let mut padded_n = vec![0, 0];
        padded_n.extend(KEY.n());
        let padded = PublicKey::new(&padded_n, &[0, 1, 0, 1]).expect("leading zeros are stripped");
        assert!(padded.verify(message, &sig));

        let mut other_n = KEY.n();
        if let Some(byte) = other_n.get_mut(10) {
            *byte ^= 0x10;
        }
        let other = PublicKey::new(&other_n, &KEY.e()).expect("another odd 2048-bit modulus");
        assert!(!other.verify(message, &sig));

        let key = PublicKey::new(&KEY.n(), &KEY.e()).expect("a 2048-bit key");
        assert!(!key.verify(message, &sig[..sig.len() - 1]));
        let mut longer = vec![0];
        longer.extend_from_slice(&sig);
        assert!(!key.verify(message, &longer));
        assert!(!key.verify(message, &[]));
    }

    #[test]
    fn weak_keys_are_refused() {
        assert!(
            PublicKey::new(&[0xff; 128], &[1, 0, 1]).is_err(),
            "1024 bits is too short"
        );
        let mut even = KEY.n();
        if let Some(last) = even.last_mut() {
            *last &= 0xfe;
        }
        assert!(
            PublicKey::new(&even, &[1, 0, 1]).is_err(),
            "an even modulus"
        );
        assert!(PublicKey::new(&KEY.n(), &[1]).is_err(), "e = 1");
        assert!(PublicKey::new(&KEY.n(), &[2]).is_err(), "an even e");
        assert!(PublicKey::new(&KEY.n(), &[1; 9]).is_err(), "e over 64 bits");
        assert!(PublicKey::new(&KEY.n(), &KEY.e()).is_ok());
    }
}
