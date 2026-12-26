//! Ed25519 keys as OpenSSL writes them, and signatures.

use crate::{Refusal, bad};
use ed25519_compact::{KeyPair, Seed, Signature};

/// `SubjectPublicKeyInfo` and `PrivateKeyInfo` of RFC 8410, up to the 32 bytes that matter.
const PUBLIC: &[u8] = &[0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
const SECRET: &[u8] = &[0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PublicKey(pub [u8; 32]);

/// Not printed, and wiped when it is dropped, as far as the crate for it does that.
pub struct SecretKey(KeyPair);

/// The bytes between the lines `BEGIN what` and `END what`.
fn pem(text: &str, what: &str) -> Option<Vec<u8>> {
    let from = text.split_once(&format!("-----BEGIN {what}-----"))?.1;
    let body = from.split_once(&format!("-----END {what}-----"))?.0;
    let digits: Vec<u8> = body.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let mut out = Vec::new();
    for four in digits.chunks(4) {
        let pad = four.iter().rev().take_while(|b| **b == b'=').count();
        let mut n = 0u32;
        for b in four {
            n = n << 6 | match b {
                b'A'..=b'Z' => b - b'A',
                b'a'..=b'z' => b - b'a' + 26,
                b'0'..=b'9' => b - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                b'=' => 0,
                _ => return None,
            } as u32;
        }
        if four.len() != 4 || pad > 2 {
            return None;
        }
        out.extend(&n.to_be_bytes()[1..4 - pad]);
    }
    Some(out)
}

fn after(der: Option<Vec<u8>>, head: &[u8], what: &str) -> Result<[u8; 32], Refusal> {
    match der.as_deref().and_then(|d| d.strip_prefix(head)).and_then(|d| d.try_into().ok()) {
        Some(key) => Ok(key),
        None => bad(format!("this is no {what} Ed25519 key in PEM")),
    }
}

impl PublicKey {
    /// From `openssl pkey -pubout`.
    pub fn from_pem(text: &str) -> Result<PublicKey, Refusal> {
        after(pem(text, "PUBLIC KEY"), PUBLIC, "public").map(PublicKey)
    }

    pub fn is_signed(&self, message: &[u8], signature: &[u8; 64]) -> bool {
        ed25519_compact::PublicKey::new(self.0).verify(message, &Signature::new(*signature)).is_ok()
    }
}

impl SecretKey {
    /// From `openssl genpkey -algorithm ed25519`.
    pub fn from_pem(text: &str) -> Result<SecretKey, Refusal> {
        after(pem(text, "PRIVATE KEY"), SECRET, "private").map(|seed| SecretKey(KeyPair::from_seed(Seed::new(seed))))
    }

    pub fn public(&self) -> PublicKey {
        PublicKey(*self.0.pk)
    }

    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        *self.0.sk.sign(message, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex<const N: usize>(s: &str) -> [u8; N] {
        std::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
    }

    /// Test 2 of RFC 8032, with the keys as OpenSSL writes them.
    #[test]
    fn rfc8032() {
        let secret = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIEzNCJso/5banbbDRuwRTg9bijGfNaumJNqM9u1PuKb7\n-----END PRIVATE KEY-----\n";
        let public = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAPUAXw+hDiVqStwqnTRt+vJyYLM8uxJaMwM1V8Sr0Zgw=\n-----END PUBLIC KEY-----\n";
        let (secret, public) = (SecretKey::from_pem(secret).ok().unwrap(), PublicKey::from_pem(public).unwrap());
        assert_eq!(public.0, hex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"));
        assert_eq!(secret.public(), public);
        let signature = secret.sign(&[0x72]);
        assert_eq!(signature, hex("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"));
        assert!(public.is_signed(&[0x72], &signature));
        assert!(!public.is_signed(&[0x73], &signature));
        for bit in 0..512 {
            let mut s = signature;
            s[bit / 8] ^= 1 << (bit % 8);
            assert!(!public.is_signed(&[0x72], &s), "bit {bit}");
        }
    }

    /// Keys and signatures with which anything would be right.
    #[test]
    fn nothing_is_signed_by_nobody() {
        for key in [[0; 32], hex("0100000000000000000000000000000000000000000000000000000000000000")] {
            let mut s = [0; 64];
            assert!(!PublicKey(key).is_signed(b"x", &s));
            s[..32].copy_from_slice(&key);
            assert!(!PublicKey(key).is_signed(b"x", &s));
        }
    }

    #[test]
    fn not_every_file_is_a_key() {
        for text in ["", "-----BEGIN PUBLIC KEY-----\nMCow\n-----END PUBLIC KEY-----", "-----BEGIN PUBLIC KEY-----\n!!!!\n-----END PUBLIC KEY-----"] {
            assert!(PublicKey::from_pem(text).is_err());
            assert!(SecretKey::from_pem(text).is_err());
        }
    }
}
