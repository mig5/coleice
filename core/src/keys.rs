// SPDX-License-Identifier: AGPL-3.0-or-later
//! Secret keys and message authentication.
//!
//! Every configured secret yields two derived keys, one per purpose, so a
//! challenge can never be passed off as a clearance cookie or the reverse.
//! The first secret signs; all of them verify, which allows rotation.

use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

/// Shortest secret accepted, in bytes (256 bits).
pub const MIN_SECRET_LEN: usize = 32;

/// Longest secret accepted, in bytes.
pub const MAX_SECRET_LEN: usize = 4096;

/// Length of a MAC tag, in bytes.
pub const MAC_LEN: usize = 32;

/// What a MAC protects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    /// A challenge handed to the browser.
    Challenge,
    /// A clearance cookie issued after a solved challenge.
    Clearance,
    /// Seeds for the browser probes in a challenge.
    Probe,
}

impl Purpose {
    fn label(self) -> &'static [u8] {
        match self {
            Purpose::Challenge => b"coleice/v1/challenge",
            Purpose::Clearance => b"coleice/v1/clearance",
            Purpose::Probe => b"coleice/v1/probe",
        }
    }
}

/// Why a secret was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyError {
    /// Fewer than [`MIN_SECRET_LEN`] bytes after trimming whitespace.
    TooShort,
    /// More than [`MAX_SECRET_LEN`] bytes.
    TooLong,
}

struct Derived {
    challenge: [u8; 32],
    clearance: [u8; 32],
    probe: [u8; 32],
}

impl Drop for Derived {
    /// Best-effort wiping of key material when a configuration is unloaded
    /// (no `unsafe` here, so no volatile writes; the fence keeps the stores
    /// from being reordered past the deallocation).
    fn drop(&mut self) {
        self.challenge.fill(0);
        self.clearance.fill(0);
        self.probe.fill(0);
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

impl Derived {
    fn get(&self, purpose: Purpose) -> &[u8; 32] {
        match purpose {
            Purpose::Challenge => &self.challenge,
            Purpose::Clearance => &self.clearance,
            Purpose::Probe => &self.probe,
        }
    }
}

/// The configured secrets, newest (signing) first.
#[derive(Default)]
pub struct KeySet {
    // Boxed, so that growing the vector moves pointers, not key material
    // (a move leaves the old copy behind in freed memory, unwiped).
    #[allow(clippy::vec_box)]
    keys: Vec<Box<Derived>>,
}

fn mac(key: &[u8]) -> HmacSha256 {
    // HMAC accepts keys of any length, so this cannot fail.
    <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts any key length")
}

fn hmac(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut m = mac(key);
    m.update(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&m.finalize().into_bytes());
    out
}

fn trim(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|b| !b.is_ascii_whitespace())
        .map_or(start, |i| i + 1);
    &bytes[start..end]
}

impl KeySet {
    /// An empty key set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a secret. The first one added signs new tokens.
    ///
    /// Leading and trailing ASCII whitespace is ignored, so a secret file can
    /// end with a newline.
    pub fn add(&mut self, secret: &[u8]) -> Result<(), KeyError> {
        if secret.len() > MAX_SECRET_LEN {
            return Err(KeyError::TooLong);
        }
        let secret = trim(secret);
        if secret.len() < MIN_SECRET_LEN {
            return Err(KeyError::TooShort);
        }
        self.keys.push(Box::new(Derived {
            challenge: hmac(secret, Purpose::Challenge.label()),
            clearance: hmac(secret, Purpose::Clearance.label()),
            probe: hmac(secret, Purpose::Probe.label()),
        }));
        Ok(())
    }

    /// Whether no secret has been added.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// MAC `data` with the signing key, or `None` if there is no key.
    pub fn sign(&self, purpose: Purpose, data: &[u8]) -> Option<[u8; MAC_LEN]> {
        self.keys.first().map(|k| hmac(k.get(purpose), data))
    }

    /// MACs of `data` under every configured key, signing key first.
    pub fn all_macs(&self, purpose: Purpose, data: &[u8]) -> Vec<[u8; MAC_LEN]> {
        self.keys.iter().map(|k| hmac(k.get(purpose), data)).collect()
    }

    /// Whether `tag` is a valid MAC of `data` under any configured key.
    /// Each comparison is constant time.
    pub fn verify(&self, purpose: Purpose, data: &[u8], tag: &[u8]) -> bool {
        self.keys.iter().any(|k| {
            let mut m = mac(k.get(purpose));
            m.update(data);
            m.verify_slice(tag).is_ok()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &[u8] = b"0123456789abcdef0123456789abcdef";
    const B: &[u8] = b"fedcba9876543210fedcba9876543210";

    #[test]
    fn rejects_short_and_long_secrets() {
        let mut k = KeySet::new();
        assert_eq!(k.add(b"short"), Err(KeyError::TooShort));
        assert_eq!(k.add(b"   0123456789abcdef0123456789abcde  \n"), Err(KeyError::TooShort));
        assert_eq!(k.add(&[b'a'; MAX_SECRET_LEN + 1]), Err(KeyError::TooLong));
        assert!(k.is_empty());
    }

    #[test]
    fn trims_whitespace() {
        let mut k1 = KeySet::new();
        k1.add(A).unwrap();
        let mut k2 = KeySet::new();
        k2.add(b"\n 0123456789abcdef0123456789abcdef\n").unwrap();
        let tag = k1.sign(Purpose::Challenge, b"x").unwrap();
        assert!(k2.verify(Purpose::Challenge, b"x", &tag));
    }

    #[test]
    fn purposes_are_separated() {
        let mut k = KeySet::new();
        k.add(A).unwrap();
        let tag = k.sign(Purpose::Challenge, b"data").unwrap();
        assert!(k.verify(Purpose::Challenge, b"data", &tag));
        assert!(!k.verify(Purpose::Clearance, b"data", &tag));
        assert!(!k.verify(Purpose::Challenge, b"Data", &tag));
        assert!(!k.verify(Purpose::Challenge, b"data", &tag[..31]));
    }

    #[test]
    fn rotation_signs_with_first_and_verifies_with_all() {
        let mut old = KeySet::new();
        old.add(B).unwrap();
        let old_tag = old.sign(Purpose::Clearance, b"c").unwrap();

        let mut rotated = KeySet::new();
        rotated.add(A).unwrap();
        rotated.add(B).unwrap();
        assert!(rotated.verify(Purpose::Clearance, b"c", &old_tag));
        let new_tag = rotated.sign(Purpose::Clearance, b"c").unwrap();
        assert_ne!(new_tag, old_tag);
        assert!(!old.verify(Purpose::Clearance, b"c", &new_tag));
    }

    #[test]
    fn empty_set_neither_signs_nor_verifies() {
        let k = KeySet::new();
        assert!(k.sign(Purpose::Challenge, b"x").is_none());
        assert!(!k.verify(Purpose::Challenge, b"x", &[0u8; 32]));
    }
}
