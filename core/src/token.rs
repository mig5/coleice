// SPDX-License-Identifier: AGPL-3.0-or-later
//! Challenge and clearance tokens.
//!
//! Both are fixed binary layouts followed by an HMAC-SHA-256 tag, encoded as
//! unpadded base64url. All integers are big-endian.
//!
//! Challenge (kind 1):
//! `version u8 | kind u8 | issued_at u64 | difficulty u8 | cost u8 |
//!  binding [32] | nonce [16] | return_len u16 | return_to [return_len] |
//!  mac [32]`
//!
//! Clearance (kind 2):
//! `version u8 | kind u8 | issued_at u64 | expires_at u64 | difficulty u8 |
//!  flags u8 | id [16] | binding [32] | mac [32]`
//!
//! A clearance's `flags` hold `FLAG_*` bits in the low four bits and the
//! memory cost of the solved challenge in the high four.
//!
//! A clearance's id is the random nonce of the challenge it was issued for,
//! so one solved challenge is one identity: posting the same solution again
//! yields a cookie with the same id, which cannot escape metering.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;

use crate::client::BINDING_LEN;
use crate::keys::{KeySet, Purpose, MAC_LEN};

/// Token format version.
pub const VERSION: u8 = 3;
const KIND_CHALLENGE: u8 = 1;
const KIND_CLEARANCE: u8 = 2;

/// Random bytes in each challenge.
pub const NONCE_LEN: usize = 16;

/// Longest return path kept in a challenge, in bytes.
pub const MAX_RETURN_LEN: usize = 2048;

const CHALLENGE_FIXED: usize = 1 + 1 + 8 + 1 + 1 + BINDING_LEN + NONCE_LEN + 2;
/// Length of a clearance id, in bytes.
pub const CLEARANCE_ID_LEN: usize = NONCE_LEN;

const CLEARANCE_BODY: usize = 1 + 1 + 8 + 8 + 1 + 1 + CLEARANCE_ID_LEN + BINDING_LEN;

/// Clearance flag: the browser probes returned the expected answer.
pub const FLAG_PROBES_OK: u8 = 1;

/// The low bits of a clearance's `flags` byte that hold `FLAG_*` bits.
pub const FLAG_MASK: u8 = 0x0f;

/// Where a clearance's `flags` byte keeps the memory cost of the challenge
/// it was issued for (see [`crate::MAX_COST`], which fits in four bits).
pub const COST_SHIFT: u8 = 4;

/// Length of a sealed clearance token, in bytes.
pub const CLEARANCE_LEN: usize = CLEARANCE_BODY + MAC_LEN;

/// Length of an encoded clearance cookie value, in characters.
pub const CLEARANCE_ENCODED_LEN: usize = (CLEARANCE_LEN * 4 + 2) / 3;

/// Why a token was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenError {
    /// Not base64url, wrong length, version or kind.
    Malformed,
    /// The MAC does not match any configured key.
    BadMac,
    /// No signing key is configured.
    NoKey,
}

/// A challenge sent to the browser.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Challenge {
    /// When it was issued, in Unix seconds.
    pub issued_at: u64,
    /// Required leading zero bits.
    pub difficulty: u8,
    /// Memory cost of each attempt (see [`crate::pow`]).
    pub cost: u8,
    /// Who it was issued to.
    pub binding: [u8; BINDING_LEN],
    /// Random bytes making each challenge unique.
    pub nonce: [u8; NONCE_LEN],
    /// Where to send the browser once solved. Always a safe local path.
    pub return_to: Vec<u8>,
}

/// Whether `path` is a local path that cannot be turned into an off-site
/// redirect: it starts with one `/`, and has no backslashes, whitespace or
/// control characters (browsers drop or rewrite those).
pub fn is_safe_return(path: &[u8]) -> bool {
    path.len() <= MAX_RETURN_LEN
        && path.first() == Some(&b'/')
        && path.get(1) != Some(&b'/')
        && path.iter().all(|&b| b > 0x20 && b < 0x7f && b != b'\\')
}

impl Challenge {
    fn body(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(CHALLENGE_FIXED + self.return_to.len() + MAC_LEN);
        b.push(VERSION);
        b.push(KIND_CHALLENGE);
        b.extend_from_slice(&self.issued_at.to_be_bytes());
        b.push(self.difficulty);
        b.push(self.cost);
        b.extend_from_slice(&self.binding);
        b.extend_from_slice(&self.nonce);
        // return_to is at most MAX_RETURN_LEN, so it fits in a u16.
        b.extend_from_slice(&(self.return_to.len() as u16).to_be_bytes());
        b.extend_from_slice(&self.return_to);
        b
    }

    /// The token bytes with their MAC.
    pub fn seal(&self, keys: &KeySet) -> Result<Vec<u8>, TokenError> {
        if !is_safe_return(&self.return_to) {
            return Err(TokenError::Malformed);
        }
        let mut body = self.body();
        let tag = keys.sign(Purpose::Challenge, &body).ok_or(TokenError::NoKey)?;
        body.extend_from_slice(&tag);
        Ok(body)
    }

    /// Check the MAC and parse sealed token bytes.
    pub fn open(keys: &KeySet, sealed: &[u8]) -> Result<Self, TokenError> {
        if sealed.len() < CHALLENGE_FIXED + MAC_LEN {
            return Err(TokenError::Malformed);
        }
        let (body, tag) = sealed.split_at(sealed.len() - MAC_LEN);
        if body[0] != VERSION || body[1] != KIND_CHALLENGE {
            return Err(TokenError::Malformed);
        }
        let ret_len = usize::from(u16::from_be_bytes([body[CHALLENGE_FIXED - 2], body[CHALLENGE_FIXED - 1]]));
        if body.len() != CHALLENGE_FIXED + ret_len {
            return Err(TokenError::Malformed);
        }
        if !keys.verify(Purpose::Challenge, body, tag) {
            return Err(TokenError::BadMac);
        }
        let mut binding = [0u8; BINDING_LEN];
        binding.copy_from_slice(&body[12..12 + BINDING_LEN]);
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&body[12 + BINDING_LEN..12 + BINDING_LEN + NONCE_LEN]);
        let return_to = body[CHALLENGE_FIXED..].to_vec();
        if !is_safe_return(&return_to) {
            return Err(TokenError::Malformed);
        }
        Ok(Challenge {
            issued_at: read_u64(&body[2..10]),
            difficulty: body[10],
            cost: body[11],
            binding,
            nonce,
            return_to,
        })
    }
}

/// Proof that a client solved a challenge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Clearance {
    /// When it was issued, in Unix seconds.
    pub issued_at: u64,
    /// When it stops being accepted, in Unix seconds.
    pub expires_at: u64,
    /// Difficulty of the challenge that was solved.
    pub difficulty: u8,
    /// `FLAG_*` bits, and the memory cost above [`COST_SHIFT`].
    pub flags: u8,
    /// The nonce of the challenge this clearance was issued for.
    pub id: [u8; CLEARANCE_ID_LEN],
    /// Who it was issued to.
    pub binding: [u8; BINDING_LEN],
}

impl Clearance {
    /// The token bytes with their MAC.
    pub fn seal(&self, keys: &KeySet) -> Result<Vec<u8>, TokenError> {
        let mut b = Vec::with_capacity(CLEARANCE_LEN);
        b.push(VERSION);
        b.push(KIND_CLEARANCE);
        b.extend_from_slice(&self.issued_at.to_be_bytes());
        b.extend_from_slice(&self.expires_at.to_be_bytes());
        b.push(self.difficulty);
        b.push(self.flags);
        b.extend_from_slice(&self.id);
        b.extend_from_slice(&self.binding);
        let tag = keys.sign(Purpose::Clearance, &b).ok_or(TokenError::NoKey)?;
        b.extend_from_slice(&tag);
        Ok(b)
    }

    /// Check the MAC and parse sealed token bytes.
    pub fn open(keys: &KeySet, sealed: &[u8]) -> Result<Self, TokenError> {
        if sealed.len() != CLEARANCE_LEN {
            return Err(TokenError::Malformed);
        }
        let (body, tag) = sealed.split_at(CLEARANCE_BODY);
        if body[0] != VERSION || body[1] != KIND_CLEARANCE {
            return Err(TokenError::Malformed);
        }
        if !keys.verify(Purpose::Clearance, body, tag) {
            return Err(TokenError::BadMac);
        }
        let mut id = [0u8; CLEARANCE_ID_LEN];
        id.copy_from_slice(&body[20..20 + CLEARANCE_ID_LEN]);
        let mut binding = [0u8; BINDING_LEN];
        binding.copy_from_slice(&body[20 + CLEARANCE_ID_LEN..CLEARANCE_BODY]);
        Ok(Clearance {
            issued_at: read_u64(&body[2..10]),
            expires_at: read_u64(&body[10..18]),
            difficulty: body[18],
            flags: body[19],
            id,
            binding,
        })
    }
}

fn read_u64(b: &[u8]) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[..8]);
    u64::from_be_bytes(a)
}

/// Encode token bytes for a cookie or form field.
pub fn encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Decode a cookie or form field, refusing anything longer than `max_len`
/// encoded characters before decoding.
pub fn decode(text: &[u8], max_len: usize) -> Result<Vec<u8>, TokenError> {
    if text.is_empty() || text.len() > max_len {
        return Err(TokenError::Malformed);
    }
    URL_SAFE_NO_PAD.decode(text).map_err(|_| TokenError::Malformed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(secret: &[u8]) -> KeySet {
        let mut k = KeySet::new();
        k.add(secret).unwrap();
        k
    }

    fn challenge() -> Challenge {
        Challenge {
            issued_at: 1_700_000_000,
            difficulty: 16,
            cost: 12,
            binding: [7; BINDING_LEN],
            nonce: [9; NONCE_LEN],
            return_to: b"/path?q=1".to_vec(),
        }
    }

    #[test]
    fn challenge_round_trip() {
        let k = keys(&[b'k'; 32]);
        let c = challenge();
        let sealed = c.seal(&k).unwrap();
        assert_eq!(Challenge::open(&k, &sealed).unwrap(), c);
    }

    #[test]
    fn challenge_rejects_tampering_and_wrong_key() {
        let k = keys(&[b'k'; 32]);
        let sealed = challenge().seal(&k).unwrap();
        for i in 0..sealed.len() {
            let mut t = sealed.clone();
            t[i] ^= 1;
            assert!(Challenge::open(&k, &t).is_err(), "flip at {i}");
        }
        assert_eq!(Challenge::open(&keys(&[b'x'; 32]), &sealed), Err(TokenError::BadMac));
        assert!(Challenge::open(&k, &sealed[..sealed.len() - 1]).is_err());
        assert!(Challenge::open(&k, &[]).is_err());
    }

    #[test]
    fn challenge_is_not_a_clearance() {
        let k = keys(&[b'k'; 32]);
        let cl = Clearance { issued_at: 1, expires_at: 2, difficulty: 3, flags: 0, id: [4; 16], binding: [1; BINDING_LEN] };
        let sealed = cl.seal(&k).unwrap();
        assert!(Challenge::open(&k, &sealed).is_err());
        let ch = challenge().seal(&k).unwrap();
        assert!(Clearance::open(&k, &ch).is_err());
    }

    #[test]
    fn clearance_round_trip_and_length() {
        let k = keys(&[b'k'; 32]);
        let cl = Clearance { issued_at: 10, expires_at: 20, difficulty: 16, flags: 1, id: [6; 16], binding: [5; BINDING_LEN] };
        let sealed = cl.seal(&k).unwrap();
        assert_eq!(sealed.len(), CLEARANCE_LEN);
        assert_eq!(encode(&sealed).len(), CLEARANCE_ENCODED_LEN);
        assert_eq!(Clearance::open(&k, &sealed).unwrap(), cl);
        let mut t = sealed.clone();
        t[12] ^= 0x80;
        assert_eq!(Clearance::open(&k, &t), Err(TokenError::BadMac));
    }

    #[test]
    fn unsafe_returns_are_refused() {
        for p in [
            &b""[..], b"relative", b"//evil.example/", b"/\\evil", b"/a b", b"/\t/evil",
            b"/\r\nSet-Cookie: x", b"/\x7f", "/caf\u{e9}".as_bytes(),
        ] {
            assert!(!is_safe_return(p), "{:?}", p);
        }
        assert!(is_safe_return(b"/"));
        assert!(is_safe_return(b"/a/b?c=d&e=%2F#f"));
        assert!(!is_safe_return(&[b'/'; MAX_RETURN_LEN + 1]));
        let k = keys(&[b'k'; 32]);
        let mut c = challenge();
        c.return_to = b"//evil".to_vec();
        assert_eq!(c.seal(&k), Err(TokenError::Malformed));
    }

    #[test]
    fn decode_limits() {
        assert!(decode(b"", 10).is_err());
        assert!(decode(b"AAAA", 3).is_err());
        assert!(decode(b"A+/=", 10).is_err());
        assert_eq!(decode(b"AQID", 10).unwrap(), vec![1, 2, 3]);
    }
}
