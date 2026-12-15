// SPDX-License-Identifier: AGPL-3.0-or-later
//! Proof-of-work.
//!
//! The browser searches for a nonce such that `attempt(prefix, nonce)`
//! starts with `difficulty` zero bits, where
//! `prefix = SHA-256("coleice/v2/pow" || len_be64 || sealed challenge ||
//! probe answer)`. Folding in the probe answer means the probes have to be
//! run before any work can start.
//!
//! An attempt is memory-hard: scrypt (RFC 7914) with `N = 2^cost`, `r = 1`,
//! `p = 1`, password `prefix || nonce_be64` and salt `"coleice/v3/pow"`.
//! Each attempt fills and reads back `128 * N` bytes in an order that
//! depends on the data, so a native or GPU solver gains far less over a
//! phone's browser than it would with a plain hash. With cost 0, an attempt
//! is just `SHA-256(prefix || nonce_be64)`.

use crate::{MAX_COST, MIN_COST};
use sha2::{Digest, Sha256};

/// Largest nonce the browser can represent exactly (2^53 - 1).
pub const MAX_NONCE: u64 = (1 << 53) - 1;

/// The value the browser hashes nonces against.
pub fn prefix(sealed_challenge: &[u8], probe_answer: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"coleice/v2/pow");
    h.update((sealed_challenge.len() as u64).to_be_bytes());
    h.update(sealed_challenge);
    h.update(probe_answer);
    let mut out = [0u8; 32];
    out.copy_from_slice(&h.finalize());
    out
}

fn leading_zero_bits(hash: &[u8]) -> u32 {
    let mut bits = 0;
    for &b in hash {
        if b == 0 {
            bits += 8;
        } else {
            return bits + b.leading_zeros();
        }
    }
    bits
}

/// Whether `cost` is accepted: 0, or `MIN_COST..=MAX_COST`.
pub fn valid_cost(cost: u8) -> bool {
    cost == 0 || (MIN_COST..=MAX_COST).contains(&cost)
}

/// One attempt's hash.
pub fn attempt(prefix: &[u8; 32], nonce: u64, cost: u8) -> Option<[u8; 32]> {
    let mut input = [0u8; 40];
    input[..32].copy_from_slice(prefix);
    input[32..].copy_from_slice(&nonce.to_be_bytes());
    let mut out = [0u8; 32];
    if cost == 0 {
        out.copy_from_slice(&Sha256::digest(input));
        return Some(out);
    }
    if !valid_cost(cost) {
        return None;
    }
    let params = scrypt::Params::new(cost, 1, 1, 32).ok()?;
    scrypt::scrypt(&input, b"coleice/v3/pow", &params, &mut out).ok()?;
    Some(out)
}

/// Whether `nonce` solves the challenge.
pub fn check(prefix: &[u8; 32], nonce: u64, difficulty: u8, cost: u8) -> bool {
    if nonce > MAX_NONCE {
        return false;
    }
    match attempt(prefix, nonce, cost) {
        Some(h) => leading_zero_bits(&h) >= u32::from(difficulty),
        None => false,
    }
}

/// Find a solution. Used by tests; browsers do this in JS.
pub fn solve(prefix: &[u8; 32], difficulty: u8, cost: u8) -> u64 {
    (0..=MAX_NONCE)
        .find(|&n| check(prefix, n, difficulty, cost))
        .unwrap_or(MAX_NONCE)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_leading_zero_bits() {
        assert_eq!(leading_zero_bits(&[0x80]), 0);
        assert_eq!(leading_zero_bits(&[0x01]), 7);
        assert_eq!(leading_zero_bits(&[0, 0x10]), 11);
        assert_eq!(leading_zero_bits(&[0, 0]), 16);
    }

    #[test]
    fn solves_and_checks() {
        let p = prefix(b"some challenge", b"1,2");
        for d in [0u8, 1, 8, 12] {
            let n = solve(&p, d, 0);
            assert!(check(&p, n, d, 0));
        }
        let n = solve(&p, 12, 0);
        // A solution for 12 bits is very unlikely to also satisfy 30.
        assert!(!check(&p, n, 30, 0));
        assert!(!check(&p, MAX_NONCE + 1, 0, 0));
        let n = solve(&p, 4, 10);
        assert!(check(&p, n, 4, 10));
        assert!(!check(&p, n, 4, 9), "invalid cost");
        assert!(!check(&p, n, 4, MAX_COST + 1), "invalid cost");
    }

    #[test]
    fn attempt_is_scrypt() {
        // Cross-checked with Python: hashlib.scrypt(bytes(32) + (7).to_bytes(8, "big"),
        // salt=b"coleice/v3/pow", n=1024, r=1, p=1, dklen=32).hex()
        let h = attempt(&[0u8; 32], 7, 10).unwrap();
        assert_eq!(hex(&h), SCRYPT_VECTOR);
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    const SCRYPT_VECTOR: &str = "98762263a25fdbfbe260cedbb24129107815fb6e4101c1b3e2f6e8e974f0ee48";

    #[test]
    fn known_vector() {
        // Shared with tests/solver.test.js to keep the JS solver in sync.
        let p = prefix(b"coleice test vector", b"1,2,3");
        let n = solve(&p, 12, 0);
        assert_eq!(n, KNOWN_VECTOR_NONCE);
    }

    pub(crate) const KNOWN_VECTOR_NONCE: u64 = 6361;

    #[test]
    fn every_valid_cost_is_verifiable() {
        for c in MIN_COST..=MAX_COST {
            assert!(attempt(&[0u8; 32], 0, c).is_some(), "cost {c}");
        }
    }
}
