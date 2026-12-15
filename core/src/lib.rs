// SPDX-License-Identifier: AGPL-3.0-or-later
//! Coleice core: everything that touches untrusted input.
//!
//! The nginx glue (C, in `ngx/`) only moves bytes between nginx and these
//! functions. Tokens, cookies, request bodies and templates are parsed here.
//!
//! Only symmetric cryptography is used (HMAC-SHA-256 with keys of at least
//! 256 bits, SHA-256 for proof-of-work and bindings), so nothing here depends
//! on the hardness of factoring or discrete logarithms.

#![deny(unsafe_code)]
#![warn(missing_docs)]

pub mod assets;
pub mod client;
pub mod keys;
pub mod page;
pub mod pow;
pub mod probe;
pub mod reputation;
pub mod tls;
pub mod token;
pub mod verify;

#[allow(unsafe_code)]
pub mod ffi;

/// Crate version, shown in logs.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Difficulty used when none is configured, in leading zero bits. With the
/// default memory cost that is 64 attempts of 2 MiB on average: about 0.1 s
/// for a desktop browser using four cores, under a second for a phone.
pub const DEFAULT_DIFFICULTY: u8 = 6;

/// Highest accepted difficulty. The browser solver only inspects the first
/// 32 bits of each hash.
pub const MAX_DIFFICULTY: u8 = 32;

/// Memory cost used when none is configured: log2 of scrypt's N, so 14 is
/// 2^14 blocks of 128 bytes, 2 MiB per attempt.
pub const DEFAULT_COST: u8 = 14;

/// Highest accepted memory cost (2^15 blocks, 4 MiB per attempt). scrypt
/// with `r = 1`, as used here, requires `log2(N) < 16`.
pub const MAX_COST: u8 = 15;

/// Lowest non-zero memory cost (2^10 blocks, 128 KiB per attempt). Cost 0
/// means plain SHA-256 attempts.
pub const MIN_COST: u8 = 10;

/// How long an issued challenge can be solved, in seconds. Short, so that
/// solutions cannot be stockpiled or passed around.
pub const CHALLENGE_TTL: u64 = 120;

/// Clock difference tolerated between nginx nodes sharing a secret, in seconds.
pub const CLOCK_SKEW: u64 = 60;

/// Largest verify request body accepted, in bytes.
pub const MAX_VERIFY_BODY: usize = 4096;

#[cfg(test)]
mod tests {
    /// The C glue keeps copies of these limits in ngx/coleice.h.
    #[test]
    fn c_header_agrees() {
        let h = include_str!("../../ngx/coleice.h");
        let define = |name: &str| -> u64 {
            let line = h
                .lines()
                .find(|l| l.split_whitespace().nth(1) == Some(name))
                .unwrap_or_else(|| panic!("{name} missing"));
            line.split_whitespace().nth(2).unwrap().parse().unwrap()
        };
        assert_eq!(define("COLEICE_DEFAULT_DIFFICULTY"), u64::from(super::DEFAULT_DIFFICULTY));
        assert_eq!(define("COLEICE_DEFAULT_COST"), u64::from(super::DEFAULT_COST));
        assert_eq!(define("COLEICE_MIN_COST"), u64::from(super::MIN_COST));
        assert_eq!(define("COLEICE_MAX_COST"), u64::from(super::MAX_COST));
        assert_eq!(define("COLEICE_MAX_DIFFICULTY"), u64::from(super::MAX_DIFFICULTY));
        assert_eq!(define("COLEICE_MAX_VERIFY_BODY"), super::MAX_VERIFY_BODY as u64);
        assert_eq!(define("COLEICE_CHALLENGE_TTL"), super::CHALLENGE_TTL);
        assert_eq!(define("COLEICE_CLOCK_SKEW"), super::CLOCK_SKEW);
        assert_eq!(define("COLEICE_CLEARANCE_LEN"), crate::token::CLEARANCE_ENCODED_LEN as u64);
        assert_eq!(define("COLEICE_FLAG_PROBES_OK"), u64::from(crate::token::FLAG_PROBES_OK));
        assert_eq!(define("COLEICE_REP_MAX_BYTES"), crate::reputation::MAX_DB_BYTES as u64);
        assert_eq!(define("COLEICE_NONCE_LEN"), crate::token::NONCE_LEN as u64);
        assert_eq!(define("COLEICE_CLEARANCE_ID_LEN"), crate::token::CLEARANCE_ID_LEN as u64);
        assert_eq!(define("COLEICE_MAX_SECRET_LEN"), crate::keys::MAX_SECRET_LEN as u64);
    }
}
