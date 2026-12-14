// SPDX-License-Identifier: AGPL-3.0-or-later
//! What a token is bound to: the site, the client's network and its user
//! agent.

use sha2::{Digest, Sha256};

/// Length of a binding, in bytes. The full SHA-256 output is kept so that
/// finding another client with the same binding costs 2^256 (2^128 with
/// Grover's algorithm).
pub const BINDING_LEN: usize = 32;

/// The request properties a token is bound to.
#[derive(Clone, Copy, Debug)]
pub struct Client<'a> {
    /// Raw address bytes: 4 for IPv4, 16 for IPv6, empty for anything else
    /// (such as a Unix socket).
    pub addr: &'a [u8],
    /// The User-Agent header, or empty.
    pub user_agent: &'a [u8],
    /// The requested host. Binding to it keeps every site's challenges and
    /// cookies distinct even when sites share a secret.
    pub host: &'a [u8],
    /// IPv4 prefix length kept in the binding (0 ignores the address).
    pub v4_prefix: u8,
    /// IPv6 prefix length kept in the binding (0 ignores the address).
    pub v6_prefix: u8,
}

enum Ip {
    V4([u8; 4]),
    V6([u8; 16]),
    Other,
}

fn classify(addr: &[u8]) -> Ip {
    match addr.len() {
        4 => {
            let mut a = [0u8; 4];
            a.copy_from_slice(addr);
            Ip::V4(a)
        }
        16 => {
            // IPv4-mapped IPv6 (::ffff:a.b.c.d) is IPv4.
            if addr[..10].iter().all(|&b| b == 0) && addr[10] == 0xff && addr[11] == 0xff {
                let mut a = [0u8; 4];
                a.copy_from_slice(&addr[12..]);
                Ip::V4(a)
            } else {
                let mut a = [0u8; 16];
                a.copy_from_slice(addr);
                Ip::V6(a)
            }
        }
        _ => Ip::Other,
    }
}

fn mask<const N: usize>(addr: [u8; N], prefix: u8) -> [u8; N] {
    let mut out = [0u8; N];
    let mut bits = usize::from(prefix).min(N * 8);
    for (o, a) in out.iter_mut().zip(addr.iter()) {
        if bits >= 8 {
            *o = *a;
            bits -= 8;
        } else {
            *o = *a & !(0xffu8 >> bits);
            break;
        }
    }
    out
}

impl Client<'_> {
    /// The binding hash for this client.
    pub fn binding(&self) -> [u8; BINDING_LEN] {
        let mut h = Sha256::new();
        h.update(b"coleice/v2/binding");
        match classify(self.addr) {
            Ip::V4(a) => {
                let p = self.v4_prefix.min(32);
                h.update([4, p]);
                h.update(mask(a, p));
            }
            Ip::V6(a) => {
                let p = self.v6_prefix.min(128);
                h.update([6, p]);
                h.update(mask(a, p));
            }
            Ip::Other => h.update([0, 0]),
        }
        h.update((self.user_agent.len() as u64).to_be_bytes());
        h.update(self.user_agent);
        h.update((self.host.len() as u64).to_be_bytes());
        h.update(self.host);
        let mut out = [0u8; BINDING_LEN];
        out.copy_from_slice(&h.finalize());
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c<'a>(addr: &'a [u8], ua: &'a [u8]) -> Client<'a> {
        Client { addr, user_agent: ua, host: b"example.org", v4_prefix: 24, v6_prefix: 64 }
    }

    #[test]
    fn masks_prefixes() {
        assert_eq!(mask([192, 0, 2, 77], 24), [192, 0, 2, 0]);
        assert_eq!(mask([192, 0, 2, 77], 20), [192, 0, 0, 0]);
        assert_eq!(mask([255, 255, 255, 255], 12), [255, 240, 0, 0]);
        assert_eq!(mask([1, 2, 3, 4], 0), [0, 0, 0, 0]);
        assert_eq!(mask([1, 2, 3, 4], 32), [1, 2, 3, 4]);
        assert_eq!(mask([1, 2, 3, 4], 200), [1, 2, 3, 4]);
    }

    #[test]
    fn same_prefix_same_binding() {
        assert_eq!(c(&[192, 0, 2, 1], b"UA").binding(), c(&[192, 0, 2, 250], b"UA").binding());
        assert_ne!(c(&[192, 0, 2, 1], b"UA").binding(), c(&[192, 0, 3, 1], b"UA").binding());
    }

    #[test]
    fn user_agent_matters() {
        assert_ne!(c(&[192, 0, 2, 1], b"UA").binding(), c(&[192, 0, 2, 1], b"UB").binding());
        assert_ne!(c(&[192, 0, 2, 1], b"").binding(), c(&[192, 0, 2, 1], b"UA").binding());
    }

    #[test]
    fn ipv6_uses_prefix_and_mapped_ipv4_is_ipv4() {
        let mut a = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1];
        let b1 = c(&a, b"UA").binding();
        a[15] = 99;
        assert_eq!(b1, c(&a, b"UA").binding());
        a[7] = 2;
        assert_ne!(b1, c(&a, b"UA").binding());

        let mapped = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 1];
        assert_eq!(c(&mapped, b"UA").binding(), c(&[192, 0, 2, 1], b"UA").binding());
    }

    #[test]
    fn families_do_not_collide() {
        let v4 = Client { addr: &[0, 0, 0, 0], user_agent: b"", host: b"", v4_prefix: 0, v6_prefix: 0 };
        let v6 = Client { addr: &[1u8; 16], user_agent: b"", host: b"", v4_prefix: 0, v6_prefix: 0 };
        let other = Client { addr: &[], user_agent: b"", host: b"", v4_prefix: 0, v6_prefix: 0 };
        assert_ne!(v4.binding(), v6.binding());
        assert_ne!(v4.binding(), other.binding());
    }

    #[test]
    fn zero_prefix_ignores_address() {
        let a = Client { addr: &[10, 0, 0, 1], user_agent: b"UA", host: b"h", v4_prefix: 0, v6_prefix: 0 };
        let b = Client { addr: &[172, 16, 0, 1], user_agent: b"UA", host: b"h", v4_prefix: 0, v6_prefix: 0 };
        assert_eq!(a.binding(), b.binding());
    }

    #[test]
    fn host_matters() {
        let a = c(&[192, 0, 2, 1], b"UA");
        let b = Client { host: b"other.example", ..a };
        assert_ne!(a.binding(), b.binding());
    }
}
