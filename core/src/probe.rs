// SPDX-License-Identifier: AGPL-3.0-or-later
//! Browser probes.
//!
//! Each challenge carries four small layout tasks: lay out boxes, floats, a
//! grid and a `calc()` width with a real CSS engine, and report the resulting
//! pixel positions. A browser gets them right for free. HTTP libraries,
//! JavaScript runtimes and DOM emulators without layout (Node, jsdom,
//! happy-dom) get zeros or nothing.
//!
//! The results are folded into the proof-of-work, so they cannot be skipped,
//! and compared with the expected values, which only use integer pixels and
//! explicit styles so every conforming engine agrees.
//!
//! Parameters come from a keyed hash of the site and the challenge, so they
//! cannot be precomputed. The source of this evaluator is public, so a
//! client written specifically against Coleice can compute the answers
//! without a browser: probes raise the bar for generic tools, they are not a
//! wall.

use crate::keys::{KeySet, Purpose};
use sha2::{Digest, Sha256};

/// One layout task. Field meanings are given on each variant.
#[allow(missing_docs)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    /// A block with width `w`, padding `p` and border `b`, content-box or
    /// border-box sizing. Reads `offsetWidth`.
    Box { w: u32, p: u32, b: u32, border_box: bool },
    /// `n` left floats of `w`x`h` with margin `m` in a container `c` wide.
    /// Reads the last float's `offsetLeft` and `offsetTop`.
    Float { c: u32, n: u32, w: u32, h: u32, m: u32 },
    /// A grid of `k` columns `a` wide, rows `h` high, gaps `g`; reads child
    /// `i`'s `offsetLeft` and `offsetTop`.
    Grid { k: u32, a: u32, h: u32, g: u32, i: u32 },
    /// `width: calc(a px + b px * k)`; reads the computed width.
    Calc { a: u32, b: u32, k: u32 },
}

impl Op {
    /// The values a conforming browser reports.
    pub fn expected(self) -> Vec<u32> {
        match self {
            Op::Box { w, p, b, border_box } => {
                vec![if border_box { w.max(2 * p + 2 * b) } else { w + 2 * p + 2 * b }]
            }
            Op::Float { c, n, w, h, m } => {
                let outer = w + 2 * m;
                let per_row = (c / outer).max(1);
                let last = n - 1;
                vec![(last % per_row) * outer + m, (last / per_row) * (h + 2 * m) + m]
            }
            Op::Grid { k, a, h, g, i } => vec![(i % k) * (a + g), (i / k) * (h + g)],
            Op::Calc { a, b, k } => vec![a + b * k],
        }
    }

    fn encode(self, out: &mut String) {
        let (tag, args): (char, Vec<u32>) = match self {
            Op::Box { w, p, b, border_box } => ('b', vec![w, p, b, u32::from(border_box)]),
            Op::Float { c, n, w, h, m } => ('f', vec![c, n, w, h, m]),
            Op::Grid { k, a, h, g, i } => ('g', vec![k, a, h, g, i]),
            Op::Calc { a, b, k } => ('c', vec![a, b, k]),
        };
        out.push(tag);
        for (i, v) in args.iter().enumerate() {
            out.push(if i == 0 { ':' } else { ',' });
            out.push_str(&v.to_string());
        }
    }
}

/// A deterministic byte stream from a seed (SHA-256 in counter mode).
struct Stream {
    seed: [u8; 32],
    counter: u32,
    buf: [u8; 32],
    pos: usize,
}

impl Stream {
    fn new(seed: [u8; 32]) -> Self {
        Stream { seed, counter: 0, buf: [0; 32], pos: 32 }
    }

    fn byte(&mut self) -> u8 {
        if self.pos == 32 {
            let mut h = Sha256::new();
            h.update(self.seed);
            h.update(self.counter.to_be_bytes());
            self.buf.copy_from_slice(&h.finalize());
            self.counter += 1;
            self.pos = 0;
        }
        self.pos += 1;
        self.buf[self.pos - 1]
    }

    /// A value in `lo..=hi`. The tiny modulo bias does not matter here.
    fn range(&mut self, lo: u32, hi: u32) -> u32 {
        let v = u32::from(self.byte()) << 8 | u32::from(self.byte());
        lo + v % (hi - lo + 1)
    }
}

/// The probe set for one challenge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Probes {
    /// The tasks, in the order the browser runs them.
    pub ops: Vec<Op>,
}

fn generate(seed: [u8; 32]) -> Probes {
    let mut s = Stream::new(seed);
    let mut ops = vec![
        Op::Box { w: s.range(60, 240), p: s.range(0, 12), b: s.range(0, 6), border_box: s.byte() & 1 == 1 },
        {
            let (w, m) = (s.range(12, 40), s.range(0, 6));
            Op::Float { c: s.range(2, 6) * (w + 2 * m) + s.range(0, w), n: s.range(3, 16), w, h: s.range(6, 24), m }
        },
        {
            let k = s.range(2, 6);
            Op::Grid { k, a: s.range(10, 60), h: s.range(6, 30), g: s.range(0, 9), i: s.range(0, 3 * k) }
        },
        Op::Calc { a: s.range(10, 200), b: s.range(1, 20), k: s.range(1, 9) },
    ];
    // Shuffle (Fisher-Yates) so the order differs per challenge.
    for i in (1..ops.len()).rev() {
        let j = usize::from(s.byte()) % (i + 1);
        ops.swap(i, j);
    }
    Probes { ops }
}

fn seed_input(host: &[u8], challenge_nonce: &[u8]) -> Vec<u8> {
    let mut d = Vec::with_capacity(host.len() + challenge_nonce.len() + 8);
    d.extend_from_slice(&(host.len() as u64).to_be_bytes());
    d.extend_from_slice(host);
    d.extend_from_slice(challenge_nonce);
    d
}

impl Probes {
    /// The probes for a challenge, derived with the signing key.
    pub fn for_challenge(keys: &KeySet, host: &[u8], challenge_nonce: &[u8]) -> Option<Probes> {
        keys.sign(Purpose::Probe, &seed_input(host, challenge_nonce)).map(generate)
    }

    /// Every probe set the configured keys could have issued (one per key,
    /// so a challenge issued just before a key rotation still checks out).
    pub fn candidates(keys: &KeySet, host: &[u8], challenge_nonce: &[u8]) -> Vec<Probes> {
        keys.all_macs(Purpose::Probe, &seed_input(host, challenge_nonce))
            .into_iter()
            .map(generate)
            .collect()
    }

    /// The compact form sent to the browser, e.g. `b:120,4,2,0;c:50,3,7`.
    pub fn encode(&self) -> String {
        let mut out = String::new();
        for (i, op) in self.ops.iter().enumerate() {
            if i > 0 {
                out.push(';');
            }
            op.encode(&mut out);
        }
        out
    }

    /// The answer a conforming browser sends back: all values joined by `,`.
    pub fn expected(&self) -> String {
        let values: Vec<String> = self.ops.iter().flat_map(|o| o.expected()).map(|v| v.to_string()).collect();
        values.join(",")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_arithmetic() {
        assert_eq!(Op::Box { w: 100, p: 5, b: 2, border_box: false }.expected(), vec![114]);
        assert_eq!(Op::Box { w: 100, p: 5, b: 2, border_box: true }.expected(), vec![100]);
        // Outer width 30, 3 per row in 100px: the 8th float is row 2, col 1.
        assert_eq!(Op::Float { c: 100, n: 8, w: 20, h: 10, m: 5 }.expected(), vec![35, 45]);
        assert_eq!(Op::Grid { k: 3, a: 20, h: 10, g: 4, i: 7 }.expected(), vec![24, 28]);
        assert_eq!(Op::Calc { a: 10, b: 3, k: 4 }.expected(), vec![22]);
    }

    #[test]
    fn deterministic_per_seed_and_varied_across_seeds() {
        let mut k = KeySet::new();
        k.add(&[b'k'; 32]).unwrap();
        let a = Probes::for_challenge(&k, b"example.org", &[1; 16]).unwrap();
        assert_eq!(a, Probes::for_challenge(&k, b"example.org", &[1; 16]).unwrap());
        assert_ne!(a, Probes::for_challenge(&k, b"example.org", &[2; 16]).unwrap());
        assert_ne!(a, Probes::for_challenge(&k, b"example.net", &[1; 16]).unwrap());
        assert_eq!(a.ops.len(), 4);
        assert_eq!(a.expected().split(',').count(), 6);
        assert!(Probes::candidates(&k, b"example.org", &[1; 16]).contains(&a));
    }

    #[test]
    fn generated_parameters_stay_in_safe_ranges() {
        let mut k = KeySet::new();
        k.add(&[b'k'; 32]).unwrap();
        for n in 0..500u32 {
            let p = Probes::for_challenge(&k, b"h", &n.to_be_bytes()).unwrap();
            for op in p.ops {
                match op {
                    Op::Box { w, p, b, .. } => assert!(w > 2 * p + 2 * b),
                    Op::Float { c, w, m, n, .. } => assert!(c >= 2 * (w + 2 * m) && n >= 3),
                    Op::Grid { k, i, .. } => assert!(k >= 2 && i <= 3 * k),
                    Op::Calc { b, k, .. } => assert!(b >= 1 && k >= 1),
                }
            }
        }
    }

    #[test]
    fn encoding() {
        let p = Probes { ops: vec![Op::Box { w: 1, p: 2, b: 3, border_box: true }, Op::Calc { a: 4, b: 5, k: 6 }] };
        assert_eq!(p.encode(), "b:1,2,3,1;c:4,5,6");
        assert_eq!(p.expected(), "10,34");
    }
}
