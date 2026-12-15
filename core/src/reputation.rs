// SPDX-License-Identifier: AGPL-3.0-or-later
//! IP reputation: a compiled, memory-mappable database of address ranges
//! with an ASN and flags, built from public feeds by `coleice-reputation`.
//!
//! Reputation only ever adds weight to a decision (see [`score`]); it never
//! blocks or admits anyone on its own.
//!
//! File format (all integers little-endian):
//!
//! ```text
//! magic "COLEREP1" | generated_at u64 | n4 u32 | n6 u32
//! n4 x (start u32 | end u32 | asn u32 | flags u32)          sorted, disjoint
//! n6 x (start u128 | end u128 | asn u32 | flags u32)        sorted, disjoint
//! ```

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// File magic.
pub const MAGIC: &[u8; 8] = b"COLEREP1";

/// Largest database the nginx module loads (`COLEICE_REP_MAX_BYTES`). The
/// compiler never writes a larger one.
pub const MAX_DB_BYTES: usize = 128 * 1024 * 1024;
const HEADER: usize = 8 + 8 + 4 + 4;
const REC4: usize = 16;
const REC6: usize = 40;

/// Flag bits.
pub mod flag {
    /// A cloud provider's published range (AWS, Google Cloud, ...).
    pub const CLOUD: u32 = 1;
    /// The range's ASN is a hosting or datacenter network.
    pub const HOSTING: u32 = 2;
    /// A Tor exit node.
    pub const TOR: u32 = 4;
    /// On a "do not route or peer" list (Spamhaus DROP).
    pub const DROP: u32 = 8;
    /// A verified search engine crawler (Googlebot, Bingbot, ...).
    pub const SEARCH: u32 = 16;
    /// A verified AI crawler or agent (GPTBot, ClaudeBot, CCBot, ...).
    pub const AI: u32 = 32;
}

/// Flag names, in bit order, as used in feeds and `$coleice_rep`.
pub const FLAG_NAMES: [(&str, u32); 6] = [
    ("cloud", flag::CLOUD),
    ("hosting", flag::HOSTING),
    ("tor", flag::TOR),
    ("drop", flag::DROP),
    ("search", flag::SEARCH),
    ("ai", flag::AI),
];

/// Parse a flag name.
pub fn flag_by_name(name: &str) -> Option<u32> {
    FLAG_NAMES.iter().find(|(n, _)| *n == name).map(|(_, f)| *f)
}

/// Flags as a comma-separated list, e.g. `cloud,hosting`.
pub fn flag_list(flags: u32) -> String {
    let names: Vec<&str> = FLAG_NAMES.iter().filter(|(_, f)| flags & f != 0).map(|(n, _)| *n).collect();
    names.join(",")
}

/// A weight from 0 (nothing known against it) to 100, for `map`s that set
/// the difficulty. Verified crawlers score 0: they are who they say.
pub fn score(flags: u32) -> u32 {
    if flags & (flag::SEARCH | flag::AI) != 0 {
        return 0;
    }
    let mut s = 0;
    if flags & flag::DROP != 0 {
        s += 80;
    }
    if flags & flag::TOR != 0 {
        s += 40;
    }
    if flags & (flag::CLOUD | flag::HOSTING) != 0 {
        s += 30;
    }
    s.min(100)
}

/// What the database says about an address.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Entry {
    /// Origin ASN, 0 if unknown.
    pub asn: u32,
    /// `flag::*` bits.
    pub flags: u32,
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    let mut a = [0u8; 4];
    a.copy_from_slice(&b[at..at + 4]);
    u32::from_le_bytes(a)
}

fn u128_at(b: &[u8], at: usize) -> u128 {
    let mut a = [0u8; 16];
    a.copy_from_slice(&b[at..at + 16]);
    u128::from_le_bytes(a)
}

/// A validated view of a database file.
pub struct Db<'a> {
    v4: &'a [u8],
    v6: &'a [u8],
    /// When the file was compiled, in Unix seconds.
    pub generated_at: u64,
}

impl<'a> Db<'a> {
    /// Validate the header and lengths. Record contents are only trusted to
    /// be in bounds; a corrupt order gives wrong answers, never a crash.
    pub fn open(bytes: &'a [u8]) -> Option<Db<'a>> {
        if bytes.len() < HEADER || &bytes[..8] != MAGIC {
            return None;
        }
        let mut g = [0u8; 8];
        g.copy_from_slice(&bytes[8..16]);
        let n4 = u32_at(bytes, 16) as usize;
        let n6 = u32_at(bytes, 20) as usize;
        let end4 = HEADER.checked_add(n4.checked_mul(REC4)?)?;
        let end6 = end4.checked_add(n6.checked_mul(REC6)?)?;
        if bytes.len() != end6 {
            return None;
        }
        Some(Db { v4: &bytes[HEADER..end4], v6: &bytes[end4..end6], generated_at: u64::from_le_bytes(g) })
    }

    /// Look up an address.
    pub fn lookup(&self, ip: IpAddr) -> Entry {
        match ip {
            IpAddr::V4(a) => {
                let ip = u32::from(a);
                find(self.v4.len() / REC4, |i| u32_at(self.v4, i * REC4) <= ip)
                    .filter(|&i| ip <= u32_at(self.v4, i * REC4 + 4))
                    .map(|i| Entry { asn: u32_at(self.v4, i * REC4 + 8), flags: u32_at(self.v4, i * REC4 + 12) })
                    .unwrap_or_default()
            }
            IpAddr::V6(a) => {
                if let Some(v4) = mapped_v4(&a) {
                    return self.lookup(IpAddr::V4(v4));
                }
                let ip = u128::from(a);
                find(self.v6.len() / REC6, |i| u128_at(self.v6, i * REC6) <= ip)
                    .filter(|&i| ip <= u128_at(self.v6, i * REC6 + 16))
                    .map(|i| Entry { asn: u32_at(self.v6, i * REC6 + 32), flags: u32_at(self.v6, i * REC6 + 36) })
                    .unwrap_or_default()
            }
        }
    }

    /// Look up raw address bytes (4 or 16).
    pub fn lookup_bytes(&self, addr: &[u8]) -> Entry {
        match addr.len() {
            4 => self.lookup(IpAddr::V4(Ipv4Addr::new(addr[0], addr[1], addr[2], addr[3]))),
            16 => {
                let mut a = [0u8; 16];
                a.copy_from_slice(addr);
                self.lookup(IpAddr::V6(Ipv6Addr::from(a)))
            }
            _ => Entry::default(),
        }
    }
}

fn mapped_v4(a: &Ipv6Addr) -> Option<Ipv4Addr> {
    let o = a.octets();
    if o[..10].iter().all(|&b| b == 0) && o[10] == 0xff && o[11] == 0xff {
        Some(Ipv4Addr::new(o[12], o[13], o[14], o[15]))
    } else {
        None
    }
}

/// The last index `i` in `0..n` with `le(i)` true, for `le` monotonic
/// (true then false).
fn find(n: usize, le: impl Fn(usize) -> bool) -> Option<usize> {
    let (mut lo, mut hi) = (0usize, n);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if le(mid) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    lo.checked_sub(1)
}

/// Building a database from feeds.
pub mod build {
    use super::*;
    use std::collections::HashSet;

    /// An inclusive range with what is known about it.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Range<T> {
        /// First address.
        pub start: T,
        /// Last address.
        pub end: T,
        /// ASN, 0 for none.
        pub asn: u32,
        /// `flag::*` bits.
        pub flags: u32,
    }

    /// Widest IPv4 block, as a prefix length, that `search` or `ai` ranges
    /// may cover, however they are written (one CIDR, or many adjacent or
    /// overlapping ones, from one feed or several). Crawler lists publish
    /// small blocks; anything broader is a broken or tampered feed, and
    /// would let a whole network through a `coleice_bypass`.
    pub const MIN_CRAWLER_PREFIX_V4: u32 = 16;

    /// Widest IPv6 block, as a prefix length, that crawler ranges may cover.
    pub const MIN_CRAWLER_PREFIX_V6: u32 = 32;

    /// Most IPv4 addresses one input may flag as crawlers, in total (four
    /// /16s; the largest published list, OpenAI's, has about 72,000).
    pub const MAX_CRAWLER_ADDRS_V4: u128 = 4 << (32 - MIN_CRAWLER_PREFIX_V4);

    /// Most IPv6 addresses one input may flag as crawlers (four /32s).
    pub const MAX_CRAWLER_ADDRS_V6: u128 = 4 << (128 - MIN_CRAWLER_PREFIX_V6);

    /// Most ranges taken from one input. The largest real feed (iptoasn.com)
    /// has under a million; this bounds the compiler's memory.
    pub const MAX_RANGES_PER_INPUT: usize = 2_000_000;

    const CRAWLER: u32 = flag::SEARCH | flag::AI;

    /// Collected input.
    #[derive(Default)]
    pub struct Builder {
        v4: Vec<Range<u32>>,
        v6: Vec<Range<u128>>,
        flagged_asns: Vec<(u32, u32)>,
        too_broad: usize,
        input_start: (usize, usize, usize),
        input_overflow: bool,
    }

    /// Whether a range is too broad for a crawler flag.
    fn too_broad_for_crawlers(start: IpAddr, end: IpAddr) -> bool {
        match (start, end) {
            (IpAddr::V4(s), IpAddr::V4(e)) => {
                u64::from(u32::from(e)) - u64::from(u32::from(s)) >= 1u64 << (32 - MIN_CRAWLER_PREFIX_V4)
            }
            (IpAddr::V6(s), IpAddr::V6(e)) => {
                u128::from(e).wrapping_sub(u128::from(s)) >= 1u128 << (128 - MIN_CRAWLER_PREFIX_V6)
            }
            _ => true,
        }
    }

    /// Parse `a.b.c.d`, `a.b.c.d/n`, IPv6 and IPv6/n into an inclusive
    /// range. Host bits are ignored.
    pub fn parse_cidr(s: &str) -> Option<(IpAddr, IpAddr)> {
        let (addr, len) = match s.split_once('/') {
            Some((a, l)) => (a, Some(l.parse::<u32>().ok()?)),
            None => (s, None),
        };
        match addr.parse::<IpAddr>().ok()? {
            IpAddr::V4(a) => {
                let len = len.unwrap_or(32);
                if len > 32 {
                    return None;
                }
                let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
                let start = u32::from(a) & mask;
                Some((IpAddr::V4(start.into()), IpAddr::V4((start | !mask).into())))
            }
            IpAddr::V6(a) => {
                let len = len.unwrap_or(128);
                if len > 128 {
                    return None;
                }
                let mask = if len == 0 { 0 } else { u128::MAX << (128 - len) };
                let start = u128::from(a) & mask;
                Some((IpAddr::V6(start.into()), IpAddr::V6((start | !mask).into())))
            }
        }
    }

    impl Builder {
        /// An empty builder.
        pub fn new() -> Self {
            Self::default()
        }

        fn input_len(&self) -> usize {
            (self.v4.len() - self.input_start.0) + (self.v6.len() - self.input_start.1)
                + (self.flagged_asns.len() - self.input_start.2)
        }

        /// Start reading a new input; see [`Builder::end_input`].
        pub fn begin_input(&mut self) {
            self.input_start = (self.v4.len(), self.v6.len(), self.flagged_asns.len());
            self.input_overflow = false;
        }

        /// The largest database the ranges so far could compile to: the
        /// merge emits at most two records per range, plus one.
        pub fn worst_case_bytes(&self) -> usize {
            HEADER + (2 * self.v4.len() + 1) * REC4 + (2 * self.v6.len() + 1) * REC6
        }

        /// Finish an input. If it held more than [`MAX_RANGES_PER_INPUT`]
        /// entries, or could make the database larger than the module loads
        /// ([`MAX_DB_BYTES`]), none of it is kept and this returns false:
        /// one oversized feed never costs the others.
        pub fn end_input(&mut self) -> bool {
            if !self.input_overflow && self.worst_case_bytes() <= MAX_DB_BYTES {
                return true;
            }
            self.v4.truncate(self.input_start.0);
            self.v6.truncate(self.input_start.1);
            self.flagged_asns.truncate(self.input_start.2);
            self.input_overflow = false;
            false
        }

        fn full(&mut self) -> bool {
            if self.input_len() >= MAX_RANGES_PER_INPUT {
                self.input_overflow = true;
            }
            self.input_overflow
        }

        fn add(&mut self, start: IpAddr, end: IpAddr, asn: u32, flags: u32) -> bool {
            if self.full() {
                return false;
            }
            match (start, end) {
                (IpAddr::V4(s), IpAddr::V4(e)) if u32::from(s) <= u32::from(e) => {
                    self.v4.push(Range { start: s.into(), end: e.into(), asn, flags })
                }
                (IpAddr::V6(s), IpAddr::V6(e)) if u128::from(s) <= u128::from(e) => {
                    self.v6.push(Range { start: s.into(), end: e.into(), asn, flags })
                }
                _ => return false,
            }
            true
        }

        /// iptoasn.com TSV: `start end asn country description`. Returns the
        /// number of ranges taken.
        pub fn add_asn_tsv(&mut self, text: &str) -> usize {
            let mut n = 0;
            for line in text.lines() {
                if self.input_overflow {
                    break;
                }
                let mut f = line.split('\t');
                let (s, e, asn) = match (f.next(), f.next(), f.next()) {
                    (Some(s), Some(e), Some(a)) => (s, e, a),
                    _ => continue,
                };
                let (s, e, asn) = match (s.parse::<IpAddr>(), e.parse::<IpAddr>(), asn.parse::<u32>()) {
                    (Ok(s), Ok(e), Ok(a)) if a != 0 => (s, e, a),
                    _ => continue,
                };
                if self.add(s, e, asn, 0) {
                    n += 1;
                }
            }
            n
        }

        /// Any text (plain lists, CSV, JSON): every token that is an IP
        /// address or CIDR gets `flags`. Returns the number of ranges taken.
        pub fn add_ranges(&mut self, text: &str, flags: u32) -> usize {
            let mark = (self.v4.len(), self.v6.len());
            let mut n = 0;
            let is_token = |c: char| c.is_ascii_hexdigit() || c == ':' || c == '.' || c == '/';
            for tok in text.split(|c: char| !is_token(c)) {
                if self.input_overflow {
                    break;
                }
                if tok.len() < 3 || !(tok.contains('.') || tok.contains(':')) {
                    continue;
                }
                if let Some((s, e)) = parse_cidr(tok) {
                    if flags & CRAWLER != 0 && too_broad_for_crawlers(s, e) {
                        self.too_broad += 1;
                        continue;
                    }
                    if self.add(s, e, 0, flags) {
                        n += 1;
                    }
                }
            }
            if flags & CRAWLER != 0
                && (covered(&self.v4[mark.0..]) > MAX_CRAWLER_ADDRS_V4
                    || covered(&self.v6[mark.1..]) > MAX_CRAWLER_ADDRS_V6)
            {
                // A crawler list claiming this much is broken or tampered:
                // take none of it.
                self.v4.truncate(mark.0);
                self.v6.truncate(mark.1);
                self.too_broad += n.max(1);
                return 0;
            }
            n
        }

        /// How many ranges were refused so far for being too broad to carry
        /// a crawler flag (see [`MIN_CRAWLER_PREFIX_V4`]).
        pub fn too_broad(&self) -> usize {
            self.too_broad
        }

        /// Drop the crawler flags of every `search` or `ai` range that is
        /// part of a block wider than the crawler bound, counting them as
        /// too broad. Adjacent and overlapping ranges count as one block, so
        /// splitting a wide range into narrow ones does not get around the
        /// bound. Returns how many ranges lost a flag.
        pub fn enforce_crawler_bounds(&mut self) -> usize {
            let max4 = 1u128 << (32 - MIN_CRAWLER_PREFIX_V4);
            let max6 = 1u128 << (128 - MIN_CRAWLER_PREFIX_V6);
            let mut n = 0;
            for f in [flag::SEARCH, flag::AI] {
                n += clear_wide_blocks(&mut self.v4, f, max4);
                n += clear_wide_blocks(&mut self.v6, f, max6);
            }
            self.v4.retain(|r| r.flags != 0 || r.asn != 0);
            self.v6.retain(|r| r.flags != 0 || r.asn != 0);
            self.too_broad += n;
            n
        }

        /// ASN lists: lines starting with `123` or `AS123`, or JSON lines
        /// with `"asn":123`. Every range of those ASNs gets `flags`, except
        /// crawler flags: a whole network is never a verified crawler.
        pub fn add_asn_flags(&mut self, text: &str, flags: u32) -> usize {
            let flags = flags & !CRAWLER;
            if flags == 0 {
                return 0;
            }
            let mut n = 0;
            for line in text.lines() {
                if self.full() {
                    break;
                }
                let t = line.trim();
                let digits = if let Some(i) = t.find("\"asn\":") {
                    &t[i + 6..]
                } else if t.starts_with("AS") || t.starts_with("as") {
                    &t[2..]
                } else {
                    t
                };
                let digits = digits.trim_start();
                let end = digits.find(|c: char| !c.is_ascii_digit()).unwrap_or(digits.len());
                if let Ok(asn) = digits[..end].parse::<u32>() {
                    if asn != 0 {
                        self.flagged_asns.push((asn, flags));
                        n += 1;
                    }
                }
            }
            n
        }

        /// Merge everything into sorted, disjoint ranges (after enforcing
        /// the crawler bound).
        pub fn finish(mut self) -> (Vec<Range<u32>>, Vec<Range<u128>>) {
            self.enforce_crawler_bounds();
            let mut by_asn: Vec<(u32, u32)> = self.flagged_asns;
            by_asn.sort_unstable();
            let asn_flags = |asn: u32| -> u32 {
                let i = by_asn.partition_point(|&(a, _)| a < asn);
                by_asn[i..].iter().take_while(|&&(a, _)| a == asn).fold(0, |acc, &(_, f)| acc | f)
            };
            (merge(self.v4, &asn_flags), merge(self.v6, &asn_flags))
        }
    }

    /// Address types the merge works on.
    pub trait Addr: Copy + Ord {
        /// The next address, if any.
        fn next(self) -> Option<Self>;
        /// The previous address, if any.
        fn prev(self) -> Option<Self>;
        /// The last address.
        const MAX: Self;
        /// `self - start`, widened (`start <= self`).
        fn minus(self, start: Self) -> u128;
    }
    impl Addr for u32 {
        const MAX: Self = u32::MAX;
        fn next(self) -> Option<Self> {
            self.checked_add(1)
        }
        fn prev(self) -> Option<Self> {
            self.checked_sub(1)
        }
        fn minus(self, start: Self) -> u128 {
            u128::from(self - start)
        }
    }
    impl Addr for u128 {
        const MAX: Self = u128::MAX;
        fn next(self) -> Option<Self> {
            self.checked_add(1)
        }
        fn prev(self) -> Option<Self> {
            self.checked_sub(1)
        }
        fn minus(self, start: Self) -> u128 {
            self - start
        }
    }

    /// How many addresses `ranges` cover together (overlaps counted once).
    fn covered<T: Addr>(ranges: &[Range<T>]) -> u128 {
        let mut v: Vec<(T, T)> = ranges.iter().map(|r| (r.start, r.end)).collect();
        v.sort_unstable();
        let mut total: u128 = 0;
        let mut cur: Option<(T, T)> = None;
        for (s, e) in v {
            cur = match cur {
                Some((cs, ce)) if s <= ce => Some((cs, if e > ce { e } else { ce })),
                Some((cs, ce)) => {
                    total = total.saturating_add(ce.minus(cs)).saturating_add(1);
                    Some((s, e))
                }
                None => Some((s, e)),
            };
        }
        if let Some((cs, ce)) = cur {
            total = total.saturating_add(ce.minus(cs)).saturating_add(1);
        }
        total
    }

    /// Clear flag `f` from every range carrying it that lies in a block (a
    /// run of adjacent or overlapping such ranges) spanning `max` addresses
    /// or more. Returns how many ranges lost it.
    fn clear_wide_blocks<T: Addr>(ranges: &mut [Range<T>], f: u32, max: u128) -> usize {
        let mut idx: Vec<usize> = (0..ranges.len()).filter(|&i| ranges[i].flags & f != 0).collect();
        idx.sort_unstable_by_key(|&i| (ranges[i].start, ranges[i].end));
        let mut cleared = 0;
        let mut b = 0;
        while b < idx.len() {
            let start = ranges[idx[b]].start;
            let mut end = ranges[idx[b]].end;
            let mut e = b + 1;
            while e < idx.len() {
                let r = &ranges[idx[e]];
                let touches = match end.next() {
                    Some(after) => r.start <= after,
                    None => true,
                };
                if !touches {
                    break;
                }
                if r.end > end {
                    end = r.end;
                }
                e += 1;
            }
            if end.minus(start) >= max {
                for &i in &idx[b..e] {
                    ranges[i].flags &= !f;
                    cleared += 1;
                }
            }
            b = e;
        }
        cleared
    }

    /// Sweep over range boundaries. At each point the ASN is that of the
    /// most recently started ASN range still open (iptoasn ranges are
    /// disjoint), and the flags are the union of open ranges.
    fn merge<T: Addr>(ranges: Vec<Range<T>>, asn_flags: &dyn Fn(u32) -> u32) -> Vec<Range<T>> {
        // Events: (position, is_end_marker, index). An end marker at
        // `end + 1`; ranges ending at the very last address never close.
        let mut events: Vec<(T, bool, usize)> = Vec::with_capacity(ranges.len() * 2);
        for (i, r) in ranges.iter().enumerate() {
            events.push((r.start, false, i));
            if let Some(after) = r.end.next() {
                events.push((after, true, i));
            }
        }
        events.sort_unstable_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)));

        let mut open_flags = [0u32; 32];
        let mut open_asn: Vec<usize> = Vec::new();
        let mut closed: HashSet<usize> = HashSet::new();
        let mut out: Vec<Range<T>> = Vec::new();
        let mut i = 0;
        while i < events.len() {
            let pos = events[i].0;
            while i < events.len() && events[i].0 == pos {
                let (_, end, idx) = events[i];
                let r = ranges[idx];
                for (bit, count) in open_flags.iter_mut().enumerate() {
                    if r.flags & (1 << bit) != 0 {
                        if end {
                            *count -= 1;
                        } else {
                            *count += 1;
                        }
                    }
                }
                if r.asn != 0 {
                    if end {
                        closed.insert(idx);
                    } else {
                        open_asn.push(idx);
                    }
                }
                i += 1;
            }
            while let Some(&top) = open_asn.last() {
                if closed.remove(&top) {
                    open_asn.pop();
                } else {
                    break;
                }
            }
            let asn = open_asn.last().map_or(0, |&t| ranges[t].asn);
            let mut flags = open_flags.iter().enumerate().fold(0, |acc, (b, &c)| if c > 0 { acc | 1 << b } else { acc });
            if asn != 0 {
                flags |= asn_flags(asn);
            }
            // This state holds from `pos` until the next event, or to the
            // end of the address space.
            let next_end = match events.get(i) {
                Some(e) => prev(e.0),
                None => Some(T::MAX),
            };
            match out.last_mut() {
                Some(last) if last.asn == asn && last.flags == flags && last.end.next() == Some(pos) => {
                    if let Some(e) = next_end {
                        last.end = e;
                    }
                }
                _ => {
                    if asn != 0 || flags != 0 {
                        if let Some(e) = next_end {
                            out.push(Range { start: pos, end: e, asn, flags });
                        }
                    }
                }
            }
        }
        out
    }

    fn prev<T: Addr>(x: T) -> Option<T> {
        x.prev()
    }

    /// Serialise merged ranges.
    pub fn write(v4: &[Range<u32>], v6: &[Range<u128>], generated_at: u64) -> Vec<u8> {
        let mut b = Vec::with_capacity(HEADER + v4.len() * REC4 + v6.len() * REC6);
        b.extend_from_slice(MAGIC);
        b.extend_from_slice(&generated_at.to_le_bytes());
        b.extend_from_slice(&(v4.len() as u32).to_le_bytes());
        b.extend_from_slice(&(v6.len() as u32).to_le_bytes());
        for r in v4 {
            for v in [r.start, r.end, r.asn, r.flags] {
                b.extend_from_slice(&v.to_le_bytes());
            }
        }
        for r in v6 {
            b.extend_from_slice(&r.start.to_le_bytes());
            b.extend_from_slice(&r.end.to_le_bytes());
            b.extend_from_slice(&r.asn.to_le_bytes());
            b.extend_from_slice(&r.flags.to_le_bytes());
        }
        b
    }
}

#[cfg(test)]
mod tests {
    use super::build::*;
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn compile(b: Builder) -> Vec<u8> {
        let (v4, v6) = b.finish();
        build::write(&v4, &v6, 42)
    }

    #[test]
    fn cidr_parsing() {
        assert_eq!(parse_cidr("192.0.2.77/24"), Some((ip("192.0.2.0"), ip("192.0.2.255"))));
        assert_eq!(parse_cidr("192.0.2.7"), Some((ip("192.0.2.7"), ip("192.0.2.7"))));
        assert_eq!(parse_cidr("0.0.0.0/0"), Some((ip("0.0.0.0"), ip("255.255.255.255"))));
        assert_eq!(parse_cidr("2001:db8::/32").unwrap().1, ip("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"));
        assert_eq!(parse_cidr("1.2.3.4/33"), None);
        assert_eq!(parse_cidr("12:34:56"), None);
        assert_eq!(parse_cidr("2026"), None);
    }

    #[test]
    fn feeds_merge_into_disjoint_ranges() {
        let mut b = Builder::new();
        assert_eq!(b.add_asn_tsv("1.0.0.0\t1.0.0.255\t13335\tUS\tCLOUDFLARENET\n10.0.0.0\t10.255.255.255\t64500\tZZ\tEXAMPLE\n10.1.0.0\tbad\t1\n"), 2);
        // JSON like the cloud providers publish, with noise around the CIDRs.
        let json = r#"{"syncToken":"1700000000","createDate":"2026-12-14-07-00-00","prefixes":[{"ip_prefix":"10.1.0.0/16","region":"x"}],"ipv6_prefixes":[{"ipv6_prefix":"2001:db8::/32"}]}"#;
        assert_eq!(b.add_ranges(json, flag::CLOUD), 2);
        assert_eq!(b.add_ranges("# tor\n10.1.2.3\n", flag::TOR), 1);
        assert_eq!(b.add_asn_flags("# hosting\nAS64500 example\n{\"asn\":13335,\"rir\":\"arin\"}\n", flag::HOSTING), 2);
        let bytes = compile(b);
        let db = Db::open(&bytes).unwrap();
        assert_eq!(db.generated_at, 42);
        assert_eq!(db.lookup(ip("1.0.0.1")), Entry { asn: 13335, flags: flag::HOSTING });
        assert_eq!(db.lookup(ip("10.0.0.1")), Entry { asn: 64500, flags: flag::HOSTING });
        assert_eq!(db.lookup(ip("10.1.0.1")), Entry { asn: 64500, flags: flag::HOSTING | flag::CLOUD });
        assert_eq!(db.lookup(ip("10.1.2.3")), Entry { asn: 64500, flags: flag::HOSTING | flag::CLOUD | flag::TOR });
        assert_eq!(db.lookup(ip("10.1.2.4")), Entry { asn: 64500, flags: flag::HOSTING | flag::CLOUD });
        assert_eq!(db.lookup(ip("10.2.0.0")), Entry { asn: 64500, flags: flag::HOSTING });
        assert_eq!(db.lookup(ip("11.0.0.0")), Entry::default());
        assert_eq!(db.lookup(ip("0.0.0.0")), Entry::default());
        assert_eq!(db.lookup(ip("255.255.255.255")), Entry::default());
        assert_eq!(db.lookup(ip("2001:db8::1")), Entry { asn: 0, flags: flag::CLOUD });
        assert_eq!(db.lookup(ip("::ffff:10.1.2.3")).flags, flag::HOSTING | flag::CLOUD | flag::TOR);
        assert_eq!(db.lookup_bytes(&[10, 1, 2, 3]).asn, 64500);
        assert_eq!(db.lookup_bytes(&[1, 2]), Entry::default());
    }

    #[test]
    fn crawler_ranges_must_be_narrow() {
        let mut b = Builder::new();
        let feed = r#"{"prefixes":[{"ipv4Prefix":"0.0.0.0/0"},{"ipv6Prefix":"::/0"},
            {"ipv4Prefix":"10.0.0.0/15"},{"ipv4Prefix":"66.249.64.0/27"},
            {"ipv6Prefix":"2001:4860::/31"},{"ipv6Prefix":"2001:4860:4801:10::/64"},
            {"ipv4Prefix":"10.2.0.0/16"}]}"#;
        assert_eq!(b.add_ranges(feed, flag::SEARCH), 3);
        assert_eq!(b.too_broad(), 4);
        // Other kinds are not limited: cloud and DROP lists do hold big blocks.
        assert_eq!(b.add_ranges("10.0.0.0/8 ::/16", flag::CLOUD), 2);
        assert_eq!(b.too_broad(), 4);
        let bytes = compile(b);
        let db = Db::open(&bytes).unwrap();
        assert_eq!(db.lookup(ip("192.0.2.1")).flags, 0);
        assert_eq!(db.lookup(ip("66.249.64.1")).flags, flag::SEARCH);
        assert_eq!(db.lookup(ip("10.1.0.1")).flags, flag::CLOUD);
    }

    #[test]
    fn crawler_bound_holds_however_ranges_are_written() {
        // 256 adjacent /16s are a /8.
        let split: String = (0..=255).map(|b| format!("10.{b}.0.0/16\n")).collect();
        let mut b = Builder::new();
        assert_eq!(b.add_ranges(&split, flag::SEARCH), 0, "more than four /16s in total");
        // Two adjacent /16s from two feeds are a /15.
        let mut b = Builder::new();
        assert_eq!(b.add_ranges("10.0.0.0/16", flag::SEARCH), 1);
        assert_eq!(b.add_ranges("10.1.0.0/16 66.249.64.0/27", flag::SEARCH), 2);
        assert_eq!(b.add_ranges("10.0.0.0/8", flag::CLOUD), 1);
        let bytes = compile(b);
        let db = Db::open(&bytes).unwrap();
        assert_eq!(db.lookup(ip("10.0.0.1")).flags, flag::CLOUD);
        assert_eq!(db.lookup(ip("10.1.0.1")).flags, flag::CLOUD);
        assert_eq!(db.lookup(ip("66.249.64.1")).flags, flag::SEARCH);
        // One /16 alone, and separate /16s up to the total, are fine.
        let mut b = Builder::new();
        assert_eq!(b.add_ranges("10.0.0.0/16 10.2.0.0/16 10.4.0.0/16 10.6.0.0/16", flag::AI), 4);
        assert_eq!(b.enforce_crawler_bounds(), 0);
        // Overlaps and IPv6 likewise.
        let mut b = Builder::new();
        assert_eq!(b.add_ranges("2001:db8::/33 2001:db8:8000::/33", flag::AI), 2);
        assert_eq!(b.enforce_crawler_bounds(), 0, "together exactly a /32");
        assert_eq!(b.add_ranges("2001:db9::/32", flag::AI), 1);
        assert_eq!(b.enforce_crawler_bounds(), 3);
        // Never for a whole ASN.
        let mut b = Builder::new();
        assert_eq!(b.add_asn_flags("64500\n", flag::SEARCH), 0);
    }

    #[test]
    fn database_stays_loadable() {
        let mut b = Builder::new();
        b.begin_input();
        b.add_asn_tsv("2001:db8::\t2001:db8:ffff:ffff:ffff:ffff:ffff:ffff\t64500\tZZ\tX\n");
        assert!(b.end_input());
        b.begin_input();
        let n = MAX_DB_BYTES / (2 * REC6) + 1;
        let many: String = (0..n).map(|i| format!("2001:db8::{:x}:{:x}\n", i >> 16, i & 0xffff)).collect();
        b.add_ranges(&many, flag::TOR);
        assert!(!b.end_input(), "would not load");
        assert!(b.worst_case_bytes() <= MAX_DB_BYTES);
        let bytes = compile(b);
        assert!(bytes.len() <= MAX_DB_BYTES);
        assert_eq!(Db::open(&bytes).unwrap().lookup(ip("2001:db8::1")).asn, 64500);
    }

    #[test]
    fn inputs_are_bounded() {
        let mut b = Builder::new();
        b.begin_input();
        let big: String = (0..MAX_RANGES_PER_INPUT + 1).map(|i| format!("{}\n", Ipv4Addr::from(i as u32))).collect();
        b.add_ranges(&big, flag::DROP);
        assert!(!b.end_input());
        b.begin_input();
        assert_eq!(b.add_ranges("192.0.2.1", flag::DROP), 1);
        assert!(b.end_input());
        let bytes = compile(b);
        assert_eq!(Db::open(&bytes).unwrap().lookup(ip("192.0.2.1")).flags, flag::DROP);
        assert_eq!(Db::open(&bytes).unwrap().lookup(ip("0.0.0.5")).flags, 0);
    }

    #[test]
    fn edges_of_the_address_space() {
        let mut b = Builder::new();
        b.add_ranges("0.0.0.0/8 255.255.255.0/24 ::/128 ffff:ffff:ffff:ffff:ffff:ffff:ffff:ff00/120", flag::DROP);
        let bytes = compile(b);
        let db = Db::open(&bytes).unwrap();
        assert_eq!(db.lookup(ip("0.0.0.0")).flags, flag::DROP);
        assert_eq!(db.lookup(ip("255.255.255.255")).flags, flag::DROP);
        assert_eq!(db.lookup(ip("1.0.0.0")).flags, 0);
        assert_eq!(db.lookup(ip("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")).flags, flag::DROP);
    }

    #[test]
    fn rejects_corrupt_files() {
        let mut b = Builder::new();
        b.add_ranges("192.0.2.0/24", flag::TOR);
        let bytes = compile(b);
        assert!(Db::open(&bytes).is_some());
        assert!(Db::open(&bytes[..bytes.len() - 1]).is_none());
        assert!(Db::open(b"COLEREP1").is_none());
        let mut bad = bytes.clone();
        bad[0] = b'X';
        assert!(Db::open(&bad).is_none());
        let mut huge = bytes;
        huge[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(Db::open(&huge).is_none());
    }

    #[test]
    fn scores_and_names() {
        assert_eq!(score(0), 0);
        assert_eq!(score(flag::CLOUD | flag::HOSTING), 30);
        assert_eq!(score(flag::TOR | flag::HOSTING), 70);
        assert_eq!(score(flag::DROP | flag::TOR), 100);
        assert_eq!(score(flag::SEARCH | flag::CLOUD), 0);
        assert_eq!(flag_list(flag::CLOUD | flag::AI), "cloud,ai");
        assert_eq!(flag_by_name("tor"), Some(flag::TOR));
        assert_eq!(flag_by_name("nope"), None);
    }
}
