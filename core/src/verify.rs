// SPDX-License-Identifier: AGPL-3.0-or-later
//! Issuing challenges, checking solutions and checking clearance cookies.

use crate::client::Client;
use crate::keys::KeySet;
use crate::page::{self, Page, TemplateError};
use crate::pow;
use crate::probe::Probes;
use crate::token::{
    self, Challenge, Clearance, TokenError, CLEARANCE_ENCODED_LEN, CLEARANCE_ID_LEN, COST_SHIFT, FLAG_MASK,
    FLAG_PROBES_OK, NONCE_LEN,
};
use crate::{CHALLENGE_TTL, CLOCK_SKEW, MAX_DIFFICULTY, MAX_VERIFY_BODY};

/// Clamp a configured memory cost to an accepted one.
pub fn clamp_cost(cost: u8) -> u8 {
    if cost == 0 {
        0
    } else {
        cost.clamp(crate::MIN_COST, crate::MAX_COST)
    }
}

/// What a valid clearance tells the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClearanceInfo {
    /// Stable id of this clearance, for metering.
    pub id: [u8; CLEARANCE_ID_LEN],
    /// `FLAG_*` bits.
    pub flags: u8,
    /// When it expires, in Unix seconds.
    pub expires_at: u64,
    /// When it was issued, in Unix seconds.
    pub issued_at: u64,
    /// Difficulty of the challenge that was solved for it.
    pub difficulty: u8,
    /// Memory cost of the challenge that was solved for it.
    pub cost: u8,
}

/// Check a clearance cookie value for this client at `now`.
pub fn clearance(keys: &KeySet, client: &Client<'_>, cookie: &[u8], now: u64) -> Option<ClearanceInfo> {
    let sealed = token::decode(cookie, CLEARANCE_ENCODED_LEN).ok()?;
    let cl = Clearance::open(keys, &sealed).ok()?;
    let valid =
        now < cl.expires_at && cl.issued_at <= now.saturating_add(CLOCK_SKEW) && cl.binding == client.binding();
    if !valid {
        return None;
    }
    Some(ClearanceInfo {
        id: cl.id,
        flags: cl.flags & FLAG_MASK,
        expires_at: cl.expires_at,
        issued_at: cl.issued_at,
        difficulty: cl.difficulty,
        cost: cl.flags >> COST_SHIFT,
    })
}

/// Whether a clearance cookie value is valid for this client at `now`.
pub fn clearance_ok(keys: &KeySet, client: &Client<'_>, cookie: &[u8], now: u64) -> bool {
    clearance(keys, client, cookie, now).is_some()
}

/// What the challenge page needs from the request.
pub struct Request<'a> {
    /// The current time, in Unix seconds.
    pub now: u64,
    /// Required leading zero bits (clamped to [`MAX_DIFFICULTY`]).
    pub difficulty: u8,
    /// Memory cost per attempt, log2 of scrypt's N (0: plain SHA-256).
    pub cost: u8,
    /// Fresh random bytes for this challenge.
    pub random: [u8; NONCE_LEN],
    /// The raw request URI, used as the return path when it is safe.
    pub return_uri: &'a [u8],
    /// The template, or `None` for the built-in one.
    pub template: Option<&'a [u8]>,
    /// Path prefix of the module's endpoints, ending in `/`.
    pub prefix: &'a [u8],
    /// The requested host.
    pub host: &'a [u8],
    /// nginx's `$request_id`.
    pub request_id: &'a [u8],
}

/// Why a challenge page could not be made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageError {
    /// No signing key.
    NoKey,
    /// The template is invalid.
    Template(TemplateError),
}

/// Issue a challenge and render its page.
pub fn challenge_page(keys: &KeySet, client: &Client<'_>, req: &Request<'_>) -> Result<Vec<u8>, PageError> {
    let return_to = if token::is_safe_return(req.return_uri) { req.return_uri } else { b"/" };
    let ch = Challenge {
        issued_at: req.now,
        difficulty: req.difficulty.min(MAX_DIFFICULTY),
        cost: clamp_cost(req.cost),
        binding: client.binding(),
        nonce: req.random,
        return_to: return_to.to_vec(),
    };
    let sealed = ch.seal(keys).map_err(|_| PageError::NoKey)?;
    let probes = Probes::for_challenge(keys, client.host, &ch.nonce).ok_or(PageError::NoKey)?;
    let encoded = token::encode(&sealed);
    page::render(&Page {
        template: req.template,
        prefix: req.prefix,
        host: req.host,
        request_id: req.request_id,
        challenge: &encoded,
        probes: &probes.encode(),
        difficulty: ch.difficulty,
        cost: ch.cost,
    })
    .map_err(PageError::Template)
}

/// The result of a verify request.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Solved: set this cookie value and redirect.
    Cleared {
        /// Encoded clearance token.
        cookie: String,
        /// Local path to redirect to.
        location: Vec<u8>,
        /// Whether the browser probes returned the expected answer.
        probes_ok: bool,
    },
    /// Genuine but no longer usable (expired, or the client's network
    /// changed): redirect so the browser gets a fresh challenge.
    Retry {
        /// Local path to redirect to.
        location: Vec<u8>,
    },
    /// Forged, malformed or wrong. Refuse.
    Invalid(Reason),
}

/// Why a verify request was refused, for logs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// The body is not `c=...&n=...`.
    BadForm,
    /// The challenge is not valid base64url or has the wrong layout.
    BadChallenge,
    /// The challenge MAC does not verify.
    BadMac,
    /// The nonce does not solve the challenge.
    BadSolution,
    /// The probe answer is wrong and probes are enforced.
    ProbeMismatch,
    /// No signing key.
    NoKey,
}

impl Reason {
    /// A short description for the nginx error log.
    pub fn message(self) -> &'static str {
        match self {
            Reason::BadForm => "malformed form",
            Reason::BadChallenge => "malformed challenge",
            Reason::BadMac => "challenge signature mismatch",
            Reason::BadSolution => "wrong proof-of-work solution",
            Reason::ProbeMismatch => "wrong browser probe answer",
            Reason::NoKey => "no secret configured",
        }
    }
}

struct Form<'a> {
    challenge: &'a [u8],
    nonce: u64,
}

/// Longest probe answer accepted, in bytes.
const MAX_ANSWER: usize = 256;

fn parse_nonce(s: &[u8]) -> Option<u64> {
    if s.is_empty() || s.len() > 16 || !s.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let n = s.iter().fold(0u64, |acc, &d| acc * 10 + u64::from(d - b'0'));
    if n > pow::MAX_NONCE {
        return None;
    }
    Some(n)
}

/// Parse `c=<base64url>&n=<decimal>&r=<answer>`. Each field must appear
/// exactly once. The answer is digits, `-` and commas; a browser encodes
/// commas as `%2C`, which is decoded here. Nothing else is accepted.
fn parse_form(body: &[u8]) -> Option<(Form<'_>, Vec<u8>)> {
    if body.len() > MAX_VERIFY_BODY {
        return None;
    }
    let mut c = None;
    let mut n = None;
    let mut r = None;
    for pair in body.split(|&b| b == b'&') {
        let eq = pair.iter().position(|&b| b == b'=')?;
        let (k, v) = (&pair[..eq], &pair[eq + 1..]);
        let slot = match k {
            b"c" => &mut c,
            b"n" => &mut n,
            b"r" => &mut r,
            _ => continue,
        };
        if slot.is_some() {
            return None;
        }
        *slot = Some(v);
    }
    let r = r?;
    if r.len() > MAX_ANSWER * 3 {
        return None;
    }
    let mut answer = Vec::with_capacity(r.len());
    let mut i = 0;
    while i < r.len() {
        if r[i..].starts_with(b"%2C") || r[i..].starts_with(b"%2c") {
            answer.push(b',');
            i += 3;
        } else if r[i].is_ascii_digit() || r[i] == b',' || r[i] == b'-' || r[i] == b'x' {
            answer.push(r[i]);
            i += 1;
        } else {
            return None;
        }
    }
    if answer.len() > MAX_ANSWER {
        return None;
    }
    Some((Form { challenge: c?, nonce: parse_nonce(n?)? }, answer))
}

/// A submitted body that got past every cheap check: the next step is the
/// memory-hard proof-of-work.
struct Staged {
    sealed: Vec<u8>,
    answer: Vec<u8>,
    nonce: u64,
    ch: Challenge,
}

/// Everything verification checks before the proof-of-work: the form, the
/// challenge's MAC, its age and who it was issued to.
fn stage(keys: &KeySet, client: &Client<'_>, body: &[u8], now: u64) -> Result<Staged, Outcome> {
    let (form, answer) = match parse_form(body) {
        Some(f) => f,
        None => return Err(Outcome::Invalid(Reason::BadForm)),
    };
    let sealed = match token::decode(form.challenge, MAX_VERIFY_BODY) {
        Ok(s) => s,
        Err(_) => return Err(Outcome::Invalid(Reason::BadChallenge)),
    };
    let ch = match Challenge::open(keys, &sealed) {
        Ok(c) => c,
        Err(TokenError::BadMac) => return Err(Outcome::Invalid(Reason::BadMac)),
        Err(_) => return Err(Outcome::Invalid(Reason::BadChallenge)),
    };
    // Cheap checks first: a stale challenge, or one issued to another
    // client, never costs a memory-hard attempt. Without this, one harvested
    // challenge could be replayed from anywhere, forever, each post forcing
    // an scrypt run on the worker.
    let fresh = ch.issued_at <= now.saturating_add(CLOCK_SKEW)
        && now <= ch.issued_at.saturating_add(CHALLENGE_TTL);
    if !fresh || ch.binding != client.binding() {
        return Err(Outcome::Retry { location: ch.return_to });
    }
    Ok(Staged { sealed, answer, nonce: form.nonce, ch })
}

/// If verifying `body` would cost a memory-hard proof-of-work attempt (it
/// passes every cheap check), the nonce of its challenge, which is also the
/// id of the clearance it would earn. The caller can count such attempts
/// before making them.
pub fn needs_work(keys: &KeySet, client: &Client<'_>, body: &[u8], now: u64) -> Option<[u8; NONCE_LEN]> {
    stage(keys, client, body, now).ok().map(|s| s.ch.nonce)
}

/// Check a submitted solution and, if it is good, issue a clearance cookie
/// valid for `ttl` seconds. With `enforce_probes`, a wrong probe answer is
/// refused; otherwise it is only recorded in the cookie's flags.
pub fn verify(
    keys: &KeySet,
    client: &Client<'_>,
    body: &[u8],
    now: u64,
    ttl: u64,
    enforce_probes: bool,
) -> Outcome {
    let Staged { sealed, answer, nonce, ch } = match stage(keys, client, body, now) {
        Ok(s) => s,
        Err(outcome) => return outcome,
    };
    if !pow::check(&pow::prefix(&sealed, &answer), nonce, ch.difficulty, ch.cost) {
        return Outcome::Invalid(Reason::BadSolution);
    }
    let probes_ok = Probes::candidates(keys, client.host, &ch.nonce)
        .iter()
        .any(|p| p.expected().as_bytes() == answer.as_slice());
    if enforce_probes && !probes_ok {
        return Outcome::Invalid(Reason::ProbeMismatch);
    }
    let cl = Clearance {
        issued_at: now,
        expires_at: now.saturating_add(ttl),
        difficulty: ch.difficulty,
        flags: (if probes_ok { FLAG_PROBES_OK } else { 0 }) | ((ch.cost & FLAG_MASK) << COST_SHIFT),
        id: ch.nonce,
        binding: ch.binding,
    };
    match cl.seal(keys) {
        Ok(sealed) => Outcome::Cleared { cookie: token::encode(&sealed), location: ch.return_to, probes_ok },
        Err(_) => Outcome::Invalid(Reason::NoKey),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::token::CLEARANCE_ID_LEN;

    const NOW: u64 = 1_800_000_000;

    fn keys() -> KeySet {
        let mut k = KeySet::new();
        k.add(&[b's'; 32]).unwrap();
        k
    }

    fn client(ua: &[u8]) -> Client<'_> {
        Client { addr: &[192, 0, 2, 10], user_agent: ua, host: b"example.org", v4_prefix: 24, v6_prefix: 64 }
    }

    fn req(return_uri: &[u8]) -> Request<'_> {
        Request {
            now: NOW,
            difficulty: 8,
            cost: 0,
            random: [3; NONCE_LEN],
            return_uri,
            template: Some(b"{{coleice}}"),
            prefix: b"/_coleice/",
            host: b"example.org",
            request_id: b"r",
        }
    }

    fn attr<'a>(html: &'a str, name: &str) -> &'a str {
        let start = html.find(&format!("{name}=\"")).unwrap() + name.len() + 2;
        &html[start..start + html[start..].find('"').unwrap()]
    }

    /// Run the probes the way a browser would (from the encoded form).
    fn run_probes(encoded: &str) -> String {
        use crate::probe::Op;
        let mut out = Vec::new();
        for op in encoded.split(';') {
            let (tag, args) = op.split_at(1);
            let v: Vec<u32> = args[1..].split(',').map(|x| x.parse().unwrap()).collect();
            let op = match tag {
                "b" => Op::Box { w: v[0], p: v[1], b: v[2], border_box: v[3] == 1 },
                "f" => Op::Float { c: v[0], n: v[1], w: v[2], h: v[3], m: v[4] },
                "g" => Op::Grid { k: v[0], a: v[1], h: v[2], g: v[3], i: v[4] },
                "c" => Op::Calc { a: v[0], b: v[1], k: v[2] },
                _ => unreachable!(),
            };
            out.extend(op.expected().iter().map(|x| x.to_string()));
        }
        out.join(",")
    }

    /// Issue a page and solve it like a browser would.
    fn solve_with(k: &KeySet, c: &Client<'_>, return_uri: &[u8], answer: Option<&str>) -> Vec<u8> {
        let html = String::from_utf8(challenge_page(k, c, &req(return_uri)).unwrap()).unwrap();
        let chal = attr(&html, "value").to_string();
        let answer = answer.map(str::to_string).unwrap_or_else(|| run_probes(attr(&html, "data-probe")));
        let sealed = token::decode(chal.as_bytes(), 4096).unwrap();
        let d: u8 = attr(&html, "data-difficulty").parse().unwrap();
        let cost: u8 = attr(&html, "data-cost").parse().unwrap();
        let n = pow::solve(&pow::prefix(&sealed, answer.as_bytes()), d, cost);
        format!("c={chal}&n={n}&r={}", answer.replace(',', "%2C")).into_bytes()
    }

    fn solve(k: &KeySet, c: &Client<'_>, return_uri: &[u8]) -> Vec<u8> {
        solve_with(k, c, return_uri, None)
    }

    #[test]
    fn full_flow() {
        let k = keys();
        let c = client(b"Mozilla/5.0");
        let out = verify(&k, &c, &solve(&k, &c, b"/page?x=1"), NOW + 5, 3600, true);
        let cookie = match out {
            Outcome::Cleared { cookie, location, probes_ok } => {
                assert_eq!(location, b"/page?x=1");
                assert!(probes_ok);
                cookie
            }
            other => panic!("{other:?}"),
        };
        let info = clearance(&k, &c, cookie.as_bytes(), NOW + 10).unwrap();
        assert_eq!(info.flags, FLAG_PROBES_OK);
        assert_eq!(info.expires_at, NOW + 5 + 3600);
        assert_eq!(info.issued_at, NOW + 5);
        assert_eq!(info.difficulty, 8);
        assert_eq!(info.cost, 0);
        assert_ne!(info.id, [0u8; CLEARANCE_ID_LEN]);
        assert!(!clearance_ok(&k, &c, cookie.as_bytes(), NOW + 5 + 3600));
        assert!(!clearance_ok(&k, &client(b"curl/8"), cookie.as_bytes(), NOW + 10));
        let other_net = Client { addr: &[198, 51, 100, 1], ..c };
        assert!(!clearance_ok(&k, &other_net, cookie.as_bytes(), NOW + 10));
        let other_site = Client { host: b"example.net", ..c };
        assert!(!clearance_ok(&k, &other_site, cookie.as_bytes(), NOW + 10));
        let same_net = Client { addr: &[192, 0, 2, 200], ..c };
        assert!(clearance_ok(&k, &same_net, cookie.as_bytes(), NOW + 10));
    }

    #[test]
    fn one_challenge_one_identity() {
        let k = keys();
        let c = client(b"UA");
        let id = |body: &[u8], now| match verify(&k, &c, body, now, 3600, true) {
            Outcome::Cleared { cookie, .. } => clearance(&k, &c, cookie.as_bytes(), now).unwrap().id,
            other => panic!("{other:?}"),
        };
        let a = solve(&k, &c, b"/");
        // Re-posting the same solution later gives a new cookie, same id.
        assert_eq!(id(&a, NOW), id(&a, NOW + 30));
        let mut r = req(b"/");
        r.random = [4; NONCE_LEN];
        let html = String::from_utf8(challenge_page(&k, &c, &r).unwrap()).unwrap();
        let chal = attr(&html, "value");
        let answer = run_probes(attr(&html, "data-probe"));
        let sealed = token::decode(chal.as_bytes(), 4096).unwrap();
        let n = pow::solve(&pow::prefix(&sealed, answer.as_bytes()), 8, 0);
        let b = format!("c={chal}&n={n}&r={}", answer.replace(',', "%2C"));
        assert_ne!(id(&a, NOW), id(b.as_bytes(), NOW));
    }

    #[test]
    fn wrong_probe_answer() {
        let k = keys();
        let c = client(b"UA");
        // A layout-less environment reports zeros.
        let body = solve_with(&k, &c, b"/", Some("0,0,0,0,0,0"));
        assert_eq!(verify(&k, &c, &body, NOW, 60, true), Outcome::Invalid(Reason::ProbeMismatch));
        match verify(&k, &c, &body, NOW, 60, false) {
            Outcome::Cleared { probes_ok, cookie, .. } => {
                assert!(!probes_ok);
                assert_eq!(clearance(&k, &c, cookie.as_bytes(), NOW).unwrap().flags, 0);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn answer_is_bound_into_the_work() {
        let k = keys();
        let c = client(b"UA");
        let good = String::from_utf8(solve(&k, &c, b"/")).unwrap();
        // Same nonce, different claimed answer: the work no longer checks out.
        let forged = good.rsplit_once("&r=").unwrap().0.to_string() + "&r=1%2C2";
        assert_eq!(verify(&k, &c, forged.as_bytes(), NOW, 60, false), Outcome::Invalid(Reason::BadSolution));
    }

    #[test]
    fn wrong_solution_is_invalid() {
        let k = keys();
        let c = client(b"UA");
        let body = String::from_utf8(solve(&k, &c, b"/")).unwrap();
        let (head, rest) = body.split_once("&n=").unwrap();
        let (n, r) = rest.split_once("&r=").unwrap();
        let chal = &head[2..];
        let answer = r.replace("%2C", ",");
        let prefix = pow::prefix(&token::decode(chal.as_bytes(), 4096).unwrap(), answer.as_bytes());
        let n: u64 = n.parse().unwrap();
        let bad = (n + 1..).find(|&m| !pow::check(&prefix, m, 8, 0)).unwrap();
        let b = format!("{head}&n={bad}&r={r}");
        assert_eq!(verify(&k, &c, b.as_bytes(), NOW, 60, false), Outcome::Invalid(Reason::BadSolution));
    }

    #[test]
    fn stale_or_moved_is_retry() {
        let k = keys();
        let c = client(b"UA");
        let body = solve(&k, &c, b"/a");
        let stale = verify(&k, &c, &body, NOW + CHALLENGE_TTL + 1, 60, true);
        assert_eq!(stale, Outcome::Retry { location: b"/a".to_vec() });
        let early = verify(&k, &c, &body, NOW - CLOCK_SKEW - 1, 60, true);
        assert_eq!(early, Outcome::Retry { location: b"/a".to_vec() });
        let moved = verify(&k, &client(b"other"), &body, NOW, 60, true);
        assert_eq!(moved, Outcome::Retry { location: b"/a".to_vec() });
    }

    #[test]
    fn needs_work_only_past_the_cheap_checks() {
        let k = keys();
        let c = client(b"UA");
        let body = solve(&k, &c, b"/a");
        let id = needs_work(&k, &c, &body, NOW).unwrap();
        match verify(&k, &c, &body, NOW, 60, true) {
            Outcome::Cleared { cookie, .. } => assert_eq!(clearance(&k, &c, cookie.as_bytes(), NOW).unwrap().id, id),
            other => panic!("{other:?}"),
        }
        assert!(needs_work(&k, &c, &body, NOW + CHALLENGE_TTL + 1).is_none());
        assert!(needs_work(&k, &client(b"other"), &body, NOW).is_none());
        assert!(needs_work(&k, &c, b"x", NOW).is_none());
        let mut forged = body.clone();
        let at = forged.iter().position(|&b| b == b'&').unwrap() - 1;
        forged[at] = if forged[at] == b'A' { b'B' } else { b'A' };
        assert!(needs_work(&k, &c, &forged, NOW).is_none());
    }

    #[test]
    fn stale_or_foreign_never_reaches_the_work() {
        let k = keys();
        let c = client(b"UA");
        // An unsolved challenge: a wrong nonce would be BadSolution if the
        // work were checked, but stale or foreign posts are refused first.
        let body = String::from_utf8(solve(&k, &c, b"/a")).unwrap();
        let (head, rest) = body.split_once("&n=").unwrap();
        let (_, r) = rest.split_once("&r=").unwrap();
        let forged = format!("{head}&n=0&r={r}");
        let forged = forged.as_bytes();
        let stale = verify(&k, &c, forged, NOW + CHALLENGE_TTL + 1, 60, true);
        assert_eq!(stale, Outcome::Retry { location: b"/a".to_vec() });
        let foreign = verify(&k, &client(b"other"), forged, NOW, 60, true);
        assert_eq!(foreign, Outcome::Retry { location: b"/a".to_vec() });
    }

    #[test]
    fn forged_or_malformed_is_invalid() {
        let k = keys();
        let c = client(b"UA");
        let body = solve(&k, &c, b"/");
        let mut other = KeySet::new();
        other.add(&[b'o'; 32]).unwrap();
        assert_eq!(verify(&other, &c, &body, NOW, 60, true), Outcome::Invalid(Reason::BadMac));
        for b in [
            &b""[..], b"c=", b"n=1", b"c=abc", b"c=abc&n=", b"c=abc&n=x&r=1", b"c=abc&n=1&n=2&r=1",
            b"c=abc&c=abc&n=1&r=1", b"garbage", b"c=abc&n=99999999999999999&r=1", b"c=abc&n=1",
            b"c=abc&n=1&r=%3C", b"c=abc&n=1&r=<",
        ] {
            assert_eq!(verify(&k, &c, b, NOW, 60, true), Outcome::Invalid(Reason::BadForm), "{:?}", b);
        }
        assert_eq!(verify(&k, &c, b"c=!!!!&n=1&r=1", NOW, 60, true), Outcome::Invalid(Reason::BadChallenge));
        assert_eq!(verify(&k, &c, b"c=AAAA&n=1&r=1", NOW, 60, true), Outcome::Invalid(Reason::BadChallenge));
        let big = vec![b'a'; MAX_VERIFY_BODY + 1];
        assert_eq!(verify(&k, &c, &big, NOW, 60, true), Outcome::Invalid(Reason::BadForm));
    }

    #[test]
    fn extra_fields_are_ignored() {
        let k = keys();
        let c = client(b"UA");
        let mut b = b"x=1&".to_vec();
        b.extend(solve(&k, &c, b"/"));
        b.extend(b"&y=");
        assert!(matches!(verify(&k, &c, &b, NOW, 60, true), Outcome::Cleared { .. }));
    }

    #[test]
    fn unsafe_return_becomes_root() {
        let k = keys();
        let c = client(b"UA");
        for uri in [&b"//evil.example/x"[..], b"/\\evil", b"/a b", b""] {
            match verify(&k, &c, &solve(&k, &c, uri), NOW, 60, true) {
                Outcome::Cleared { location, .. } => assert_eq!(location, b"/"),
                other => panic!("{other:?}"),
            }
        }
    }

    #[test]
    fn garbage_cookies_are_rejected() {
        let k = keys();
        let c = client(b"UA");
        for v in [&b""[..], b"x", b"!!!!", &[b'A'; CLEARANCE_ENCODED_LEN], &[b'A'; 10_000]] {
            assert!(!clearance_ok(&k, &c, v, NOW));
        }
    }

    #[test]
    fn memory_hard_flow() {
        let k = keys();
        let c = client(b"UA");
        let mut r = req(b"/m");
        r.difficulty = 3;
        r.cost = 10;
        let html = String::from_utf8(challenge_page(&k, &c, &r).unwrap()).unwrap();
        assert_eq!(attr(&html, "data-cost"), "10");
        let chal = attr(&html, "value");
        let answer = run_probes(attr(&html, "data-probe"));
        let prefix = pow::prefix(&token::decode(chal.as_bytes(), 4096).unwrap(), answer.as_bytes());
        let n = pow::solve(&prefix, 3, 10);
        let body = format!("c={chal}&n={n}&r={}", answer.replace(',', "%2C"));
        match verify(&k, &c, body.as_bytes(), NOW, 60, true) {
            Outcome::Cleared { cookie, .. } => {
                let info = clearance(&k, &c, cookie.as_bytes(), NOW).unwrap();
                assert_eq!((info.difficulty, info.cost, info.flags), (3, 10, FLAG_PROBES_OK));
            }
            other => panic!("{other:?}"),
        }
        // The same nonce found with plain SHA-256 work does not count.
        let cheap = pow::solve(&prefix, 3, 0);
        if !pow::check(&prefix, cheap, 3, 10) {
            let body = format!("c={chal}&n={cheap}&r={}", answer.replace(',', "%2C"));
            assert_eq!(verify(&k, &c, body.as_bytes(), NOW, 60, true), Outcome::Invalid(Reason::BadSolution));
        }
        assert_eq!(clamp_cost(0), 0);
        assert_eq!(clamp_cost(3), crate::MIN_COST);
        assert_eq!(clamp_cost(30), crate::MAX_COST);
    }

    #[test]
    fn difficulty_is_clamped() {
        let k = keys();
        let c = client(b"UA");
        let mut r = req(b"/");
        r.difficulty = 200;
        let html = String::from_utf8(challenge_page(&k, &c, &r).unwrap()).unwrap();
        assert_eq!(attr(&html, "data-difficulty"), MAX_DIFFICULTY.to_string());
    }
}
