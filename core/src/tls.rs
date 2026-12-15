// SPDX-License-Identifier: AGPL-3.0-or-later
//! Does the TLS handshake match the browser the User-Agent claims to be?
//!
//! Chromium-based browsers and Safari put GREASE values (RFC 8701) in every
//! ClientHello cipher list, and every current browser negotiates TLS 1.3.
//! HTTP libraries that borrow a browser's User-Agent (requests, urllib, Go,
//! curl, most scraping frameworks) do neither of the first, and are caught
//! here without any JavaScript. Tools that also impersonate the handshake
//! (curl-impersonate, uTLS) pass this check and meet the challenge instead.
//!
//! The rules are deliberately few and conservative: a "mismatch" should
//! never be a real browser. That assumes the server offers TLS 1.3 (nginx's
//! default with OpenSSL 1.1.1 and later): where it does not, every browser
//! negotiates TLS 1.2 and reads as a mismatch. SECURITY.md lists this among
//! the deployment assumptions.

/// The verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Not over TLS (or nothing known about the handshake).
    None = 0,
    /// The User-Agent does not claim to be a mainstream browser.
    Other = 1,
    /// The handshake fits the claimed browser.
    Consistent = 2,
    /// The handshake cannot come from the claimed browser.
    Mismatch = 3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Family {
    /// Chrome, Edge, Opera, Brave, Vivaldi, Samsung Internet... on desktop
    /// or Android (BoringSSL, always GREASE).
    Chromium,
    /// Safari and every iOS browser (Apple's TLS stack, always GREASE).
    Apple,
    /// Firefox (NSS; no GREASE rule).
    Firefox,
    Other,
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn family(ua: &[u8]) -> Family {
    if !ua.starts_with(b"Mozilla/5.0 ") {
        return Family::Other;
    }
    let ios = contains(ua, b"iPhone") || contains(ua, b"iPad") || contains(ua, b"iPod");
    if ios {
        return Family::Apple;
    }
    if contains(ua, b"Firefox/") {
        return Family::Firefox;
    }
    if contains(ua, b"Chrome/") || contains(ua, b"Chromium/") {
        return Family::Chromium;
    }
    if contains(ua, b"Safari/") && contains(ua, b"Version/") && contains(ua, b"Macintosh") {
        return Family::Apple;
    }
    Family::Other
}

/// Whether nginx's `$ssl_ciphers` contains a GREASE value. nginx prints
/// ciphers it does not know as `0xXXXX`; GREASE values are `0x?a?a` with both
/// bytes equal.
fn has_grease(ciphers: &[u8]) -> bool {
    ciphers.split(|&b| b == b':').any(|c| {
        c.len() == 6
            && c[0] == b'0'
            && (c[1] | 0x20) == b'x'
            && (c[3] | 0x20) == b'a'
            && (c[5] | 0x20) == b'a'
            && (c[2] | 0x20) == (c[4] | 0x20)
    })
}

/// Assess a request. `ciphers` is `$ssl_ciphers` (empty without TLS) and
/// `protocol` is `$ssl_protocol`.
pub fn assess(user_agent: &[u8], ciphers: &[u8], protocol: &[u8]) -> Verdict {
    if ciphers.is_empty() {
        return Verdict::None;
    }
    let fam = family(user_agent);
    if fam == Family::Other {
        return Verdict::Other;
    }
    if protocol != b"TLSv1.3" {
        return Verdict::Mismatch;
    }
    if matches!(fam, Family::Chromium | Family::Apple) && !has_grease(ciphers) {
        return Verdict::Mismatch;
    }
    Verdict::Consistent
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHROME: &[u8] = b"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36";
    const SAFARI: &[u8] = b"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.1 Safari/605.1.15";
    const IOS_CHROME: &[u8] = b"Mozilla/5.0 (iPhone; CPU iPhone OS 26_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/156.0 Mobile/15E148 Safari/604.1";
    const FIREFOX: &[u8] = b"Mozilla/5.0 (X11; Linux x86_64; rv:146.0) Gecko/20100101 Firefox/146.0";
    const CHROME_CIPHERS: &[u8] = b"0x3a3a:TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:ECDHE-ECDSA-AES128-GCM-SHA256";
    const PYTHON_CIPHERS: &[u8] = b"TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:ECDHE-ECDSA-AES256-GCM-SHA384";

    #[test]
    fn families() {
        assert_eq!(family(CHROME), Family::Chromium);
        assert_eq!(family(SAFARI), Family::Apple);
        assert_eq!(family(IOS_CHROME), Family::Apple);
        assert_eq!(family(FIREFOX), Family::Firefox);
        assert_eq!(family(b"curl/8.14.1"), Family::Other);
        assert_eq!(family(b"python-requests/2.32"), Family::Other);
    }

    #[test]
    fn grease() {
        assert!(has_grease(CHROME_CIPHERS));
        assert!(has_grease(b"TLS_AES_128_GCM_SHA256:0xFAFA"));
        assert!(!has_grease(PYTHON_CIPHERS));
        assert!(!has_grease(b"0x3a4a:0x1301"));
        assert!(!has_grease(b""));
    }

    #[test]
    fn verdicts() {
        assert_eq!(assess(CHROME, b"", b""), Verdict::None);
        assert_eq!(assess(CHROME, CHROME_CIPHERS, b"TLSv1.3"), Verdict::Consistent);
        assert_eq!(assess(CHROME, PYTHON_CIPHERS, b"TLSv1.3"), Verdict::Mismatch);
        assert_eq!(assess(CHROME, CHROME_CIPHERS, b"TLSv1.2"), Verdict::Mismatch);
        assert_eq!(assess(IOS_CHROME, PYTHON_CIPHERS, b"TLSv1.3"), Verdict::Mismatch);
        assert_eq!(assess(FIREFOX, PYTHON_CIPHERS, b"TLSv1.3"), Verdict::Consistent);
        assert_eq!(assess(b"curl/8", PYTHON_CIPHERS, b"TLSv1.3"), Verdict::Other);
    }
}
