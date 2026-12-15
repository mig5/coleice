// SPDX-License-Identifier: AGPL-3.0-or-later
//! The C interface used by the nginx glue. See `ngx/coleice.h`.
//!
//! Only plain bytes cross this boundary: no nginx structures, no Rust-owned
//! memory. Output is copied into memory obtained from the caller's allocator
//! (an nginx request pool), so there is nothing to free on either side.

use std::ffi::c_void;
use std::ptr;

use crate::assets;
use crate::client::Client;
use crate::keys::KeySet;
use crate::page;
use crate::reputation;
use crate::tls;
use crate::token::{CLEARANCE_ID_LEN, NONCE_LEN};
use crate::verify::{self, Outcome, PageError};

/// Borrowed bytes.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Slice {
    data: *const u8,
    len: usize,
}

impl Slice {
    #[cfg(test)]
    const EMPTY: Slice = Slice { data: ptr::null(), len: 0 };

    fn from_static(s: &'static [u8]) -> Slice {
        Slice { data: s.as_ptr(), len: s.len() }
    }

    /// # Safety
    /// `data` must be null or point to `len` readable bytes that outlive `'a`.
    unsafe fn bytes<'a>(self) -> &'a [u8] {
        if self.data.is_null() || self.len == 0 {
            &[]
        } else {
            // SAFETY: guaranteed by the caller.
            unsafe { std::slice::from_raw_parts(self.data, self.len) }
        }
    }
}

/// Output bytes, allocated by the caller's allocator.
#[repr(C)]
pub struct Buf {
    data: *mut u8,
    len: usize,
}

/// The caller's allocator: returns `size` writable bytes or null.
pub type AllocFn = Option<unsafe extern "C" fn(ctx: *mut c_void, size: usize) -> *mut c_void>;

/// The request properties a token is bound to.
#[repr(C)]
pub struct CClient {
    addr: Slice,
    user_agent: Slice,
    host: Slice,
    v4_prefix: u8,
    v6_prefix: u8,
}

/// Values for a challenge page.
#[repr(C)]
pub struct CPage {
    now: u64,
    difficulty: u8,
    cost: u8,
    random: [u8; NONCE_LEN],
    return_uri: Slice,
    template: Slice,
    prefix: Slice,
    host: Slice,
    request_id: Slice,
}

/// What a valid clearance tells the caller.
#[repr(C)]
pub struct CClearance {
    id: [u8; CLEARANCE_ID_LEN],
    flags: u8,
    expires_at: u64,
    issued_at: u64,
    difficulty: u8,
    cost: u8,
}

/// A static asset.
#[repr(C)]
pub struct CAsset {
    content_type: Slice,
    body: Slice,
}

/// Opaque key set.
pub struct ColeiceKeys(KeySet);

const OK: i32 = 0;
const RETRY: i32 = 1;
const INVALID: i32 = 2;
const ERROR: i32 = -1;

/// # Safety
/// `c` must point to a valid `CClient` whose slices outlive `'a`.
unsafe fn client<'a>(c: *const CClient) -> Option<Client<'a>> {
    // SAFETY: guaranteed by the caller.
    let c = unsafe { c.as_ref()? };
    Some(Client {
        // SAFETY: guaranteed by the caller.
        addr: unsafe { c.addr.bytes() },
        // SAFETY: guaranteed by the caller.
        user_agent: unsafe { c.user_agent.bytes() },
        // SAFETY: guaranteed by the caller.
        host: unsafe { c.host.bytes() },
        v4_prefix: c.v4_prefix,
        v6_prefix: c.v6_prefix,
    })
}

/// Copy `bytes` into caller-allocated memory.
///
/// # Safety
/// `alloc` must return null or `size` writable bytes; `out` must be null or
/// valid for writes.
unsafe fn emit(bytes: &[u8], alloc: AllocFn, ctx: *mut c_void, out: *mut Buf) -> bool {
    let (alloc, out) = match (alloc, unsafe { out.as_mut() }) {
        (Some(a), Some(o)) => (a, o),
        _ => return false,
    };
    // SAFETY: guaranteed by the caller. Never ask for zero bytes.
    let p = unsafe { alloc(ctx, bytes.len().max(1)) } as *mut u8;
    if p.is_null() {
        return false;
    }
    // SAFETY: `p` has room for `bytes.len()` bytes and cannot overlap `bytes`.
    unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), p, bytes.len()) };
    out.data = p;
    out.len = bytes.len();
    true
}

/// Create an empty key set. Free it with `coleice_keys_free`.
#[no_mangle]
pub extern "C" fn coleice_keys_new() -> *mut ColeiceKeys {
    Box::into_raw(Box::new(ColeiceKeys(KeySet::new())))
}

/// Add a secret: 0 on success, 1 if too short, 2 if too long, -1 on bad
/// arguments.
///
/// # Safety
/// `keys` must come from `coleice_keys_new`; `secret` must be readable.
#[no_mangle]
pub unsafe extern "C" fn coleice_keys_add(keys: *mut ColeiceKeys, secret: Slice) -> i32 {
    // SAFETY: guaranteed by the caller.
    let keys = match unsafe { keys.as_mut() } {
        Some(k) => k,
        None => return ERROR,
    };
    // SAFETY: guaranteed by the caller.
    match keys.0.add(unsafe { secret.bytes() }) {
        Ok(()) => OK,
        Err(crate::keys::KeyError::TooShort) => 1,
        Err(crate::keys::KeyError::TooLong) => 2,
    }
}

/// Free a key set. Null is ignored.
///
/// # Safety
/// `keys` must be null or come from `coleice_keys_new`, and not be used again.
#[no_mangle]
pub unsafe extern "C" fn coleice_keys_free(keys: *mut ColeiceKeys) {
    if !keys.is_null() {
        // SAFETY: guaranteed by the caller.
        drop(unsafe { Box::from_raw(keys) });
    }
}

/// 1 if `cookie` is a valid clearance for this client at `now` (and `info`,
/// if not null, is filled in), else 0.
///
/// # Safety
/// All pointers must be valid as described in `coleice.h`.
#[no_mangle]
pub unsafe extern "C" fn coleice_clearance_check(
    keys: *const ColeiceKeys,
    c: *const CClient,
    cookie: Slice,
    now: u64,
    info: *mut CClearance,
) -> i32 {
    // SAFETY: guaranteed by the caller.
    let (keys, client) = match (unsafe { keys.as_ref() }, unsafe { client(c) }) {
        (Some(k), Some(c)) => (k, c),
        _ => return 0,
    };
    // SAFETY: guaranteed by the caller.
    match verify::clearance(&keys.0, &client, unsafe { cookie.bytes() }, now) {
        Some(ci) => {
            // SAFETY: guaranteed by the caller.
            if let Some(out) = unsafe { info.as_mut() } {
                *out = CClearance {
                    id: ci.id,
                    flags: ci.flags,
                    expires_at: ci.expires_at,
                    issued_at: ci.issued_at,
                    difficulty: ci.difficulty,
                    cost: ci.cost,
                };
            }
            1
        }
        None => 0,
    }
}

/// Whether the TLS handshake fits the claimed browser: 0 none, 1 other,
/// 2 consistent, 3 mismatch.
///
/// # Safety
/// The slices must be readable.
#[no_mangle]
pub unsafe extern "C" fn coleice_tls_assess(user_agent: Slice, ciphers: Slice, protocol: Slice) -> i32 {
    // SAFETY: guaranteed by the caller.
    unsafe { tls::assess(user_agent.bytes(), ciphers.bytes(), protocol.bytes()) as i32 }
}

/// Issue a challenge and render its page into `out`. 0 on success, 2 if the
/// template is invalid, -1 on any other failure.
///
/// # Safety
/// All pointers must be valid as described in `coleice.h`.
#[no_mangle]
pub unsafe extern "C" fn coleice_challenge_page(
    keys: *const ColeiceKeys,
    c: *const CClient,
    p: *const CPage,
    alloc: AllocFn,
    alloc_ctx: *mut c_void,
    out: *mut Buf,
) -> i32 {
    // SAFETY: guaranteed by the caller.
    let (keys, client, p) = match (unsafe { keys.as_ref() }, unsafe { client(c) }, unsafe { p.as_ref() }) {
        (Some(k), Some(c), Some(p)) => (k, c, p),
        _ => return ERROR,
    };
    // SAFETY: guaranteed by the caller.
    let template = unsafe { p.template.bytes() };
    // SAFETY: guaranteed by the caller.
    let req = unsafe {
        verify::Request {
            now: p.now,
            difficulty: p.difficulty,
            cost: p.cost,
            random: p.random,
            return_uri: p.return_uri.bytes(),
            template: if template.is_empty() { None } else { Some(template) },
            prefix: p.prefix.bytes(),
            host: p.host.bytes(),
            request_id: p.request_id.bytes(),
        }
    };
    match verify::challenge_page(&keys.0, &client, &req) {
        // SAFETY: guaranteed by the caller.
        Ok(html) => {
            if unsafe { emit(&html, alloc, alloc_ctx, out) } {
                OK
            } else {
                ERROR
            }
        }
        Err(PageError::Template(_)) => INVALID,
        Err(PageError::NoKey) => ERROR,
    }
}

/// Check a verify request body.
///
/// Returns 0 (cleared: `cookie`, `location` and `probes_ok` set), 1 (retry:
/// `location` set), 2 (invalid: `reason` set to a static message) or -1
/// (failure). With `enforce_probes` non-zero, a wrong probe answer is invalid.
///
/// # Safety
/// All pointers must be valid as described in `coleice.h`.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn coleice_verify(
    keys: *const ColeiceKeys,
    c: *const CClient,
    body: Slice,
    now: u64,
    ttl: u64,
    enforce_probes: u8,
    alloc: AllocFn,
    alloc_ctx: *mut c_void,
    cookie: *mut Buf,
    location: *mut Buf,
    probes_ok: *mut u8,
    reason: *mut Slice,
) -> i32 {
    // SAFETY: guaranteed by the caller.
    let (keys, client) = match (unsafe { keys.as_ref() }, unsafe { client(c) }) {
        (Some(k), Some(c)) => (k, c),
        _ => return ERROR,
    };
    // SAFETY: guaranteed by the caller.
    match verify::verify(&keys.0, &client, unsafe { body.bytes() }, now, ttl, enforce_probes != 0) {
        Outcome::Cleared { cookie: value, location: loc, probes_ok: ok } => {
            // SAFETY: guaranteed by the caller.
            if let Some(out) = unsafe { probes_ok.as_mut() } {
                *out = u8::from(ok);
            }
            // SAFETY: guaranteed by the caller.
            let ok = unsafe {
                emit(value.as_bytes(), alloc, alloc_ctx, cookie) && emit(&loc, alloc, alloc_ctx, location)
            };
            if ok {
                OK
            } else {
                ERROR
            }
        }
        Outcome::Retry { location: loc } => {
            // SAFETY: guaranteed by the caller.
            if unsafe { emit(&loc, alloc, alloc_ctx, location) } {
                RETRY
            } else {
                ERROR
            }
        }
        Outcome::Invalid(r) => {
            // SAFETY: guaranteed by the caller.
            if let Some(out) = unsafe { reason.as_mut() } {
                *out = Slice::from_static(r.message().as_bytes());
            }
            INVALID
        }
    }
}

/// 1 if verifying `body` would cost a memory-hard proof-of-work attempt
/// (it passes the form, MAC, age and binding checks), with `id` set to the
/// id of the clearance it would earn; else 0.
///
/// # Safety
/// `keys` and `c` must be valid or null; `body` must be readable; `id` must
/// be null or writable.
#[no_mangle]
pub unsafe extern "C" fn coleice_verify_needs_work(
    keys: *const ColeiceKeys,
    c: *const CClient,
    body: Slice,
    now: u64,
    id: *mut [u8; CLEARANCE_ID_LEN],
) -> i32 {
    // SAFETY: guaranteed by the caller.
    let (keys, client) = match (unsafe { keys.as_ref() }, unsafe { client(c) }) {
        (Some(k), Some(c)) => (k, c),
        _ => return 0,
    };
    // SAFETY: guaranteed by the caller.
    match verify::needs_work(&keys.0, &client, unsafe { body.bytes() }, now) {
        Some(nonce) => {
            // SAFETY: guaranteed by the caller.
            if let Some(out) = unsafe { id.as_mut() } {
                *out = nonce;
            }
            1
        }
        None => 0,
    }
}

/// 0 if `template` is valid; otherwise 2, with `reason` set to a static
/// message.
///
/// # Safety
/// `template` must be readable; `reason` must be null or writable.
#[no_mangle]
pub unsafe extern "C" fn coleice_template_check(template: Slice, reason: *mut Slice) -> i32 {
    // SAFETY: guaranteed by the caller.
    match page::check(unsafe { template.bytes() }) {
        Ok(()) => OK,
        Err(e) => {
            // SAFETY: guaranteed by the caller.
            if let Some(out) = unsafe { reason.as_mut() } {
                *out = Slice::from_static(e.message().as_bytes());
            }
            INVALID
        }
    }
}

/// Find a static asset by file name: 1 and `out` set if found, else 0.
///
/// # Safety
/// `name` must be readable; `out` must be null or writable.
#[no_mangle]
pub unsafe extern "C" fn coleice_asset_find(name: Slice, out: *mut CAsset) -> i32 {
    // SAFETY: guaranteed by the caller.
    let (asset, out) = match (assets::find(unsafe { name.bytes() }), unsafe { out.as_mut() }) {
        (Some(a), Some(o)) => (a, o),
        _ => return 0,
    };
    out.content_type = Slice::from_static(asset.content_type.as_bytes());
    out.body = Slice::from_static(asset.body);
    1
}

/// What the reputation database says about an address.
#[repr(C)]
pub struct CRep {
    asn: u32,
    flags: u32,
}

/// 1 if `db` is a valid reputation database, else 0.
///
/// # Safety
/// `db` must be readable.
#[no_mangle]
pub unsafe extern "C" fn coleice_reputation_valid(db: Slice) -> i32 {
    // SAFETY: guaranteed by the caller.
    i32::from(reputation::Db::open(unsafe { db.bytes() }).is_some())
}

/// When `db` was compiled, in Unix seconds; 0 if it is not valid.
///
/// # Safety
/// `db` must be readable.
#[no_mangle]
pub unsafe extern "C" fn coleice_reputation_generated_at(db: Slice) -> u64 {
    // SAFETY: guaranteed by the caller.
    reputation::Db::open(unsafe { db.bytes() }).map_or(0, |d| d.generated_at)
}

/// Look `addr` (4 or 16 raw bytes) up in `db`: 1 and `out` set if `db` is
/// valid (an unknown address gives zeros), else 0.
///
/// # Safety
/// The slices must be readable; `out` must be null or writable.
#[no_mangle]
pub unsafe extern "C" fn coleice_reputation_lookup(db: Slice, addr: Slice, out: *mut CRep) -> i32 {
    // SAFETY: guaranteed by the caller.
    let (db, out) = match (reputation::Db::open(unsafe { db.bytes() }), unsafe { out.as_mut() }) {
        (Some(d), Some(o)) => (d, o),
        _ => return 0,
    };
    // SAFETY: guaranteed by the caller.
    let e = db.lookup_bytes(unsafe { addr.bytes() });
    *out = CRep { asn: e.asn, flags: e.flags };
    1
}

/// The 0 to 100 weight for a set of reputation flags.
#[no_mangle]
pub extern "C" fn coleice_reputation_score(flags: u32) -> u32 {
    reputation::score(flags)
}

/// The name of reputation flag `bit` (0-based), or an empty slice.
#[no_mangle]
pub extern "C" fn coleice_reputation_flag_name(bit: u32) -> Slice {
    match reputation::FLAG_NAMES.iter().find(|(_, f)| *f == 1u32.checked_shl(bit).unwrap_or(0)) {
        Some((n, _)) => Slice::from_static(n.as_bytes()),
        None => Slice { data: ptr::null(), len: 0 },
    }
}

/// The Content-Security-Policy for challenge pages.
#[no_mangle]
pub extern "C" fn coleice_page_csp() -> Slice {
    Slice::from_static(assets::PAGE_CSP.as_bytes())
}

/// The Content-Security-Policy for assets.
#[no_mangle]
pub extern "C" fn coleice_asset_csp() -> Slice {
    Slice::from_static(assets::ASSET_CSP.as_bytes())
}

/// The library version.
#[no_mangle]
pub extern "C" fn coleice_version() -> Slice {
    Slice::from_static(crate::VERSION.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    unsafe extern "C" fn test_alloc(_ctx: *mut c_void, size: usize) -> *mut c_void {
        // Leaked on purpose; tests are short-lived.
        Box::leak(vec![0u8; size].into_boxed_slice()).as_mut_ptr() as *mut c_void
    }

    fn slice(b: &[u8]) -> Slice {
        Slice { data: b.as_ptr(), len: b.len() }
    }

    #[test]
    fn round_trip_through_c_interface() {
        let keys = coleice_keys_new();
        unsafe {
            assert_eq!(coleice_keys_add(keys, slice(b"short")), 1);
            assert_eq!(coleice_keys_add(keys, slice(&[b'k'; 40])), 0);
            assert_eq!(coleice_keys_add(ptr::null_mut(), slice(&[b'k'; 40])), ERROR);

            let addr = [192u8, 0, 2, 1];
            let ua = b"UA";
            let c = CClient {
                addr: slice(&addr),
                user_agent: slice(ua),
                host: slice(b"h"),
                v4_prefix: 24,
                v6_prefix: 64,
            };
            let p = CPage {
                now: 1000,
                difficulty: 4,
                cost: 0,
                random: [1; NONCE_LEN],
                return_uri: slice(b"/x"),
                template: Slice::EMPTY,
                prefix: slice(b"/_coleice/"),
                host: slice(b"h"),
                request_id: slice(b"r"),
            };
            let mut html = Buf { data: ptr::null_mut(), len: 0 };
            assert_eq!(coleice_challenge_page(keys, &c, &p, Some(test_alloc), ptr::null_mut(), &mut html), OK);
            let html = std::str::from_utf8(std::slice::from_raw_parts(html.data, html.len)).unwrap();
            let start = html.find("name=\"c\" value=\"").unwrap() + 16;
            let chal = &html[start..start + html[start..].find('"').unwrap()];
            let sealed = crate::token::decode(chal.as_bytes(), 4096).unwrap();
            // Answer the probes wrongly: accepted, since they are not enforced here.
            let n = crate::pow::solve(&crate::pow::prefix(&sealed, b"0"), 4, 0);
            let body = format!("c={chal}&n={n}&r=0");

            let mut cookie = Buf { data: ptr::null_mut(), len: 0 };
            let mut loc = Buf { data: ptr::null_mut(), len: 0 };
            let mut reason = Slice::EMPTY;
            let mut ok = 9u8;
            let rc = coleice_verify(
                keys, &c, slice(body.as_bytes()), 1001, 60, 0, Some(test_alloc), ptr::null_mut(),
                &mut cookie, &mut loc, &mut ok, &mut reason,
            );
            assert_eq!(rc, OK);
            assert_eq!(ok, 0);
            assert_eq!(std::slice::from_raw_parts(loc.data, loc.len), b"/x");
            let cookie_bytes = std::slice::from_raw_parts(cookie.data, cookie.len);
            let mut info = CClearance {
                id: [0; CLEARANCE_ID_LEN],
                flags: 9,
                expires_at: 0,
                issued_at: 0,
                difficulty: 0,
                cost: 9,
            };
            assert_eq!(coleice_clearance_check(keys, &c, slice(cookie_bytes), 1002, &mut info), 1);
            assert_eq!((info.flags, info.expires_at, info.issued_at), (0, 1061, 1001));
            assert_eq!((info.difficulty, info.cost), (4, 0));
            assert_ne!(info.id, [0; CLEARANCE_ID_LEN]);
            assert_eq!(coleice_clearance_check(keys, &c, slice(cookie_bytes), 2000, ptr::null_mut()), 0);
            assert_eq!(coleice_clearance_check(ptr::null(), &c, slice(cookie_bytes), 1002, ptr::null_mut()), 0);

            let rc = coleice_verify(
                keys, &c, slice(body.as_bytes()), 1001, 60, 1, Some(test_alloc), ptr::null_mut(),
                &mut cookie, &mut loc, &mut ok, &mut reason,
            );
            assert_eq!(rc, INVALID);
            assert_eq!(reason.bytes(), b"wrong browser probe answer");

            let rc = coleice_verify(
                keys, &c, slice(b"junk"), 1001, 60, 0, Some(test_alloc), ptr::null_mut(),
                &mut cookie, &mut loc, &mut ok, &mut reason,
            );
            assert_eq!(rc, INVALID);
            assert_eq!(reason.bytes(), b"malformed form");

            // No allocator: failure, not a crash.
            let mut out = Buf { data: ptr::null_mut(), len: 0 };
            assert_eq!(coleice_challenge_page(keys, &c, &p, None, ptr::null_mut(), &mut out), ERROR);

            let mut why = Slice::EMPTY;
            assert_eq!(coleice_template_check(slice(b"nothing"), &mut why), INVALID);
            assert!(!why.bytes().is_empty());
            assert_eq!(coleice_template_check(slice(b"{{coleice}}"), ptr::null_mut()), OK);

            let mut asset = CAsset { content_type: Slice::EMPTY, body: Slice::EMPTY };
            assert_eq!(coleice_asset_find(slice(assets::SOLVER.name.as_bytes()), &mut asset), 1);
            assert!(asset.content_type.bytes().starts_with(b"text/javascript"));
            assert_eq!(coleice_asset_find(slice(b"nope"), &mut asset), 0);

            coleice_keys_free(keys);
            coleice_keys_free(ptr::null_mut());
        }
        assert_ne!(coleice_page_csp().len, 0);
        let none = Slice { data: ptr::null(), len: 0 };
        assert_eq!(unsafe { coleice_tls_assess(slice(b"curl/8"), slice(b"TLS_AES_128_GCM_SHA256"), none) }, 1);
        assert_eq!(unsafe { coleice_version().bytes() }, crate::VERSION.as_bytes());
    }
}
