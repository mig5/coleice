// SPDX-License-Identifier: AGPL-3.0-or-later
//! `coleice-reputation`: compile downloaded feeds into the database the
//! nginx module reads, and look addresses up in it.

use coleice::reputation::{build, flag, flag_by_name, flag_list, score, Db};
use std::fs;
use std::io::{Read, Write};
use std::net::IpAddr;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::exit;
use std::time::{SystemTime, UNIX_EPOCH};

const USAGE: &str = "usage:
  coleice-reputation compile --out FILE [--generated-at SECONDS] [--asn TSV] [--ranges FLAG=FILE]... [--asn-flags FLAG=FILE]...
  coleice-reputation lookup FILE ADDRESS...

FLAG is one of: cloud, hosting, tor, drop, search, ai.
--asn        iptoasn.com TSV (start, end, ASN, country, name)
--ranges     any text containing IP addresses or CIDRs (lists, CSV, JSON)
--asn-flags  ASN lists: lines \"64500\", \"AS64500 ...\" or JSON lines with \"asn\":64500
             (not search or ai)
--generated-at  the age of the oldest feed data, in Unix seconds (default: now)
Unreadable or oversized inputs (over 256 MiB or 2 million entries) are
skipped with a warning, so one failed download does not stop the rest.
search and ai ranges may not together cover more than a /16 (IPv4) or /32
(IPv6) block, nor one feed more than 262,144 IPv4 addresses or four IPv6
/32s; more is refused. The output is written atomically.";

/// Largest input file read, in bytes. The biggest real feed (iptoasn.com,
/// uncompressed) is about 30 MiB.
const MAX_INPUT: u64 = 256 * 1024 * 1024;

fn die(msg: &str) -> ! {
    eprintln!("coleice-reputation: {msg}");
    exit(2)
}

fn read(path: &str) -> Option<String> {
    let mut b = Vec::new();
    let res = fs::File::open(path).and_then(|f| f.take(MAX_INPUT + 1).read_to_end(&mut b));
    match res {
        Ok(_) if b.len() as u64 > MAX_INPUT => {
            eprintln!("coleice-reputation: warning: skipping {path}: larger than {MAX_INPUT} bytes");
            None
        }
        Ok(_) => Some(match String::from_utf8(b) {
            Ok(s) => s,
            Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
        }),
        Err(e) => {
            eprintln!("coleice-reputation: warning: skipping {path}: {e}");
            None
        }
    }
}

/// Write `bytes` to `out` atomically: a fresh temporary file next to it
/// (never following a link left there), then a rename.
fn write_atomically(out: &str, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = format!("{out}.tmp");
    match fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let res = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(&tmp)
        .and_then(|mut f| {
            f.write_all(bytes)?;
            f.sync_all()
        })
        .and_then(|_| fs::rename(&tmp, Path::new(out)));
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

fn flag_and_path(arg: &str) -> (u32, &str) {
    let (name, path) = arg.split_once('=').unwrap_or_else(|| die(&format!("expected FLAG=FILE, got {arg:?}")));
    let flag = flag_by_name(name).unwrap_or_else(|| die(&format!("unknown flag {name:?}")));
    (flag, path)
}

fn compile(args: &[String]) {
    let mut out = None;
    let mut generated_at: Option<u64> = None;
    let mut b = build::Builder::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let v = it.next().unwrap_or_else(|| die(&format!("{a} needs a value")));
        let (path, taken) = match a.as_str() {
            "--out" => {
                out = Some(v.clone());
                continue;
            }
            "--generated-at" => {
                generated_at = Some(v.parse().unwrap_or_else(|_| die("--generated-at needs Unix seconds")));
                continue;
            }
            "--asn" => {
                b.begin_input();
                (v.as_str(), read(v).map(|t| format!("{} ASN ranges", b.add_asn_tsv(&t))))
            }
            "--ranges" => {
                let (flag, path) = flag_and_path(v);
                b.begin_input();
                let before = b.too_broad();
                let taken = read(path).map(|t| format!("{} ranges", b.add_ranges(&t, flag)));
                let refused = b.too_broad() - before;
                if refused > 0 {
                    eprintln!(
                        "coleice-reputation: warning: {path}: refused {refused} ranges: crawler ranges may not cover \
                         more than a /{} (IPv4) or /{} (IPv6) block, nor more than {} IPv4 addresses per feed",
                        build::MIN_CRAWLER_PREFIX_V4,
                        build::MIN_CRAWLER_PREFIX_V6,
                        build::MAX_CRAWLER_ADDRS_V4
                    );
                }
                (path, taken)
            }
            "--asn-flags" => {
                let (flag, path) = flag_and_path(v);
                if flag & (flag::SEARCH | flag::AI) != 0 {
                    die("search and ai cannot be given to whole ASNs");
                }
                b.begin_input();
                (path, read(path).map(|t| format!("{} ASNs", b.add_asn_flags(&t, flag))))
            }
            _ => die(USAGE),
        };
        if !b.end_input() {
            eprintln!(
                "coleice-reputation: warning: skipping {path}: more than {} entries, or the database \
                 would grow past what nginx loads ({} bytes)",
                build::MAX_RANGES_PER_INPUT,
                coleice::reputation::MAX_DB_BYTES
            );
        } else if let Some(t) = taken {
            eprintln!("{path}: {t}");
        }
    }
    let out = out.unwrap_or_else(|| die(USAGE));
    let wide = b.enforce_crawler_bounds();
    if wide > 0 {
        eprintln!(
            "coleice-reputation: warning: dropped the crawler flag of {wide} ranges that together cover \
             more than a /{} (IPv4) or /{} (IPv6) block",
            build::MIN_CRAWLER_PREFIX_V4,
            build::MIN_CRAWLER_PREFIX_V6
        );
    }
    let (v4, v6) = b.finish();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    // The age of the oldest feed data, if the caller knows it; never later
    // than now.
    let stamp = generated_at.map_or(now, |g| g.min(now));
    let bytes = build::write(&v4, &v6, stamp);
    if bytes.len() > coleice::reputation::MAX_DB_BYTES {
        die(&format!(
            "{} bytes is more than nginx loads ({}); keeping the previous {out}",
            bytes.len(),
            coleice::reputation::MAX_DB_BYTES
        ));
    }
    if let Err(e) = write_atomically(&out, &bytes) {
        die(&format!("writing {out}: {e}"));
    }
    eprintln!("{out}: {} IPv4 and {} IPv6 ranges, {} bytes", v4.len(), v6.len(), bytes.len());
}

fn lookup(args: &[String]) {
    let (file, addrs) = args.split_first().unwrap_or_else(|| die(USAGE));
    // No more than nginx would load: the file belongs to the updater's user.
    let max = coleice::reputation::MAX_DB_BYTES as u64;
    // A regular file only, judged on what was opened: opened without
    // blocking (a FIFO would) and without following a final symlink (one
    // to a device would be opened, by root if root runs this).
    let mut bytes = Vec::new();
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(file)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                std::io::Error::new(std::io::ErrorKind::Other, "a symbolic link; give the file itself")
            } else {
                e
            }
        })
        .and_then(|f| {
            if !f.metadata()?.is_file() {
                return Err(std::io::Error::new(std::io::ErrorKind::Other, "not a regular file"));
            }
            f.take(max + 1).read_to_end(&mut bytes)
        })
        .unwrap_or_else(|e| die(&format!("{file}: {e}")));
    if bytes.len() as u64 > max {
        die(&format!("{file}: larger than nginx loads ({max} bytes)"));
    }
    let db = Db::open(&bytes).unwrap_or_else(|| die(&format!("{file}: not a Coleice reputation database")));
    for a in addrs {
        let ip: IpAddr = a.parse().unwrap_or_else(|_| die(&format!("not an address: {a}")));
        let e = db.lookup(ip);
        let flags = flag_list(e.flags);
        println!("{a} asn={} flags={} score={}", e.asn, if flags.is_empty() { "-" } else { &flags }, score(e.flags));
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("compile") => compile(&args[1..]),
        Some("lookup") => lookup(&args[1..]),
        _ => die(USAGE),
    }
}
