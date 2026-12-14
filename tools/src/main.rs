// SPDX-License-Identifier: AGPL-3.0-or-later
//! `coleice-reputation`: compile downloaded feeds into the database the
//! nginx module reads, and look addresses up in it.

use coleice::reputation::{build, flag_by_name, flag_list, score, Db};
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::process::exit;
use std::time::{SystemTime, UNIX_EPOCH};

const USAGE: &str = "usage:
  coleice-reputation compile --out FILE [--asn TSV] [--ranges FLAG=FILE]... [--asn-flags FLAG=FILE]...
  coleice-reputation lookup FILE ADDRESS...

FLAG is one of: cloud, hosting, tor, drop, search, ai.
--asn        iptoasn.com TSV (start, end, ASN, country, name)
--ranges     any text containing IP addresses or CIDRs (lists, CSV, JSON)
--asn-flags  ASN lists: lines \"64500\", \"AS64500 ...\" or JSON lines with \"asn\":64500
Unreadable inputs are skipped with a warning, so one failed download does
not stop the rest. The output is written atomically.";

fn die(msg: &str) -> ! {
    eprintln!("coleice-reputation: {msg}");
    exit(2)
}

fn read(path: &str) -> Option<String> {
    match fs::read(path) {
        Ok(b) => Some(String::from_utf8_lossy(&b).into_owned()),
        Err(e) => {
            eprintln!("coleice-reputation: warning: skipping {path}: {e}");
            None
        }
    }
}

fn flag_and_path(arg: &str) -> (u32, &str) {
    let (name, path) = arg.split_once('=').unwrap_or_else(|| die(&format!("expected FLAG=FILE, got {arg:?}")));
    let flag = flag_by_name(name).unwrap_or_else(|| die(&format!("unknown flag {name:?}")));
    (flag, path)
}

fn compile(args: &[String]) {
    let mut out = None;
    let mut b = build::Builder::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let v = it.next().unwrap_or_else(|| die(&format!("{a} needs a value")));
        match a.as_str() {
            "--out" => out = Some(v.clone()),
            "--asn" => {
                if let Some(t) = read(v) {
                    eprintln!("{v}: {} ASN ranges", b.add_asn_tsv(&t));
                }
            }
            "--ranges" => {
                let (flag, path) = flag_and_path(v);
                if let Some(t) = read(path) {
                    eprintln!("{path}: {} ranges", b.add_ranges(&t, flag));
                }
            }
            "--asn-flags" => {
                let (flag, path) = flag_and_path(v);
                if let Some(t) = read(path) {
                    eprintln!("{path}: {} ASNs", b.add_asn_flags(&t, flag));
                }
            }
            _ => die(USAGE),
        }
    }
    let out = out.unwrap_or_else(|| die(USAGE));
    let (v4, v6) = b.finish();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let bytes = build::write(&v4, &v6, now);
    let tmp = format!("{out}.tmp");
    if let Err(e) = fs::write(&tmp, &bytes).and_then(|_| fs::rename(&tmp, Path::new(&out))) {
        let _ = fs::remove_file(&tmp);
        die(&format!("writing {out}: {e}"));
    }
    eprintln!("{out}: {} IPv4 and {} IPv6 ranges, {} bytes", v4.len(), v6.len(), bytes.len());
}

fn lookup(args: &[String]) {
    let (file, addrs) = args.split_first().unwrap_or_else(|| die(USAGE));
    let bytes = fs::read(file).unwrap_or_else(|e| die(&format!("{file}: {e}")));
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
