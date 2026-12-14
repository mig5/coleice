// SPDX-License-Identifier: AGPL-3.0-or-later
//! Gives each static asset a content-addressed file name, so browsers can
//! cache them forever and an upgrade never serves a stale script.

use sha2::{Digest, Sha256};
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

fn hashed_name(path: &str, stem: &str, ext: &str) -> String {
    println!("cargo:rerun-if-changed={path}");
    let body = fs::read(path).unwrap_or_else(|e| panic!("reading {path}: {e}"));
    let digest = Sha256::digest(&body);
    let mut hex = String::new();
    for b in &digest[..6] {
        let _ = write!(hex, "{b:02x}");
    }
    format!("{stem}.{hex}.{ext}")
}

fn main() {
    let solver = hashed_name("assets/solver.js", "solver", "js");
    let style = hashed_name("assets/style.css", "style", "css");
    println!("cargo:rerun-if-changed=assets/challenge.html");

    let out = Path::new(&env::var("OUT_DIR").expect("OUT_DIR")).join("asset_names.rs");
    let code = format!(
        "/// File name of the solver script.\n\
         pub const SOLVER_NAME: &str = {solver:?};\n\
         /// File name of the default stylesheet.\n\
         pub const STYLE_NAME: &str = {style:?};\n"
    );
    fs::write(out, code).expect("writing asset_names.rs");
}
