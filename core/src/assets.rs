// SPDX-License-Identifier: AGPL-3.0-or-later
//! Static files served under the module's path prefix, and the policies that
//! go with them.
//!
//! Nothing is inlined into the challenge page: the script and stylesheet are
//! same-origin files. The page therefore works under the site's own
//! Content-Security-Policy as long as that policy allows `'self'`, and the
//! page's own policy needs no `'unsafe-inline'`, nonces or hashes.

include!(concat!(env!("OUT_DIR"), "/asset_names.rs"));

/// A file served by the module.
#[derive(Debug)]
pub struct Asset {
    /// Content-addressed file name, e.g. `solver.0123456789ab.js`.
    pub name: &'static str,
    /// Value for the Content-Type header.
    pub content_type: &'static str,
    /// File contents.
    pub body: &'static [u8],
}

/// The browser solver. The same file runs as the page script and the worker.
pub const SOLVER: Asset = Asset {
    name: SOLVER_NAME,
    content_type: "text/javascript; charset=utf-8",
    body: include_bytes!("../assets/solver.js"),
};

/// The default stylesheet.
pub const STYLE: Asset = Asset {
    name: STYLE_NAME,
    content_type: "text/css; charset=utf-8",
    body: include_bytes!("../assets/style.css"),
};

/// Every asset.
pub const ALL: [Asset; 2] = [SOLVER, STYLE];

/// The built-in challenge page template.
pub const DEFAULT_TEMPLATE: &str = include_str!("../assets/challenge.html");

/// Content-Security-Policy sent with the challenge page.
pub const PAGE_CSP: &str = "default-src 'none'; script-src 'self'; worker-src 'self'; \
child-src 'self'; style-src 'self'; img-src 'self' data:; form-action 'self'; \
base-uri 'none'; frame-ancestors 'none'";

/// Content-Security-Policy sent with assets (it governs the worker).
pub const ASSET_CSP: &str = "default-src 'none'";

/// Look up an asset by file name.
pub fn find(name: &[u8]) -> Option<&'static Asset> {
    ALL.iter().find(|a| a.name.as_bytes() == name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_hashed_and_found() {
        assert!(SOLVER.name.starts_with("solver.") && SOLVER.name.ends_with(".js"));
        assert_eq!(SOLVER.name.len(), "solver.".len() + 12 + ".js".len());
        assert!(find(SOLVER.name.as_bytes()).is_some());
        assert!(find(STYLE.name.as_bytes()).is_some());
        assert!(find(b"solver.js").is_none());
        assert!(find(b"").is_none());
    }

    #[test]
    fn policies_never_allow_inline_code() {
        for p in [PAGE_CSP, ASSET_CSP] {
            assert!(!p.contains("unsafe"));
            assert!(!p.contains("blob:"));
        }
    }
}
