// SPDX-License-Identifier: AGPL-3.0-or-later
//! Challenge page templates.
//!
//! A template is HTML with `{{name}}` placeholders:
//!
//! - `{{coleice}}` (required, exactly once): the challenge form and script.
//! - `{{stylesheet}}`: URL of the default stylesheet.
//! - `{{host}}`: the requested host name.
//! - `{{request_id}}`: nginx's `$request_id`, for support requests.
//!
//! Every substituted value is HTML-escaped. The page is served with a strict
//! Content-Security-Policy, so templates cannot run inline scripts or load
//! resources from other origins.

use crate::assets;

/// Why a template was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TemplateError {
    /// `{{coleice}}` is missing.
    MissingColeice,
    /// `{{coleice}}` appears more than once.
    DuplicateColeice,
    /// A placeholder name is not one of the known ones.
    UnknownPlaceholder,
    /// A `{{` has no matching `}}`.
    Unterminated,
}

impl TemplateError {
    /// A message for the nginx error log.
    pub fn message(self) -> &'static str {
        match self {
            TemplateError::MissingColeice => "the template has no {{coleice}} placeholder",
            TemplateError::DuplicateColeice => "the template has more than one {{coleice}} placeholder",
            TemplateError::UnknownPlaceholder => {
                "the template has an unknown placeholder; known ones are \
                 {{coleice}}, {{stylesheet}}, {{host}} and {{request_id}}"
            }
            TemplateError::Unterminated => "the template has a \"{{\" without a matching \"}}\"",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Slot {
    Coleice,
    Stylesheet,
    Host,
    RequestId,
}

enum Part<'a> {
    Text(&'a [u8]),
    Slot(Slot),
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn parse(tpl: &[u8]) -> Result<Vec<Part<'_>>, TemplateError> {
    let mut parts = Vec::new();
    let mut rest = tpl;
    let mut coleice = 0;
    while let Some(start) = find(rest, b"{{") {
        parts.push(Part::Text(&rest[..start]));
        let after = &rest[start + 2..];
        let end = find(after, b"}}").ok_or(TemplateError::Unterminated)?;
        let slot = match &after[..end] {
            b"coleice" => {
                coleice += 1;
                Slot::Coleice
            }
            b"stylesheet" => Slot::Stylesheet,
            b"host" => Slot::Host,
            b"request_id" => Slot::RequestId,
            _ => return Err(TemplateError::UnknownPlaceholder),
        };
        parts.push(Part::Slot(slot));
        rest = &after[end + 2..];
    }
    parts.push(Part::Text(rest));
    match coleice {
        0 => Err(TemplateError::MissingColeice),
        1 => Ok(parts),
        _ => Err(TemplateError::DuplicateColeice),
    }
}

/// Check a template without rendering it.
pub fn check(tpl: &[u8]) -> Result<(), TemplateError> {
    parse(tpl).map(|_| ())
}

/// Append `s` to `out`, escaped for HTML text and quoted attributes.
pub fn escape_into(out: &mut Vec<u8>, s: &[u8]) {
    for &b in s {
        match b {
            b'&' => out.extend_from_slice(b"&amp;"),
            b'<' => out.extend_from_slice(b"&lt;"),
            b'>' => out.extend_from_slice(b"&gt;"),
            b'"' => out.extend_from_slice(b"&quot;"),
            b'\'' => out.extend_from_slice(b"&#39;"),
            // Harmless in text, and keeps a value placed in an unquoted
            // attribute by a custom template from starting another one.
            b'`' => out.extend_from_slice(b"&#96;"),
            b'=' => out.extend_from_slice(b"&#61;"),
            b' ' => out.extend_from_slice(b"&#32;"),
            b'\t' => out.extend_from_slice(b"&#9;"),
            b'\n' => out.extend_from_slice(b"&#10;"),
            b'\x0c' => out.extend_from_slice(b"&#12;"),
            b'\r' => out.extend_from_slice(b"&#13;"),
            _ => out.push(b),
        }
    }
}

/// Values for one rendered page.
pub struct Page<'a> {
    /// The template, or `None` for the built-in one.
    pub template: Option<&'a [u8]>,
    /// Path prefix of the module's endpoints, ending in `/`.
    pub prefix: &'a [u8],
    /// The requested host.
    pub host: &'a [u8],
    /// nginx's `$request_id`.
    pub request_id: &'a [u8],
    /// The sealed challenge, base64url encoded.
    pub challenge: &'a str,
    /// The encoded browser probes for this challenge.
    pub probes: &'a str,
    /// Required leading zero bits.
    pub difficulty: u8,
    /// Memory cost per attempt.
    pub cost: u8,
}

/// Render a page. Fails only if the template is invalid.
pub fn render(p: &Page<'_>) -> Result<Vec<u8>, TemplateError> {
    let tpl = p.template.unwrap_or(assets::DEFAULT_TEMPLATE.as_bytes());
    let parts = parse(tpl)?;
    let mut out = Vec::with_capacity(tpl.len() + 1024);
    for part in parts {
        match part {
            Part::Text(t) => out.extend_from_slice(t),
            Part::Slot(Slot::Host) => escape_into(&mut out, p.host),
            Part::Slot(Slot::RequestId) => escape_into(&mut out, p.request_id),
            Part::Slot(Slot::Stylesheet) => {
                escape_into(&mut out, p.prefix);
                out.extend_from_slice(assets::STYLE.name.as_bytes());
            }
            Part::Slot(Slot::Coleice) => {
                out.extend_from_slice(b"<form id=\"coleice-form\" method=\"post\" action=\"");
                escape_into(&mut out, p.prefix);
                out.extend_from_slice(b"verify\" data-probe=\"");
                escape_into(&mut out, p.probes.as_bytes());
                out.extend_from_slice(b"\" data-difficulty=\"");
                out.extend_from_slice(p.difficulty.to_string().as_bytes());
                out.extend_from_slice(b"\" data-cost=\"");
                out.extend_from_slice(p.cost.to_string().as_bytes());
                out.extend_from_slice(b"\" hidden><input type=\"hidden\" name=\"c\" value=\"");
                out.extend_from_slice(p.challenge.as_bytes());
                out.extend_from_slice(b"\"><input type=\"hidden\" name=\"n\" value=\"\"><input type=\"hidden\" name=\"r\" value=\"\"></form><script src=\"");
                escape_into(&mut out, p.prefix);
                out.extend_from_slice(assets::SOLVER.name.as_bytes());
                out.extend_from_slice(b"\" defer></script>");
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(template: Option<&[u8]>) -> Page<'_> {
        Page {
            template,
            prefix: b"/_coleice/",
            host: b"example.org",
            request_id: b"abc123",
            challenge: "CHAL",
            probes: "b:1,2,3,0",
            difficulty: 16,
            cost: 14,
        }
    }

    #[test]
    fn default_template_is_valid_and_renders() {
        check(assets::DEFAULT_TEMPLATE.as_bytes()).unwrap();
        let html = String::from_utf8(render(&page(None)).unwrap()).unwrap();
        assert!(html.contains("example.org"));
        assert!(html.contains("abc123"));
        assert!(html.contains("action=\"/_coleice/verify\""));
        assert!(html.contains(&format!("src=\"/_coleice/{}\"", assets::SOLVER.name)));
        assert!(html.contains(&format!("href=\"/_coleice/{}\"", assets::STYLE.name)));
        assert!(html.contains("data-difficulty=\"16\""));
        assert!(html.contains("data-probe=\"b:1,2,3,0\""));
        assert!(html.contains("value=\"CHAL\""));
        assert!(!html.contains("{{"));
    }

    #[test]
    fn default_template_has_no_inline_code() {
        let t = assets::DEFAULT_TEMPLATE;
        assert!(!t.contains("<script"));
        assert!(!t.contains("style="));
        assert!(!t.contains("<style"));
        for handler in ["onload=", "onerror=", "onclick=", "javascript:"] {
            assert!(!t.contains(handler), "{handler}");
        }
    }

    #[test]
    fn escapes_values() {
        let mut p = page(Some(b"{{host}}|{{request_id}}|{{coleice}}"));
        p.host = b"<script>\"'&`= \t";
        let html = String::from_utf8(render(&p).unwrap()).unwrap();
        assert!(html.starts_with("&lt;script&gt;&quot;&#39;&amp;&#96;&#61;&#32;&#9;|abc123|<form"));
    }

    #[test]
    fn template_errors() {
        assert_eq!(check(b"plain"), Err(TemplateError::MissingColeice));
        assert_eq!(check(b"{{coleice}}{{coleice}}"), Err(TemplateError::DuplicateColeice));
        assert_eq!(check(b"{{coleice}}{{nope}}"), Err(TemplateError::UnknownPlaceholder));
        assert_eq!(check(b"{{coleice}}{{host"), Err(TemplateError::Unterminated));
        assert_eq!(check(b"{{ coleice }}"), Err(TemplateError::UnknownPlaceholder));
        assert!(check(b"a {{coleice}} b {{host}} {{stylesheet}} {{request_id}}").is_ok());
        for e in [
            TemplateError::MissingColeice,
            TemplateError::DuplicateColeice,
            TemplateError::UnknownPlaceholder,
            TemplateError::Unterminated,
        ] {
            assert!(!e.message().is_empty());
        }
    }
}
