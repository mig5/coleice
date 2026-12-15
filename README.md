# Coleice

A non-interactive browser challenge for nginx, built as a native dynamic
module and packaged for Debian and Ubuntu's own nginx.

Visitors without a clearance cookie get a short, quiet page while their
browser solves a small proof-of-work, then land where they were going. No
puzzles, no third parties, no proxy in front of your application.

New to it? Start with **[How Coleice works](docs/how-it-works.md)**, a
plain-language guide. This README is the reference.

## How it works

1. A request reaches a location with `coleice on`.
2. If it carries a valid clearance cookie, or a bypass variable is set, it
   goes through untouched.
3. Otherwise a `GET` or `HEAD` gets the challenge page (403 by default) and
   any other method gets a plain 403.
4. The page's script first runs four small **layout probes** (boxes,
   floats, a grid, a `calc()` width) off-screen and reads back where they
   landed. Then, using Web Workers, it searches for a nonce whose
   **memory-hard** hash, scrypt (RFC 7914) over 2 MiB by default, starts
   with *difficulty* zero bits. The hash covers the challenge *and* the probe
   answers. It posts both to `/_coleice/verify`.
5. The module checks the challenge signature, the solution, the challenge's
   age, that the same client is posting it, and the probe answers, then sets
   the clearance cookie and redirects (303) back to the original URL.

The cookie is bound to the site, the client's network prefix (/24 for IPv4,
/64 for IPv6 by default) and User-Agent, and expires after `coleice_ttl`.
Challenges and cookies are self-contained and signed, so any number of
nginx nodes sharing a secret work together.

Each node also keeps a small ledger (`coleice_zone`) per
clearance, so a cookie can be **metered**: it buys a number of pages
(`coleice_budget`), and pages that are never rendered spend it
(`coleice_beacon`). See [Metering](#metering).

The module never touches your application's responses. It only answers
requests itself (the challenge page, its two static files and the verify
endpoint) or lets them through.

## Install

```sh
sudo mkdir -p /usr/share/keyrings
curl -fsSL https://mig5.net/static/mig5.asc -o /tmp/mig5.asc
gpg --show-keys --with-fingerprint /tmp/mig5.asc   # must show the fingerprint below
sudo gpg --dearmor -o /usr/share/keyrings/mig5.gpg /tmp/mig5.asc
echo "deb [arch=amd64 signed-by=/usr/share/keyrings/mig5.gpg] https://apt.mig5.net $(lsb_release -cs) main" | sudo tee /etc/apt/sources.list.d/mig5.list
sudo apt update
sudo apt install libnginx-mod-http-coleice
```

Upgrading `libnginx-mod-http-coleice` restarts nginx (a binary upgrade where
possible): a reload cannot replace a module nginx has already loaded. If you
install a new build by hand, restart nginx too.

The repository signing key's fingerprint is

```
54A9 1143 AE0A B4F7 743B  01FE 888E D1B4 23A3 BC99
```

(Miguel Jacq <mig@mig5.net>, RSA 4096, valid until 2029-03-09; also on
keys.openpgp.org). Do not install the key if `gpg` shows anything else.

The package loads the module and creates a random secret in
`/etc/coleice/secret`. Then, in the `http` block:

```nginx
coleice_secret_file /etc/coleice/secret;
```

and in the server or locations to protect:

```nginx
location / {
    coleice on;
    proxy_pass http://127.0.0.1:8080;
}
```

See [examples/coleice.conf](examples/coleice.conf) for allow lists,
variable difficulty and logging.

## Directives

| Directive | Context | Default | |
|---|---|---|---|
| `coleice on \| off` | http, server, location | `off` | Require clearance here. |
| `coleice_secret_file path` | http | none | Signing secret, at least 32 bytes (surrounding whitespace ignored). Repeat to rotate: the first file signs, all verify. Required. |
| `coleice_difficulty value` | http, server, location | `6` | Leading zero bits, 0 to 32. May contain variables. Each extra bit doubles the work. |
| `coleice_memory size \| off` | http, server, location | `2m` | Memory each attempt must fill (128k to 4m, rounded down to a power of two). `off` uses plain SHA-256 attempts; then use a difficulty around 16. |
| `coleice_bypass value ...` | http, server, location | none | Skip the check if any value is non-empty and not `0`, like `proxy_cache_bypass`. |
| `coleice_status code` | http, server, location | `403` | Status of the challenge page. |
| `coleice_template path` | http, server, location | built in | HTML template for the challenge page. See below. |
| `coleice_ttl time` | http, server | `1h` | Clearance cookie lifetime, at most `365d`. A location also refuses clearances older than its own `coleice_ttl`, whichever server issued them. |
| `coleice_cookie_name name` | http, server | `coleice_clearance` | Clearance cookie name. A `__Host-` or `__Secure-` name needs `coleice_cookie_secure on`. On HTTPS sites, a `__Host-` name (e.g. `__Host-coleice`) is recommended: browsers then refuse same-name cookies set by other hosts of the domain. |
| `coleice_cookie_secure on \| off \| auto` | http, server | `auto` | Mark the cookie `Secure`: `auto` does when nginx itself terminates TLS. Use `on` behind a TLS-terminating proxy. |
| `coleice_bind_prefix v4 v6` | http, server | `24 64` | How much of the client address the cookie is bound to. `0` ignores the address. |
| `coleice_path /prefix/` | http, server | `/_coleice/` | Where the module serves its verify endpoint, render beacon and static files. |
| `coleice_probes monitor \| enforce` | http, server | `monitor` | What a wrong layout probe answer does: `monitor` issues the cookie and records the mismatch in it (`$coleice_probe`); `enforce` refuses it, and refuses cookies with a mismatch issued elsewhere. |
| `coleice_verify_limit n \| off` | http, server | `20` | Verifications per client address (IPv4, or IPv6 /64) and minute that cost the server a proof-of-work check without a fresh solution: wrong solutions, and right ones posted again. Beyond it, verify answers 429 without doing any work. A fresh right solution is not counted, so visitors sharing an address are not held back (unless one of them keeps sending wrong ones, or the ledger zone is too small for the traffic). Uses the ledger zone. |
| `coleice_verify_origin on \| off` | http, server | `on` | Refuse verify posts a browser marks as coming from another site (`Sec-Fetch-Site`, or else an `Origin` that is not the request's `Host`), unheard and uncounted. Turn off only behind a proxy that rewrites `Host` on plain HTTP. |
| `coleice_reputation path [refresh=time]` | http | none | The database built by `coleice-reputation`, re-read when replaced (checked every 60s by default). |
| `coleice_zone name:size` | http | `coleice:1m` | Shared memory for the ledger: metering, and the verify limit's counters. 1 MiB holds about 7,000 entries; size it for your traffic when metering, e.g. `coleice:10m` (nginx warns when metering uses the default, and logs when the zone is too full for the verify limit). |
| `coleice_budget n` | http, server, location | `0` (off) | HTML pages one clearance buys before a new challenge. |
| `coleice_beacon on \| off` | http, server, location | `off` | Add the render beacon to pages and spend clearances that don't fetch it. |
| `coleice_beacon_slack n` | http, server, location | `4` | Pages a clearance may take without a beacon fetch before it is spent. |

Variables:

| Variable | |
|---|---|
| `$coleice_result` | What the module did: `pass`, `bypass`, `challenge`, `exhausted` (challenged, or refused, because the clearance was spent), `deny`, `verified`, `retry` (a genuine challenge, stale or from a client whose network or browser changed mid-way), `invalid`, `limited` (verify refused by `coleice_verify_limit`), `asset` or `beacon`. Empty for requests the module did not handle. |
| `$coleice_probe` | `ok` or `mismatch`: how the client's browser answered the layout probes. Set on verified and cleared requests. |
| `$coleice_tls` | `consistent`, `mismatch`, `other` (the User-Agent is not a mainstream browser) or `none` (no TLS). See below. |
| `$coleice_clearance_id` | A stable id for the clearance a request carries, e.g. as a `limit_req` key. |
| `$coleice_asn` | The client's origin network (with `coleice_reputation`). |
| `$coleice_rep` | Reputation flags: any of `cloud`, `hosting`, `tor`, `drop`, `search`, `ai`. |
| `$coleice_score` | 0 to 100: `drop` 80, `tor` 40, `cloud`/`hosting` 30, summed and capped; verified crawlers (`search`, `ai`) are always 0. |

Difficulty 6 with 2 MiB attempts means 64 attempts on average. Each takes
about 6 ms in a desktop browser (measured: within 1.2x of native OpenSSL),
on up to four cores, so about 0.1 s there and under a second on a phone.
Each extra bit doubles that. Use a `map` to ask more of clients you trust
less.

## Things to know

- **Where the check runs.** The gate runs in nginx's pre-access phase,
  after `rewrite`, `return` and `set` in the same location, and before
  `allow`/`deny`, `auth_basic` and `auth_request`. A location that answers
  with `return` is never protected. An internal redirect (`try_files`
  fallback, `error_page`) into a protected location is checked there; out
  of one, the page is still metered under the protected location's
  settings. Subrequests (SSI `include virtual`, `add_before_body`, njs) are
  not checked: do not point them from an open location at a protected one.
  Errors nginx raises before the check (400 for a malformed request, 413
  for `client_max_body_size`, 414, 501 for an unsupported
  `Transfer-Encoding`) follow `error_page` as usual: do not point an
  `error_page` for them (failover lists like `error_page 500 501 502 503
  504 = @backup` included) at an open location serving protected content.
  A `post_action` in a protected location also runs for refused requests.
- **Each location's own policy.** A clearance passes a location only if it
  was earned for a challenge at least as hard (difficulty and memory) as
  the location asks for, is younger than its `coleice_ttl`, and, with
  `coleice_probes enforce`, had the right probe answer. Every server in an
  http block shares the secret, so this keeps a lax server from issuing
  cookies for a strict one. A visitor moving to a harder location solves
  once more there.
- **The endpoints** under `coleice_path` are served only by servers with at
  least one `coleice on` location. They run before `limit_req`,
  `limit_conn`, `allow`/`deny` and server-level `return`, so those cannot
  limit them; `coleice_verify_limit` does.
- **Real client addresses.** Behind a load balancer, configure
  `set_real_ip_from` and `real_ip_header` at http or server level, so the
  address is known before the module needs it. In a location, realip would
  run after the gate.
- **Behind a TLS-terminating proxy** the module cannot see TLS: set
  `coleice_cookie_secure on` so the cookie is still marked `Secure` (and a
  `__Host-` cookie name can be used). Redirects are relative, so the scheme
  and port stay right.
- **Machine clients** (APIs, feeds, webhooks, monitoring) cannot run the
  challenge. Leave those locations unprotected or use `coleice_bypass`.
- **Methods other than GET and HEAD** without a cookie get 403, since a
  form submission cannot be replayed after the challenge. The module sends
  this 403 itself, and an `error_page` never passes on a request it
  refused or challenged. Keep `coleice_ttl` comfortably longer than a
  visit.
- **Caches.** The challenge page is sent with `Cache-Control: no-store`.
  If a caching proxy sits in front of nginx, make sure it varies on the
  clearance cookie or does not cache protected locations.
- **Several nodes** need the same secret files and clocks within a minute
  of each other.
- **Rotating the secret:** add the new file *before* the old one, reload,
  wait at least `coleice_ttl`, then remove the old one and reload.

## Signals

Two cheap signals are computed for every request and exposed as
variables, so they can feed `coleice_difficulty`, `coleice_bypass`, `map`,
`limit_req` or your logs. Neither blocks anything by itself.

**`$coleice_tls`** compares the TLS handshake with the browser the
User-Agent claims to be. Chromium-based browsers and Safari always put
GREASE values in their cipher list and every current browser negotiates
TLS 1.3; HTTP libraries borrowing a browser's User-Agent (requests, urllib,
Go, curl) do neither. It reads nginx's `$ssl_ciphers` and `$ssl_protocol`, so
it needs nginx to terminate TLS, with TLS 1.3 enabled (nginx's default) and
built against OpenSSL: a browser that can only negotiate TLS 1.2 with your
server reads as `mismatch`.

```nginx
map $coleice_tls $coleice_cost {
    mismatch  9;      # claims to be a browser, isn't: 8 times the work
    default   6;
}
```

**`$coleice_probe`** says whether the client's layout engine produced the
expected positions for the challenge's probes. Real browsers do; Node,
jsdom and HTTP libraries can't. Watch it in your logs with
`coleice_probes monitor`, then switch to `enforce`.

## Reputation

The `coleice-reputation` package downloads public data and compiles it
into one file the module reads. Nothing is fetched until you enable it:

```sh
systemctl enable --now coleice-reputation.timer   # every 6 hours
```

and in nginx's `http` block:

```nginx
coleice_reputation /var/lib/coleice/reputation.db;

map $coleice_score $coleice_cost {
    default                6;
    ~^(8[0-9]|9[0-9]|100)$ 9;   # 80 and up: Spamhaus DROP
    ~^[3-7][0-9]$          7;   # 30 to 79: cloud, hosting, Tor
}
```

The feeds, all freely usable, are listed in `/etc/coleice/reputation.conf`:
iptoasn.com's IP-to-ASN table (public domain), AWS, Google Cloud,
DigitalOcean and Linode ranges, a short list of hosting networks, the Tor
exit list (CC0), Spamhaus DROP, and the crawler ranges published by Google,
Bing, Apple, DuckDuckGo, OpenAI, Anthropic, Perplexity and Common Crawl.
Add your own with `file://` lines. A feed that fails to download keeps its
previous copy (with a warning; the database's age, which nginx reports after
7 days, is that of its oldest feed data). Downloads must stay on HTTPS
through every redirect, and a feed larger than 256 MiB, downloaded or
decompressed, is refused (`COLEICE_MAX_FEED_BYTES`). `search` and `ai`
ranges may not cover a block wider than a /16 (IPv4) or /32 (IPv6), however
they are written, nor one feed more than 262,144 IPv4 addresses or four IPv6
/32s; such ranges lose the crawler flag. The real lists are far smaller, and
a broad one would let a whole network through a `coleice_bypass`.

Each node fetches the feeds itself, every 6 hours with a random delay of up
to 30 minutes. Each feed is fetched at most once an hour however often the
updater runs (`COLEICE_MIN_INTERVAL`, seconds), since Spamhaus and the Tor
Project ask for no more than hourly, and requests are conditional
(`If-Modified-Since`, and `If-None-Match` where the server sends an ETag),
so an unchanged feed costs a `304 Not Modified`. Most feeds change daily or
less often; fetching more often than every few hours gains nothing. `coleice-reputation lookup /var/lib/coleice/reputation.db
192.0.2.1` shows what the database says about an address.

The updater runs as its own unprivileged system user, `coleice`, created
when the package is installed. It owns `/var/lib/coleice` and nothing else:
it cannot change its configuration, and the web server can read the
database but not write it. That matters because the database decides who
counts as a verified crawler: if `www-data` could write it, a compromised web
application could mark its own address as a search engine. Run by hand as
root, the updater drops to `coleice` (in a new session, with a clean
environment) before reading anything in its state directory.
`COLEICE_ALLOW_ROOT=1` lets it run as root only where no `coleice` user
exists.

Reputation only adds weight. Cloud and hosting networks also carry VPN
users and company gateways; use it to raise difficulty, not to block.
Search engine and AI crawlers are flagged separately (`search`, `ai`) so
you can treat them differently, for example letting `search` through with
`coleice_bypass` while AI crawlers solve challenges like everyone else.

## Metering

Every node keeps a small ledger per clearance: how many
HTML pages it has received and how many render beacons it has fetched.

- **`coleice_budget n`**: after *n* pages the clearance is spent and the
  next page request gets a fresh challenge. A person reading a site never
  notices; a scraper pays a new proof-of-work every *n* pages, per network
  and browser identity.
- **`coleice_beacon on`**: every page served under a clearance carries
  `Link: </_coleice/b/….css>; rel=preload; as=style`. Browsers fetch it as
  part of rendering the page; clients that only want the HTML don't. A
  clearance that takes more than `coleice_beacon_slack` pages without
  fetching beacons is spent. This catches the most common way challenges
  are bypassed in practice: solving once in a real browser, then handing
  the cookie to a fast HTTP client. (In browser developer tools the beacon
  may show as a preload that was not used.)

Pages are counted by what nginx sends (`Content-Type: text/html` or
`application/xhtml+xml`, status 200, or 206 for a `Range` request, including
multi-range answers), not by anything the client says. Requests sent in
parallel under one clearance are all admitted before the first is counted;
once the clearance is spent, those still in flight are refused with 403
instead of being served. A clearance's id is the nonce of the
challenge it came from, so posting the same solution again yields the same
id and cannot buy a fresh budget. Ledgers are per node; behind a load
balancer, use sticky sessions or accept that budgets are per node.

## Content-Security-Policy

The challenge page uses no inline scripts, styles or event handlers. Its
script and stylesheet are same-origin files under `coleice_path`, and the
solver uses `textContent` only. It is served with its own policy:

```
default-src 'none'; script-src 'self'; worker-src 'self'; child-src 'self';
style-src 'self'; img-src 'self' data:; form-action 'self'; base-uri 'none';
frame-ancestors 'none'
```

If your site adds its own policy to every response (`add_header ...
always`), browsers apply both. Anything that allows `'self'` for scripts,
styles and form actions keeps working. Under Trusted Types, where workers
are refused, the solver falls back to the main thread. Policies built only
on nonces or `'strict-dynamic'` would block the script; keep such a policy
to your application's responses (without `always`).

## Templates

A template is a complete HTML page with these placeholders:

| Placeholder | |
|---|---|
| `{{coleice}}` | Required, exactly once: the hidden form and script tag. |
| `{{stylesheet}}` | URL of the built-in stylesheet. |
| `{{host}}` | The requested host name. |
| `{{request_id}}` | nginx's `$request_id`, to match a support request to your logs. |

Values are HTML-escaped. Templates are checked when nginx loads its
configuration. The page's policy only allows same-origin resources, so
reference your own stylesheet or images by path, and don't add inline
`<style>` or `<script>`. The built-in template is installed at
`/usr/share/coleice/challenge.html` as a starting point.

To show an element only to visitors with JavaScript disabled, use
`<noscript>`. The built-in stylesheet hides elements with class `js` when
scripting is off.

## Security model

- **Only symmetric cryptography.** Challenges and cookies carry an
  HMAC-SHA-256 tag under keys derived from the secret (at least 32 bytes;
  the package creates 48 random bytes).
  Bindings are full SHA-256 hashes. Nothing depends on factoring or discrete
  logarithms, so there is nothing for a quantum computer to break: Grover's
  algorithm at best halves the effective strength, leaving 128 bits.
- **Separated keys.** Each secret yields one key for challenges, one for
  cookies and one for probe parameters, so none can stand in for another.
  Everything is also bound to the requested host, so sites sharing a
  secret still get distinct challenges and cookies.
- **Parsing in Rust.** Cookies, request bodies, tokens and templates are
  handled by a small Rust library with no `unsafe` outside its C interface.
  The C part only moves bytes between nginx and that library, and exports
  only the three symbols nginx looks up.
- **No open redirects.** The return path is captured when the challenge is
  issued, signed with it, and must be a plain local path. Anything else
  becomes `/`.

What it does:

- Clients must run JavaScript *and* a real CSS layout engine, and spend CPU,
  before they are served. HTTP libraries, scraping frameworks, Node and
  DOM emulators fail.
- Clients that borrow a browser's User-Agent over a non-browser TLS stack
  are flagged (`$coleice_tls`).
- A solved cookie works for one site, one network and one browser, for
  locations that ask no more than it was earned with, and with metering,
  for a limited number of pages that actually get rendered.

See [SECURITY.md](SECURITY.md) for the threat model, trust boundaries and
accepted risks, and how to report a vulnerability.

What it does not do: tell a real browser driven by automation (headless
Chrome, AI browser agents) from a person. Nothing that is invisible to
the visitor can do that reliably; Cloudflare's non-interactive challenge
can't either. Coleice makes such clients pay per identity and per page
instead.

Coleice is open source, so everything it checks can be studied. That does
not let anyone skip the work: each challenge contains 128 fresh random bits
from the server and is signed, can be solved for 120 seconds, and its
proof-of-work cannot be started before it is issued. What the source does
allow is doing the work *outside* a browser. The memory-hard proof-of-work
makes that buy little (a native solver is barely faster than a browser),
and a client written specifically against Coleice can compute the probe
answers without one. Metering, binding and reputation are what make
large-scale scraping expensive.

## Building

Requirements: `nginx-dev` (provides the headers and the build system that
Debian modules use), `cargo` and `rustc` (1.63 or later), `libssl-dev` and
`python3`.

```sh
cargo test --release            # Rust unit tests
node tests/solver.test.js       # browser solver against Node's SHA-256
./scripts/dev-build.sh          # tmp/build/ngx_http_coleice_module.so
python3 tests/e2e.py            # real nginx, real HTTP
python3 tests/browser.py        # headless Chromium passes the challenge
```

### Packages

```sh
./scripts/package.sh            # build/<codename>/*.deb
ONLY=trixie ./scripts/package.sh
./scripts/publish.sh            # reprepro includedeb per codename
```

### Releasing

```sh
scripts/release.sh 0.1.2                  # drafts notes from git log, opens $EDITOR
scripts/release.sh 0.1.2 -m "Fix X" -m "Add Y" --build
```

This sets the version in both `Cargo.toml` files and `Cargo.lock`, adds the
notes to `CHANGELOG.md` (from where they go into every package's Debian
changelog), runs the tests, and with `--build` builds all packages. It never
commits, tags or pushes: it prints the `git commit`, `git tag` and
`publish.sh` commands to run once you have reviewed `git diff`. It refuses
to run with uncommitted changes unless given `--allow-dirty`.

`package.sh` and `publish.sh` work on the version in `core/Cargo.toml`, so
builds of older versions left in `build/` are neither mistaken for the new
one nor published again.

Each package is built in a container of its target distribution against
that distribution's `nginx-dev`, with that distribution's Rust toolchain.
Crates are vendored first and the build itself runs without network access.
Each build runs the Rust tests, nginx's module load test, the end-to-end
tests, lintian and autopkgtest.

Supported: Debian 12 (bookworm), Debian 13 (trixie), Ubuntu 24.04 (noble)
and Ubuntu 26.04 (resolute).

The module only loads into the exact nginx ABI it was built for, and the
package depends on it (`nginx-abi-*`). When a distribution updates nginx to
a new ABI, rebuild and publish.

## Layout

```
core/              Rust: tokens, proof-of-work, templates, verification
core/assets/       challenge page, stylesheet and browser solver
ngx/               C: nginx glue and the C interface header
config             nginx module build script
debian/            packaging templates (rendered by scripts/render-debian-files.sh)
tests/             end-to-end, browser and solver tests
```

## Licence

AGPL-3.0-or-later. See [LICENSE](LICENSE).

If you modify Coleice and run it on a server others interact with, the
AGPL asks you to offer them the modified source, for example with a link
in your challenge template.
