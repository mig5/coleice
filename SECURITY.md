# Security

This file explains what Coleice protects and from whom, where the trust
boundaries are, which controls hold each one, and which risks are accepted
by design. It is meant for operators deciding how to deploy Coleice, and for
anyone auditing it. An audit should not report an accepted risk as a finding
unless the code no longer behaves the way it is described here.

## Reporting a vulnerability

Report vulnerabilities privately to the maintainer at mig@mig5.net (the
address on the apt signing key), not in a public issue. Say which version
or commit you tested, and include a reproduction against a local nginx if
you can.

## What Coleice is for

Coleice is an anti-scraping gate: a non-interactive browser check in front
of nginx locations. It makes automated clients pay for access:

- a proof-of-work for each network, browser and site identity;
- optionally, per page (`coleice_budget`);
- optionally, only for pages that are actually rendered (`coleice_beacon`).

It is **not** authentication or authorisation. Anything behind it must be
safe to serve to any client willing to pay that cost, including a real
browser driven by automation. Never use Coleice to protect data that only
certain people may see.

## Assets

| Asset | Why it matters |
|---|---|
| The gate decision | A request must not reach a protected location without a bypass predicate or a valid clearance that meets that location's policy. |
| Metering state | Page budgets and beacon credit per clearance, and the verify limit's counters, held in the ledger's shared memory (`coleice_zone`, else a 1 MiB zone named `coleice`). |
| Signing secrets (`/etc/coleice/secret`) | Whoever holds them can mint challenges and clearances. |
| Integrity and availability of nginx workers | The C module and the Rust core run inside every worker. One worker serves every virtual host. |
| The reputation database (`/var/lib/coleice/reputation.db`) | It decides `$coleice_rep`. Configurations often bypass the gate for `search`, so writing it can open the gate. |
| Root on the host | The package's maintainer scripts and manual updater runs execute as root. |
| The release pipeline | Packages are signed into the apt repository. CI workflows hold a bot token. |

## Principals and trust

From least to most trusted:

1. **Anonymous HTTP clients**: bots, scrapers and browsers. They control
   everything in a request: method, URI, headers (including `Host`,
   `User-Agent`, `Cookie`, `Range`), body, TLS ClientHello, timing,
   concurrency and source address within what they can route.
2. **Clearance holders**: clients that solved one challenge. They hold a
   cookie bound to their network prefix, User-Agent and Host.
3. **Feed publishers, and anyone on the network path to them**: they
   control feed contents. HTTPS is required on every hop.
4. **The `coleice` system user**: runs the network-facing updater. It owns
   `/var/lib/coleice`, and nothing else. It is deliberately less trusted
   than both root and the web server.
5. **The `www-data` user / nginx workers**: read the reputation database
   and the template. They cannot write either.
6. **nginx configuration authors and root**: fully trusted. They supply the
   secret, the templates, the difficulty expressions and the
   `coleice_bypass` predicates, and decide where `coleice on` applies. The
   operator controls every virtual host in the nginx instance and every host
   under the protected site's registrable domain: there is no shared
   hosting, and no sibling host is less trusted than the site.
7. **Maintainers, the build machine and the CI bot**: trusted. The
   `SECURITY_BOT_TOKEN` personal access token can push branches and open
   pull requests. The maintainer controls the Forgejo Actions runner and the
   Node-RED notifier that receives CI results.

## Trust boundaries and their controls

### 1. Client → gate (PREACCESS phase)

- **Accepted requests.** A request passes only if a `coleice_bypass`
  predicate is true, or one of its cookies with the clearance name is a
  clearance with all of the following:
  - a valid MAC under any configured key;
  - not yet expired;
  - bound to this client: masked address, User-Agent and Host;
  - issued no longer ago than this location's `coleice_ttl`;
  - earned at this location's difficulty and memory cost, or higher;
  - with the probes-OK flag, if this location uses `coleice_probes enforce`;
  - not spent in the ledger.
- **Duplicate cookies.** Every cookie named exactly like the clearance
  cookie (names are case-sensitive, as in browsers) with a clearance's
  length is tried, however many there are, so a stale cookie from another
  path or host of the operator's never hides the real one. nginx's header
  size limit bounds the work (one MAC each).
- **Methods and subrequests.** Without a clearance, GET and HEAD get the
  challenge and every other method gets 403. The module sends that 403
  itself, and a request it does not admit is never handed on by an
  `error_page`, whatever status ends it (the 403, the challenge, a 400 for
  a malformed body, a 500): no `error_page` can pass it, method and body
  included, to another location. A `post_action` in the protected location
  still runs after the refusal, as it does after any response; see the
  deployment assumptions. Subrequests are not checked (see accepted
  risks).
- **Client address.** The address is `r->connection->sockaddr`. The module
  never reads `X-Forwarded-For`; only nginx `realip` can change it. `Host`
  comes from nginx's validated `headers_in.server`.

### 2. Client → module endpoints (SERVER_REWRITE phase)

- **Where they run.** The endpoints are served only by servers that have at
  least one `coleice on` location. They run before location matching, so
  `limit_req`, `limit_conn`, `allow`/`deny`, `auth_*` and server-level
  `return` never apply to them.
- **Cross-origin posts.** A verify post that a browser marks as coming
  from another site (`Sec-Fetch-Site` other than `same-origin`, or else an
  `Origin` that is not the request's `Host`) is refused before anything
  else, and not counted (`coleice_verify_origin`, on by default).
- **Verify input checks.**
  - The body is at most 4096 bytes and must be in memory.
  - The form parser is strict.
  - The challenge's MAC is checked before any field is used.
  - The challenge's age (120 s plus 60 s skew) and client binding are
    checked **before** any proof-of-work, so a stale or foreign challenge
    never costs a memory-hard attempt.
- **Verify limit.** `coleice_verify_limit` (in the ledger zone, which
  always exists when the module is configured) bounds, per IPv4
  address (IPv4-mapped IPv6 included) or IPv6 /64, the verifications that
  cost the server a proof-of-work check without a fresh solution: wrong
  solutions and repeated posts of an accepted one (default 20 a minute). A
  fresh right solution is free: its client did far more work. Every
  attempt is counted before it is made, atomically under the zone lock;
  the first right solution of a challenge gets its count back, once.
  Posts that fail a cheap check cost nothing and are not counted. Over the
  limit, verify answers 429 without work, before reading the body when it
  can. Counters and the marks of solved challenges have their own queues
  in the ledger, ordered by expiry, so expired ones are reclaimed as new
  entries are added; when memory is short a new counter or mark pushes
  out the oldest mark, else the oldest counter, never a clearance. A mark
  pushed out while its challenge could still be posted could let that
  challenge's count be given back again, so until it would have expired
  (at most 180 s) no count is given back: fresh right solutions count too.
- **Refusals.** The endpoints' own refusals (404, 405, 403, 413, 429) use
  nginx's built-in pages: an `error_page` never hands such a request on to
  another location. Neither does the 403 for a page refused under a spent
  clearance. (Errors nginx itself raises before the gate runs, such as 400
  for a malformed request line or header, 413 for `client_max_body_size`,
  414, and 501 for an unsupported `Transfer-Encoding`, follow `error_page`
  as usual: see the deployment assumptions.)
- **What verify issues.** A clearance under this server's `ttl` and probe
  policy, then a 303 to the return path that was MAC-protected when the
  challenge was issued.
- **Return path rule.** The return path is a single leading `/`, bytes
  0x21–0x7E only, no backslash, at most 2048 bytes. It is checked when the
  challenge is issued, sealed and opened.
- **Assets.** Assets are an exact-name lookup of content-hashed files.
- **Beacon.** The beacon only credits a clearance's existing ledger entry,
  never more beacons than documents, and each clearance once per fetch
  however many copies of it are sent.

### 3. Client → challenge page

- Every request-derived template value is HTML-escaped: `& < > " ' \` =`.
- Placeholders are parsed from the template only, so a value can never
  introduce a new placeholder.
- The page has its own strict CSP (no inline script or style), plus
  `no-store`, `nosniff` and `Referrer-Policy: same-origin`.
- The solver writes only through `textContent`.

### 4. Client → metering (header filter, with `coleice_budget` or `coleice_beacon`)

- **What counts as a page.** The response status and type decide, not the
  request: status 200 or 206, with `text/html`, `application/xhtml+xml`,
  or (for 206) `multipart/byteranges`.
- **Internal redirects.** The context recording what the gate decided lives
  in the request pool. It survives `try_files`, `error_page` and
  `X-Accel-Redirect`, and carries the admitting location's metering
  policy; a further protected location only makes it stricter (the
  smallest budget, beacon with the smallest slack). A location that does
  not admit the request clears it.
- **Re-posted solutions.** A clearance's ledger entry lives until every
  clearance with its id (re-posts of the same solution, to any server of
  the http block, under the longest `coleice_ttl` of a server that
  protects something) has expired, so
  re-posting never restores a budget. Only metered locations create
  entries. `coleice_ttl` is at most 365 days, so these times cannot
  overflow.
- **Parallel requests.** Once a clearance is spent, any page still in flight
  under it is refused with 403 instead of being served.

### 5. C ↔ Rust FFI

- All parsing of untrusted bytes happens in Rust. The crate uses
  `#![deny(unsafe_code)]` everywhere except `ffi.rs`.
- Only plain slices cross the boundary. Output is copied into nginx pool
  memory. Nothing is retained after a call.
- Panics abort: `panic = "abort"` in both the release and dev profiles.
- C buffers are sized for their worst case (Set-Cookie, Link) or bounds
  checked (`$coleice_rep`). Shared limits are checked against the C header
  by a unit test.

### 6. `coleice` user → nginx workers (reputation database)

- The database is opened with `O_NONBLOCK` and must be a regular file
  according to `fstat` on the opened descriptor, at most 128 MiB
  (`COLEICE_REP_MAX_BYTES`, shared with the compiler). Only worker
  processes load it.
- It is read completely into private memory, never mapped, and validated
  (magic, counts, exact length) before it replaces the previous copy. An
  invalid file keeps the previous copy.
- Lookups stay within the validated slices.
- A warning is logged once a day when the database holds feed data more
  than 7 days old: its timestamp is the oldest successful download among
  the feeds compiled into it.

### 7. Feed publishers → reputation database

- **Downloads.** Fetched with `curl --proto =https --proto-redir =https`,
  with a size limit on both the download and gzip expansion (256 MiB by
  default). The compiler reads at most 256 MiB per input.
- **Crawler ranges.** `search` and `ai` ranges may not cover a block wider
  than a /16 (IPv4) or /32 (IPv6), however they are written: adjacent and
  overlapping ranges, from one feed or several, count as one block. One
  feed may not flag more than 262,144 IPv4 addresses or four IPv6 /32s.
  Whole ASNs never get a crawler flag. Ranges beyond these bounds lose it.
- **Size.** Each input is limited to 2 million entries. An input that
  could make the database larger than the module loads is skipped with a
  warning, and the compiler never writes a database that large, so one
  oversized feed cannot silently empty `$coleice_rep`. `coleice-reputation
  lookup` reads no more of a database than nginx would, and opens it
  without blocking or following a final symbolic link, then reads it only
  if what it opened is a regular file, so the `coleice` account cannot make
  an operator's lookup hang or open a device.
- **Feed kinds.** A feed's flag comes from its configured kind, never from
  its content.

### 8. Root ↔ `coleice` user (updater and packaging)

- **Manual runs as root.** The updater drops to `coleice` through
  `setsid --wait setpriv --reuid --regid --clear-groups --reset-env
  --no-new-privs`, with stdin from `/dev/null`, every other inherited
  descriptor closed, and its output (warnings included) passed to root's
  terminal through a pipe read by root with `cat -v` (so it cannot write
  control sequences to it). No controlling terminal, root's environment cleared, and only
  `COLEICE_*` and proxy variables passed on. Root never reads the state
  directory where the `coleice` user exists. `COLEICE_ALLOW_ROOT` applies
  only where it does not.
- **State files.** These are data:
  - timestamps are accepted only as decimal digits and never evaluated;
  - a feed's fetch time and ETag are recorded only once its body has been
    installed (or the server answered 304), so a failed download is
    retried at the next run, not after the interval;
  - only one run works at a time, by a lock on a file only the updater's
    account can open (`.update.lock`, 0600), so no other account can hold
    it and stop updates;
  - outputs are written to a fresh temporary name (anything left at it is
    removed first) and renamed into place; the compiler creates its
    temporary file exclusively.
- **systemd unit.** The unit runs as `User=coleice` with `ProtectSystem=strict`,
  an empty capability set, a system call filter, `MemoryMax=1G` and
  `LimitFSIZE=512M`.
- **postinst.** It hands over only `/var/lib/coleice` itself, never
  anything inside it, and refuses an existing non-system `coleice`
  account.
- **Upgrades.** Upgrading the module package restarts nginx (binary
  upgrade, else restart; never with a configuration that does not test
  clean), since a reload keeps the old module loaded.
- **The secret.** It is created by root with `umask 077` (48 random bytes,
  base64) in the root-owned `/etc/coleice`, under fresh temporary names
  renamed into place once complete (removed if anything fails). nginx warns
  at startup if a secret file grants any access to its group or others, or
  belongs to a user other than root and nginx's own.

### 9. Build and release

- **Inputs.** Dependencies are locked (`Cargo.lock`, `--locked`) and
  vendored before an offline (`--network=none`) package build. Build
  images and the BuildKit frontend are pinned by digest. The
  `image-digests` workflow proposes digest updates as pull requests, and
  `dependency-security` proposes `Cargo.lock` updates for Grype findings.
  Each runs its third-party tools (Syft, Grype, rustup, Cargo, registry
  queries) in a job with no secrets, which hands its proposal on as a job
  output. A separate publish job, in a fresh container where only Git
  runs, validates the whole proposal as untrusted data before writing any
  of it (only allowed files; `Cargo.lock` may only name crates.io packages
  with checksums; other files may only change `@sha256:` digests), then
  pushes with the bot's token, with Git configuration and hooks from the
  environment ignored. An existing pull request is updated only if its
  head branch is in this repository, never a fork's branch of the same
  name.
  Failures are reported by a separate job in a fresh container, so the
  notifier's webhook URL never reaches a job that ran a third-party tool.
  Job containers, `actions/checkout` (by commit) and the Syft and Grype
  archives (by SHA-256) are pinned.
- **Publishing.** `package.sh` records `SHA256SUMS-<version>` for what each
  build produced. `publish.sh` checks those sums and publishes only the
  files listed.
- **The apt signing key.** Its fingerprint is published in the README:
  `54A9 1143 AE0A B4F7 743B 01FE 888E D1B4 23A3 BC99`.

## Deployment assumptions

Coleice cannot check these from its own code. The protections above assume:

- `set_real_ip_from` / `real_ip_header` are configured at http or server
  level whenever nginx sits behind a proxy. In a location they would run
  after the gate.
- No shared cache in front of nginx stores protected responses for
  clients that have not passed the gate.
- `coleice_cookie_secure on` is set when TLS is terminated before nginx.
- Clocks of nodes sharing a secret are within 60 s of each other.
- The `coleice` user exists only for the updater.
- On plain HTTP, the `Host` nginx sees is the one in the browser's address
  bar (or `coleice_verify_origin off`).
- The Forgejo bot account can write only to this repository, and `main` is
  protected against its direct pushes. Anyone who can dispatch the
  workflows (repository writers) is trusted with its token.
- The operator controls every virtual host of the nginx instance and every
  host under the protected site's registrable domain. Cookies such hosts
  set for the parent domain are the operator's own. Two server blocks with
  the same name on different addresses or sockets are one site.
- The Forgejo Actions runner and the Node-RED notifier are the
  maintainer's own and trusted.
- When `$coleice_tls` feeds policy, nginx terminates TLS with TLS 1.3
  enabled.
- No `error_page` that applies to a protected location for a status nginx
  can raise before the gate (any 4xx or 5xx: for example 400, 413, 414,
  494, and 501 for an unsupported `Transfer-Encoding`, which a client can
  trigger at will) points at a location that serves protected content
  without `coleice on`: nginx hands such requests on before the module
  sees them. Failover lists such as `error_page 500 501 502 503 504 =
  @backup` count too.
- No `post_action` in a protected location acts on the request in a way
  that must not happen for refused requests: nginx runs it after the
  module's 403 or challenge as well.

## Accepted risks and non-goals

These are known and intended. They are not vulnerabilities as long as the
code behaves as described.

1. **Automation in a real browser passes.** Headless Chrome and AI browser
   agents run the solver and the layout probes. Nothing invisible to the
   visitor can reliably tell them from people. Coleice makes each identity
   and page cost work instead.
2. **The checks can be reimplemented.** The source is public. A client
   written against Coleice can compute the probe answers arithmetically
   and do the proof-of-work natively (the memory-hard scrypt keeps the
   speed-up small). `coleice_probes enforce` only raises the bar for
   generic tools.
3. **A clearance can be replayed** from the same network prefix (/24 and
   /64 by default), User-Agent and Host until it expires. Clients behind
   the same NAT or CGNAT share that prefix. A clearance cannot be revoked
   before it expires except by spending it in the ledger or rotating the
   secret.
4. **No TLS fingerprint binding.** `$coleice_tls` is a heuristic for
   spotting naive User-Agent spoofing. Any client claiming a non-browser or
   Firefox User-Agent avoids `mismatch`. Its verdict is not bound into the
   clearance. A real browser that can only negotiate TLS 1.2 with the
   server (TLS 1.3 disabled, or an old browser) reads as `mismatch`, and
   pays whatever the configuration asks of `mismatch` (the examples ask
   for more work, not a refusal).
5. **Ledgers are per node, and best-effort.** Behind a load balancer without
   sticky sessions, budgets are per node. When the zone is full, a new
   clearance entry pushes out solved-challenge marks, then verify-limit
   counters, then the least recently used clearance (a spent clearance then
   gets a fresh budget). A new counter only pushes out marks and other
   counters, so a client cycling through many addresses (IPv6 /64s) can
   reset other addresses' counters once the zone holds nothing else; size
   the zone for the traffic. While marks are being pushed out, fresh right
   solutions count against the limit, so visitors sharing an address can
   reach it sooner. Without memory for a new entry, metering and the verify
   limit fail open; nginx then logs a warning (at most once a minute per
   worker). The default 1 MiB zone holds about 7,000 entries, and nginx
   warns when metering relies on it. The clearance queue is least recently
   used first, so an expired clearance behind a live one is reclaimed only
   when that one expires or is pushed out.
   A node restart or binary upgrade (USR2, also used by package upgrades)
   loses the ledger, and so may a reload that changes the zone size.
6. **The beacon is a heuristic.** Any `b/*.css` fetch with a valid cookie
   credits it, up to the page count. A client that parses `Link` headers
   defeats it. It catches cookie handoff to naive HTTP clients.
7. **Verification costs work, and a distributed attacker scales.** After
   the cheap checks, each verify does one memory-hard attempt (at most
   4 MiB). The verify limit caps wasted attempts per address and minute
   (a fixed window, so up to twice the limit across a window boundary),
   not overall; a fresh right solution, which costs its client
   2^difficulty attempts, is never counted, but is refused like any other
   while its address is over the limit: a client sharing an address (NAT,
   CGNAT, an IPv6 /64) can keep its neighbours from getting new clearances
   by sending wrong solutions, for as long as it keeps sending them. Raise
   or turn off the limit where many visitors share addresses. Use a CDN or firewall in front
   for volumetric attacks. Challenge pages are cheap to produce and are not
   limited. A verify body without Content-Length is read (up to nginx's
   `client_max_body_size`) before it is refused for size.
8. **Phase ordering.** The endpoints and the gate run before `limit_req`,
   `limit_conn`, `allow`/`deny` and `auth_*`. Clients that `deny` would
   refuse still receive challenges and cookies, though `deny` still refuses
   them afterwards.
9. **Subrequests skip the gate.** SSI `include virtual`, `add_before_body`
   and njs subrequests from an open location into a protected one are not
   checked. Configuration authors are responsible for this.
10. **Reputation is only as good as the feeds, and only adds weight.**
   - Feed publishers are trusted, and feeds are not signed.
   - `search`/`ai` flags score 0 even when `drop` or `tor` also apply.
   - Bypassing on `search` lets in anything a published crawler range sends,
     including user-triggered fetchers (e.g. Google's testing tools).
   - A missing or invalid database just means no flags.
   - A stale database is reported, not ignored.
11. **One secret per http block.** Every server in an http block can issue
    clearances. Per-location policy checks keep a lax server's cookie from
    passing a strict location's gate. An operator who needs full separation
    uses separate http blocks (separate nginx instances).
12. **Policy changes re-challenge.** A visitor moving to a location that
    asks more (difficulty, memory cost, probe enforcement, shorter ttl)
    solves again there.
13. **Metering overcounting.** A conditional GET answered 304 may still
    count as a page in dynamically loaded builds. That overcharges honest
    browsers slightly and gives an attacker nothing.
14. **Parallel requests over budget get a plain 403**, not a challenge page.
    Likewise a third-party page can spend a visitor's page budget early by
    making the browser navigate to protected pages (top-level navigations
    carry the SameSite=Lax cookie); the cost to the visitor is one more
    challenge.
15. **The `coleice` user decides reputation.** If it is compromised, it can
    make the database claim anything, which is within its intended
    authority. It must never reach root or the web server. That boundary
    is the one that matters.
16. **Configuration is trusted.** That covers templates (which should keep
    request values in quoted attributes or text), difficulty expressions,
    bypass predicates, and where `coleice on` applies. A location answering
    with `return` is never protected.
17. **Re-posting a solution** within the challenge's 120 seconds yields a
    cookie with the same clearance id. That is intended, and the cookie
    cannot buy a fresh budget. A stale or foreign challenge gets a 303
    back to its own return path, which costs nothing and redirects only to
    the same site.
18. **Key wiping in Rust is best effort.** There is no `unsafe` there, so
    zeroing uses no volatile writes.
19. **The binding is a plain hash.** Cookies and challenges carry SHA-256 of
    the masked address, User-Agent and Host, not encrypted: someone holding
    a cookie and knowing the browser can find its /24 by trying them all.
    Cookies are HttpOnly and sent only to the site. Verify-limit entries in
    shared memory are an unkeyed hash of the address.
20. **Mixed versions under one secret.** Nodes still running an older
    module accept every clearance the newer one issues. Upgrade every node
    sharing a secret together.
21. **The module's version is logged at `notice`**, so it only shows in the
    error log when that level is enabled.

## For auditors: invariants worth re-checking

- MAC verification happens before any token field is used. Token lengths
  are exact, and encodings are canonical.
- Freshness and binding are checked before `pow::check` in
  `core/src/verify.rs`. Every cost in `MIN_COST..=MAX_COST` is verifiable
  with scrypt r = 1 (`MAX_COST` 15).
- `ngx_http_coleice_clearance_fits` is applied to every clearance the gate
  accepts. The gate and beacon iterate over every exact-name,
  clearance-length cookie, with no cap.
- Verification: cross-origin posts are refused before anything else;
  `coleice_verify_needs_work` decides whether an attempt costs work, and
  such an attempt is counted (check and count under one lock) before
  `coleice_verify` runs; only `ngx_http_coleice_verify_solved` gives a count
  back, once per challenge: never while `sh->marks_lost` (the expiry of the
  latest live mark pushed out) is in the future. Counters live in
  `sh->lqueue` and marks in `sh->mqueue`, each ordered by expiry;
  `ngx_http_coleice_ledger_expire` reclaims expired tails of all three
  queues and evicts only as its `evict` argument allows.
- Once the gate decides not to admit a request, `r->error_page` is set, as
  in the endpoint handler and before the header filter's 403.
- A ledger zone exists whenever keys are configured
  (`ngx_http_coleice_init_main_conf`).
- Ledger entries for clearances live until max(expires_at, issued_at +
  `max_ttl`, the longest `coleice_ttl` of a `coleice on` location, which
  is its server's) + CHALLENGE_TTL + CLOCK_SKEW and are only ever
  extended. A re-admitting gate only makes the
  metering policy stricter; a gate that does not admit clears `cleared`.
- The request context is created through `ngx_http_coleice_get_ctx`. Only
  main requests leave the pool marker.
- The header filter uses `ngx_http_coleice_find_ctx` and the policy
  snapshot, not the final location's configuration.
- The layout of the shared ledger entry and zone header only changes
  between binaries: zones are reused across reloads, never across a binary
  upgrade or restart.
- The reputation reload opens with `NGX_FILE_NONBLOCK` and checks
  `ngx_is_file` on the descriptor.
- The updater never evaluates state-file contents, never runs as root
  where `coleice` exists, and never writes through a path that a link in
  the state directory could redirect.
- No secret reaches a job that runs a third-party tool. The publish jobs
  run only Git, pass only allowed files, validate them all by kind before
  writing any, ignore environment Git configuration and hooks, take the
  branch name from the workflow, never from the proposal, and only update
  pull requests whose head repository is this one.
- The compiler refuses to write a database larger than
  `COLEICE_REP_MAX_BYTES`; `c_header_agrees` checks the constant.
- The crawler bound is enforced on coalesced coverage (`finish` calls
  `enforce_crawler_bounds`), and per feed on total coverage.

## Audit history

- **2026-12-15, commit 4551502** (run 1: source review plus local nginx
  1.26.3 and Chromium). Findings, all fixed in the following changes:
  - **Medium:**
    - unauthenticated verify forcing scrypt before freshness and binding
      checks;
    - Range/206 responses escaping metering.
  - **Low:**
    - clearance policy not bound to the issuing server;
    - cookie shadowing causing an endless challenge loop;
    - parallel requests overrunning the budget;
    - metering lost after internal redirects.
  - **Leads needing deployment facts, also fixed:**
    - updater following plaintext redirects;
    - unbounded feeds;
    - `postinst` `chown -R`;
    - setpriv keeping root's terminal;
    - blocking reputation reload.
  - **Rejected as vulnerabilities, but fixed:**
    - `coleice_memory` above 4m breaking every solution;
    - `COLEICE_ALLOW_ROOT` processing coleice-owned state as root.
- **2026-12-15, run 2** (the run-1 fixes, uncommitted). Findings, all fixed
  in the following changes:
  - **Medium:** accepted re-posts not counted by the verify limit; one
    verify-limit bucket for all IPv4 clients on dual-stack listeners;
    metering policy replaced by a redirect into another protected location;
    the crawler bound evaded by splitting ranges; the CI bot token readable
    by child processes.
  - **Low:** the 8-cookie window filled by case variants or deep paths; the
    verify limit checked before the body but counted after the work;
    re-posted clearances outliving their ledger entry; limiter entries
    crowding out clearances; package upgrades keeping the old module
    loaded; third-party pages exhausting a visitor's verify limit.
  - **Leads needing deployment facts, also fixed:** the postinst takeover
    racing a swapped directory (the takeover is gone); the updater's
    output descriptors on root's terminal; CI jobs running unpinned code.
  - **Rejected, improved anyway:** a feed failing to download for a long
    time no longer hides behind a fresh database timestamp.
- **2026-12-15, run 3** (the run-2 fixes, uncommitted; threat model scoped
  to an operator who controls every virtual host and sibling host, the CI
  runner and the notifier; CI tooling left the audit's scope after its
  third wave). Findings, all fixed in the following changes:
  - **Medium:** expired verify-limit counters never reclaimed, so the limit
    failed open on a busy site (a regression from run 2); the verify limit
    silently off without `coleice_zone`, as in the README quick start; the
    gate's 403 for other methods, and the endpoints' refusals, handed to an
    `error_page` that could forward the request, body included, to an
    ungated location.
  - **Low:** a compiled database larger than the module loads; the example
    and README DROP difficulty tier never matching; the CI publish job
    updating a fork's pull request of the same branch name.
  - **Rejected (out of scope), improved anyway:** cookies planted by sibling
    hosts starving the beacon; same-name servers on different sockets with
    different `coleice_ttl`; untrusted text in the publish job's log.
    `master_process off` reloads keeping a stale reputation timer were
    rejected and left as they are.
  - **Hardening:** `coleice_ttl` bounded to 365 days; the updater's
    warnings kept in the root branch, failed downloads retried, one run at
    a time, numeric settings read as decimal; the secret written atomically
    and checked for loose permissions; failure notifications sent from a
    job of their own.
- **2026-12-15, run 4** (focused on the run-3 fixes; CI out of scope).
  Findings, all fixed in the following changes:
  - **Medium:** a request the gate refused, carrying a malformed chunked
    body, ended with a 400 that a location's `error_page` could hand to an
    unprotected location; once the ledger zone was full, a solved
    challenge's mark could be pushed out while the challenge could still
    be posted, so its re-posts were given their count back again (one
    address re-posting two solutions was never limited).
  - **Low:** the updater's one-run lock was on the world-readable state
    directory, so any local account could stop every update.
  - **Hardening:** the gate's own 500s ignore `error_page` too; the beacon
    credits each clearance once per fetch; `max_ttl` counts only servers
    that protect something; warnings when metering uses the default zone,
    when the zone is too full for the verify limit, and when the secret
    belongs to another user; `lookup` reads only regular files; the
    postinst removes its temporary files; the updater drops a stale ETag.
- **2026-12-16, run 5** (focused on the run-4 fixes; CI out of scope). No
  findings. Afterwards: `lookup` opens without blocking or following a
  final symbolic link (a racing swap could make it hang); the docs name
  501 and `post_action` among the nginx behaviours around a refusal.
