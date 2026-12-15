# Changelog

Release notes for Coleice. `scripts/release.sh` adds a section here for each
release, and the notes are copied into every package's Debian changelog.

## 0.1.2 (2026-12-16)

- Many rounds of hardening, add CI workflows

## Unreleased

Security fixes, from audits of 0.1.1 (see SECURITY.md):

- Verification checks a challenge's age and client binding before any
  proof-of-work. `coleice_verify_limit` bounds, per address (IPv4, IPv4
  on dual-stack listeners included, or IPv6 /64), the attempts that cost
  the server work without a fresh solution: wrong solutions and repeated
  posts of an accepted one. Attempts are counted atomically before they
  are made; fresh right solutions are free. Verify posts a browser marks
  as cross-site are refused uncounted (`coleice_verify_origin`). Without
  `coleice_zone`, a 1 MiB zone named `coleice` holds the counters, so the
  limit is always on; nginx warns when metering relies on that default,
  and logs when the zone is too full for the limit. A full zone never
  lets a solution's count be given back twice.
- A location only accepts clearances that meet its own policy: earned for
  a challenge at least as hard (difficulty and memory), younger than its
  `coleice_ttl`, and with the right probe answer under `coleice_probes
  enforce`.
- The module's endpoints are only served by servers that protect something,
  and their refusals are never handed on by an `error_page` to a location
  no gate has checked.
- Requests refused with 403 (methods other than GET and HEAD without a
  clearance) are answered by the module itself, and no request the gate
  refuses or challenges is passed on by an `error_page`, whatever status
  ends it. `coleice_ttl` is limited to 365 days.
- Every cookie named exactly like the clearance cookie is checked, however
  many there are, so cookies set by another host of the site cannot lock
  a visitor out; the solver also stops after five challenges a minute.
- Metering: pages produced after internal redirects are counted under the
  strictest policy of the protected locations involved; 206 answers and
  `application/xhtml+xml` pages are counted; parallel requests cannot
  exceed a budget; re-posting a solution never restores a budget, on any
  server of the http block; the verify limit's entries never push
  clearances out of the ledger, and expired ones are reclaimed; a beacon
  fetch credits each clearance once, however many copies it carries.
- The reputation database is opened without blocking, must be a regular
  file of at most 128 MiB, and is loaded by worker processes only.
- The feed updater requires HTTPS on every redirect, limits feed sizes,
  never evaluates its state files or writes through planted links, and
  drops privileges in a new session, with a clean environment, no
  descriptor of root's, and its output shown through `cat -v`. The
  database's age is that of its oldest feed data, so nginx warns about
  feeds that stopped updating; a failed download is retried at the next
  run; only one update runs at a time, under a lock no other account can
  hold.
- Crawler ranges (`search`, `ai`) may not cover more than a /16 or /32
  block however they are written, nor one feed more than 262,144 IPv4
  addresses; whole ASNs never get a crawler flag; inputs are limited to
  2 million entries; the compiler never writes a database larger than the
  module loads, skipping the inputs that would make it so.
- The postinst no longer changes anything inside the updater's directory,
  refuses an existing non-system `coleice` account, writes the secret
  atomically, and upgrading the module restarts nginx, since a reload
  keeps the old module loaded. nginx warns about a secret file others can
  read.

Also:

- `coleice_memory` is limited to 4m: larger values made every solution fail.
- `coleice_cookie_secure on | off | auto`, for deployments behind a
  TLS-terminating proxy and for `__Host-` cookie names.
- Chunked verify bodies are accepted.
- Build images and the BuildKit frontend are pinned by digest. Forgejo
  workflows propose digest updates and Cargo.lock updates for vulnerable
  crates; their tools run without secrets, and a separate job validates
  and publishes the result, updating only this repository's pull
  requests; failures are reported from a job of their own.
- `package.sh` records SHA-256 sums of what it built and `publish.sh`
  publishes only those files, unchanged.
- The README gives the apt signing key's fingerprint to check. Its
  difficulty examples are fixed: the Spamhaus DROP tier now matches, and
  the `$coleice_tls` example stays within `coleice_memory`'s default.
- SECURITY.md describes the threat model, trust boundaries and accepted
  risks.

## 0.1.1 (2026-12-15)

- Add release tooling
- Use a dedicated low-privileged user to fetch the reputation files

## 0.1.0 (2026-12-14)

- First release: the nginx module (browser challenge with layout probes and
  memory-hard proof-of-work, clearance cookies, metering, render beacon, TLS
  consistency) and the coleice-reputation feed updater.
