#!/usr/bin/env python3
"""Publish a change proposed by a scan job as a pull request.

The scheduled security workflows are split in two jobs:

* a *scan* job runs third-party tools (Syft, Grype, Cargo, registry queries)
  with no secrets at all, and hands its result on as a job output: a
  base64-encoded gzip of {"body": "<markdown>", "files": {path: text}};
* a *publish* job, in a fresh container where nothing but Git and this script
  runs, validates that result as untrusted data and pushes it with the bot's
  token.

The result may only touch the files named with --allow, and only in the way
their kind allows: Cargo.lock may only point at crates.io packages with
checksums; any other file may only change `@sha256:` image digests. The
branch, title and base come from the command line (the workflow), never from
the result.

Usage: publish_branch.py --branch NAME --title TITLE --allow PATH... < payload
Environment: SECURITY_BOT_USERNAME, SECURITY_BOT_TOKEN, CI_FORGEJO_API_URL,
CI_FORGEJO_SERVER_URL, CI_FORGEJO_REPOSITORY, BASE_BRANCH (default main).
"""

from __future__ import annotations

import argparse
import base64
import gzip
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

MAX_PAYLOAD = 1 << 20          # decoded, uncompressed
MAX_FILE = 1 << 20
MAX_BODY = 64 << 10
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
DIGEST = re.compile(r"@sha256:[0-9a-f]{64}")
CHECKSUM = re.compile(r"^[0-9a-f]{64}$")
USER_AGENT = "forgejo-security-publisher/1"


def fail(message: str) -> "None":
    raise RuntimeError(message)


def load_payload(text: str) -> dict:
    text = text.strip()
    if not text:
        fail("empty payload")
    try:
        raw = gzip.decompress(base64.b64decode(text, validate=True))
    except (ValueError, OSError) as exc:
        raise RuntimeError(f"payload is not base64 gzip: {exc}") from exc
    if len(raw) > MAX_PAYLOAD:
        fail("payload too large")
    payload = json.loads(raw)
    if not isinstance(payload, dict) or set(payload) != {"body", "files"}:
        fail("payload must be an object with exactly 'body' and 'files'")
    if not isinstance(payload["body"], str) or len(payload["body"]) > MAX_BODY:
        fail("bad pull request body")
    files = payload["files"]
    if not isinstance(files, dict) or not files:
        fail("no files")
    for path, content in files.items():
        if not isinstance(path, str) or not isinstance(content, str) or len(content.encode()) > MAX_FILE:
            fail("bad file entry")
    return payload


def check_lockfile(old: str, new: str) -> None:
    """Only crates.io packages with checksums; the same local packages."""
    try:
        before = tomllib.loads(old)
        after = tomllib.loads(new)
    except tomllib.TOMLDecodeError as exc:
        raise RuntimeError(f"Cargo.lock does not parse: {str(exc)!r}") from exc
    if not set(after) <= {"version", "package"}:
        fail("Cargo.lock has unexpected sections: " + ", ".join(sorted(set(after) - {"version", "package"})))
    if after.get("version") != before.get("version"):
        fail("Cargo.lock format version changed")

    def local(doc: dict) -> set[str]:
        return {p.get("name") for p in doc.get("package", []) if "source" not in p}

    for p in after.get("package", []):
        if not isinstance(p, dict) or not isinstance(p.get("name"), str):
            fail("malformed package entry")
        if "source" in p:
            if p["source"] != CRATES_IO:
                fail(f"package {p['name']!r} comes from {p['source']!r}, not crates.io")
            if not CHECKSUM.match(str(p.get("checksum", ""))):
                fail(f"package {p['name']!r} has no checksum")
    if local(after) != local(before):
        fail("Cargo.lock changes the set of local packages")


def check_digests_only(old: str, new: str) -> None:
    """The only difference may be `@sha256:` digests."""
    if DIGEST.sub("@sha256:-", old) != DIGEST.sub("@sha256:-", new):
        fail("the change is not limited to image digests")


def run(command: list[str], env: dict[str, str]) -> str:
    print("+", shlex.join(command), flush=True)
    return subprocess.run(command, env=env, check=True, text=True, capture_output=True).stdout


def api(method: str, api_url: str, token: str, path: str, payload: dict | None = None):
    url = f"{api_url.rstrip('/')}/{path.lstrip('/')}"
    headers = {"Accept": "application/json", "Authorization": f"token {token}", "User-Agent": USER_AGENT}
    data = None
    if payload is not None:
        data = json.dumps(payload).encode()
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            body = response.read()
            return json.loads(body) if body else None
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"Forgejo API {method} {url} failed with HTTP {exc.code}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Forgejo API {method} {url} failed: {exc.reason}") from exc


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--branch", required=True)
    ap.add_argument("--title", required=True)
    ap.add_argument("--allow", action="append", required=True)
    args = ap.parse_args()

    secrets = {name: os.environ.pop(name, "").strip() for name in (
        "SECURITY_BOT_USERNAME", "SECURITY_BOT_TOKEN",
        "CI_FORGEJO_API_URL", "CI_FORGEJO_SERVER_URL", "CI_FORGEJO_REPOSITORY")}
    missing = [k for k, v in secrets.items() if not v]
    if missing:
        fail("missing Forgejo Actions configuration: " + ", ".join(missing))
    base = os.environ.get("BASE_BRANCH", "main").strip() or "main"

    payload = load_payload(sys.stdin.read())
    root = Path.cwd().resolve()
    allowed = set(args.allow)

    # Git only, with no configuration but our own: nothing left in this
    # container's global or system configuration (and no hook) can change
    # what is pushed or where.
    home = tempfile.mkdtemp(prefix="publish-home-")
    base_config = [
        ("safe.directory", str(root)),
        ("core.hooksPath", os.devnull),
        ("user.name", "Security Bot"),
        ("user.email", "security-bot@users.noreply.local"),
    ]

    def git_env(extra: list[tuple[str, str]] = ()) -> dict[str, str]:
        config = base_config + list(extra)
        env = {
            "PATH": "/usr/bin:/bin",
            "HOME": home,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_CONFIG_COUNT": str(len(config)),
        }
        for i, (k, v) in enumerate(config):
            env[f"GIT_CONFIG_KEY_{i}"] = k
            env[f"GIT_CONFIG_VALUE_{i}"] = v
        return env

    if run(["git", "status", "--porcelain", "--untracked-files=all"], git_env()).strip():
        fail("working tree is not clean")

    # Validate everything before writing anything. Untrusted values are
    # only ever printed with repr(), so they cannot form log commands.
    checked = []
    for rel, content in payload["files"].items():
        if rel not in allowed:
            fail(f"{rel!r} may not be changed")
        target = root / rel
        if Path(rel).is_absolute() or ".." in Path(rel).parts or target.is_symlink() \
                or root not in target.resolve().parents:
            fail(f"bad path {rel!r}")
        old = target.read_text(encoding="utf-8")
        if rel == "Cargo.lock":
            check_lockfile(old, content)
        else:
            check_digests_only(old, content)
        checked.append((target, content))
    for target, content in checked:
        target.write_text(content, encoding="utf-8")

    changed = {line[3:] for line in run(["git", "status", "--porcelain", "--untracked-files=all"],
                                        git_env()).splitlines()}
    if not changed:
        print("Nothing changed; no pull request is needed.")
        return 0
    if not changed <= allowed:
        fail("unexpected changes: " + ", ".join(sorted(changed - allowed)))

    run(["git", "checkout", "-B", args.branch], git_env())
    run(["git", "add", "--", *sorted(changed)], git_env())
    run(["git", "commit", "-m", args.title], git_env())

    user, token = secrets["SECURITY_BOT_USERNAME"], secrets["SECURITY_BOT_TOKEN"]
    basic = base64.b64encode(f"{user}:{token}".encode()).decode()
    remote = f"{secrets['CI_FORGEJO_SERVER_URL'].rstrip('/')}/{secrets['CI_FORGEJO_REPOSITORY']}.git"
    run(["git", "push", "--force", remote, f"HEAD:refs/heads/{args.branch}"],
        git_env([("http.extraHeader", f"Authorization: Basic {basic}")]))

    repo = urllib.parse.quote(secrets["CI_FORGEJO_REPOSITORY"], safe="/")
    api_url = secrets["CI_FORGEJO_API_URL"]
    query = urllib.parse.urlencode({"state": "open", "limit": "50"})
    for pull in api("GET", api_url, token, f"repos/{repo}/pulls?{query}") or []:
        head = pull.get("head") or {}
        # Ours only: a pull request from a fork may use the same branch name.
        if head.get("ref") == args.branch \
                and ((head.get("repo") or {}).get("full_name") or "").lower() \
                == secrets["CI_FORGEJO_REPOSITORY"].lower() \
                and (pull.get("base") or {}).get("ref") == base:
            number = pull.get("number") or pull.get("index")
            api("PATCH", api_url, token, f"repos/{repo}/pulls/{number}",
                {"title": args.title, "body": payload["body"]})
            print(f"Updated pull request #{number}")
            return 0
    created = api("POST", api_url, token, f"repos/{repo}/pulls",
                  {"title": args.title, "head": args.branch, "base": base, "body": payload["body"]}) or {}
    print(f"Created pull request #{created.get('number') or created.get('index')}")
    return 0


def emit(path: str, body: str, files: dict[str, str]) -> None:
    """For scan jobs: write the payload as a job output (`payload=...`)."""
    data = base64.b64encode(gzip.compress(json.dumps({"body": body, "files": files}).encode())).decode()
    with open(path, "a", encoding="utf-8") as out:
        out.write(f"payload={data}\n")


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (RuntimeError, subprocess.CalledProcessError, json.JSONDecodeError, OSError) as exc:
        print(f"publish failed: {exc}", file=sys.stderr)
        raise SystemExit(1)
