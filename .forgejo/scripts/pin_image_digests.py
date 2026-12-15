#!/usr/bin/env python3
"""Propose updates to the container image digests this repository pins.

The Dockerfile and scripts/package.sh name every image as
`name:tag@sha256:digest`, so a rebuild uses exactly the images that were
reviewed, not whatever the tag points to that day. This script asks Docker Hub
what each tag points to now and, if one has moved, opens (or updates) a pull
request that changes only those digests, so the new images get the normal CI
and review before they are used.

* Only `name:tag@sha256:<64 hex>` references in the files below are touched.
* Only Docker Hub images are supported (that is all this repository uses); any
  other registry is an error rather than silently left alone.
* This runs in a job with no secrets. It only proposes the change, as a job
  output that publish_branch.py validates (digests only) and publishes from
  a separate job.
"""

from __future__ import annotations

import base64
import gzip
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

FILES = (
    "Dockerfile",
    "scripts/package.sh",
    ".forgejo/workflows/dependency-security.yaml",
    ".forgejo/workflows/image-digests.yaml",
)

REF = re.compile(
    r"(?<![A-Za-z0-9._/-])"
    r"(?P<name>[a-z0-9]+(?:[._/-][a-z0-9]+)*)"
    r":(?P<tag>[A-Za-z0-9_][A-Za-z0-9._-]{0,127})"
    r"@sha256:(?P<digest>[0-9a-f]{64})\b"
)

DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")

MANIFEST_TYPES = ", ".join(
    (
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    )
)

USER_AGENT = "forgejo-image-digest-pinner/1"


@dataclass(frozen=True)
class Pin:
    name: str
    tag: str
    digest: str

    @property
    def ref(self) -> str:
        return f"{self.name}:{self.tag}@sha256:{self.digest}"

    @property
    def repository(self) -> str:
        name = self.name.removeprefix("docker.io/")
        first = name.split("/", 1)[0]
        if "." in first or ":" in first or first == "localhost":
            raise RuntimeError(f"only Docker Hub images are supported, not {self.name}")
        return name if "/" in name else f"library/{name}"


def http(url: str, *, method: str = "GET", headers: dict[str, str] | None = None):
    request = urllib.request.Request(url, method=method, headers={"User-Agent": USER_AGENT, **(headers or {})})
    try:
        return urllib.request.urlopen(request, timeout=60)
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"{method} {url} failed with HTTP {exc.code}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"{method} {url} failed: {exc.reason}") from exc


def current_digest(pin: Pin) -> str:
    """The digest the tag points to now (the multi-platform index if any)."""
    repository = pin.repository
    query = urllib.parse.urlencode({"service": "registry.docker.io", "scope": f"repository:{repository}:pull"})
    with http(f"https://auth.docker.io/token?{query}") as response:
        token = json.load(response).get("token") or ""
    if not token:
        raise RuntimeError(f"no registry token for {repository}")
    url = f"https://registry-1.docker.io/v2/{repository}/manifests/{urllib.parse.quote(pin.tag)}"
    with http(url, method="HEAD", headers={"Authorization": f"Bearer {token}", "Accept": MANIFEST_TYPES}) as response:
        digest = (response.headers.get("Docker-Content-Digest") or "").strip()
    if not DIGEST.match(digest):
        raise RuntimeError(f"unexpected digest for {pin.name}:{pin.tag}: {digest!r}")
    return digest.split(":", 1)[1]


def find_pins() -> list[Pin]:
    pins: dict[tuple[str, str, str], Pin] = {}
    for path in FILES:
        for m in REF.finditer(Path(path).read_text(encoding="utf-8")):
            pin = Pin(m["name"], m["tag"], m["digest"])
            pins[(pin.name, pin.tag, pin.digest)] = pin
    return sorted(pins.values(), key=lambda p: (p.name, p.tag))


def changed_paths() -> set[str]:
    out = subprocess.run(
        ["git", "status", "--porcelain", "--untracked-files=all"], check=True, text=True, capture_output=True
    ).stdout
    return {line[3:].split(" -> ")[-1] for line in out.splitlines() if len(line) > 3}


def output(name: str, value: str) -> None:
    path = os.environ.get("FORGEJO_OUTPUT") or os.environ.get("GITHUB_OUTPUT")
    if not path:
        raise RuntimeError("no FORGEJO_OUTPUT/GITHUB_OUTPUT to write the result to")
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(f"{name}={value}\n")


def report(updates: list[tuple[Pin, str]]) -> str:
    rows = "\n".join(
        f"| `{pin.name}:{pin.tag}` | `sha256:{pin.digest[:12]}…` | `sha256:{new}` |" for pin, new in updates
    )
    return f"""## Pinned container images moved

This pull request was generated by the scheduled Forgejo image-digests workflow.
The tags below now point to new images on Docker Hub (usually a rebuild with
security updates). Only the pinned digests in {", ".join(f"`{f}`" for f in FILES)} change.

| Image | Pinned | Now |
| --- | --- | --- |
{rows}

Build the packages (scripts/package.sh) against these images before merging:
no workflow here does it.
"""


def main() -> int:
    for path in FILES:
        if not Path(path).is_file():
            raise RuntimeError(f"run from the repository root ({path} not found)")
    if changed_paths():
        raise RuntimeError("working tree is not clean")

    pins = find_pins()
    if not pins:
        raise RuntimeError("no pinned image references found")

    updates: list[tuple[Pin, str]] = []
    for pin in pins:
        new = current_digest(pin)
        print(f"{pin.name}:{pin.tag}: pinned {pin.digest[:12]}, now {new[:12]}")
        if new != pin.digest:
            updates.append((pin, new))

    if not updates:
        print("All pinned images are current; no pull request is needed.")
        return 0

    moved = {(pin.name, pin.tag, pin.digest): new for pin, new in updates}

    def replace(m: re.Match) -> str:
        new = moved.get((m["name"], m["tag"], m["digest"]))
        return f"{m['name']}:{m['tag']}@sha256:{new}" if new else m.group(0)

    files = {}
    for path in FILES:
        old = Path(path).read_text(encoding="utf-8")
        text = REF.sub(replace, old)
        if text != old:
            files[path] = text

    data = {"body": report(updates), "files": files}
    output("payload", base64.b64encode(gzip.compress(json.dumps(data).encode("utf-8"))).decode("ascii"))
    print("Proposed digest updates for: " + ", ".join(sorted(files)))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (RuntimeError, subprocess.CalledProcessError, json.JSONDecodeError, OSError) as exc:
        print(f"image digest workflow failed: {exc}", file=sys.stderr)
        raise SystemExit(1)
