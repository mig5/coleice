#!/usr/bin/env python3
"""Remediate fixable Cargo dependency vulnerabilities found by Syft + Grype.

This runs in a job with no secrets. It only proposes a change: the new
Cargo.lock and a pull request description, written as a job output for
publish_branch.py to validate and publish from a separate job.

This is intentionally conservative:
* Syft inventories Rust crates declared by the repository's Cargo.lock.
* Grype identifies vulnerabilities and fixed versions.
* Cargo is asked to update only the locked crate versions for which Grype reports a fix.
* A PR is opened only when the resulting Cargo.lock removes at least one fixable finding.
* Version requirements in Cargo.toml are never widened automatically.
"""

from __future__ import annotations

import base64
import gzip
import json
import os
import shlex
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Sequence


@dataclass(frozen=True)
class Finding:
    package: str
    installed: str
    vulnerability: str
    severity: str
    fix_state: str
    fixed_versions: tuple[str, ...]

    @property
    def key(self) -> tuple[str, str]:
        # A version change that actually fixes a vulnerability causes Grype to stop
        # reporting this package/vulnerability pair.
        return (self.package, self.vulnerability)

    @property
    def fixable(self) -> bool:
        return self.fix_state == "fixed" and bool(self.fixed_versions)

    @property
    def cargo_spec(self) -> str:
        # Cargo.lock can hold several versions of one crate, so name the exact
        # locked version to avoid an ambiguous package spec.
        return f"{self.package}@{self.installed}"


def run(
    command: Sequence[str],
    *,
    env: dict[str, str] | None = None,
    stdout=None,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    print("+", shlex.join(command), flush=True)
    return subprocess.run(
        command,
        env=env,
        stdout=stdout,
        stderr=None,
        text=True,
        check=check,
    )


def require_command(name: str) -> None:
    try:
        run([name, "--version"], check=True)
    except (FileNotFoundError, subprocess.CalledProcessError) as exc:
        raise RuntimeError(f"required command is unavailable: {name}") from exc


def scan(label: str, workdir: Path) -> Path:
    sbom = workdir / f"{label}-sbom.json"
    grype = workdir / f"{label}-grype.json"

    with sbom.open("w", encoding="utf-8") as handle:
        run(
            [
                "syft",
                "dir:.",
                # The "cargo" tag selects only the Cargo.lock cataloger; the broader
                # "rust" tag would also pick up cargo-auditable binaries in target/.
                "--select-catalogers",
                "cargo",
                "-o",
                "syft-json",
            ],
            stdout=handle,
        )

    with grype.open("w", encoding="utf-8") as handle:
        run(["grype", f"sbom:{sbom}", "-o", "json"], stdout=handle)

    return grype


def load_findings(path: Path) -> list[Finding]:
    with path.open("r", encoding="utf-8") as handle:
        document = json.load(handle)

    findings: list[Finding] = []
    for match in document.get("matches", []):
        artifact = match.get("artifact") or {}
        # The SBOM is intentionally Cargo-only, but retain this guard so a future
        # Syft catalogue change cannot accidentally drive Cargo from another ecosystem.
        if str(artifact.get("type", "")).lower() != "rust-crate":
            continue

        vulnerability = match.get("vulnerability") or {}
        fix = vulnerability.get("fix") or {}
        versions = tuple(str(v) for v in (fix.get("versions") or []) if v)
        package = str(artifact.get("name") or "").strip()
        vuln_id = str(vulnerability.get("id") or "").strip()
        if not package or not vuln_id:
            continue

        findings.append(
            Finding(
                package=package,
                installed=str(artifact.get("version") or "unknown"),
                vulnerability=vuln_id,
                severity=str(vulnerability.get("severity") or "Unknown"),
                fix_state=str(fix.get("state") or "unknown"),
                fixed_versions=versions,
            )
        )

    # Grype can occasionally return multiple match paths to the same package/vulnerability.
    # Keep one stable row per finding for remediation/reporting.
    unique: dict[tuple[str, str, str], Finding] = {}
    for finding in findings:
        unique[(finding.package, finding.installed, finding.vulnerability)] = finding
    return sorted(
        unique.values(),
        key=lambda f: (f.package, f.vulnerability, f.installed),
    )


def md(value: object) -> str:
    # Scanner data: keep it inside its table cell and code span.
    return str(value).replace("|", "\\|").replace("\n", " ").replace("\r", " ").replace("`", "'")


def findings_table(findings: Iterable[Finding], *, limit: int = 75) -> str:
    rows = list(findings)
    if not rows:
        return "_None._"

    lines = [
        "| Crate | Installed | Vulnerability | Severity | Fix |",
        "| --- | --- | --- | --- | --- |",
    ]
    for finding in rows[:limit]:
        fixed = (
            ", ".join(finding.fixed_versions)
            if finding.fixed_versions
            else finding.fix_state
        )
        lines.append(
            f"| `{md(finding.package)}` | `{md(finding.installed)}` | "
            f"`{md(finding.vulnerability)}` | {md(finding.severity)} | {md(fixed)} |"
        )
    if len(rows) > limit:
        lines.append(f"\n_And {len(rows) - limit} more findings._")
    return "\n".join(lines)


def report(
    before: list[Finding],
    after: list[Finding],
    targets: list[str],
    remediated: list[Finding],
) -> str:
    remaining_fixable = [f for f in after if f.fixable]
    target_text = ", ".join(f"`{md(spec)}`" for spec in targets)
    return f"""## Automated dependency security remediation

This pull request was generated by the scheduled Forgejo dependency-security workflow.
Syft created a Rust dependency SBOM from the repository's `Cargo.lock`, Grype scanned that SBOM, and Cargo was asked to update only the locked crates for which Grype reported an available fix.

The workflow **does not widen version requirements in `Cargo.toml`**. If a safe version cannot be selected inside the existing requirements (for example an exact `=` pin, or a fix that is only available in a new semver-major release), the workflow leaves that decision for a maintainer instead of changing policy automatically.

- Findings before update: **{len(before)}**
- Fixable findings before update: **{sum(f.fixable for f in before)}**
- Findings after update: **{len(after)}**
- Fixable findings after update: **{len(remaining_fixable)}**
- Targeted Cargo packages: {target_text or '_none_'}

### Remediated findings

{findings_table(remediated)}

### Remaining findings after the lockfile update

{findings_table(after)}

### Validation

The workflow re-ran Syft and Grype against the updated lockfile and ran `cargo metadata --locked` before pushing this branch.
"""


def print_summary(label: str, findings: list[Finding]) -> None:
    fixable = sum(f.fixable for f in findings)
    print(f"{label}: {len(findings)} Rust dependency finding(s), {fixable} fixable.")
    if findings:
        print(findings_table(findings))


def changed_paths() -> set[str]:
    completed = subprocess.run(
        ["git", "status", "--porcelain", "--untracked-files=all"],
        check=True,
        text=True,
        capture_output=True,
    )
    paths: set[str] = set()
    for line in completed.stdout.splitlines():
        if len(line) < 4:
            continue
        path = line[3:]
        if " -> " in path:
            path = path.split(" -> ", 1)[1]
        paths.add(path)
    return paths


def output(name: str, value: str) -> None:
    path = os.environ.get("FORGEJO_OUTPUT") or os.environ.get("GITHUB_OUTPUT")
    if not path:
        raise RuntimeError("no FORGEJO_OUTPUT/GITHUB_OUTPUT to write the result to")
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(f"{name}={value}\n")


def emit(body: str) -> None:
    data = {"body": body, "files": {"Cargo.lock": Path("Cargo.lock").read_text(encoding="utf-8")}}
    output("payload", base64.b64encode(gzip.compress(json.dumps(data).encode("utf-8"))).decode("ascii"))


def main() -> int:
    if not Path("Cargo.toml").is_file() or not Path("Cargo.lock").is_file():
        raise RuntimeError(
            "run this tool from a Cargo project root containing Cargo.toml and Cargo.lock"
        )

    for command in ("git", "cargo", "syft", "grype"):
        require_command(command)

    if changed_paths():
        raise RuntimeError("working tree is not clean before dependency remediation")

    with tempfile.TemporaryDirectory(prefix="forgejo-grype-") as temp:
        workdir = Path(temp)
        before_path = scan("before", workdir)
        before = load_findings(before_path)
        print_summary("Before remediation", before)

        if not before:
            print("No Rust dependency vulnerabilities found; no pull request is needed.")
            return 0

        fixable = [finding for finding in before if finding.fixable]
        if not fixable:
            print(
                "Grype found dependency vulnerabilities, but none currently advertise a fixed version. "
                "Matching the --ignore-unfixed policy, no pull request or failure notification is needed."
            )
            return 0

        targets = sorted({finding.cargo_spec for finding in fixable})
        print("Targeted Cargo update:", ", ".join(targets))
        update = ["cargo", "update"]
        for spec in targets:
            update += ["--package", spec]
        run(update)
        run(["cargo", "metadata", "--locked", "--format-version", "1"], stdout=subprocess.DEVNULL)

        changed = changed_paths()
        if "Cargo.lock" not in changed:
            print(
                "Cargo could not select a different locked version within the current Cargo.toml requirements; "
                "no automatic pull request was created.",
                file=sys.stderr,
            )
            return 1
        unexpected = changed - {"Cargo.lock"}
        if unexpected:
            raise RuntimeError(
                "Cargo changed files other than Cargo.lock; refusing automatic remediation: "
                + ", ".join(sorted(unexpected))
            )

        after_path = scan("after", workdir)
        after = load_findings(after_path)
        print_summary("After remediation", after)

        after_keys = {finding.key for finding in after}
        remediated = [finding for finding in fixable if finding.key not in after_keys]
        if not remediated:
            print(
                "The updated lockfile did not remove any fixable Grype finding; refusing to publish a PR.",
                file=sys.stderr,
            )
            return 1

        body = report(before, after, targets, remediated)
        emit(body)

        remaining_fixable = [finding for finding in after if finding.fixable]
        output("remaining", str(len(remaining_fixable)))
        if remaining_fixable:
            print(
                f"Proposed a partial remediation; {len(remaining_fixable)} fixable dependency vulnerability "
                "finding(s) remain. The publish job will fail after publishing so the failure notification fires.",
                file=sys.stderr,
            )
        else:
            print(f"Proposed remediation for {len(remediated)} vulnerability finding(s).")
        return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (RuntimeError, subprocess.CalledProcessError, json.JSONDecodeError) as exc:
        print(f"dependency security workflow failed: {exc}", file=sys.stderr)
        raise SystemExit(1)
