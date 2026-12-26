#!/usr/bin/env python3
"""Check whether commits that leaked a secret are still served by GitHub.

Rewriting history and force-pushing removes a commit from your branches, but
GitHub can keep serving it by SHA. This tool takes the secret scanning alerts
of a repository you administer and asks, for every commit that contained a
secret, whether an anonymous visitor can still open it.

It never prints, stores or tests a secret value.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass
from typing import Any, Callable, Iterable

IN_HISTORY = "in-history"  # public, and still an ancestor of the default branch
DANGLING = "dangling"  # public by SHA, but gone from the default branch
NOT_PUBLIC = "not-public"
UNKNOWN = "unknown"
EXPOSED = {IN_HISTORY, DANGLING}

REPO_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}")
SHA_RE = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")


class GitHubError(RuntimeError):
    def __init__(self, message: str, not_found: bool = False):
        super().__init__(message)
        self.not_found = not_found


@dataclass(frozen=True)
class Finding:
    alert: int
    secret_type: str
    alert_state: str
    commit: str
    path: str
    status: str


def gh_api(path: str, paginate: bool = False) -> Any:
    """Call the GitHub API through the gh CLI, so no token is handled here."""
    cmd = ["gh", "api", path]
    if paginate:
        cmd += ["--paginate", "--slurp"]
    try:
        done = subprocess.run(cmd, capture_output=True, encoding="utf-8", timeout=60)
    except FileNotFoundError:
        raise GitHubError("the GitHub CLI (gh) is not installed") from None
    except subprocess.TimeoutExpired:
        raise GitHubError("the GitHub API timed out") from None
    if done.returncode != 0:
        # stderr only: on failure gh writes the response body to stdout.
        raise GitHubError(done.stderr.strip(), not_found="HTTP 404" in done.stderr)
    data = json.loads(done.stdout)
    return [item for page in data for item in page] if paginate else data


def anonymous_status(url: str) -> int | None:
    """HTTP status an unauthenticated visitor gets, or None if undetermined."""
    request = urllib.request.Request(
        url, method="HEAD", headers={"User-Agent": "purged-secret-check"}
    )
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            return response.status
    except urllib.error.HTTPError as error:
        return error.code
    except (urllib.error.URLError, TimeoutError):
        return None


def classify(
    repo: str,
    default_branch: str,
    sha: str,
    api: Callable[..., Any] = gh_api,
    status_of: Callable[[str], int | None] = anonymous_status,
) -> str:
    code = status_of(f"https://github.com/{repo}/commit/{sha}")
    if code in (404, 410):
        return NOT_PUBLIC
    if code != 200:
        return UNKNOWN  # rate limit, outage: never report this as safe
    try:
        result = api(f"repos/{repo}/compare/{default_branch}...{sha}?per_page=1")
    except GitHubError as error:
        if error.not_found:  # no common ancestor: history was rewritten
            return DANGLING
        raise
    # "behind" and "identical" mean the default branch contains the commit.
    return IN_HISTORY if result["status"] in ("behind", "identical") else DANGLING


def scan(
    repo: str,
    api: Callable[..., Any] = gh_api,
    status_of: Callable[[str], int | None] = anonymous_status,
    delay: float = 0.5,
) -> tuple[list[Finding], int]:
    """Return findings, plus the number of leak locations that are not commits."""
    default_branch = api(f"repos/{repo}")["default_branch"]
    # hide_secret keeps the secret values out of the response altogether.
    alerts = api(
        f"repos/{repo}/secret-scanning/alerts?per_page=100&hide_secret=true",
        paginate=True,
    )
    findings: list[Finding] = []
    seen: dict[str, str] = {}
    skipped = 0
    for alert in alerts:
        number = alert["number"]
        locations = api(
            f"repos/{repo}/secret-scanning/alerts/{number}/locations?per_page=100",
            paginate=True,
        )
        for location in locations:
            if location["type"] != "commit":
                skipped += 1
                continue
            details = location["details"]
            sha = details["commit_sha"]
            if not SHA_RE.fullmatch(sha):
                raise GitHubError("the API returned a malformed commit SHA")
            if sha not in seen:
                if seen and delay:
                    time.sleep(delay)
                seen[sha] = classify(repo, default_branch, sha, api, status_of)
            findings.append(
                Finding(
                    number,
                    alert["secret_type"],
                    alert["state"],
                    sha,
                    details["path"],
                    seen[sha],
                )
            )
    return findings, skipped


def exit_code(findings: Iterable[Finding]) -> int:
    statuses = {finding.status for finding in findings}
    if statuses & EXPOSED:
        return 1
    return 2 if UNKNOWN in statuses else 0


def printable(text: str) -> str:
    """File paths come from the repository; keep them from driving the terminal."""
    return "".join(c if c.isprintable() else "?" for c in text)


def render(findings: list[Finding], skipped: int) -> str:
    lines = [
        f"{f.status:<11} alert #{f.alert} ({f.alert_state}) {f.secret_type} "
        f"{f.commit[:12]} {printable(f.path)}"
        for f in findings
    ]
    exposed = {f.commit for f in findings if f.status in EXPOSED}
    unknown = {f.commit for f in findings if f.status == UNKNOWN}
    lines.append(f"{len(exposed)} commit(s) with a secret are publicly readable.")
    if unknown:
        lines.append(f"{len(unknown)} commit(s) could not be checked; run again later.")
    if skipped:
        lines.append(f"{skipped} non-commit location(s) (issues, wiki...) not checked.")
    if exposed:
        lines.append(
            "Revoke these credentials first. Then ask GitHub Support to purge the commits."
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("repo", help="OWNER/NAME of a repository you administer")
    parser.add_argument("--json", action="store_true", help="print findings as JSON")
    args = parser.parse_args(argv)
    if not REPO_RE.fullmatch(args.repo):
        parser.error("repo must look like OWNER/NAME")
    try:
        findings, skipped = scan(args.repo)
    except GitHubError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    if args.json:
        print(
            json.dumps(
                {"findings": [asdict(f) for f in findings], "skipped": skipped}, indent=2
            )
        )
    else:
        print(render(findings, skipped))
    return exit_code(findings)


if __name__ == "__main__":
    sys.exit(main())
