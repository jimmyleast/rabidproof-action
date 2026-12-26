#!/usr/bin/env python3
"""Post CI evidence to RabidProof. Fail the job on a mismatch, or when tests fail or don't run.

Uses the GitHub Actions OIDC token. No RabidProof API key.
https://docs.github.com/en/actions/reference/security/oidc
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

_USER_AGENT = "rabidproof-github-action/1"


def main() -> int:
    token = _oidc_token()
    counts = _counts()
    files = _files_changed()
    body = {
        "kind": "ci_tests",
        "passed": counts["passed"],
        "failed": counts["failed"],
        "skipped": counts["skipped"],
        "total": counts["total"],
        "command": counts.get("command"),
        "commit_sha": os.environ.get("GITHUB_SHA"),
        "pr_number": _pr_number(),
        "branch": os.environ.get("PR_BRANCH") or os.environ.get("GITHUB_HEAD_REF") or None,
        "claim_text": (os.environ.get("CLAIM_TEXT") or "").strip() or None,
        "job_url": _job_url(),
        "files_changed": files,
        "changed_paths": _changed_paths(),
        "rules": _rule_hashes(),
    }
    result = _post("/evidence", body, token)
    gate = result.get("gate") or "pass"
    warning = result.get("warning") or ""
    unverified = os.environ.get("UNVERIFIED", "pass").strip().lower()
    fail = (
        gate == "fail"
        or (unverified == "fail" and "unverified" in warning.lower())
        or tests_message(counts) is not None
    )
    title, summary = check_message(result, warning, fail, counts.get("command"), counts)
    _check_run(fail, title, summary)
    if warning and not fail:
        print(warning)
    print(f"{title}. {summary}")
    if fail:
        print(f"RabidProof: {title}", file=sys.stderr)
        return 1
    return 0


def _oidc_token() -> str:
    url = os.environ.get("ACTIONS_ID_TOKEN_REQUEST_URL", "")
    bearer = os.environ.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "")
    audience = os.environ.get("RABIDPROOF_URL", "https://api.rabidproof.com").rstrip("/")
    if not url or not bearer:
        raise SystemExit("GitHub did not provide an OIDC token. Set permissions id-token: write.")
    joiner = "&" if "?" in url else "?"
    request = urllib.request.Request(
        f"{url}{joiner}audience={audience}",
        headers={"Authorization": f"bearer {bearer}"},
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        loaded = json.loads(response.read().decode("utf-8"))
    value = loaded.get("value")
    if not isinstance(value, str) or value.count(".") != 2:
        raise SystemExit("GitHub OIDC response had no token.")
    return value


_STATUS = {
    "passed": "passed",
    "pass": "passed",
    "passing": "passed",
    "xpassed": "passed",
    "flaky": "passed",
    "failed": "failed",
    "fail": "failed",
    "failing": "failed",
    "error": "failed",
    "errors": "failed",
    "interrupted": "failed",
    "cancelled": "failed",
    "skipped": "skipped",
    "skip": "skipped",
    "xfailed": "skipped",
    "todo": "skipped",
    "pending": "skipped",
    "ignored": "skipped",
    "did not run": "skipped",
}
_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
# Turborepo writes "package:test: line" and pnpm -r writes "path test: line".
_PREFIX = re.compile(r"(?m)^(?:[@\w./-]+:[\w:-]+: ?|[@\w./-]+ test: ?)")
_TESTS_LINE = re.compile(r"(?m)^[ \t]*Tests(:?)[ \t]+(\d+ .*?)[ \t]*$")
_FILES_FAILED = re.compile(r"(?m)^[ \t]*Test (?:Files|Suites:)[ \t]+(\d+) failed")
_PYTEST_LINE = re.compile(
    r"(?m)^=*[ ]*(\d+ (?:passed|failed|errors?|skipped|xfailed|xpassed|deselected|warnings?)\b.*)"
    r" in [\d.]+s\b"
)
_CARGO_LINE = re.compile(r"(?m)^[ \t]*test result: \w+\. (.+)$")
# One count on each line. These runners print the summary as a small list.
_LISTS = (
    (
        "node",
        re.compile(r"(?m)^[ \t]*(?:#|\u2139) (pass|fail|cancelled|skipped|todo) (\d+)[ \t]*$"),
    ),
    ("bun", re.compile(r"(?m)^[ \t]*(\d+) (pass|fail|skip|todo)[ \t]*$")),
    ("mocha", re.compile(r"(?m)^[ \t]*(\d+) (passing|failing|pending)\b(?: \(.*\))?[ \t]*$")),
    (
        "playwright",
        re.compile(
            r"(?m)^[ \t]+(\d+) (passed|failed|flaky|skipped|interrupted|did not run)"
            r"(?: \([\d.]+\w+\))?[ \t]*$"
        ),
    ),
)
_PAIR = re.compile(r"(\d+) (" + "|".join(sorted(_STATUS, key=len, reverse=True)) + r")\b")


def parse_test_output(text: str) -> dict | None:
    """Add up every test summary in the text. None when there are no counts.

    Counts tests, never test files. A repo with several packages prints several
    summaries, so each one is added.
    """
    text = _PREFIX.sub("", _ANSI.sub("", text).replace("\r\n", "\n"))
    counts = {"passed": 0, "failed": 0, "skipped": 0}
    runners: list[str] = []

    def add(runner: str, pairs: list[tuple[str, str]]) -> None:
        for number, word in pairs:
            counts[_STATUS[word]] += int(number)
        if pairs and runner not in runners:
            runners.append(runner)

    for colon, line in _TESTS_LINE.findall(text):
        add("jest" if colon else "vitest", _PAIR.findall(line))
    if not counts["failed"]:
        # A test file that crashed before its first test has no test to count.
        for number in _FILES_FAILED.findall(text):
            add("test files", [(number, "failed")])
    for line in _PYTEST_LINE.findall(text):
        add("pytest", _PAIR.findall(line))
    for line in _CARGO_LINE.findall(text):
        add("cargo test", _PAIR.findall(line))
    for runner, pattern in _LISTS:
        found = pattern.findall(text)
        add(runner, [(b, a) if runner == "node" else (a, b) for a, b in found])
    _add_unittest(text, add)
    if not sum(counts.values()):
        # A runner not listed above. Its last line with counts is the summary.
        for line in reversed(text.splitlines()):
            pairs = [item for item in _PAIR.findall(line) if item[1] in counts]
            if pairs and not re.match(r"\s*Test (?:Files|Suites)", line):
                add("tests", pairs)
                break
    total = sum(counts.values())
    if not total:
        return None
    return {**counts, "total": total, "command": runners[0]}


def _add_unittest(text: str, add) -> None:
    # Bun also prints "Ran 10 tests across 3 files", so the " in " matters.
    ran = [int(number) for number in re.findall(r"(?m)^Ran (\d+) tests? in ", text)]
    if not sum(ran):
        return
    failed = skipped = 0
    for detail in re.findall(r"(?m)^(?:FAILED|OK) \((.+)\)$", text):
        for name, number in re.findall(r"([a-z ]+)=(\d+)", detail):
            if name.strip() in {"failures", "errors", "unexpected successes"}:
                failed += int(number)
            elif name.strip() in {"skipped", "expected failures"}:
                skipped += int(number)
    passed = max(sum(ran) - failed - skipped, 0)
    add(
        "unittest",
        [(str(passed), "passed"), (str(failed), "failed"), (str(skipped), "skipped")],
    )


NOT_RUN = "tests did not run"
NO_COUNTS = "no test counts found"
COMMAND_FAILED = "test command failed"
_NEVER_STARTED = re.compile(
    r"Missing script|ERR_PNPM_NO_SCRIPT|ERR_PNPM_NO_IMPORTER|Couldn't find a script|"
    r'Command "[^"]*" not found|error: Script not found|command not found|'
    r"No such file or directory|No tests? files? found|No tests found|no tests ran|"
    r"No rule to make target|no test specified",
    re.IGNORECASE,
)


def without_counts(text: str, exit_code: str) -> dict:
    """What to record when the test command ran and left no counts."""
    # Older workflows keep only standard output, where a missing command is silent.
    started = bool(text.strip()) and not _NEVER_STARTED.search(text)
    if not started or exit_code in {"126", "127"}:
        label = NOT_RUN
    else:
        label = NO_COUNTS if exit_code in {"", "0"} else COMMAND_FAILED
    return {"passed": 0, "failed": 0, "skipped": 0, "total": 0, "command": label}


def results_ready(path: str) -> bool:
    return bool(path) and os.path.isfile(path)


def _counts() -> dict:
    output = os.environ.get("PYTEST_OUTPUT") or ""
    exit_code = (os.environ.get("TEST_EXIT_CODE") or "").strip()
    text = None
    if output:
        parsed = None
        try:
            text = open(output, encoding="utf-8", errors="replace").read()
            parsed = parse_test_output(text)
        except OSError as exc:
            # A setup failure records results.json and does not write test-out.txt.
            if not results_ready(os.environ.get("RESULTS_FILE") or ""):
                print(f"Could not read test output: {exc}", file=sys.stderr)
        if parsed:
            if exit_code not in {"", "0"} and not parsed["failed"]:
                parsed["command"] = COMMAND_FAILED
            return parsed
    path = os.environ.get("RESULTS_FILE") or ""
    # The generated workflow names both files and writes this one only when setup
    # failed or the tests timed out.
    if path and (os.path.isfile(path) or not output):
        try:
            loaded = json.loads(open(path, encoding="utf-8").read())
        except (OSError, json.JSONDecodeError) as exc:
            print(f"Could not read results file: {exc}", file=sys.stderr)
            loaded = {}
        if not isinstance(loaded, dict):
            loaded = {}
        total = int(loaded.get("total") or 0)
        return {
            "passed": int(loaded.get("passed") or 0),
            "failed": int(loaded.get("failed") or 0),
            "skipped": int(loaded.get("skipped") or 0),
            "total": total,
            "command": loaded.get("command") if total else NOT_RUN,
        }
    if output:
        return without_counts(text or "", exit_code)
    # Nobody named a results file, so this job never promised any tests.
    return {"passed": 0, "failed": 0, "skipped": 0, "total": 0, "command": None}


_RULE_FILES = (
    "AGENTS.md",
    "CLAUDE.md",
    ".cursorrules",
    "GEMINI.md",
    ".github/copilot-instructions.md",
)


def _rule_hashes() -> list[dict[str, str]]:
    """Fingerprints of rule files in the checkout. Not their contents, and not source code."""
    root = Path(os.environ.get("GITHUB_WORKSPACE") or ".")
    found: list[dict[str, str]] = []
    seen: set[str] = set()

    def add(relative: str) -> None:
        rel = relative.replace("\\", "/").strip()
        while rel.startswith("./"):
            rel = rel[2:]
        if not rel or rel in seen or len(found) >= 40:
            return
        path = root / rel
        if not path.is_file():
            return
        try:
            raw = path.read_bytes()
        except OSError:
            return
        seen.add(rel)
        found.append({"path": rel, "sha256": hashlib.sha256(raw).hexdigest()})

    for name in _RULE_FILES:
        add(name)
    rules = root / ".cursor" / "rules"
    if rules.is_dir():
        for path in sorted(rules.rglob("*")):
            if path.is_file() and path.suffix.lower() in {".md", ".mdc", ".txt", ".markdown"}:
                add(str(path.relative_to(root)))
    return found


def _changed_paths() -> list[str]:
    """File names from git, not file contents."""
    base = os.environ.get("GITHUB_BASE_REF") or ""
    if base:
        command = ["git", "diff", "--name-only", f"origin/{base}...HEAD"]
    else:
        command = ["git", "diff", "--name-only", "HEAD"]
    try:
        proc = subprocess.run(command, capture_output=True, text=True, timeout=20, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return []
    if proc.returncode != 0:
        return []
    names = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    return names[:200]


def _files_changed() -> int | None:
    base = os.environ.get("GITHUB_BASE_REF") or ""
    if base:
        command = ["git", "diff", "--name-only", f"origin/{base}...HEAD"]
    else:
        command = ["git", "diff", "--name-only", "HEAD"]
    try:
        proc = subprocess.run(command, capture_output=True, text=True, timeout=20, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    return len([line for line in proc.stdout.splitlines() if line.strip()])


def _pr_number() -> int | None:
    match = re.fullmatch(r"refs/pull/(\d+)/merge", os.environ.get("GITHUB_REF", ""))
    if not match:
        return None
    return int(match.group(1))


def _job_url() -> str | None:
    server = os.environ.get("GITHUB_SERVER_URL")
    repo = os.environ.get("GITHUB_REPOSITORY")
    run = os.environ.get("GITHUB_RUN_ID")
    if not server or not repo or not run:
        return None
    return f"{server}/{repo}/actions/runs/{run}"


def _post(path: str, body: dict, token: str) -> dict:
    base = os.environ.get("RABIDPROOF_URL", "https://api.rabidproof.com").rstrip("/")
    request = urllib.request.Request(
        base + path,
        data=json.dumps(body).encode("utf-8"),
        method="POST",
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            # Cloudflare error 1010 blocks urllib's default Python-urllib agent
            # before the request reaches the API.
            "User-Agent": _USER_AGENT,
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            loaded = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace").strip()
        print(f"RabidProof POST {path} failed: HTTP {exc.code} {detail}", file=sys.stderr)
        raise SystemExit(1) from None
    return loaded if isinstance(loaded, dict) else {}


_HELP = "https://app.rabidproof.com/help"
_SETUP_STEPS = {
    "checkout": "checkout",
    "setup_node": "Node setup",
    "setup_python": "Python setup",
    "playwright_node": "Node setup",
    "node_restore": "Node setup",
    "install": "dependency install",
    "playwright": "browser install",
}


def tests_message(counts: dict) -> tuple[str, str] | None:
    """Why the tests alone fail the check, or None when they are fine.

    A claim that could not be checked must never turn a failed or missing test
    run green.
    """
    command = counts.get("command") or ""
    couldnt = "RabidProof couldn't check this pull request."
    if command == "tests timed out":
        return (
            "Your tests didn't run",
            f"Your tests didn't run: the test step timed out. {couldnt} "
            "What to do: open the job log, see where the tests stopped, and push again. "
            f"Help: {_HELP}/getting-started",
        )
    step = _SETUP_STEPS.get(command)
    if step:
        return (
            "Your tests didn't run",
            f"Your tests didn't run: the {step} step failed. {couldnt} "
            "What to do: open the job log, fix that step, and push again. "
            f"Help: {_HELP}/getting-started",
        )
    if command == NOT_RUN:
        return (
            "Your tests didn't run",
            f"Your tests didn't run: the test command didn't start any tests. {couldnt} "
            "What to do: open .github/workflows/rabidproof.yml and check the command under "
            f"Run the tests. Help: {_HELP}/getting-started",
        )
    if command == NO_COUNTS:
        return (
            "No test results found",
            "The test command finished, but it didn't say how many tests passed. "
            f"{couldnt} What to do: use a test command that prints its totals. "
            f"Help: {_HELP}/getting-started",
        )
    failed, total = int(counts.get("failed") or 0), int(counts.get("total") or 0)
    if failed:
        return (
            "Your tests failed",
            f"{failed} of {total} tests failed. What to do: open the job log, fix them, "
            f"and push again. Help: {_HELP}/claim-check",
        )
    if command == COMMAND_FAILED:
        return (
            "Your test command failed",
            "No test was reported as failed, but the test command ended with an error. "
            "What to do: open the job log and read its last lines. "
            f"Help: {_HELP}/getting-started",
        )
    return None


def check_message(
    result: dict,
    warning: str,
    fail: bool,
    command: str | None,
    counts: dict | None = None,
) -> tuple[str, str]:
    """Title and summary for the GitHub check named RabidProof."""
    del fail
    tests = tests_message({**(counts or {}), "command": command})
    if tests and tests[0] == "Your tests didn't run":
        return tests
    drift = [item for item in (result.get("drift") or []) if item.get("proven")]
    if drift:
        titles = {
            "went_off_task": "Went off task",
            "broke_rule": "Broke your rules",
            "skipped_required_step": "A required step was skipped",
        }
        item = drift[0]
        title = titles.get(str(item.get("kind")), "Broke your rules")
        sentence = item.get("plain_sentence") or title
        return title, f"{sentence} Help: {_HELP}/drift"
    sessions = result.get("sessions") or []
    # A false claim says more than the failed test it was about.
    if tests and not any(item.get("verdict") == "mismatch" for item in sessions):
        return tests
    if not sessions:
        text = warning or "No pull request is linked to a RabidProof result for this commit."
        return "Nothing to check yet", f"{text} Help: {_HELP}/getting-started"
    if any(item.get("verdict") == "mismatch" for item in sessions):
        picked = next(item for item in sessions if item.get("verdict") == "mismatch")
        title = "Mismatch"
        link = f"{_HELP}/claim-check"
    elif any(
        item.get("verdict") in (None, "unverified") or item.get("status") != "closed"
        for item in sessions
    ):
        picked = next(
            item
            for item in sessions
            if item.get("verdict") != "matched" or item.get("status") != "closed"
        )
        title = "Unverified"
        link = f"{_HELP}/claim-check"
    else:
        picked = sessions[0]
        title = "Matched"
        link = f"{_HELP}/claim-check"
    sentence = picked.get("sentence") or title
    return title, f"{sentence} Help: {link}"


def _check_run(fail: bool, title: str, summary: str) -> None:
    token = os.environ.get("GITHUB_TOKEN") or ""
    repo = os.environ.get("GITHUB_REPOSITORY") or ""
    sha = os.environ.get("GITHUB_SHA") or ""
    if not token or not repo or not sha:
        return
    body = {
        "name": "RabidProof",
        "head_sha": sha,
        "status": "completed",
        "conclusion": "failure" if fail else "success",
        "output": {"title": title[:200], "summary": summary[:60000]},
    }
    request = urllib.request.Request(
        f"https://api.github.com/repos/{repo}/check-runs",
        data=json.dumps(body).encode("utf-8"),
        method="POST",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "Content-Type": "application/json",
        },
    )
    try:
        urllib.request.urlopen(request, timeout=10).read()
    except Exception as exc:
        print(f"Could not create the RabidProof check: {exc}", file=sys.stderr)


if __name__ == "__main__":
    sys.exit(main())
