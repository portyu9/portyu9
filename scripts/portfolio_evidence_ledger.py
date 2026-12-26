#!/usr/bin/env python3
"""Portfolio Evidence Ledger v2 implementation backed by the canonical registry."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import time
import urllib.parse
from pathlib import Path
from typing import Any, Callable

import automation_github_read
import portfolio_evidence_helpers as evidence
import portfolio_system_registry as registry

OWNER = registry.OWNER
VERSION = "portfolio-evidence-ledger-v2"
KIND = "portfolio-evidence-ledger"
OUTPUT = "portfolio-evidence-ledger.json"
EVIDENCE_SEMANTICS = "execution-result-subject-binding-freshness-v1"
SHA40_ZERO = "0" * 40
API_ORIGIN = "https://api.github.com"
TRUSTED_WORKFLOW_EVENTS = frozenset({"push", "workflow_dispatch"})
AI_QA_RECOVERY_WORKFLOW = "current-main-ci-wake.yml"
AI_QA_RECOVERY_EVENTS = frozenset({"schedule", "workflow_run", "workflow_dispatch"})
AI_QA_RECOVERY_GATES = frozenset({
    "Validate exact accepted-main CI / Required PR Gate",
    "Validate exact accepted-main CI / Security Gates",
    "Validate exact accepted-main CodeQL / Exact-Subject CodeQL Analysis",
    "Exact Current-Main Recovery Gate",
})

SCHEDULED_NATIVE_AI_QA = frozenset({
    ("ai-qa-automation", "ci.yml"),
    ("ai-qa-automation", "security.yml"),
})


def registered_security_workflow(repo: str | None, workflow: str | None) -> bool:
    """Derive scheduled security coverage from the reviewed registry, never all workflows."""
    if not isinstance(repo, str) or workflow != "security.yml":
        return False
    return any(
        system["repo"] == repo
        and any(spec["label"] == "SECURITY" and spec["workflow"] == workflow
                for spec in system["evidence"])
        for system in registry.systems()
    )


def trusted_workflow_events(repo: str | None, workflow: str | None) -> frozenset[str]:
    """Admit registered native security schedules without widening CI or recovery authority."""
    if repo == "ai-qa-automation" and workflow == AI_QA_RECOVERY_WORKFLOW:
        return AI_QA_RECOVERY_EVENTS
    if (repo, workflow) in SCHEDULED_NATIVE_AI_QA or registered_security_workflow(repo, workflow):
        return TRUSTED_WORKFLOW_EVENTS | frozenset({"schedule"})
    return TRUSTED_WORKFLOW_EVENTS


def scheduled_run_binding(run: dict[str, Any], repo: str | None) -> bool:
    """A schedule is evidence only for the exact repository's own main branch."""
    expected = f"{OWNER}/{repo}"
    return (
        isinstance(repo, str)
        and run.get("head_branch") == "main"
        and isinstance(run.get("repository"), dict)
        and run["repository"].get("full_name") == expected
        and isinstance(run.get("head_repository"), dict)
        and run["head_repository"].get("full_name") == expected
    )

API_ATTEMPTS = automation_github_read.ATTEMPTS
API_TIMEOUT_SECONDS = automation_github_read.TIMEOUT_SECONDS
API_BACKOFF_SECONDS = automation_github_read.BACKOFF_SECONDS
API_MAX_RETRY_AFTER_SECONDS = automation_github_read.MAX_RETRY_AFTER_SECONDS
RETRYABLE_HTTP_STATUS = automation_github_read.RETRYABLE_HTTP_STATUS
JOB_PAGE_SIZE = 100
WORKFLOW_RUN_PAGE_SIZE = 100
MAX_WORKFLOW_RUN_PAGES = 20
WORKFLOW_RUN_SNAPSHOT_ATTEMPTS = 6
WORKFLOW_RUN_SNAPSHOT_BACKOFF_SECONDS = (1.0, 2.0, 4.0, 8.0, 15.0)


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


class WorkflowRunSnapshotDrift(ValueError):
    """The exact-head Actions collection changed while one bounded snapshot was being paged."""


def canonical_digest(payload: dict[str, Any]) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    return hashlib.sha256(encoded).hexdigest()


def validate_api_url(url: str) -> str:
    """Return an exact-origin GitHub API URL or fail before attaching credentials."""
    parsed = urllib.parse.urlsplit(url)
    require(parsed.scheme == "https", f"GitHub API URL must use https: {url}")
    require(parsed.netloc == "api.github.com", f"GitHub API origin changed: {url}")
    require(parsed.username is None and parsed.password is None, f"GitHub API URL must not contain userinfo: {url}")
    require(parsed.port is None, f"GitHub API URL must not contain a port override: {url}")
    require(parsed.fragment == "", f"GitHub API URL must not contain a fragment: {url}")
    require(parsed.path.startswith("/"), f"GitHub API URL path is malformed: {url}")
    return url


def repository_endpoint(url: str) -> str:
    """Project an exact-origin GitHub API URL onto the canonical repository-relative client."""
    safe_url = validate_api_url(url)
    parsed = urllib.parse.urlsplit(safe_url)
    endpoint = parsed.path.lstrip("/")
    if parsed.query:
        endpoint += f"?{parsed.query}"
    return automation_github_read.normalize_endpoint(endpoint)


def transport_self_test() -> None:
    good = "https://api.github.com/repos/portyu9/example/actions/runs?branch=main"
    require(validate_api_url(good) == good, "GitHub API origin self-test rejected the canonical endpoint")
    require(
        repository_endpoint(good) == "repos/portyu9/example/actions/runs?branch=main",
        "Portfolio GitHub API projection changed",
    )
    for unsafe in (
        "http://api.github.com/repos/portyu9/example",
        "https://api.github.com.evil.example/repos/portyu9/example",
        "https://api.github.com:443/repos/portyu9/example",
        "https://user@api.github.com/repos/portyu9/example",
        "https://api.github.com/repos/portyu9/example#fragment",
        "https://api.github.com/users/portyu9",
    ):
        try:
            repository_endpoint(unsafe)
        except ValueError:
            pass
        else:
            raise ValueError(f"GitHub API origin/scope self-test accepted unsafe URL: {unsafe}")

    require(API_ATTEMPTS == automation_github_read.ATTEMPTS == 3,
            "Portfolio GitHub read retry budget diverged from canonical policy")
    require(API_TIMEOUT_SECONDS == automation_github_read.TIMEOUT_SECONDS == 20,
            "Portfolio GitHub read timeout diverged from canonical policy")
    require(API_BACKOFF_SECONDS == automation_github_read.BACKOFF_SECONDS == (1.0, 2.0),
            "Portfolio GitHub read backoff diverged from canonical policy")
    require(API_MAX_RETRY_AFTER_SECONDS == automation_github_read.MAX_RETRY_AFTER_SECONDS == 5.0,
            "Portfolio GitHub read Retry-After cap diverged from canonical policy")
    require(
        RETRYABLE_HTTP_STATUS
        == automation_github_read.RETRYABLE_HTTP_STATUS
        == frozenset({408, 429, 500, 502, 503, 504}),
        "Portfolio GitHub read HTTP transient allowlist diverged from canonical policy",
    )


def retryable_http_error(exc: BaseException) -> bool:
    """Compatibility projection of the one canonical GitHub transient classifier."""
    return (
        isinstance(exc, automation_github_read.urllib.error.HTTPError)
        and automation_github_read.retryable_http_error(exc)
    )


def retry_delay_seconds(exc: BaseException, failure_index: int) -> float:
    """Compatibility projection of the canonical deterministic retry delay."""
    return automation_github_read.retry_delay_seconds(exc, failure_index)


def fetch_json(
    url: str,
    token: str | None,
    *,
    opener: Callable[..., Any] | None = None,
    sleeper: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """Fetch one repository-scoped JSON object through the canonical governed GET client."""
    text = automation_github_read.get_json_text(
        repository_endpoint(url),
        token=token,
        opener=opener,
        sleeper=sleeper,
    )
    require(text is not None, "Portfolio governed GitHub read unexpectedly normalized to absence")
    payload = automation_github_read.strict_json(text)
    if not isinstance(payload, dict):
        raise ValueError("GitHub API response must be an object")
    return payload
def main_revision_from_payload(payload: dict[str, Any], repo: str) -> str:
    object_value = payload.get("object")
    require(isinstance(object_value, dict), f"{repo}: current main revision object is malformed")
    sha = object_value.get("sha")
    require(isinstance(sha, str), f"{repo}: current main revision primitive is malformed")
    require(len(sha) == 40 and all(ch in "0123456789abcdef" for ch in sha),
            f"{repo}: current main revision is malformed")
    return sha


def main_revision(repo: str, token: str | None) -> str:
    payload = fetch_json(f"https://api.github.com/repos/{OWNER}/{repo}/git/ref/heads/main", token)
    return main_revision_from_payload(payload, repo)


def select_workflow_run(runs: Any, subject: str | None) -> dict[str, Any]:
    """Prefer the newest trusted run bound to subject, then preserve a trusted fallback."""
    if not isinstance(runs, list):
        return {}
    trusted = [
        run for run in runs
        if isinstance(run, dict)
        and isinstance(run.get("event"), str)
        and run["event"] in TRUSTED_WORKFLOW_EVENTS
        and isinstance(run.get("created_at"), str)
        and bool(run["created_at"])
    ]
    trusted.sort(key=lambda run: run["created_at"], reverse=True)
    if subject and subject != SHA40_ZERO:
        for run in trusted:
            if run.get("head_sha") == subject:
                return run
    return trusted[0] if trusted else {}


def select_exact_workflow_run(
    runs: Any, subject: str, workflow: str, *, repo: str | None = None
) -> dict[str, Any]:
    """Select only trusted evidence for one workflow on the exact requested subject."""
    expected_path = f".github/workflows/{workflow}"
    if not isinstance(runs, list):
        return {}
    trusted = [
        run for run in runs
        if isinstance(run, dict)
        and run.get("head_sha") == subject
        and run.get("path") == expected_path
        and isinstance(run.get("event"), str)
        and run["event"] in trusted_workflow_events(repo, workflow)
        and (run["event"] != "schedule" or scheduled_run_binding(run, repo))
        and isinstance(run.get("created_at"), str)
        and bool(run["created_at"])
    ]
    trusted.sort(key=lambda run: run["created_at"], reverse=True)
    return trusted[0] if trusted else {}


def workflow_runs_for_subject_event(
    repo: str,
    subject: str,
    event: str,
    token: str | None,
    *,
    fetcher: Callable[[str, str | None], dict[str, Any]] | None = None,
    sleeper: Callable[[float], None] = time.sleep,
    workflow: str | None = None,
) -> list[dict[str, Any]]:
    """Fetch one complete exact-head snapshot for one already-trusted Actions event."""
    require(
        len(subject) == 40 and all(ch in "0123456789abcdef" for ch in subject),
        f"{repo}: workflow-run subject SHA is malformed",
    )
    require(event in trusted_workflow_events(repo, workflow), f"{repo}: workflow-run event is not trusted: {event}")
    fetch_page = fetcher or fetch_json
    base = f"https://api.github.com/repos/{OWNER}/{repo}/actions/runs"
    if event == "schedule":
        # Busy unchanged main revisions accumulate unrelated controller schedules.
        # Scope the API collection itself, not just its eventual selector.
        encoded_workflow = urllib.parse.quote(str(workflow), safe="")
        base = f"https://api.github.com/repos/{OWNER}/{repo}/actions/workflows/{encoded_workflow}/runs"
    encoded_event = urllib.parse.quote(event, safe="")

    for snapshot_attempt in range(WORKFLOW_RUN_SNAPSHOT_ATTEMPTS):
        try:
            first = fetch_page(
                f"{base}?head_sha={subject}&event={encoded_event}&per_page={WORKFLOW_RUN_PAGE_SIZE}&page=1",
                token,
            )
            total = first.get("total_count")
            require(
                isinstance(total, int) and not isinstance(total, bool) and total >= 0,
                f"{repo}: exact-subject/{event} workflow-run total_count is malformed",
            )
            expected_pages = max(1, (total + WORKFLOW_RUN_PAGE_SIZE - 1) // WORKFLOW_RUN_PAGE_SIZE)
            require(
                expected_pages <= MAX_WORKFLOW_RUN_PAGES,
                f"{repo}: exact-subject/{event} workflow-run collection exceeds bounded pagination",
            )

            collected: list[dict[str, Any]] = []
            seen_ids: set[int] = set()
            for page in range(1, expected_pages + 1):
                payload = first if page == 1 else fetch_page(
                    f"{base}?head_sha={subject}&event={encoded_event}&per_page={WORKFLOW_RUN_PAGE_SIZE}&page={page}",
                    token,
                )
                page_total = payload.get("total_count")
                require(
                    isinstance(page_total, int) and not isinstance(page_total, bool) and page_total >= 0,
                    f"{repo}: exact-subject/{event} workflow-run total_count is malformed",
                )
                if page_total != total:
                    raise WorkflowRunSnapshotDrift(
                        f"{repo}: exact-subject/{event} workflow-run total_count changed while paging: "
                        f"snapshot={total} page={page_total}"
                    )
                page_runs = payload.get("workflow_runs")
                require(
                    isinstance(page_runs, list),
                    f"{repo}: exact-subject/{event} workflow-run page {page} is malformed",
                )
                expected_size = (
                    0
                    if total == 0
                    else WORKFLOW_RUN_PAGE_SIZE
                    if page < expected_pages
                    else total - WORKFLOW_RUN_PAGE_SIZE * (expected_pages - 1)
                )
                require(
                    len(page_runs) == expected_size,
                    f"{repo}: exact-subject/{event} workflow-run page {page} is incomplete: "
                    f"expected {expected_size}, observed {len(page_runs)}",
                )
                for run in page_runs:
                    require(isinstance(run, dict), f"{repo}: exact-subject/{event} workflow-run entry is malformed")
                    run_id = run.get("id")
                    require(
                        isinstance(run_id, int) and not isinstance(run_id, bool) and run_id > 0,
                        f"{repo}: exact-subject/{event} workflow-run id is malformed",
                    )
                    require(
                        run_id not in seen_ids,
                        f"{repo}: duplicate exact-subject/{event} workflow-run id {run_id}",
                    )
                    seen_ids.add(run_id)
                    require(
                        run.get("head_sha") == subject,
                        f"{repo}: head_sha-filtered workflow-run collection returned a different subject",
                    )
                    require(
                        run.get("event") == event,
                        f"{repo}: event-filtered workflow-run collection returned a different event",
                    )
                    if event == "schedule":
                        require(
                            run.get("path") == f".github/workflows/{workflow}"
                            and scheduled_run_binding(run, repo),
                            f"{repo}: scheduled workflow collection returned an unbound subject",
                        )
                    collected.append(run)

            require(
                len(collected) == total,
                f"{repo}: exact-subject/{event} workflow-run pagination did not close: "
                f"expected {total}, observed {len(collected)}",
            )
            return collected
        except WorkflowRunSnapshotDrift:
            if snapshot_attempt + 1 >= WORKFLOW_RUN_SNAPSHOT_ATTEMPTS:
                raise
            sleeper(WORKFLOW_RUN_SNAPSHOT_BACKOFF_SECONDS[snapshot_attempt])

    raise RuntimeError("unreachable exact-subject trusted-event workflow-run snapshot retry state")


def workflow_runs_for_subject(
    repo: str,
    subject: str,
    token: str | None,
    *,
    fetcher: Callable[[str, str | None], dict[str, Any]] | None = None,
    sleeper: Callable[[float], None] = time.sleep,
    workflow: str | None = None,
) -> list[dict[str, Any]]:
    """Merge independently complete exact-head snapshots for only trusted Actions events."""
    collected: list[dict[str, Any]] = []
    seen_ids: set[int] = set()
    for event in sorted(trusted_workflow_events(repo, workflow)):
        event_runs = workflow_runs_for_subject_event(
            repo,
            subject,
            event,
            token,
            fetcher=fetcher,
            sleeper=sleeper,
            workflow=workflow,
        )
        for run in event_runs:
            run_id = run.get("id")
            require(
                isinstance(run_id, int) and not isinstance(run_id, bool) and run_id > 0,
                f"{repo}: merged trusted-event workflow-run id is malformed",
            )
            require(
                run_id not in seen_ids,
                f"{repo}: duplicate workflow-run id across trusted-event snapshots: {run_id}",
            )
            seen_ids.add(run_id)
            collected.append(run)
    return collected

def latest_workflow_run(repo: str, workflow: str, subject: str, token: str | None) -> dict[str, Any]:
    encoded = urllib.parse.quote(workflow, safe="")
    base = f"https://api.github.com/repos/{OWNER}/{repo}/actions/workflows/{encoded}/runs"
    if subject != SHA40_ZERO:
        exact_runs = workflow_runs_for_subject(repo, subject, token, workflow=workflow)
        selected = select_exact_workflow_run(exact_runs, subject, workflow, repo=repo)
        if selected:
            return selected
    recent = fetch_json(f"{base}?branch=main&per_page=20", token)
    return select_workflow_run(recent.get("workflow_runs") or [], subject)


def validate_workflow_run_primitives(run: dict[str, Any], repo: str, workflow: str) -> tuple[int, int, str]:
    """Keep GitHub run primitives typed before evidence normalization can erase distinctions."""
    run_id = run.get("id")
    run_number = run.get("run_number")
    status = run.get("status")
    require(type(run_id) is int and run_id > 0,
            f"{repo} {workflow}: workflow run id is malformed: {run_id!r}")
    require(type(run_number) is int and run_number > 0,
            f"{repo} {workflow}: workflow run number is malformed: {run_number!r}")
    require(isinstance(status, str) and status,
            f"{repo} {workflow}: workflow run status is malformed: {status!r}")
    conclusion = run.get("conclusion")
    if status == "completed":
        require(isinstance(conclusion, str) and conclusion,
                f"{repo} {workflow}: completed workflow conclusion is malformed: {conclusion!r}")
    else:
        require(conclusion is None or isinstance(conclusion, str),
                f"{repo} {workflow}: workflow conclusion primitive is malformed: {conclusion!r}")
    require(isinstance(run.get("head_sha"), str),
            f"{repo} {workflow}: workflow head SHA primitive is malformed")
    require(isinstance(run.get("html_url"), str) and bool(run.get("html_url")),
            f"{repo} {workflow}: workflow run URL primitive is malformed")
    require(isinstance(run.get("created_at"), str) and bool(run.get("created_at")),
            f"{repo} {workflow}: workflow created timestamp primitive is malformed")
    for field in ("updated_at", "run_started_at"):
        value = run.get(field)
        require(value is None or isinstance(value, str),
                f"{repo} {workflow}: workflow {field} primitive is malformed: {value!r}")
    return run_id, run_number, status


def workflow_run_primitive_self_test() -> None:
    subject = "1" * 40
    good = {
        "id": 123,
        "run_number": 7,
        "status": "completed",
        "conclusion": "success",
        "event": "push",
        "head_sha": subject,
        "html_url": "https://github.com/portyu9/fixture-repo/actions/runs/123",
        "created_at": "2026-09-08T00:00:00Z",
        "updated_at": "2026-09-08T00:01:00Z",
        "run_started_at": "2026-09-08T00:00:30Z",
    }
    require(validate_workflow_run_primitives(good, "fixture-repo", "ci.yml") == (123, 7, "completed"),
            "workflow run primitive fixture changed")
    for field, value in (
        ("id", True),
        ("run_number", True),
        ("status", True),
        ("conclusion", True),
        ("head_sha", 1),
        ("html_url", True),
        ("created_at", 20260908),
        ("updated_at", True),
    ):
        mutated = {**good, field: value}
        try:
            validate_workflow_run_primitives(mutated, "fixture-repo", "ci.yml")
        except ValueError:
            pass
        else:
            raise ValueError(f"workflow run primitive self-test accepted malformed {field}")
    in_progress = {**good, "status": "in_progress", "conclusion": None}
    require(validate_workflow_run_primitives(in_progress, "fixture-repo", "ci.yml") == (123, 7, "in_progress"),
            "in-progress workflow run primitive fixture changed")
    malformed_created = {**good, "id": 124, "created_at": 20260908}
    require(select_workflow_run([malformed_created, good], subject) == good,
            "trusted run selection accepted a non-string creation timestamp")
    require(select_workflow_run([{**good, "event": True}, good], subject) == good,
            "trusted run selection accepted a non-string event primitive")
    exact = {**good, "path": ".github/workflows/ci.yml"}
    stale = {
        **exact,
        "id": 125,
        "head_sha": "2" * 40,
        "created_at": "2026-09-09T00:00:00Z",
    }
    require(
        select_exact_workflow_run([stale, exact], subject, "ci.yml") == exact,
        "exact workflow selector preferred a newer different-subject run",
    )
    require(
        select_exact_workflow_run([stale], subject, "ci.yml") == {},
        "exact workflow selector accepted a different-subject fallback",
    )
    require(
        select_exact_workflow_run([{**exact, "path": ".github/workflows/security.yml"}], subject, "ci.yml") == {},
        "exact workflow selector accepted the wrong workflow path",
    )

    require(main_revision_from_payload({"object": {"sha": subject}}, "fixture-repo") == subject,
            "main revision primitive fixture changed")
    for bad in (True, int("1" * 40)):
        try:
            main_revision_from_payload({"object": {"sha": bad}}, "fixture-repo")
        except ValueError:
            pass
        else:
            raise ValueError("main revision primitive self-test accepted non-string SHA")


def workflow_runs_for_subject_self_test() -> None:
    """Prove trusted-event partitioning preserves exact evidence and fail-closed pagination."""
    subject = "1" * 40
    exact_ci = {
        "id": 101,
        "path": ".github/workflows/ci.yml",
        "event": "push",
        "head_sha": subject,
        "created_at": "2026-09-08T00:01:00Z",
    }
    requested: list[tuple[str, int]] = []

    def partition_fetch(url: str, token: str | None) -> dict[str, Any]:
        require(token is None, "trusted-event partition fixture unexpectedly received a token")
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
        require((query.get("head_sha") or [""])[0] == subject,
                "trusted-event partition fixture lost exact head_sha filtering")
        event = (query.get("event") or [""])[0]
        page = int((query.get("page") or ["0"])[0])
        requested.append((event, page))
        require(event in TRUSTED_WORKFLOW_EVENTS,
                "trusted-event partition fixture observed an unfiltered/untrusted event query")
        if event == "push":
            return {"total_count": 1, "workflow_runs": [exact_ci]}
        return {"total_count": 0, "workflow_runs": []}

    runs = workflow_runs_for_subject(
        "fixture-repo", subject, None, fetcher=partition_fetch, sleeper=lambda _: None
    )
    require(
        requested == [(event, 1) for event in sorted(TRUSTED_WORKFLOW_EVENTS)],
        "exact-subject collection must query each trusted event exactly once in the one-page fixture",
    )
    require(runs == [exact_ci], "trusted-event partition fixture lost exact CI evidence")
    require(
        select_exact_workflow_run(runs, subject, "ci.yml") == exact_ci,
        "trusted-event partition fixture failed exact workflow selection",
    )

    # A repository can have >1000 irrelevant workflow_run/schedule records on one unchanged
    # subject. The collector must never request that untrusted all-event collection.
    noisy_requests: list[str] = []

    def noisy_fetch(url: str, token: str | None) -> dict[str, Any]:
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
        event = (query.get("event") or [""])[0]
        noisy_requests.append(event)
        require(event in TRUSTED_WORKFLOW_EVENTS,
                "irrelevant untrusted-event rows were allowed to consume the pagination budget")
        if event == "push":
            return {"total_count": 1, "workflow_runs": [exact_ci]}
        return {"total_count": 0, "workflow_runs": []}

    noisy = workflow_runs_for_subject(
        "fixture-repo", subject, None, fetcher=noisy_fetch, sleeper=lambda _: None
    )
    require(noisy == [exact_ci], ">1000 irrelevant-event regression fixture lost exact trusted evidence")
    require(noisy_requests == sorted(TRUSTED_WORKFLOW_EVENTS),
            "trusted-event partition regression queried an unexpected event surface")

    wrong_event = {**exact_ci, "event": "workflow_dispatch"}
    try:
        workflow_runs_for_subject_event(
            "fixture-repo",
            subject,
            "push",
            None,
            fetcher=lambda url, token: {"total_count": 1, "workflow_runs": [wrong_event]},
            sleeper=lambda _: None,
        )
    except ValueError as exc:
        require("returned a different event" in str(exc),
                f"wrong-event exact-head fixture failed for wrong reason: {exc}")
    else:
        raise ValueError("event-filtered exact-subject collection accepted a wrong-event row")

    first_page = [
        {
            "id": index,
            "path": ".github/workflows/security.yml",
            "event": "push",
            "head_sha": subject,
            "created_at": "2026-09-08T00:00:00Z",
        }
        for index in range(1, WORKFLOW_RUN_PAGE_SIZE + 1)
    ]
    page_two_ci = {**exact_ci, "id": WORKFLOW_RUN_PAGE_SIZE + 1}
    pages = {
        1: {"total_count": WORKFLOW_RUN_PAGE_SIZE + 1, "workflow_runs": first_page},
        2: {"total_count": WORKFLOW_RUN_PAGE_SIZE + 1, "workflow_runs": [page_two_ci]},
    }
    page_requests: list[int] = []

    def paged_push_fetch(url: str, token: str | None) -> dict[str, Any]:
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
        require((query.get("event") or [""])[0] == "push",
                "paged trusted-event fixture lost event filtering")
        page = int((query.get("page") or ["0"])[0])
        page_requests.append(page)
        return pages[page]

    paged = workflow_runs_for_subject_event(
        "fixture-repo", subject, "push", None, fetcher=paged_push_fetch, sleeper=lambda _: None
    )
    require(page_requests == [1, 2], "trusted-event exact-subject fixture did not fetch every page")
    require(
        select_exact_workflow_run(paged, subject, "ci.yml") == page_two_ci,
        "trusted-event exact-subject pagination lost required workflow on page two",
    )

    drift_requests: list[int] = []
    drift_sleeps: list[float] = []
    drift_attempt = 0

    def drift_then_stable_fetch(url: str, token: str | None) -> dict[str, Any]:
        nonlocal drift_attempt
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
        require((query.get("event") or [""])[0] == "push",
                "snapshot-drift fixture lost event filtering")
        page = int((query.get("page") or ["0"])[0])
        drift_requests.append(page)
        if page == 1:
            drift_attempt += 1
            return pages[1]
        if drift_attempt == 1:
            return {"total_count": WORKFLOW_RUN_PAGE_SIZE + 2, "workflow_runs": [page_two_ci]}
        return pages[2]

    recovered = workflow_runs_for_subject_event(
        "fixture-repo",
        subject,
        "push",
        None,
        fetcher=drift_then_stable_fetch,
        sleeper=drift_sleeps.append,
    )
    require(drift_requests == [1, 2, 1, 2],
            "trusted-event snapshot drift did not restart from page one")
    require(drift_sleeps == [WORKFLOW_RUN_SNAPSHOT_BACKOFF_SECONDS[0]],
            "trusted-event snapshot drift retry delay changed")
    require(select_exact_workflow_run(recovered, subject, "ci.yml") == page_two_ci,
            "stable trusted-event retry lost exact workflow")

    persistent_requests: list[int] = []
    persistent_sleeps: list[float] = []

    def persistent_drift_fetch(url: str, token: str | None) -> dict[str, Any]:
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
        require((query.get("event") or [""])[0] == "push",
                "persistent-drift fixture lost event filtering")
        page = int((query.get("page") or ["0"])[0])
        persistent_requests.append(page)
        if page == 1:
            return pages[1]
        return {"total_count": WORKFLOW_RUN_PAGE_SIZE + 2, "workflow_runs": [page_two_ci]}

    try:
        workflow_runs_for_subject_event(
            "fixture-repo",
            subject,
            "push",
            None,
            fetcher=persistent_drift_fetch,
            sleeper=persistent_sleeps.append,
        )
    except WorkflowRunSnapshotDrift as exc:
        require("total_count changed while paging" in str(exc),
                f"persistent trusted-event drift failed for wrong reason: {exc}")
    else:
        raise ValueError("persistent trusted-event snapshot drift did not fail closed")
    require(
        persistent_requests == [1, 2] * WORKFLOW_RUN_SNAPSHOT_ATTEMPTS,
        "persistent trusted-event drift did not exhaust the bounded retry budget",
    )
    require(
        persistent_sleeps == list(WORKFLOW_RUN_SNAPSHOT_BACKOFF_SECONDS),
        "persistent trusted-event drift backoff changed",
    )

    failure_cases = (
        (
            {1: {"total_count": WORKFLOW_RUN_PAGE_SIZE + 1, "workflow_runs": first_page[:-1]}},
            "incomplete",
        ),
        (
            {
                1: pages[1],
                2: {
                    "total_count": WORKFLOW_RUN_PAGE_SIZE + 1,
                    "workflow_runs": [{**page_two_ci, "id": 1}],
                },
            },
            "duplicate exact-subject/push workflow-run id",
        ),
        (
            {
                1: pages[1],
                2: {
                    "total_count": WORKFLOW_RUN_PAGE_SIZE + 1,
                    "workflow_runs": [{**page_two_ci, "head_sha": "2" * 40}],
                },
            },
            "returned a different subject",
        ),
        ({1: {"total_count": True, "workflow_runs": []}}, "total_count is malformed"),
    )
    for fixture_pages, expected in failure_cases:
        failure_requests: list[int] = []
        failure_sleeps: list[float] = []

        def failing_fetch(
            url: str,
            token: str | None,
            *,
            data: dict[int, dict[str, Any]] = fixture_pages,
        ) -> dict[str, Any]:
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
            require((query.get("event") or [""])[0] == "push",
                    "failure fixture lost event filtering")
            page = int((query.get("page") or ["0"])[0])
            failure_requests.append(page)
            return data[page]

        try:
            workflow_runs_for_subject_event(
                "fixture-repo",
                subject,
                "push",
                None,
                fetcher=failing_fetch,
                sleeper=failure_sleeps.append,
            )
        except ValueError as exc:
            require(expected in str(exc),
                    f"trusted-event exact-subject self-test failed for wrong reason: {exc}")
        else:
            raise ValueError(f"trusted-event exact-subject self-test accepted malformed evidence: {expected}")
        require(failure_sleeps == [],
                f"non-drift trusted-event failure was incorrectly retried: {expected}")
        require(len(failure_requests) == len(set(failure_requests)),
                f"non-drift trusted-event failure restarted the snapshot: {expected}")

    duplicate = {**exact_ci, "id": 777}
    duplicate_calls: list[str] = []

    def duplicate_partition_fetch(url: str, token: str | None) -> dict[str, Any]:
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
        event = (query.get("event") or [""])[0]
        duplicate_calls.append(event)
        return {"total_count": 1, "workflow_runs": [{**duplicate, "event": event}]}

    try:
        workflow_runs_for_subject(
            "fixture-repo", subject, None, fetcher=duplicate_partition_fetch, sleeper=lambda _: None
        )
    except ValueError as exc:
        require("duplicate workflow-run id across trusted-event snapshots" in str(exc),
                f"cross-event duplicate fixture failed for wrong reason: {exc}")
    else:
        raise ValueError("merged trusted-event snapshots accepted a duplicate run id")

def workflow_jobs(
    repo: str,
    run_id: int,
    token: str | None,
    *,
    fetcher: Callable[[str, str | None], dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Fetch every job page and reject incomplete or internally inconsistent snapshots."""
    base = f"https://api.github.com/repos/{OWNER}/{repo}/actions/runs/{run_id}/jobs"
    fetch_page = fetcher or fetch_json
    first = fetch_page(f"{base}?per_page={JOB_PAGE_SIZE}&page=1", token)
    total = first.get("total_count")
    require(
        isinstance(total, int) and not isinstance(total, bool) and total >= 0,
        f"{repo}: workflow job total_count is malformed for run {run_id}",
    )
    expected_pages = max(1, (total + JOB_PAGE_SIZE - 1) // JOB_PAGE_SIZE)
    collected: list[dict[str, Any]] = []
    seen_ids: set[int] = set()

    for page in range(1, expected_pages + 1):
        payload = first if page == 1 else fetch_page(
            f"{base}?per_page={JOB_PAGE_SIZE}&page={page}", token
        )
        page_total = payload.get("total_count")
        require(
            isinstance(page_total, int) and not isinstance(page_total, bool) and page_total == total,
            f"{repo}: workflow job total_count changed while paging run {run_id}",
        )
        page_jobs = payload.get("jobs")
        require(isinstance(page_jobs, list), f"{repo}: workflow jobs page {page} is malformed for run {run_id}")
        expected_size = (
            0
            if total == 0
            else JOB_PAGE_SIZE
            if page < expected_pages
            else total - JOB_PAGE_SIZE * (expected_pages - 1)
        )
        require(
            len(page_jobs) == expected_size,
            f"{repo}: workflow jobs page {page} is incomplete for run {run_id}: "
            f"expected {expected_size}, observed {len(page_jobs)}",
        )
        for job in page_jobs:
            require(isinstance(job, dict), f"{repo}: workflow job entry is malformed for run {run_id}")
            job_id = job.get("id")
            require(
                isinstance(job_id, int) and not isinstance(job_id, bool) and job_id > 0,
                f"{repo}: workflow job id is malformed for run {run_id}",
            )
            require(job_id not in seen_ids, f"{repo}: duplicate workflow job id {job_id} for run {run_id}")
            seen_ids.add(job_id)
            collected.append(job)

    require(
        len(collected) == total,
        f"{repo}: workflow job pagination did not close for run {run_id}: expected {total}, observed {len(collected)}",
    )
    return collected


def workflow_jobs_self_test() -> None:
    """Regression-proof pagination completeness before job-scoped evidence aggregation."""
    first_page = [
        {
            "id": index,
            "name": "Required" if index == 1 else f"Filler {index}",
            "status": "completed",
            "conclusion": "success",
        }
        for index in range(1, JOB_PAGE_SIZE + 1)
    ]
    second_page = [{
        "id": JOB_PAGE_SIZE + 1,
        "name": "Required",
        "status": "completed",
        "conclusion": "failure",
    }]
    pages = {
        1: {"total_count": JOB_PAGE_SIZE + 1, "jobs": first_page},
        2: {"total_count": JOB_PAGE_SIZE + 1, "jobs": second_page},
    }
    requested: list[int] = []

    def fixture_fetch(url: str, token: str | None) -> dict[str, Any]:
        require(token is None, "workflow jobs fixture unexpectedly received a token")
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
        page = int((query.get("page") or ["0"])[0])
        requested.append(page)
        return pages[page]

    jobs = workflow_jobs("fixture-repo", 7, None, fetcher=fixture_fetch)
    require(requested == [1, 2], "workflow jobs pagination fixture did not fetch every page")
    require(len(jobs) == JOB_PAGE_SIZE + 1, "workflow jobs pagination fixture lost a job")
    require(
        evidence.aggregate_jobs({"jobs": ["Required"]}, jobs) == "NO SIGNAL",
        "page-two duplicate job name must remain visible to ambiguity aggregation",
    )

    failure_cases = (
        (
            {
                1: {"total_count": JOB_PAGE_SIZE + 1, "jobs": first_page[:-1]},
                2: pages[2],
            },
            "incomplete",
        ),
        (
            {
                1: pages[1],
                2: {"total_count": JOB_PAGE_SIZE + 2, "jobs": second_page},
            },
            "total_count changed",
        ),
        (
            {
                1: pages[1],
                2: {"total_count": JOB_PAGE_SIZE + 1, "jobs": [dict(second_page[0], id=1)]},
            },
            "duplicate workflow job id",
        ),
    )
    for fixture_pages, expected in failure_cases:
        def failing_fetch(url: str, token: str | None, *, data: dict[int, dict[str, Any]] = fixture_pages) -> dict[str, Any]:
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
            return data[int((query.get("page") or ["0"])[0])]

        try:
            workflow_jobs("fixture-repo", 8, None, fetcher=failing_fetch)
        except ValueError as exc:
            require(expected in str(exc), f"workflow jobs pagination failed for wrong reason: {exc}")
        else:
            raise ValueError(f"workflow jobs pagination self-test accepted malformed pagination: {expected}")



def verified_ai_qa_recovery(
    run: dict[str, Any], jobs: list[dict[str, Any]], subject: str
) -> bool:
    """Qualify actual native GitHub Actions job results, never a wake or dispatch acknowledgment."""
    if not (
        isinstance(subject, str) and len(subject) == 40
        and all(ch in "0123456789abcdef" for ch in subject)
        and isinstance(run, dict)
        and run.get("name") == "Trusted current-main CI wake"
        and run.get("path") == f".github/workflows/{AI_QA_RECOVERY_WORKFLOW}"
        and run.get("event") in AI_QA_RECOVERY_EVENTS
        and run.get("head_sha") == subject
        and run.get("head_branch") == "main"
        and run.get("status") == "completed"
        and run.get("conclusion") == "success"
        and type(run.get("run_attempt")) is int and run["run_attempt"] == 1
        and isinstance(run.get("repository"), dict)
        and run["repository"].get("full_name") == f"{OWNER}/ai-qa-automation"
        and isinstance(run.get("head_repository"), dict)
        and run["head_repository"].get("full_name") == f"{OWNER}/ai-qa-automation"
        and type(run.get("id")) is int and run["id"] > 0
    ):
        return False
    if not isinstance(jobs, list) or len(jobs) < len(AI_QA_RECOVERY_GATES):
        return False
    found: set[str] = set()
    seen_ids: set[int] = set()
    for job in jobs:
        if not isinstance(job, dict):
            return False
        job_id = job.get("id")
        if type(job_id) is not int or job_id <= 0 or job_id in seen_ids:
            return False
        seen_ids.add(job_id)
        name = job.get("name")
        if name not in AI_QA_RECOVERY_GATES:
            continue
        if (
            name in found
            or job.get("run_id") != run["id"]
            or job.get("head_sha") != subject
            or job.get("status") != "completed"
            or job.get("conclusion") != "success"
        ):
            return False
        found.add(name)
    return found == AI_QA_RECOVERY_GATES


def latest_ai_qa_recovery(
    subject: str, token: str | None
) -> dict[str, Any]:
    """Find a complete, exact-main CI+Security+CodeQL recovery within bounded native API evidence."""
    if subject == SHA40_ZERO:
        return {}
    base = f"https://api.github.com/repos/{OWNER}/ai-qa-automation"
    payload = fetch_json(
        f"{base}/actions/workflows/{AI_QA_RECOVERY_WORKFLOW}/runs"
        f"?head_sha={subject}&per_page=100", token,
    )
    runs = payload.get("workflow_runs")
    total = payload.get("total_count")
    require(
        type(total) is int and total >= 0
        and isinstance(runs, list) and len(runs) <= 100 and total >= len(runs),
        "AI QA trusted recovery run inventory is malformed",
    )
    # A cancelled/skipped controller has no release authority. No run or job
    # is ever reclassified as a different workflow or given a synthetic check.
    for run in sorted(
        runs, key=lambda item: item.get("created_at", "") if isinstance(item, dict) else "",
        reverse=True,
    ):
        if not isinstance(run, dict) or run.get("status") != "completed":
            continue
        if run.get("conclusion") != "success" or run.get("head_sha") != subject:
            continue
        run_id = run.get("id")
        if type(run_id) is not int or run_id <= 0:
            continue
        if verified_ai_qa_recovery(run, workflow_jobs("ai-qa-automation", run_id, token), subject):
            return run
    return {}


def ai_qa_recovery_self_test() -> None:
    """Adversarial identity and terminal-job fixtures for current-main recovery admission."""
    subject = "1" * 40
    run = {
        "id": 123, "name": "Trusted current-main CI wake",
        "path": f".github/workflows/{AI_QA_RECOVERY_WORKFLOW}",
        "event": "workflow_run", "head_sha": subject, "head_branch": "main",
        "status": "completed", "conclusion": "success", "run_attempt": 1,
        "repository": {"full_name": f"{OWNER}/ai-qa-automation"},
        "head_repository": {"full_name": f"{OWNER}/ai-qa-automation"},
    }
    jobs = [
        {
            "id": index, "run_id": 123, "head_sha": subject, "name": name,
            "status": "completed", "conclusion": "success",
        }
        for index, name in enumerate(sorted(AI_QA_RECOVERY_GATES), 1)
    ]
    require(verified_ai_qa_recovery(run, jobs, subject), "exact native recovery fixture rejected")
    wrong_runs = (
        {**run, "head_sha": "2" * 40},
        {**run, "path": ".github/workflows/ci.yml"},
        {**run, "event": "pull_request"},
        {**run, "status": "in_progress", "conclusion": None},
        {**run, "run_attempt": 2},
        {**run, "repository": {"full_name": "other/repository"}},
        {**run, "head_branch": "untrusted"},
    )
    for candidate in wrong_runs:
        require(not verified_ai_qa_recovery(candidate, jobs, subject),
                "untrusted recovery source passed native admission")
    wrong_jobs = (
        jobs[:-1],
        [*jobs, jobs[0]],
        [{**jobs[0], "conclusion": "failure"}, *jobs[1:]],
        [{**jobs[0], "run_id": 124}, *jobs[1:]],
        [{**jobs[0], "head_sha": "2" * 40}, *jobs[1:]],
    )
    for candidate in wrong_jobs:
        require(not verified_ai_qa_recovery(run, candidate, subject),
                "incomplete or foreign recovery job passed native admission")
    require(
        trusted_workflow_events("ai-qa-automation", AI_QA_RECOVERY_WORKFLOW)
        == AI_QA_RECOVERY_EVENTS,
        "AI QA recovery gained unreviewed event authority",
    )
    require(
        "workflow_run" not in trusted_workflow_events("other-repo", AI_QA_RECOVERY_WORKFLOW),
        "AI QA recovery trust scope leaked across repositories",
    )


def scheduled_native_main_ci_self_test() -> None:
    """Admit only registered security and the existing AI QA CI schedule exception."""
    subject = "1" * 40
    scheduled = {
        "id": 197,
        "path": ".github/workflows/ci.yml",
        "head_sha": subject,
        "event": "schedule",
        "created_at": "2026-10-27T23:13:00Z",
        "head_branch": "main",
        "repository": {"full_name": "portyu9/ai-qa-automation"},
        "head_repository": {"full_name": "portyu9/ai-qa-automation"},
    }
    require(
        trusted_workflow_events("ai-qa-automation", "ci.yml")
        == frozenset({"push", "workflow_dispatch", "schedule"}),
        "AI QA native schedule admission changed",
    )
    security = dict(scheduled, id=198, path=".github/workflows/security.yml")
    require(
        trusted_workflow_events("ai-qa-automation", "security.yml")
        == frozenset({"push", "workflow_dispatch", "schedule"}),
        "AI QA native security schedule admission changed",
    )
    require(
        select_exact_workflow_run([security], subject, "security.yml", repo="ai-qa-automation")
        == security,
        "genuine native AI QA Security schedule was discarded",
    )
    require(
        select_exact_workflow_run([scheduled], subject, "security.yml", repo="ai-qa-automation")
        == {},
        "CI schedule path was accepted as a Security run",
    )
    require(
        select_exact_workflow_run(
            [dict(security, head_sha="2" * 40)], subject,
            "security.yml", repo="ai-qa-automation",
        ) == {},
        "Security scheduled evidence accepted a foreign main revision",
    )
    for repo, workflow in (
        ("qa-automation-ai-agent-evals", "ci.yml"),
        ("unregistered-repository", "security.yml"),
        ("ai-qa-automation", "codeql.yml"),
        ("portyu9", "ci.yml"),
        (None, "ci.yml"),
    ):
        require(
            "schedule" not in trusted_workflow_events(repo, workflow),
            "unrelated schedule acquired trusted evidence authority",
        )
        require(
            select_exact_workflow_run([scheduled], subject, workflow, repo=repo) == {},
            "unrelated system accepted native scheduled AI QA CI evidence",
        )
    require(
        select_exact_workflow_run(
            [scheduled], subject, "ci.yml", repo="ai-qa-automation"
        ) == scheduled,
        "authentic scheduled AI QA CI was rejected",
    )
    require(
        select_workflow_run([scheduled, security], subject) == {},
        "unbound fallback admitted scheduled evidence without exact repo/workflow",
    )

    requested: list[str] = []

    def fetch(url: str, token: str | None) -> dict[str, Any]:
        require(token is None, "scheduled proof fixture unexpectedly has credentials")
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
        require((query.get("head_sha") or [None])[0] == subject,
                "scheduled proof collector lost exact-head API filtering")
        event = (query.get("event") or [None])[0]
        requested.append(str(event))
        if event == "schedule":
            return {"total_count": 1, "workflow_runs": [scheduled]}
        return {"total_count": 0, "workflow_runs": []}

    result = workflow_runs_for_subject(
        "ai-qa-automation", subject, None,
        workflow="ci.yml", fetcher=fetch, sleeper=lambda _: None,
    )
    require(result == [scheduled], "AI QA schedule evidence pagination lost native run")
    require(
        requested == sorted(trusted_workflow_events("ai-qa-automation", "ci.yml")),
        "AI QA exact-subject collector queried unreviewed event types",
    )
    security_requested: list[str] = []

    def fetch_security(url: str, token: str | None) -> dict[str, Any]:
        require(token is None, "scheduled Security fixture must not have credentials")
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
        require((query.get("head_sha") or [None])[0] == subject,
                "scheduled Security fixture queried unrelated main SHA")
        event = (query.get("event") or [None])[0]
        security_requested.append(str(event))
        if event == "schedule":
            return {"total_count": 1, "workflow_runs": [security]}
        return {"total_count": 0, "workflow_runs": []}

    security_runs = workflow_runs_for_subject(
        "ai-qa-automation", subject, None,
        workflow="security.yml", fetcher=fetch_security, sleeper=lambda _: None,
    )
    require(security_runs == [security], "native Security schedule exact-subject pagination failed")
    require(
        security_requested == sorted(trusted_workflow_events("ai-qa-automation", "security.yml")),
        "Security collector queried unreviewed event authority",
    )

    try:
        workflow_runs_for_subject_event(
            "qa-automation-ai-agent-evals", subject, "schedule", None,
            workflow="ci.yml",
        )
    except ValueError:
        pass
    else:
        raise ValueError("unrelated repository was allowed to request scheduled evidence")



def registered_security_schedule_self_test() -> None:
    """A newer exact-main scheduled failure must supersede older passing push evidence."""
    subject = "1" * 40
    reviewed = registry.systems()
    for system in reviewed:
        repo = system["repo"]
        full_name = f"{OWNER}/{repo}"
        old = {
            "id": 100, "run_number": 1,
            "head_sha": subject, "head_branch": "main",
            "repository": {"full_name": full_name},
            "head_repository": {"full_name": full_name},
            "path": ".github/workflows/security.yml", "event": "push",
            "created_at": "2026-12-21T00:00:00Z",
            "status": "completed", "conclusion": "success",
        }
        newer = {
            **old, "id": 101, "run_number": 2, "event": "schedule",
            "created_at": "2026-12-26T00:00:00Z", "conclusion": "failure",
        }
        require(registered_security_workflow(repo, "security.yml"),
                f"{repo}: registered native security schedule is not covered")
        require(select_exact_workflow_run([old, newer], subject, "security.yml", repo=repo) == newer,
                f"{repo}: old passing push hid a newer scheduled failure")
        for conclusion in ("success", "failure", "cancelled", "timed_out", "skipped"):
            candidate = {**newer, "conclusion": conclusion}
            require(select_exact_workflow_run([old, candidate], subject, "security.yml", repo=repo) == candidate,
                    f"{repo}: selector filtered the actual scheduled result {conclusion}")
        invalid = (
            {**newer, "head_sha": "2" * 40},
            {**newer, "head_branch": "candidate"},
            {**newer, "repository": {"full_name": "foreign/repo"}},
            {**newer, "head_repository": {"full_name": "foreign/repo"}},
            {**newer, "repository": None},
            {**newer, "head_repository": None},
            {**newer, "path": ".github/workflows/dependency-governance.yml"},
            {**newer, "event": "workflow_run"},
        )
        for candidate in invalid:
            require(select_exact_workflow_run([old, candidate], subject, "security.yml", repo=repo) == old,
                    f"{repo}: foreign or unreviewed schedule evidence was accepted")
        require(select_workflow_run([newer], subject) == {},
                "unbound fallback gained scheduled evidence authority")
        requested: list[str] = []

        def fetch(url: str, token: str | None) -> dict[str, Any]:
            require(token is None, "registered security fixture unexpectedly has credentials")
            requested.append(url)
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
            require(query.get("head_sha") == [subject], "security collector lost exact subject")
            event = query["event"][0]
            if event == "schedule":
                require(urllib.parse.urlsplit(url).path.endswith("/actions/workflows/security.yml/runs"),
                        "unrelated controller schedules consumed security pagination budget")
                return {"total_count": 1, "workflow_runs": [newer]}
            return {"total_count": 1, "workflow_runs": [old]} if event == "push" else {
                "total_count": 0, "workflow_runs": [],
            }

        runs = workflow_runs_for_subject(repo, subject, None, workflow="security.yml", fetcher=fetch)
        require(len(requested) == 3 and len(runs) == 2,
                "registered security collector lost a trusted event partition")
        require(select_exact_workflow_run(runs, subject, "security.yml", repo=repo) == newer,
                "scheduled failure was lost between collection and selection")
        for candidate in invalid[1:7]:
            try:
                workflow_runs_for_subject_event(
                    repo, subject, "schedule", None, workflow="security.yml",
                    fetcher=lambda url, token, row=candidate: {"total_count": 1, "workflow_runs": [row]},
                )
            except ValueError:
                pass
            else:
                raise ValueError("scheduled collection accepted foreign repository/branch/workflow")
    for repo, workflow in (("unknown", "security.yml"), (None, "security.yml"),
                           ("qa-automation-mobile-appium", "dependency-governance.yml"),
                           ("qa-automation-mobile-appium", "ci.yml")):
        require("schedule" not in trusted_workflow_events(repo, workflow),
                "registered security admission escaped its reviewed surface")

def binding_state(subject: str, head_sha: str, has_run: bool) -> str:
    if not has_run:
        return "UNAVAILABLE"
    if subject == SHA40_ZERO:
        return "SUBJECT_UNAVAILABLE"
    if head_sha == SHA40_ZERO:
        return "RUN_HEAD_UNAVAILABLE"
    return "CURRENT_SUBJECT" if head_sha == subject else "DIFFERENT_SUBJECT"


def freshness_state(timestamp: str, age_days: int, offline: bool) -> str:
    if offline:
        return "SYNTHETIC"
    if not timestamp:
        return "UNAVAILABLE"
    return "SAME_DAY" if age_days == 0 else "AGED"


def offline_signal(repo: str, spec: dict[str, Any], day: dt.date, index: int) -> dict[str, Any]:
    seed = hashlib.sha256(f"{VERSION}:{repo}:{spec['label']}:{day.isoformat()}".encode()).hexdigest()
    run_id = int(seed[40:52], 16)
    run_number = 100 + (int(seed[52:58], 16) % 900)
    return {
        "label": spec["label"],
        "workflow": spec["workflow"],
        "scope": evidence.evidence_scope(spec),
        "result": "UNKNOWN",
        "binding": "SYNTHETIC",
        "freshness": "SYNTHETIC",
        "run_id": run_id,
        "run_number": run_number,
        "run_url": f"https://github.com/{OWNER}/{repo}/actions/runs/{run_id}",
        "head_sha": seed[:40],
        "completed_at_utc": f"{day.isoformat()}T00:00:00Z",
        "age_days": 0,
        "offline": True,
        "ordinal": index,
    }


def collect_evidence_dimensions(
    system: dict[str, Any], day: dt.date, token: str | None, offline: bool
) -> tuple[str, list[dict[str, Any]]]:
    repo = str(system["repo"])
    specs = list(system["evidence"])
    if offline:
        subject = hashlib.sha256(f"{VERSION}:{repo}:subject:{day.isoformat()}".encode()).hexdigest()[:40]
        return subject, [offline_signal(repo, spec, day, index) for index, spec in enumerate(specs, 1)]

    try:
        subject = main_revision(repo, token)
    except (urllib.error.URLError, TimeoutError, ConnectionResetError, json.JSONDecodeError, ValueError):
        subject = SHA40_ZERO

    run_cache: dict[str, dict[str, Any]] = {}
    jobs_cache: dict[int, list[dict[str, Any]]] = {}
    # The AI QA trusted recovery invokes the full exact-main reusable CI,
    # Security and CodeQL, but GitHub assigns it the controller workflow path.
    # Admit that real run only after independently verifying its native jobs.
    recovery_run: dict[str, Any] = {}
    if repo == "ai-qa-automation":
        try:
            recovery_run = latest_ai_qa_recovery(subject, token)
        except (urllib.error.URLError, TimeoutError, ConnectionResetError, json.JSONDecodeError, ValueError):
            pass
    records: list[dict[str, Any]] = []
    for index, spec in enumerate(specs, 1):
        workflow = str(spec["workflow"])
        try:
            if workflow not in run_cache:
                run_cache[workflow] = latest_workflow_run(repo, workflow, subject, token)
            run = run_cache[workflow]
            if recovery_run and workflow in {"ci.yml", "security.yml"}:
                # Never mask a real failing native check on this exact main.
                native_current_failure = (
                    run.get("head_sha") == subject
                    and run.get("status") == "completed"
                    and run.get("conclusion") not in ("success", "startup_failure")
                )
                if not native_current_failure:
                    run = recovery_run
        except (urllib.error.URLError, TimeoutError, ConnectionResetError, json.JSONDecodeError, ValueError):
            run = {}

        if not run:
            records.append({
                "label": spec["label"], "workflow": workflow, "scope": evidence.evidence_scope(spec),
                "result": "UNAVAILABLE", "binding": "UNAVAILABLE", "freshness": "UNAVAILABLE",
                "run_id": 0, "run_number": 0, "run_url": "", "head_sha": SHA40_ZERO,
                "completed_at_utc": "", "age_days": 0, "offline": False, "ordinal": index,
            })
            continue

        run_id, run_number, status = validate_workflow_run_primitives(run, repo, workflow)
        raw_head = run.get("head_sha") or ""
        head_sha = raw_head if len(raw_head) == 40 and all(ch in "0123456789abcdef" for ch in raw_head) else SHA40_ZERO
        completed = run.get("updated_at") or run.get("run_started_at") or run.get("created_at") or ""
        result = "RUNNING" if status != "completed" else evidence.conclusion_signal(run["conclusion"])
        if result == "PASSING" and (spec.get("jobs") or spec.get("job_prefixes")):
            try:
                if run_id not in jobs_cache:
                    jobs_cache[run_id] = workflow_jobs(repo, run_id, token)
                result = evidence.aggregate_jobs(spec, jobs_cache[run_id])
            except (urllib.error.URLError, TimeoutError, ConnectionResetError, json.JSONDecodeError, ValueError):
                result = "UNAVAILABLE"
        age = evidence.evidence_age_days(day, completed) if completed else 0
        records.append({
            "label": spec["label"], "workflow": workflow, "scope": evidence.evidence_scope(spec),
            "result": result, "binding": binding_state(subject, head_sha, True),
            "freshness": freshness_state(completed, age, False), "run_id": run_id,
            "run_number": run_number, "run_url": run.get("html_url") or "",
            "head_sha": head_sha, "completed_at_utc": completed, "age_days": age,
            "offline": False, "ordinal": index,
        })
    return subject, records


def collect_system(system: dict[str, Any], day: dt.date, token: str | None, offline: bool) -> dict[str, Any]:
    subject, signals = collect_evidence_dimensions(system, day, token, offline)
    contract = [
        {"label": spec["label"], "workflow": spec["workflow"], "scope": evidence.evidence_scope(spec)}
        for spec in system["evidence"]
    ]
    ages = [int(signal["age_days"]) for signal in signals if signal.get("freshness") != "UNAVAILABLE"]
    return {
        "repository": f"{OWNER}/{system['repo']}",
        "title": system["title"],
        "classification": system["classification"],
        "subject_revision": subject,
        "evidence_max_age_days": max(ages, default=0),
        "evidence_contract": contract,
        "signals": signals,
    }


def summarize(systems: list[dict[str, Any]], field: str) -> dict[str, int]:
    summary: dict[str, int] = {}
    for system in systems:
        for signal in system["signals"]:
            value = str(signal.get(field) or "UNAVAILABLE")
            summary[value] = summary.get(value, 0) + 1
    return dict(sorted(summary.items()))


def build_ledger(day: dt.date, token: str | None, offline: bool) -> dict[str, Any]:
    transport_self_test()
    workflow_run_primitive_self_test()
    workflow_runs_for_subject_self_test()
    scheduled_native_main_ci_self_test()
    registered_security_schedule_self_test()
    ai_qa_recovery_self_test()
    workflow_jobs_self_test()
    evidence.self_test()
    reviewed = registry.systems()
    if len(reviewed) != 13:
        raise ValueError("portfolio registry must contain exactly 13 reviewed systems")
    systems = [collect_system(system, day, token, offline) for system in reviewed]
    core: dict[str, Any] = {
        "version": VERSION,
        "kind": KIND,
        "owner": OWNER,
        "as_of_date_utc": day.isoformat(),
        "evidence_semantics": EVIDENCE_SEMANTICS,
        "subject_policy": "current-main-revision-per-system",
        "freshness_basis": "UTC whole-day age from workflow evidence timestamp",
        "classification_policy": registry.CLASSIFICATION_POLICY,
        "portfolio_registry": {"version": registry.VERSION, "digest": registry.registry_digest()},
        "system_count": len(systems),
        "result_summary": summarize(systems, "result"),
        "binding_summary": summarize(systems, "binding"),
        "freshness_summary": summarize(systems, "freshness"),
        "systems": systems,
    }
    digest = canonical_digest(core)
    return {**core, "evidence_id": f"PL2-{digest[:16].upper()}", "evidence_digest": f"sha256:{digest}"}


def generate(output_dir: Path, day: dt.date, token: str | None, offline: bool) -> dict[str, Any]:
    output_dir.mkdir(parents=True, exist_ok=True)
    ledger = build_ledger(day, token, offline)
    (output_dir / OUTPUT).write_text(json.dumps(ledger, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return ledger
