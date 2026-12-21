#!/usr/bin/env python3
"""Validate Dependabot policy and immutable external-action references.

The repository intentionally keeps this validator dependency-free. The Dependabot
configuration is small enough to lock canonically, while workflow action references
are discovered across every current/future workflow and must use immutable Git SHAs.
"""
from __future__ import annotations

from pathlib import Path
import re
import sys

from dependabot_admission import self_test as admission_self_test
from dependabot_artifact_reconciliation import self_test as artifact_reconciliation_self_test
from simulate_native_action_release import self_test as release_closure_simulation_self_test
from artifact_delegation_contract import self_test as artifact_delegation_contract_self_test
from dependabot_capability_admission import self_test as capability_admission_self_test
from dependabot_controller import self_test as controller_self_test
from dependabot_workflow_rebase_admission import self_test as rebase_permission_self_test
from dependabot_latest_authentic_checks import self_test as latest_authentic_checks_self_test
from dependabot_admission_proof import self_test as admission_proof_self_test
from dependabot_pin_diff import self_test as pin_diff_self_test
from dependabot_pr_identity import self_test as pr_identity_self_test
from dependabot_reconciliation import self_test as reconciliation_self_test
from dependabot_release import self_test as release_self_test
from automation_approval_comment import self_test as approval_comment_self_test
from workflow_capability_api_collection import self_test as api_collection_self_test

ROOT = Path(__file__).resolve().parents[1]
DEPENDABOT = ROOT / ".github/dependabot.yml"
WORKFLOWS = ROOT / ".github/workflows"
QUALITY = WORKFLOWS / "profile-quality.yml"
CONTROLLER = WORKFLOWS / "dependabot-controller.yml"
GOVERNANCE = ROOT / ".github/GOVERNANCE.md"
APPROVAL_COMMENT_HELPER = ROOT / "scripts/automation_approval_comment.py"

EXPECTED_DEPENDABOT = """version: 2

updates:
  - package-ecosystem: "github-actions"
    directory: "/"
    schedule:
      interval: "cron"
      cronjob: "0 9 * * *"
      timezone: "America/New_York"
    cooldown:
      default-days: 7
      exclude:
        - "github/codeql-action/*"
    rebase-strategy: "auto"
    groups:
      codeql-action-release:
        applies-to: version-updates
        patterns:
          - "github/codeql-action/*"
    open-pull-requests-limit: 10
    commit-message:
      prefix: "chore(deps)"
"""

REQUIRED_EXTERNAL_ACTIONS = {
    "actions/checkout",
    "actions/setup-python",
    "actions/upload-artifact",
    "actions/download-artifact",
    "actions/attest",
    "actions/dependency-review-action",
    "shinpr/github-profile-stats",
}
ACTION_NAME = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.\-/]+)?")
SHA40 = re.compile(r"[0-9a-fA-F]{40}")
USES_LINE = re.compile(r"^\s*(?:-\s*)?(?:['\"]?uses['\"]?)\s*:\s*(.+?)\s*$")


def fail(message: str) -> None:
    raise ValueError(message)


def require(condition: bool, message: str) -> None:
    if not condition:
        fail(message)


def validate_dependabot(text: str) -> None:
    require(
        text == EXPECTED_DEPENDABOT,
        "Dependabot configuration drifted from the reviewed canonical GitHub-Actions-only policy",
    )


def validate_uses_text(text: str, label: str) -> set[str]:
    """Return external action names after rejecting mutable/unsupported references."""
    external: set[str] = set()
    for line_number, line in enumerate(text.splitlines(), start=1):
        match = USES_LINE.match(line)
        if not match:
            continue
        value = match.group(1).split("#", 1)[0].strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
            value = value[1:-1].strip()

        if value.startswith("./"):
            continue

        require(
            not value.startswith("docker://"),
            f"{label}:{line_number} uses an external Docker action that Dependabot cannot govern: {value}",
        )
        require(
            "@" in value,
            f"{label}:{line_number} external action must use repository@commit syntax: {value}",
        )
        action, ref = value.rsplit("@", 1)
        require(
            ACTION_NAME.fullmatch(action) is not None,
            f"{label}:{line_number} external action reference is not GitHub repository syntax: {value}",
        )
        require(
            SHA40.fullmatch(ref) is not None,
            f"{label}:{line_number} external action must be pinned to an exact 40-character commit SHA: {value}",
        )
        external.add(action)
    return external


def validate_all_workflow_pins() -> None:
    require(WORKFLOWS.is_dir(), ".github/workflows is missing")
    workflow_files = sorted({*WORKFLOWS.glob("*.yml"), *WORKFLOWS.glob("*.yaml")})
    require(workflow_files, "No GitHub Actions workflows found")

    observed: set[str] = set()
    for path in workflow_files:
        observed |= validate_uses_text(path.read_text(encoding="utf-8"), str(path.relative_to(ROOT)))

    missing = sorted(REQUIRED_EXTERNAL_ACTIONS - observed)
    require(
        not missing,
        "Reviewed trust-boundary action dependency disappeared without governance review: " + ", ".join(missing),
    )


def validate_controller_wake_contract(text: str) -> None:
    required = """  workflow_run:
    workflows:
      - Profile quality
      - CodeQL
    types:
      - completed
    branches:
      - main
      - "dependabot/github_actions/**"
"""
    require(
        required in text,
        "Dependabot controller workflow_run wake branches must be exactly main plus native GitHub-Actions Dependabot branches",
    )
    require(
        text.count('dependabot/github_actions/**') == 1,
        "Dependabot controller native branch trigger grammar changed",
    )
    require(
        "branches-ignore:" not in text,
        "Dependabot controller must use an explicit allowlist rather than branch exclusions",
    )
    require(
        "if: github.event_name == 'schedule' || (github.event_name == 'workflow_run' && (github.event.workflow_run.head_branch != 'main' || (github.event.workflow_run.event != 'pull_request' && github.event.workflow_run.event != 'schedule'))) || (github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main')" in text,
        "Dependabot controller must skip main-headed pull_request and scheduled workflow_run non-candidate wakes before privileged job execution",
    )
    reverse_sync_noop = """              if [ "$WAKE_HEAD_BRANCH" = "main" ]; then
                if [ "$WAKE_EVENT" = "pull_request" ]; then
                  printf 'has_target=false\\n' >> "$GITHUB_OUTPUT"
                  echo "Ignoring main-headed pull_request workflow_run wake; reverse ancestry-sync PRs are not Dependabot candidates."
                  exit 0
                fi
                test "$WAKE_EVENT" = "push" || test "$WAKE_EVENT" = "workflow_dispatch"
              else
"""
    require(
        reverse_sync_noop in text,
        "Dependabot controller runtime must reduce main-headed pull_request wakes to an explicit no-op",
    )
    require(
        text.count("Ignoring main-headed pull_request workflow_run wake; reverse ancestry-sync PRs are not Dependabot candidates.") == 1,
        "Dependabot controller reverse-sync wake no-op must remain singular and explicit",
    )
    require(
        text.count("python3 scripts/dependabot_controller.py wake-run-response") == 1,
        "Dependabot controller must validate exactly one workflow_run wake singleton response",
    )
    wake_fetch = (
        'python3 scripts/automation_github_read.py '
        '"repos/${TARGET_REPOSITORY}/actions/runs/${WAKE_RUN_ID}" > "$RUNNER_TEMP/dependabot-wake-run.json"'
    )
    wake_schema = "python3 scripts/dependabot_controller.py wake-run-response"
    wake_consume = 'test "$(jq -r .id <<<"$WAKE")" = "$WAKE_RUN_ID"'
    for fragment in (
        wake_fetch,
        wake_schema,
        '--expected-run-id "$WAKE_RUN_ID"',
        '--expected-repository "$TARGET_REPOSITORY"',
        '--out "$RUNNER_TEMP/dependabot-wake-run-normalized.json"',
        'WAKE="$(cat "$RUNNER_TEMP/dependabot-wake-run.json")"',
    ):
        require(fragment in text, f"Dependabot wake singleton response contract is missing: {fragment}")
    require(
        text.index(wake_fetch) < text.index(wake_schema) < text.index(wake_consume),
        "Dependabot controller must validate the wake singleton before any wake field consumption",
    )
    require(
        'WAKE="$(gh api "repos/${TARGET_REPOSITORY}/actions/runs/${WAKE_RUN_ID}")"' not in text,
        "Dependabot controller regressed to direct wake singleton consumption",
    )
    require(
        'gh api "repos/${TARGET_REPOSITORY}/actions/runs/${WAKE_RUN_ID}"' not in text,
        "Dependabot controller regained direct workflow-run wake transport",
    )


def validate_controller_wake_affinity_contract(text: str) -> None:
    """An immutable Dependabot workflow-run wake must route only to its exact head.

    A scheduled or main-headed wake retains ordered recovery, while a stale
    native-PR wake cannot mutate a different head or relabel that stale proof.
    """
    candidate = 'MATCHES="$(jq -c --arg ref "$WAKE_HEAD_BRANCH" \'[.[] | select(.head.ref == $ref)]\' <<<"$MATCHES")"'
    wake_guard = 'if [ "$EVENT_NAME" = "workflow_run" ] && [ "$WAKE_HEAD_BRANCH" != "main" ]; then'
    stale_guard = (
        'if [ "$EVENT_NAME" = "workflow_run" ] && [ "$WAKE_HEAD_BRANCH" != "main" ] '
        '&& [ "$HEAD_SHA" != "$WAKE_HEAD_SHA" ]; then'
    )
    no_target = "Superseded Dependabot workflow-run wake for ${HEAD_REF}: event=${WAKE_HEAD_SHA}, current=${HEAD_SHA}. No mutation."
    step = text.split('      - name: Bind current main and one native Dependabot candidate\n', 1)
    require(len(step) == 2, "Dependabot candidate routing step identity changed")
    step = step[1].split('      - name: Assemble exact candidate tree as data\n', 1)
    require(len(step) == 2, "Dependabot candidate routing step end changed")
    body = step[0]
    for exact in (wake_guard, candidate, stale_guard, no_target):
        require(body.count(exact) == 1,
                "Dependabot wake-head routing or stale-head guard is missing or duplicated")
    require(
        body.index("MATCHES=\"$(jq -c '[.[] | select(") <
        body.index(wake_guard) < body.index(candidate) <
        body.index("COUNT=\"$(jq 'length' <<<\"$MATCHES\")\"") <
        body.index('PR_NUMBER="$(jq -r \'.[0].number\' <<<"$MATCHES")"') <
        body.index('HEAD_SHA="$(jq -r .headSha dependabot-pr-normalized.json)"') <
        body.index(stale_guard) < body.index(no_target) <
        body.index('REQUESTED="$(jq -r'),
        "Dependabot immutable wake routing must precede candidate selection and mutations",
    )
    require(
        "printf 'has_target=false\\n' >> \"$GITHUB_OUTPUT\"" in
        body[body.index(stale_guard):body.index('REQUESTED="$(jq -r')],
        "Dependabot stale wake must end with an explicit no-target result",
    )
    require(
        "exit 0" in body[body.index(stale_guard):body.index('REQUESTED="$(jq -r')],
        "Dependabot stale wake must exit before any mutation",
    )


def self_test_controller_wake_affinity_contract(text: str) -> None:
    validate_controller_wake_affinity_contract(text)
    for mutated in (
        text.replace(
            'MATCHES="$(jq -c --arg ref "$WAKE_HEAD_BRANCH" \'[.[] | select(.head.ref == $ref)]\' <<<"$MATCHES")"',
            'MATCHES="$(jq -c \'[.[]]\' <<<"$MATCHES")"', 1,
        ),
        text.replace(
            '&& [ "$HEAD_SHA" != "$WAKE_HEAD_SHA" ]; then',
            '&& [ "$BASE_SHA" != "$WAKE_HEAD_SHA" ]; then', 1,
        ),
        text.replace(
            'echo "Superseded Dependabot workflow-run wake for ${HEAD_REF}: event=${WAKE_HEAD_SHA}, current=${HEAD_SHA}. No mutation."',
            'echo "Ignoring stale head."', 1,
        ),
    ):
        try:
            validate_controller_wake_affinity_contract(mutated)
        except ValueError:
            pass
        else:
            raise ValueError("Dependabot wake-affinity regression admitted unsafe candidate routing")


def validate_controller_scheduled_fairness_contract(text: str) -> None:
    """Keep scheduled bot recovery live without widening immutable PR authority."""
    begin = "      - name: Bind current main and one native Dependabot candidate\n"
    end = "      - name: Assemble exact candidate tree as data\n"
    require(text.count(begin) == text.count(end) == 1,
            "Scheduled Dependabot candidate selection boundaries changed")
    section = text.split(begin, 1)[1].split(end, 1)[0]
    order = (
        "COUNT=\"$(jq 'length' <<<\"$MATCHES\")\"",
        'if [ "$COUNT" = "0" ]; then',
        'if [ "$EVENT_NAME" = "schedule" ] && [ "$COUNT" -gt 1 ]; then',
        '[[ "$GITHUB_RUN_NUMBER" =~ ^[1-9][0-9]*$ ]]',
        'ROTATION_INDEX="$((GITHUB_RUN_NUMBER % COUNT))"',
        'MATCHES="$(jq -c --argjson offset "$ROTATION_INDEX" \'.[$offset:] + .[:$offset]\' <<<"$MATCHES")"',
        'test "$(jq \'length\' <<<"$MATCHES")" = "$COUNT"',
        'PR_NUMBER="$(jq -r \'.[0].number\' <<<"$MATCHES")"',
        'python3 scripts/automation_github_read.py "repos/${TARGET_REPOSITORY}/pulls/${PR_NUMBER}" > dependabot-pr.json',
    )
    for marker in order:
        require(section.count(marker) == 1,
                f"Scheduled Dependabot recovery lost immutable selection step: {marker}")
    positions = [section.index(marker) for marker in order]
    require(positions == sorted(positions),
            "Scheduled candidate rotation moved outside validated zero-check/PR re-fetch")
    require(section.count('MATCHES="$(jq -c --arg main "$MAIN_SHA"') == 1,
            "Scheduled candidate rotation lost accepted-main prioritized source array")
    require(section.count('if [ "$EVENT_NAME" = "workflow_run" ] && [ "$WAKE_HEAD_BRANCH" != "main" ]; then') == 1,
            "Scheduled rotation lost exact PR wake lane affinity")
    for count in range(2, 8):
        winners = set()
        original = tuple(range(count))
        for sequence in range(count):
            offset = sequence % count
            rotated = original[offset:] + original[:offset]
            require(sorted(rotated) == list(original),
                    "Scheduled recovery rotation changed candidate membership")
            winners.add(rotated[0])
        require(winners == set(original),
                "Scheduled recovery rotation starves an eligible candidate")


def self_test_controller_scheduled_fairness_contract(text: str) -> None:
    validate_controller_scheduled_fairness_contract(text)
    mutations = (
        ('if [ "$EVENT_NAME" = "schedule" ] && [ "$COUNT" -gt 1 ]; then',
         'if [ "$COUNT" -gt 1 ]; then'),
        ('ROTATION_INDEX="$((GITHUB_RUN_NUMBER % COUNT))"',
         'ROTATION_INDEX="0"'),
        ('.[$offset:] + .[:$offset]', '.[0:1]'),
        ('[[ "$GITHUB_RUN_NUMBER" =~ ^[1-9][0-9]*$ ]]',
         'true'),
        ('test "$(jq \'length\' <<<"$MATCHES")" = "$COUNT"',
         'true'),
    )
    for source, replacement in mutations:
        require(text.count(source) == 1, "Scheduled fairness negative fixture lost anchor")
        tampered = text.replace(source, replacement, 1)
        try:
            validate_controller_scheduled_fairness_contract(tampered)
        except ValueError:
            pass
        else:
            raise ValueError("Scheduled fairness negative fixture admitted unsafe routing")


def validate_controller_native_rebase_permission_defer_contract(text: str) -> None:
    """Current-main recovery must rebase, never leave a non-skippable merge commit."""
    start = "      - name: Bind current main and one native Dependabot candidate\n"
    end = "      - name: Assemble exact candidate tree as data\n"
    require(text.count(start) == 1 and text.count(end) == 1,
            "Dependabot native rebase gate boundaries changed")
    section = text.split(start, 1)[1].split(end, 1)[0]
    same_base_first = (
        'MATCHES="$(jq -c --arg main "$MAIN_SHA" '
        "'sort_by([(if .base.sha == $main then 0 else 1 end), .number])' <<<\"$MATCHES\")\""
    )
    for marker in (
        'if [ "$EVENT_NAME" != "workflow_run" ] || [ "$WAKE_HEAD_BRANCH" = "main" ]; then',
        same_base_first,
        'PRE_UPDATE_HEAD_SHA="$HEAD_SHA"',
        'REBASING_PR_NODE_ID="$(jq -r .nodeId dependabot-pr-normalized.json)"',
        'REBASE_EXIT=0',
        'gh api --include graphql',
        'updatePullRequestBranch(input:{pullRequestId:$prId, expectedHeadOid:$expectedHead, updateMethod:REBASE})',
        '-F prId="$REBASING_PR_NODE_ID"',
        '-F expectedHead="$PRE_UPDATE_HEAD_SHA"',
        '|| REBASE_EXIT="$?"',
        'if [ "$REBASE_EXIT" -ne 0 ]; then',
        "grep -Eq '^HTTP/[0-9.]+[[:space:]]+403([[:space:]]|$)' rebase-http-response.txt",
        "grep -qF 'refusing to allow a GitHub App to create or update workflow' rebase-http-response.txt",
        "Deferred stale native Dependabot PR #",
        '[[ "$REBASE_STATUS_LINE" =~ ^HTTP/[0-9.]+[[:space:]]+200([[:space:]]|$) ]] || {',
        "python3 scripts/dependabot_controller.py rebase-graphql-response",
        '--expected-pr-id "$REBASING_PR_NODE_ID"',
        '--expected-number "$PR_NUMBER"',
        '--expected-main-sha "$MAIN_SHA"',
        "for UPDATE_ATTEMPT in $(seq 1 24); do",
        'UPDATED_HEAD_SHA="$(jq -r .headSha "$RUNNER_TEMP/dependabot-post-update-pr-normalized.json")"',
        'if [ "$UPDATED_BASE_SHA" = "$MAIN_SHA" ]; then',
    ):
        required_count = 4 if marker == '--expected-number "$PR_NUMBER"' else 1
        require(section.count(marker) == required_count,
                f"native exact rebase lost verified frozen guard: {marker}")
    # Treat HTTP 200 GraphQL errors as failures unless exactly the safe denial.
    for marker in (
        "grep -Eq '^HTTP/[0-9.]+[[:space:]]+200([[:space:]]|$)' rebase-http-response.txt",
        "sed '1,/^[[:space:]]*$/d' rebase-http-response.txt > rebase-denial-response.json",
        '(.data == {"updatePullRequestBranch": null})',
        '(.errors | type == "array" and length == 1 and',
        "test(\"^refusing to allow a GitHub App to create or update workflow `\\\\.github/workflows/[A-Za-z0-9_.-]+\\\\.ya?ml` without `workflows` permission$\"; \"i\")",
        '((has("path") | not) or .path == ["updatePullRequestBranch"])',
        "' rebase-denial-response.json >/dev/null",
    ):
        require(section.count(marker) == 1,
                f"GraphQL HTTP-200 denial classifier missing exact fail-closed evidence: {marker}")
    require(
        "rebase-denial-response.json >/dev/null ||" not in section and
        section.count("rebase-denial-response.json >/dev/null") == 1,
        "GraphQL denial predicate must not swallow a malformed or unrelated error",
    )
    denial_start = section.index('if [ "$REBASE_EXIT" -ne 0 ]; then')
    require(
        section.index("grep -qF 'refusing to allow a GitHub App", denial_start) <
        section.index("grep -Eq '^HTTP/[0-9.]+[[:space:]]+200", denial_start) <
        section.index("jq -e '", denial_start) <
        section.index("printf 'has_target=false", denial_start),
        "GraphQL denial schema must precede no-target deferral",
    )
    for legacy in ('repos/${TARGET_REPOSITORY}/pulls/${PR_NUMBER}/update-branch',
                   "python3 scripts/dependabot_controller.py update-branch-response",
                   'REBASE_EXIT=0 || true', 'updateMethod:MERGE'):
        require(legacy not in section, f"native rebase regained unsafe merge/fallback: {legacy}")
    required_order = [
        'PRE_UPDATE_HEAD_SHA="$HEAD_SHA"',
        'REBASING_PR_NODE_ID="$(jq -r .nodeId dependabot-pr-normalized.json)"',
        'gh api --include graphql',
        '|| REBASE_EXIT="$?"',
        'if [ "$REBASE_EXIT" -ne 0 ]; then',
        'REBASE_STATUS_LINE=',
        "sed '1,/^[[:space:]]*$/d' rebase-http-response.txt > rebase-response.json",
        "python3 scripts/dependabot_controller.py rebase-graphql-response",
        "for UPDATE_ATTEMPT in $(seq 1 24); do",
        'HEAD_SHA="$UPDATED_HEAD_SHA"',
    ]
    positions = [section.index(marker) for marker in required_order]
    require(positions == sorted(positions),
            "native GraphQL rebase response/schema/head convergence order changed")
    denied = section[section.index('if [ "$REBASE_EXIT" -ne 0 ]; then'):
                     section.index("REBASE_STATUS_LINE=")]
    require(denied.count("exit 0") == 1 and denied.count("exit 1") == 1,
            "native workflow permission fallback was widened")
    require(denied.index("grep -Eq") < denied.index("grep -qF") <
            denied.index('printf \'has_target=false') < denied.index("exit 0") <
            denied.index('echo "ERROR: Dependabot GraphQL rebase'),
            "native workflow 403 defer must be exact, before unconditional fail close")


def self_test_controller_native_rebase_permission_defer_contract(text: str) -> None:
    validate_controller_native_rebase_permission_defer_contract(text)
    for before, after in (
        ("updateMethod:REBASE", "updateMethod:MERGE"),
        ('-F expectedHead="$PRE_UPDATE_HEAD_SHA"', '-F expectedHead="$MAIN_SHA"'),
        ('-F expectedHead="$PRE_UPDATE_HEAD_SHA"', '-F expectedHead="$MAIN_SHA"'),
        ('-F expectedHead="$PRE_UPDATE_HEAD_SHA"', '-F expectedHead="$HEAD_SHA"'),
        ('-F prId="$REBASING_PR_NODE_ID"', '-F prId="$PR_NUMBER"'),
        ("grep -Eq '^HTTP/[0-9.]+[[:space:]]+403([[:space:]]|$)'",
         "grep -Eq '^HTTP/[0-9.]+[[:space:]]+4[0-9][0-9]([[:space:]]|$)'"),
        ("'refusing to allow a GitHub App to create or update workflow'", "'Forbidden'"),
        ('(.data == {"updatePullRequestBranch": null})',
         '(.data != {"updatePullRequestBranch": null})'),
        ('(.errors | type == "array" and length == 1 and',
         '(.errors | type == "array" and length >= 1 and'),
        ('((has("path") | not) or .path == ["updatePullRequestBranch"])',
         '((has("path") | not) or .path == ["deleteRef"])'),
        ("' rebase-denial-response.json >/dev/null",
         "' rebase-denial-response.json >/dev/null || true"),
        ('|| REBASE_EXIT="$?"', '|| REBASE_EXIT=0'),
        ("Deferred stale native Dependabot PR #", "Updated stale native Dependabot PR #"),
    ):
        require(text.count(before) >= 1, "native rebase negative fixture anchor missing")
        tampered = text.replace(before, after, 1)
        try:
            validate_controller_native_rebase_permission_defer_contract(tampered)
        except ValueError:
            pass
        else:
            raise ValueError("native rebase negative fixture admitted unbound or unsafe mutation")


def validate_controller_read_ref_response_contract(text: str) -> None:
    require(
        text.count("python3 scripts/dependabot_controller.py git-ref-read-response") == 13,
        "Dependabot controller read-ref schema boundary count changed",
    )
    require(
        text.count("assert_main_sha() {") == 5
        and text.count("assert_head_sha() {") == 5,
        "Dependabot controller must retain five reviewed static main/head ref assertion pairs",
    )
    require(
        text.count('assert_main_sha "$BASE_SHA"') == 6
        and text.count('assert_head_sha "$HEAD_SHA"') == 5
        and text.count('assert_main_sha "$MERGE_SHA"') == 1,
        "Dependabot controller exact expected-SHA read-ref proof topology changed",
    )
    require(
        text.count('python3 scripts/automation_github_read.py "repos/${TARGET_REPOSITORY}/git/ref/heads/main"') == 7
        and text.count('python3 scripts/automation_github_read.py "repos/${TARGET_REPOSITORY}/git/ref/heads/${HEAD_REF}"') == 6,
        "Dependabot controller governed Git-ref transport count changed",
    )
    helper_pin = (
        'GOVERNED_READ_BLOB="$(git rev-parse HEAD:scripts/automation_github_read.py)"\n'
        '          test "$GOVERNED_READ_BLOB" = "1b779bcea0acd290826fef8f60fd01480113a31a"'
    )
    for step_name in (
        "Bind current main and one native Dependabot candidate",
        "Atomically reconcile canonical governance files onto the bot head",
        "Validate reconciled candidate and inspect protected checks",
        "Perform exact-head protected Dependabot merge",
        "Bind exact controller-issued validation target",
        "Verify exact delegated admission proof",
        "Dispatch CodeQL after exact read-only validation",
    ):
        start_marker = f"      - name: {step_name}\n"
        require(text.count(start_marker) == 1, f"Dependabot Git-ref step anchor changed: {step_name}")
        start = text.index(start_marker)
        end = text.find("\n      - name: ", start + len(start_marker))
        if end < 0:
            end = len(text)
        block = text[start:end]
        require(
            block.count(helper_pin) == 1 and "GH_TOKEN: ${{ github.token }}" in block,
            f"Dependabot Git-ref step lost trusted helper/token binding: {step_name}",
        )

    for forbidden in (
        'git/ref/heads/main" --jq .object.sha',
        'git/ref/heads/${HEAD_REF}" --jq .object.sha',
        'gh api "repos/${TARGET_REPOSITORY}/git/ref/heads/main"',
        'gh api "repos/${TARGET_REPOSITORY}/git/ref/heads/${HEAD_REF}"',
    ):
        require(
            forbidden not in text,
            f"Dependabot controller regressed to direct Git-ref scalar consumption: {forbidden}",
        )

    required = (
        'python3 scripts/automation_github_read.py "repos/${TARGET_REPOSITORY}/git/ref/heads/main" > "$RUNNER_TEMP/dependabot-initial-main-ref.json"',
        '--response "$RUNNER_TEMP/dependabot-initial-main-ref.json"',
        '--expected-ref "refs/heads/main"',
        '--out "$RUNNER_TEMP/dependabot-initial-main-ref-normalized.json"',
        'MAIN_SHA="$(jq -r .sha "$RUNNER_TEMP/dependabot-initial-main-ref-normalized.json")"',
        'python3 scripts/automation_github_read.py "repos/${TARGET_REPOSITORY}/git/ref/heads/main" > "$RUNNER_TEMP/dependabot-validation-main-ref.json"',
        '--response "$RUNNER_TEMP/dependabot-validation-main-ref.json"',
        '--out "$RUNNER_TEMP/dependabot-validation-main-ref-normalized.json"',
        'BASE_SHA="$(jq -r .sha "$RUNNER_TEMP/dependabot-validation-main-ref-normalized.json")"',
        'python3 scripts/automation_github_read.py "repos/${TARGET_REPOSITORY}/git/ref/heads/${HEAD_REF}" > "$RUNNER_TEMP/dependabot-validation-head-ref.json"',
        '--response "$RUNNER_TEMP/dependabot-validation-head-ref.json"',
        '--expected-ref "refs/heads/${HEAD_REF}"',
        '--expected-sha "$HEAD_SHA"',
        '--out "$RUNNER_TEMP/dependabot-validation-head-ref-normalized.json"',
        'test "$(jq -r .sha "$RUNNER_TEMP/dependabot-validation-head-ref-normalized.json")" = "$HEAD_SHA"',
        'python3 scripts/automation_github_read.py "repos/${TARGET_REPOSITORY}/git/ref/heads/main" > "$RUNNER_TEMP/dependabot-main-ref.json"',
        '--response "$RUNNER_TEMP/dependabot-main-ref.json"',
        '--out "$RUNNER_TEMP/dependabot-main-ref-normalized.json"',
        'test "$(jq -r .sha "$RUNNER_TEMP/dependabot-main-ref-normalized.json")" = "$expected_sha"',
        'python3 scripts/automation_github_read.py "repos/${TARGET_REPOSITORY}/git/ref/heads/${HEAD_REF}" > "$RUNNER_TEMP/dependabot-head-ref.json"',
        '--response "$RUNNER_TEMP/dependabot-head-ref.json"',
        '--out "$RUNNER_TEMP/dependabot-head-ref-normalized.json"',
        'test "$(jq -r .sha "$RUNNER_TEMP/dependabot-head-ref-normalized.json")" = "$expected_sha"',
    )
    for fragment in required:
        require(fragment in text, f"Dependabot read-ref response contract is missing: {fragment}")

    initial_fetch = required[0]
    initial_schema = 'python3 scripts/dependabot_controller.py git-ref-read-response'
    initial_consume = 'MAIN_SHA="$(jq -r .sha "$RUNNER_TEMP/dependabot-initial-main-ref-normalized.json")"'
    require(
        text.index(initial_fetch)
        < text.index(initial_schema, text.index(initial_fetch))
        < text.index(initial_consume),
        "Dependabot initial main ref must be typed before SHA discovery",
    )

    validation_fetch = required[5]
    validation_consume = 'BASE_SHA="$(jq -r .sha "$RUNNER_TEMP/dependabot-validation-main-ref-normalized.json")"'
    validation_schema = text.index(
        "python3 scripts/dependabot_controller.py git-ref-read-response",
        text.index(validation_fetch),
    )
    require(
        text.index(validation_fetch) < validation_schema < text.index(validation_consume),
        "Dependabot validation main ref must be typed before SHA discovery",
    )


def validate_controller_pr_response_contract(text: str) -> None:
    list_validator = "python3 scripts/dependabot_controller.py pull-request-list-response"
    require(
        text.count(list_validator) == 1,
        "Dependabot validation pull-list response boundary count changed",
    )
    validator = "python3 scripts/dependabot_controller.py pull-request-response"
    require(
        text.count(validator) == 6,
        "Dependabot controller pull-request response boundary count changed",
    )
    require(
        text.count("python3 scripts/dependabot_controller.py rebase-graphql-response") == 2,
        "Dependabot controller GraphQL rebase response boundary count changed",
    )
    for forbidden in (
        'HEAD_SHA="$(jq -r .head.sha dependabot-pr.json)"',
        'HEAD_REF="$(jq -r .head.ref dependabot-pr.json)"',
        'BASE_SHA="$(jq -r .base.sha dependabot-pr.json)"',
        'test "$(jq -r .message update-branch.json)" = "Updating pull request branch."',
        'PR="$(gh api "repos/${TARGET_REPOSITORY}/pulls/${PR_NUMBER}")"',
        'PRS="$(gh api "repos/${TARGET_REPOSITORY}/pulls?state=open&base=main&head=portyu9:${HEAD_REF}&per_page=10")"',
        "PR_NUMBER=\"$(jq -r '.[0].number' <<<\"$PRS\")\"",
    ):
        require(
            forbidden not in text,
            f"Dependabot controller regained raw singleton PR/update response consumption: {forbidden}",
        )

    initial_fetch = (
        'python3 scripts/automation_github_read.py '
        '"repos/${TARGET_REPOSITORY}/pulls/${PR_NUMBER}" > dependabot-pr.json'
    )
    initial_schema = validator
    initial_consume = 'HEAD_SHA="$(jq -r .headSha dependabot-pr-normalized.json)"'
    require(
        text.index(initial_fetch)
        < text.index(initial_schema, text.index(initial_fetch))
        < text.index(initial_consume),
        "Dependabot initial selected PR must be typed before identity consumption",
    )

    governed_pr_read = (
        'python3 scripts/automation_github_read.py '
        '"repos/${TARGET_REPOSITORY}/pulls/${PR_NUMBER}"'
    )
    require(
        text.count(governed_pr_read) == 5,
        "Dependabot controller governed singleton PR transport count changed",
    )
    require(
        'gh api "repos/${TARGET_REPOSITORY}/pulls/${PR_NUMBER}"' not in text,
        "Dependabot controller regained direct singleton PR GET transport",
    )
    helper_pin = (
        'GOVERNED_READ_BLOB="$(git rev-parse HEAD:scripts/automation_github_read.py)"\n'
        '          test "$GOVERNED_READ_BLOB" = "1b779bcea0acd290826fef8f60fd01480113a31a"'
    )
    for step_name, expected_reads in (
        ("Bind current main and one native Dependabot candidate", 2),
        ("Perform exact-head protected Dependabot merge", 1),
        ("Bind exact controller-issued validation target", 1),
        ("Dispatch CodeQL after exact read-only validation", 1),
    ):
        start_marker = f"      - name: {step_name}\n"
        require(text.count(start_marker) == 1, f"Dependabot PR-read step anchor changed: {step_name}")
        step_start = text.index(start_marker)
        step_end = text.find("\n      - name: ", step_start + len(start_marker))
        if step_end < 0:
            step_end = len(text)
        block = text[step_start:step_end]
        require(
            block.count(governed_pr_read) == expected_reads
            and block.count(helper_pin) == 1
            and "GH_TOKEN: ${{ github.token }}" in block,
            f"Dependabot governed PR-read helper/token topology changed: {step_name}",
        )

    reviewer_fetch = (
        'REQUESTED_REVIEWER_HTTP_RESPONSE="$(gh api --include --method POST '
        '"repos/${TARGET_REPOSITORY}/pulls/${PR_NUMBER}/requested_reviewers"'
    )
    reviewer_schema = text.index(validator, text.index(reviewer_fetch))
    reviewer_consume = text.index(
        'test "$(jq -r .portyu9Requested requested-reviewer-normalized.json)" = "true"',
        reviewer_schema,
    )
    require(
        text.index(reviewer_fetch) < reviewer_schema < reviewer_consume,
        "Dependabot reviewer mutation response must be typed before reviewer-state consumption",
    )

    rebase_fetch = 'gh api --include graphql'
    rebase_status = 'REBASE_STATUS_LINE="$(head -n 1 rebase-http-response.txt | tr -d \'\\r\')"'
    rebase_guard = '[[ "$REBASE_STATUS_LINE" =~ ^HTTP/[0-9.]+[[:space:]]+200([[:space:]]|$) ]] || {'
    rebase_extract = "sed '1,/^[[:space:]]*$/d' rebase-http-response.txt > rebase-response.json"
    rebase_schema = "python3 scripts/dependabot_controller.py rebase-graphql-response"
    rebase_consume = 'test "$(jq -r .baseSha rebase-response-normalized.json)" = "$MAIN_SHA"'
    for fragment, label in (
        (rebase_fetch, "response capture"),
        (rebase_status, "status extraction"),
        (rebase_guard, "HTTP 200 guard"),
        (rebase_extract, "body extraction"),
        (rebase_schema, "typed response validator"),
        (rebase_consume, "bound main acknowledgement"),
    ):
        # Both exact GraphQL transports are reviewed: legacy GitHub token and
        # isolated installation token. The original transport must still retain
        # its own single HTTP/status/schema/consume sequence.
        expected_count = 2 if fragment in (rebase_fetch, rebase_schema) else 1
        require(text.count(fragment) == expected_count,
                f"Dependabot GraphQL rebase {label} changed")
    require(
        'repos/${TARGET_REPOSITORY}/pulls/${PR_NUMBER}/update-branch' not in text,
        "Dependabot regressed to non-skippable REST merge updates",
    )
    positions = [text.index(fragment) for fragment in (
        rebase_fetch, rebase_status, rebase_guard, rebase_extract,
        rebase_schema, rebase_consume,
    )]
    require(positions == sorted(positions),
            "Dependabot GraphQL rebase must prove HTTP 200 and type identity before consumption")
    update_consume_pos = text.index(rebase_consume)

    require(
        "Requested exact-head Dependabot branch update; next scheduled pass will re-prove the new head." not in text,
        "Dependabot stale-base recovery regressed to schedule-dependent forward progress",
    )
    update_rebind_fragments = (
        'PRE_UPDATE_HEAD_SHA="$HEAD_SHA"',
        'for UPDATE_ATTEMPT in $(seq 1 24); do',
        'sleep 5',
        '> "$RUNNER_TEMP/dependabot-post-update-pr.json"',
        '--response "$RUNNER_TEMP/dependabot-post-update-pr.json"',
        '--expected-number "$PR_NUMBER"',
        '--expected-repository "$TARGET_REPOSITORY"',
        '--out "$RUNNER_TEMP/dependabot-post-update-pr-normalized.json"',
        'UPDATED_HEAD_SHA="$(jq -r .headSha "$RUNNER_TEMP/dependabot-post-update-pr-normalized.json")"',
        'UPDATED_HEAD_REF="$(jq -r .headRef "$RUNNER_TEMP/dependabot-post-update-pr-normalized.json")"',
        'UPDATED_BASE_SHA="$(jq -r .baseSha "$RUNNER_TEMP/dependabot-post-update-pr-normalized.json")"',
        'test "$UPDATED_HEAD_REF" = "$HEAD_REF"',
        'if [ "$UPDATED_BASE_SHA" = "$MAIN_SHA" ]; then',
        'if [ "$UPDATED_HEAD_SHA" = "$PRE_UPDATE_HEAD_SHA" ]; then',
        'HEAD_SHA="$UPDATED_HEAD_SHA"',
        'BASE_SHA="$UPDATED_BASE_SHA"',
        'UPDATE_CONVERGED=true',
        'Dependabot exact-head update converged to current main on bounded attempt',
        'exact-head Dependabot branch update did not converge to the trusted current main inside the bounded window.',
    )
    for fragment in update_rebind_fragments:
        require(
            fragment in text,
            f"Dependabot same-transaction update convergence contract is missing: {fragment}",
        )
    post_update_fetch = text.index(
        '> "$RUNNER_TEMP/dependabot-post-update-pr.json"',
        update_consume_pos,
    )
    post_update_schema = text.index(validator, post_update_fetch)
    post_update_consume = text.index(
        'UPDATED_HEAD_SHA="$(jq -r .headSha "$RUNNER_TEMP/dependabot-post-update-pr-normalized.json")"',
        post_update_schema,
    )
    rebound_head = text.index('HEAD_SHA="$UPDATED_HEAD_SHA"', post_update_consume)
    output_target = text.index("printf 'has_target=true\\n' >> \"$GITHUB_OUTPUT\"", rebound_head)
    require(
        update_consume_pos < post_update_fetch < post_update_schema < post_update_consume < rebound_head < output_target,
        "Dependabot branch-update convergence must type the refreshed PR before exact-head rebinding and target publication",
    )
    # The pre-rebase PR snapshot is bound to PRE_UPDATE_HEAD_SHA; leaving it in
    # dependabot-pr.json after the branch advances makes the next exact-head
    # probe fail deterministically even when the update succeeded.
    refresh_head = 'test "$(jq -r .headSha "$RUNNER_TEMP/dependabot-post-update-pr-normalized.json")" = "$HEAD_SHA"'
    refresh_base = 'test "$(jq -r .baseSha "$RUNNER_TEMP/dependabot-post-update-pr-normalized.json")" = "$BASE_SHA"'
    refresh_raw = 'cp -- "$RUNNER_TEMP/dependabot-post-update-pr.json" dependabot-pr.json'
    refresh_normalized = 'cp -- "$RUNNER_TEMP/dependabot-post-update-pr-normalized.json" dependabot-pr-normalized.json'
    for fragment in (refresh_head, refresh_base, refresh_raw, refresh_normalized):
        require(text.count(fragment) == 1,
                f"post-rebase exact-head PR snapshot refresh is missing or duplicated: {fragment}")
    rebound_base = text.index('BASE_SHA="$UPDATED_BASE_SHA"', rebound_head)
    refreshed_head = text.index(refresh_head, rebound_base)
    refreshed_base = text.index(refresh_base, refreshed_head)
    refreshed_raw = text.index(refresh_raw, refreshed_base)
    refreshed_normalized = text.index(refresh_normalized, refreshed_raw)
    convergence = text.index('UPDATE_CONVERGED=true', refreshed_normalized)
    proof_step = text.index('      - name: Prove bot identity, atomic pin closure, and public release provenance', output_target)
    require(
        post_update_schema < rebound_head < rebound_base < refreshed_head
        < refreshed_base < refreshed_raw < refreshed_normalized < convergence
        < output_target < proof_step,
        "Dependabot downstream exact-head admission must consume the authenticated"
        " rebased PR snapshot, never the stale pre-rebase PR input",
    )


    require(
        text.count('> "$RUNNER_TEMP/dependabot-pr-snapshot.json"') == 2
        and text.count('PR="$(cat "$RUNNER_TEMP/dependabot-pr-snapshot-normalized.json")"') == 2,
        "Dependabot protected merge/dispatch PR snapshot topology changed",
    )

    validation_step_start = '      - name: Bind exact controller-issued validation target\n'
    validation_step_end = '      - name: Reconstruct exact reconciled candidate as data\n'
    require(
        text.count(validation_step_start) == 1 and text.count(validation_step_end) == 1,
        "Dependabot validation-bind step anchors changed",
    )
    validation_block = text[
        text.index(validation_step_start):text.index(validation_step_end)
    ]
    list_fetch = (
        'python3 scripts/automation_github_read.py '
        '"repos/${TARGET_REPOSITORY}/pulls?state=open&base=main&head=portyu9:'
        '${HEAD_REF}&per_page=10"'
    )
    list_output = '> "$RUNNER_TEMP/dependabot-validation-pr-list.json"'
    list_consume = (
        'PR_NUMBER="$(jq -r .number "$RUNNER_TEMP/dependabot-validation-pr-list-normalized.json")"'
    )
    validation_fetch = validation_block.rindex(initial_fetch)
    validation_schema = validation_block.index(validator, validation_fetch)
    validation_consume = validation_block.index(
        'test "$(jq -r .number dependabot-pr-normalized.json)" = "$PR_NUMBER"',
        validation_schema,
    )
    list_block = validation_block[
        validation_block.index(list_fetch):validation_fetch
    ]
    for fragment in (
        list_fetch,
        list_output,
        list_validator,
        '--response "$RUNNER_TEMP/dependabot-validation-pr-list.json"',
        '--expected-repository "$TARGET_REPOSITORY"',
        '--expected-base-sha "$BASE_SHA"',
        '--expected-head-ref "$HEAD_REF"',
        '--expected-head-sha "$HEAD_SHA"',
        '--out "$RUNNER_TEMP/dependabot-validation-pr-list-normalized.json"',
        list_consume,
    ):
        require(
            list_block.count(fragment) == 1,
            f"Dependabot validation pull-list boundary anchor changed: {fragment}",
        )
    require(
        validation_block.index(list_fetch)
        < validation_block.index(list_output, validation_block.index(list_fetch))
        < validation_block.index(list_validator, validation_block.index(list_fetch))
        < validation_block.index(list_consume)
        < validation_fetch
        < validation_schema
        < validation_consume,
        "Dependabot validation pull-list must be typed before PR-number selection and full hydration",
    )



def validate_controller_reviewer_request_status(text: str) -> None:
    response = (
        'REQUESTED_REVIEWER_HTTP_RESPONSE="$(gh api --include --method POST '
        '"repos/${TARGET_REPOSITORY}/pulls/${PR_NUMBER}/requested_reviewers" \\'
    )
    status = (
        'REQUESTED_REVIEWER_STATUS_LINE="$(head -n 1 <<<"$REQUESTED_REVIEWER_HTTP_RESPONSE" '
        '| tr -d \'\\r\')"'
    )
    guard = (
        '[[ "$REQUESTED_REVIEWER_STATUS_LINE" =~ '
        '^HTTP/[0-9.]+[[:space:]]+201([[:space:]]|$) ]] || {'
    )
    body = (
        'sed \'1,/^[[:space:]]*$/d\' <<<"$REQUESTED_REVIEWER_HTTP_RESPONSE" '
        '> requested-reviewer.json'
    )
    schema = "python3 scripts/dependabot_controller.py pull-request-response"
    consume = 'test "$(jq -r .portyu9Requested requested-reviewer-normalized.json)" = "true"'

    require(text.count(response) == 1,
            "Dependabot reviewer request must capture exactly one --include response")
    require(text.count(status) == 1,
            "Dependabot reviewer-request status extraction changed")
    require(text.count(guard) == 1,
            "Dependabot reviewer request must require exact HTTP 201")
    require(
        "Dependabot reviewer request returned unexpected status:" in text,
        "Dependabot reviewer-request status failure must be explicit and fail closed",
    )
    require(text.count(body) == 1,
            "Dependabot reviewer-request body extraction changed")
    require(
        'gh api --method POST "repos/${TARGET_REPOSITORY}/pulls/${PR_NUMBER}/requested_reviewers"'
        not in text,
        "Dependabot must not use a response-blind reviewer-request mutation",
    )

    response_pos = text.index(response)
    status_pos = text.index(status, response_pos)
    guard_pos = text.index(guard, response_pos)
    body_pos = text.index(body, response_pos)
    schema_pos = text.index(schema, body_pos)
    consume_pos = text.index(consume, schema_pos)
    require(
        response_pos < status_pos < guard_pos < body_pos < schema_pos < consume_pos,
        "Dependabot reviewer request must prove HTTP 201 before body/schema consumption",
    )


def self_test_controller_reviewer_request_status(text: str) -> None:
    validate_controller_reviewer_request_status(text)

    missing_include = text.replace(
        'gh api --include --method POST "repos/${TARGET_REPOSITORY}/pulls/${PR_NUMBER}/requested_reviewers"',
        'gh api --method POST "repos/${TARGET_REPOSITORY}/pulls/${PR_NUMBER}/requested_reviewers"',
        1,
    )
    try:
        validate_controller_reviewer_request_status(missing_include)
    except ValueError as exc:
        require(
            "--include response" in str(exc),
            f"Dependabot reviewer-request response self-test failed for wrong reason: {exc}",
        )
    else:
        fail("Dependabot reviewer-request self-test accepted response-blind mutation")

    wrong_status = text.replace(
        '[[ "$REQUESTED_REVIEWER_STATUS_LINE" =~ ^HTTP/[0-9.]+[[:space:]]+201([[:space:]]|$) ]] || {',
        '[[ "$REQUESTED_REVIEWER_STATUS_LINE" =~ ^HTTP/[0-9.]+[[:space:]]+200([[:space:]]|$) ]] || {',
        1,
    )
    try:
        validate_controller_reviewer_request_status(wrong_status)
    except ValueError as exc:
        require(
            "exact HTTP 201" in str(exc),
            f"Dependabot reviewer-request status self-test failed for wrong reason: {exc}",
        )
    else:
        fail("Dependabot reviewer-request self-test accepted non-201 success class")

    status_line = '            REQUESTED_REVIEWER_STATUS_LINE="$(head -n 1 <<<"$REQUESTED_REVIEWER_HTTP_RESPONSE" | tr -d \'\\r\')"\n'
    guard_block = (
        '            [[ "$REQUESTED_REVIEWER_STATUS_LINE" =~ ^HTTP/[0-9.]+[[:space:]]+201([[:space:]]|$) ]] || {\n'
        '              echo "ERROR: Dependabot reviewer request returned unexpected status: ${REQUESTED_REVIEWER_STATUS_LINE}" >&2\n'
        '              exit 1\n'
        '            }\n'
    )
    body_line = (
        '            sed \'1,/^[[:space:]]*$/d\' <<<"$REQUESTED_REVIEWER_HTTP_RESPONSE" '
        '> requested-reviewer.json\n'
    )
    ordered = status_line + guard_block + body_line
    require(ordered in text, "Dependabot reviewer-request ordering fixture anchor changed")
    reordered = text.replace(ordered, body_line + status_line + guard_block, 1)
    try:
        validate_controller_reviewer_request_status(reordered)
    except ValueError as exc:
        require(
            "prove HTTP 201 before body/schema consumption" in str(exc),
            f"Dependabot reviewer-request ordering self-test failed for wrong reason: {exc}",
        )
    else:
        fail("Dependabot reviewer-request self-test accepted body extraction before status proof")


def validate_controller_collection_contract(text: str) -> None:
    require(
        text.count('python3 scripts/workflow_capability_api_collection.py pull-requests') == 1,
        "Dependabot controller must validate its paginated open-PR collection exactly once",
    )
    require(
        text.count('python3 scripts/workflow_capability_api_collection.py files') == 2,
        "Dependabot controller must validate both paginated changed-file collections",
    )
    pagination_helper = "python3 scripts/automation_github_paginated_read.py"
    discovery_endpoint = '"repos/${TARGET_REPOSITORY}/pulls?state=open&base=main&per_page=100"'
    discovery_fetch = (
        pagination_helper
        + " "
        + "\\"
        + "\n            "
        + discovery_endpoint
        + " "
        + "\\"
        + "\n            > open-pr-pages.json"
    )
    direct_discovery = (
        'gh api --paginate --slurp "repos/${TARGET_REPOSITORY}/pulls?state=open&base=main&per_page=100"'
    )
    require(
        text.count(discovery_endpoint) == 1
        and text.count(discovery_fetch) == 1,
        "Dependabot controller open-PR discovery must use exactly one governed paginated GitHub collection",
    )
    require(
        direct_discovery not in text,
        "Dependabot controller open-PR discovery regained direct pagination transport",
    )
    discovery_fetch_pos = text.index(discovery_fetch)
    discovery_consume_pos = text.index(
        'python3 scripts/workflow_capability_api_collection.py pull-requests',
        discovery_fetch_pos,
    )
    discovery_select_pos = text.index(
        'MATCHES="$(jq -c \'[.[] | select(',
        discovery_consume_pos,
    )
    require(
        discovery_fetch_pos < discovery_consume_pos < discovery_select_pos,
        "Dependabot controller must govern, validate, then select from open-PR discovery evidence",
    )
    file_endpoint = '"repos/${TARGET_REPOSITORY}/pulls/${PR_NUMBER}/files?per_page=100"'
    file_fetch = (
        pagination_helper
        + " "
        + "\\"
        + "\n            "
        + file_endpoint
        + " "
        + "\\"
        + "\n            > pr-file-pages.json"
    )
    direct_file_fetch = (
        'gh api --paginate --slurp "repos/${TARGET_REPOSITORY}/pulls/${PR_NUMBER}/files?per_page=100"'
    )
    require(
        text.count(file_endpoint) == 2
        and text.count(file_fetch) == 2,
        "Dependabot controller must use exactly two governed changed-file paginated GitHub collections",
    )
    require(
        direct_file_fetch not in text,
        "Dependabot controller changed-file evidence regained direct pagination transport",
    )
    file_consumer = "python3 scripts/workflow_capability_api_collection.py files"
    first_file_fetch_pos = text.index(file_fetch)
    first_file_consume_pos = text.index(file_consumer, first_file_fetch_pos)
    second_file_fetch_pos = text.index(file_fetch, first_file_consume_pos)
    second_file_consume_pos = text.index(file_consumer, second_file_fetch_pos)
    require(
        first_file_fetch_pos
        < first_file_consume_pos
        < second_file_fetch_pos
        < second_file_consume_pos,
        "Dependabot controller must govern then validate both changed-file collections before use",
    )
    require(
        "jq -r '.[][] | .filename' pr-file-pages.json" not in text,
        "Dependabot controller must not flatten changed-file pages before schema validation",
    )
    require(
        'MATCHES="$(jq -c \'[.[] | select(' in text,
        "Dependabot controller must select candidates only from the validated flat PR collection",
    )


def validate_controller_required_check_snapshot_contract(text: str) -> None:
    """Only latest verified workflow-run/attempt/job IDs can satisfy a gate."""
    start_marker = "          checks_ready() {\n"
    end_marker = "\n\n          approve_exact_pr_workflows() {\n"
    require(text.count(start_marker) == 1 and text.count(end_marker) == 1,
            "Dependabot required-check proof block anchors changed")
    block = text.split(start_marker, 1)[1].split(end_marker, 1)[0]

    proof_run_fetch = (
        'python3 scripts/automation_github_read.py '
        '"repos/${TARGET_REPOSITORY}/actions/runs/${proof_run_id}/attempts/${proof_run_attempt}"'
    )
    require(text.count(proof_run_fetch) == 1,
            "delegated admission lost exact authenticated proof-run read")
    require("python3 scripts/dependabot_admission_proof.py verify-current" in text,
            "delegated proof-run current-attempt verification is missing")
    required = (
        'python3 scripts/automation_github_read.py',
        'commits/${HEAD_SHA}/check-runs?app_id=15368&filter=latest&per_page=100',
        'actions/runs?head_sha=${HEAD_SHA}&per_page=100',
        'python3 scripts/dependabot_latest_authentic_checks.py select',
        '--runs "$RUNNER_TEMP/dependabot-authentic-runs.json"',
        '--head "$HEAD_SHA" --branch "$HEAD_REF" --repository "$TARGET_REPOSITORY"',
        '--out "$RUNNER_TEMP/dependabot-authentic-selected.json"',
        'for key in profile dependency codeql; do',
        'run_id="$(jq -r --arg key "$key" \'.runs[$key].id\'',
        'actions/runs/${run_id}/jobs?filter=latest&per_page=100',
        'python3 scripts/dependabot_latest_authentic_checks.py verify',
        '--checks "$RUNNER_TEMP/dependabot-authentic-checks.json"',
        '--selection "$RUNNER_TEMP/dependabot-authentic-selected.json"',
        '--profile-jobs "$RUNNER_TEMP/dependabot-authentic-profile-jobs.json"',
        '--dependency-jobs "$RUNNER_TEMP/dependabot-authentic-dependency-jobs.json"',
        '--codeql-jobs "$RUNNER_TEMP/dependabot-authentic-codeql-jobs.json"',
        'if [ "$proof_state" = "blocked" ]; then',
        'exit 1',
        'if [ "$proof_state" != "ready" ]; then',
        'workflow_dispatch_runs',
        'delegated_admission_attempt_ready',
        'test "$ready" = "true"',
    )
    for marker in required:
        require(block.count(marker) >= 1,
                f"trusted latest-run readiness proof is missing: {marker}")
    require(
        block.count('--head "$HEAD_SHA" --branch "$HEAD_REF" --repository "$TARGET_REPOSITORY"') == 2,
        "both the selector and the verifier must be bound to the exact same head/branch/repository",
    )
    in_order = (
        'commits/${HEAD_SHA}/check-runs?app_id=15368&filter=latest&per_page=100',
        'actions/runs?head_sha=${HEAD_SHA}&per_page=100',
        'python3 scripts/dependabot_latest_authentic_checks.py select',
        'for key in profile dependency codeql; do',
        'actions/runs/${run_id}/jobs?filter=latest&per_page=100',
        'python3 scripts/dependabot_latest_authentic_checks.py verify',
        'if [ "$proof_state" = "blocked" ]; then',
        'workflow_dispatch_runs',
        'delegated_admission_attempt_ready',
    )
    positions = [block.index(marker) for marker in in_order]
    require(positions == sorted(positions),
            "latest-run verification must precede every credentialed approval")
    for forbidden in (
        'all(.check_runs[] | select(.name == $name);',
        'select(.name == $NAME) | .conclusion == "success"',
        'any(.check_runs[];',
        'check_name=${NAME}',
        'gh api "repos/${TARGET_REPOSITORY}/commits/${HEAD_SHA}/check-runs',
    ):
        require(forbidden not in block,
                f"historical or ungoverned check selection returned: {forbidden}")
    require(text.count("for ATTEMPT in $(seq 1 24); do") == 1
            and 'for ATTEMPT in $(seq 1 24); do\n              sleep 15\n              assert_transaction\n              if checks_ready; then' in text,
            "24x15s same-transaction convergence contract changed")


def self_test_controller_latest_check_proof(text: str) -> None:
    validate_controller_required_check_snapshot_contract(text)
    for old, new in (
        ('actions/runs/${run_id}/jobs?filter=latest&per_page=100',
         'actions/runs/${run_id}/jobs?filter=all&per_page=100'),
        ('--head "$HEAD_SHA" --branch "$HEAD_REF" --repository "$TARGET_REPOSITORY"',
         '--head "$HEAD_SHA" --branch "main" --repository "$TARGET_REPOSITORY"'),
        ('if [ "$proof_state" = "blocked" ]; then',
         'if [ "$proof_state" = "ready" ]; then'),
        ('python3 scripts/dependabot_latest_authentic_checks.py verify',
         'python3 scripts/dependabot_latest_authentic_checks.py select'),
    ):
        require(text.count(old) >= 1, "latest-authentic negative mutation anchor vanished")
        try:
            validate_controller_required_check_snapshot_contract(text.replace(old, new, 1))
        except ValueError:
            pass
        else:
            raise ValueError("invalid latest-authentic proof mutation passed governance")


def validate_reviewer_latest_check_proof() -> None:
    reviewer = (WORKFLOWS / "bot-pr-user-approval.yml").read_text(encoding="utf-8")
    require(reviewer.count('name: Checkout exact accepted-main required-check proof') == 1
            and reviewer.count('uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1') == 1
            and reviewer.count('ref: ${{ github.sha }}') == 1
            and reviewer.count('path: reviewer-main') == 1
            and reviewer.count('persist-credentials: false') >= 1,
            "reviewer must execute only immutable main-owned proof without credentials")
    start = "          check_required_contexts() {\n"
    end = "\n\n          check_quiescent_runs() {\n"
    require(reviewer.count(start) == 1 and reviewer.count(end) == 1,
            "reviewer proof boundaries changed")
    block = reviewer.split(start, 1)[1].split(end, 1)[0]
    required = (
        'git -C reviewer-main rev-parse HEAD)" = "$GITHUB_SHA"',
        'git -C reviewer-main rev-parse HEAD:scripts/dependabot_latest_authentic_checks.py)" = "0c7d261ad2602ad108dfe378017de22f11248abd"',
        'git -C reviewer-main rev-parse HEAD:scripts/automation_github_read.py)" = "1b779bcea0acd290826fef8f60fd01480113a31a"',
        'bot_reviewer_get required-checks',
        'reviewer-main/scripts/automation_github_read.py',
        'actions/runs?head_sha=${head}&per_page=100',
        'reviewer-main/scripts/dependabot_latest_authentic_checks.py select',
        'for key in profile dependency codeql; do',
        'reviewer-main/scripts/automation_github_read.py',
        'actions/runs/${run_id}/jobs?filter=latest&per_page=100',
        'reviewer-main/scripts/dependabot_latest_authentic_checks.py verify',
        '--head "$head" --branch "$HEAD_REF" --repository "$TARGET_REPOSITORY"',
        'case "$verdict" in',
        'ready) return 0',
        'pending)',
        'blocked)',
        'return 1',
    )
    for marker in required:
        require(marker in block, f"reviewer latest check proof lost: {marker}")
    require(block.count('--head "$head" --branch "$HEAD_REF" --repository "$TARGET_REPOSITORY"') == 2,
            "reviewer selection and verification must both bind the exact PR identity")
    in_order = (
        'git -C reviewer-main rev-parse HEAD)" = "$GITHUB_SHA"',
        'checks="$(bot_reviewer_get required-checks)"',
        'required_workflow_history="$(python3 -B reviewer-main/scripts/automation_github_read.py',
        'reviewer-main/scripts/dependabot_latest_authentic_checks.py select',
        'for key in profile dependency codeql; do',
        'actions/runs/${run_id}/jobs?filter=latest&per_page=100',
        'reviewer-main/scripts/dependabot_latest_authentic_checks.py verify',
        'case "$verdict" in',
    )
    require(all(x in block for x in in_order)
            and [block.index(x) for x in in_order]
            == sorted(block.index(x) for x in in_order),
            "reviewer must prove source and runs before owner review")
    require("REVIEW_PROOF_DIR" not in block and "bot-review-authentic-" not in block,
            "reviewer must not persist latest authentic snapshots in disk files")
    require(block.count("<(printf '%s\\n'") == 8,
            "reviewer must pass exactly eight authenticated JSON payloads via anonymous descriptors")
    require(block.count("--out /dev/stdout") == 2,
            "reviewer must collect both selection and verification via stdout")
    for required_stream in (
        "--checks <(printf '%s\\n' \"$checks\")",
        "--runs <(printf '%s\\n' \"$required_workflow_history\")",
        "--selection <(printf '%s\\n' \"$selection\")",
        "--profile-jobs <(printf '%s\\n' \"$profile_jobs\")",
        "--dependency-jobs <(printf '%s\\n' \"$dependency_jobs\")",
        "--codeql-jobs <(printf '%s\\n' \"$codeql_jobs\")",
        "--admission-run <(printf '%s\\n' \"$admission_run\")",
    ):
        require(required_stream in block, f"reviewer is missing exact authenticated stream: {required_stream}")

    require("all(.check_runs[] | select(.name == $name);" not in block,
            "reviewer historical all-checks poisoning was reintroduced")



def validate_controller_delegated_proof_collection_contract(text: str) -> None:
    endpoint = (
        "repos/${TARGET_REPOSITORY}/commits/${HEAD_SHA}/"
        "check-runs?app_id=15368&check_name=trusted-capability-admission-proof&filter=latest&per_page=100"
    )
    require(
        text.count(endpoint) == 2,
        "Dependabot delegated-proof collection endpoint inventory changed",
    )

    readiness_start = "          delegated_admission_attempt_ready() {\n"
    readiness_end = "\n\n          checks_ready() {\n"
    terminal_start = "      - name: Verify exact delegated admission proof\n"
    terminal_end = "\n  validate_contracts:\n"
    for marker in (readiness_start, readiness_end, terminal_start, terminal_end):
        require(
            text.count(marker) == 1,
            f"Dependabot delegated-proof collection block anchor changed: {marker.strip()}",
        )

    readiness = text[
        text.index(readiness_start):text.index(readiness_end, text.index(readiness_start))
    ]
    terminal = text[
        text.index(terminal_start):text.index(terminal_end, text.index(terminal_start))
    ]

    schema_fragments = (
        '(type == "object") and',
        '(.total_count | type == "number" and . == floor and . >= 0 and . <= 100) and',
        '(.check_runs | type == "array" and length <= 100) and',
        '(.total_count == (.check_runs | length)) and',
        '(all(.check_runs[];',
        'type == "object" and',
        '(.head_sha == $head)',
    )
    readiness_fetch = (
        'proof_checks="$(python3 scripts/automation_github_read.py '
        '"repos/${TARGET_REPOSITORY}/commits/${HEAD_SHA}/check-runs?'
        'app_id=15368&check_name=trusted-capability-admission-proof&filter=latest&per_page=100")"'
    )
    readiness_cardinality = 'if [ "$(jq -r .total_count <<<"$proof_checks")" != "1" ]; then'
    readiness_select = 'jq \'.check_runs[0]\' <<<"$proof_checks" > dependabot-admission-proof-check.json'
    terminal_fetch = (
        'CHECKS="$(python3 scripts/automation_github_read.py '
        '"repos/${TARGET_REPOSITORY}/commits/${HEAD_SHA}/check-runs?'
        'app_id=15368&check_name=trusted-capability-admission-proof&filter=latest&per_page=100")"'
    )
    terminal_cardinality = 'if [ "$(jq -r .total_count <<<"$CHECKS")" = "1" ]; then'
    terminal_select = 'jq \'.check_runs[0]\' <<<"$CHECKS" > dependabot-admission-check.json'
    schema_marker = 'if ! jq -e --arg head "$HEAD_SHA" \''

    for label, block, fetch, cardinality, select in (
        ("readiness", readiness, readiness_fetch, readiness_cardinality, readiness_select),
        ("terminal", terminal, terminal_fetch, terminal_cardinality, terminal_select),
    ):
        for fragment in (fetch, schema_marker, *schema_fragments, cardinality, select):
            require(
                block.count(fragment) == 1,
                f"Dependabot delegated-proof {label} boundary anchor changed: {fragment}",
            )
        positions = [
            block.index(fetch),
            block.index(schema_marker),
            *(block.index(fragment, block.index(schema_marker)) for fragment in schema_fragments),
            block.index(cardinality),
            block.index(select),
        ]
        require(
            positions == sorted(positions),
            f"Dependabot delegated-proof {label} collection schema must precede cardinality and selection",
        )

    require(
        'echo "ERROR: malformed exact-head delegated admission proof collection for ${HEAD_SHA}." >&2'
        in terminal,
        "Dependabot terminal delegated-proof malformed collection must fail closed explicitly",
    )


def self_test_controller_delegated_proof_collection_contract(text: str) -> None:
    validate_controller_delegated_proof_collection_contract(text)

    def move_line_before_in_block(
        source: str,
        start_marker: str,
        end_marker: str,
        line: str,
        anchor: str,
    ) -> str:
        start = source.index(start_marker)
        end = source.index(end_marker, start)
        block = source[start:end]
        line_with_newline = line + "\n"
        require(
            block.count(line) == 1 and block.count(anchor) == 1,
            "Dependabot delegated-proof ordering self-test fixture changed",
        )
        mutated = block.replace(line_with_newline, "", 1)
        mutated = mutated.replace(anchor, line_with_newline + anchor, 1)
        return source[:start] + mutated + source[end:]

    cases = (
        (
            "          delegated_admission_attempt_ready() {\n",
            "\n\n          checks_ready() {\n",
            '            if [ "$(jq -r .total_count <<<"$proof_checks")" != "1" ]; then',
            '            if ! jq -e --arg head "$HEAD_SHA" \'',
        ),
        (
            "      - name: Verify exact delegated admission proof\n",
            "\n  validate_contracts:\n",
            '            if [ "$(jq -r .total_count <<<"$CHECKS")" = "1" ]; then',
            '            if ! jq -e --arg head "$HEAD_SHA" \'',
        ),
    )
    for start_marker, end_marker, line, anchor in cases:
        drift = move_line_before_in_block(text, start_marker, end_marker, line, anchor)
        try:
            validate_controller_delegated_proof_collection_contract(drift)
        except ValueError as exc:
            require(
                "schema must precede cardinality and selection" in str(exc),
                f"Dependabot delegated-proof ordering self-test failed for wrong reason: {exc}",
            )
        else:
            fail("Dependabot delegated-proof ordering self-test accepted cardinality before schema")


def validate_controller_protected_workflow_evidence_contract(text: str) -> None:
    start_marker = "          approve_exact_pr_workflows() {\n"
    end_marker = "\n\n          assert_transaction\n          approve_exact_pr_workflows\n"
    require(
        text.count(start_marker) == 1 and text.count(end_marker) == 1,
        "Dependabot protected workflow approval block anchors changed",
    )
    block = text[text.index(start_marker):text.index(end_marker, text.index(start_marker))]

    workflow_validator = "python3 scripts/dependabot_controller.py workflow-definition-response"
    run_validator = "python3 scripts/dependabot_controller.py protected-workflow-runs-response"
    require(
        block.count(workflow_validator) == 3,
        "Dependabot must type exactly three protected workflow-definition responses",
    )
    require(
        block.count(run_validator) == 1,
        "Dependabot must type exactly one protected pull-request workflow-run collection",
    )
    for forbidden in (
        'actions/workflows/codeql.yml" --jq .id',
        'actions/workflows/dependency-review.yml" --jq .id',
        'actions/workflows/profile-quality.yml" --jq .id',
        'gh api "repos/${TARGET_REPOSITORY}/actions/workflows/codeql.yml"',
        'gh api "repos/${TARGET_REPOSITORY}/actions/workflows/dependency-review.yml"',
        'gh api "repos/${TARGET_REPOSITORY}/actions/workflows/profile-quality.yml"',
        'runs="$(gh api "repos/${TARGET_REPOSITORY}/actions/runs?head_sha=${HEAD_SHA}&event=pull_request&per_page=100")"',
        "'.total_count // empty' <<<\"$runs\"",
        'jq -r .head_sha <<<"$run"',
        'jq -r .head_branch <<<"$run"',
        'jq -r .event <<<"$run"',
        'jq -r .repository.full_name <<<"$run"',
        'jq -r .head_repository.full_name <<<"$run"',
    ):
        require(
            forbidden not in block,
            f"Dependabot protected workflow approval regained raw evidence consumption: {forbidden}",
        )

    workflow_contracts = (
        (
            'python3 scripts/automation_github_read.py "repos/${TARGET_REPOSITORY}/actions/workflows/codeql.yml"',
            '--response "$RUNNER_TEMP/dependabot-codeql-workflow-definition.json"',
            '--expected-path ".github/workflows/codeql.yml"',
            'codeql_workflow_id="$(jq -r .id "$RUNNER_TEMP/dependabot-codeql-workflow-definition-normalized.json")"',
        ),
        (
            'python3 scripts/automation_github_read.py "repos/${TARGET_REPOSITORY}/actions/workflows/dependency-review.yml"',
            '--response "$RUNNER_TEMP/dependabot-dependency-workflow-definition.json"',
            '--expected-path ".github/workflows/dependency-review.yml"',
            'dependency_workflow_id="$(jq -r .id "$RUNNER_TEMP/dependabot-dependency-workflow-definition-normalized.json")"',
        ),
        (
            'python3 scripts/automation_github_read.py "repos/${TARGET_REPOSITORY}/actions/workflows/profile-quality.yml"',
            '--response "$RUNNER_TEMP/dependabot-profile-workflow-definition.json"',
            '--expected-path ".github/workflows/profile-quality.yml"',
            'profile_workflow_id="$(jq -r .id "$RUNNER_TEMP/dependabot-profile-workflow-definition-normalized.json")"',
        ),
    )
    cursor = -1
    for fetch, response, expected_path, consume in workflow_contracts:
        fetch_pos = block.index(fetch, cursor + 1)
        validate_pos = block.index(workflow_validator, fetch_pos)
        consume_pos = block.index(consume, validate_pos)
        validator_block = block[validate_pos:consume_pos]
        for fragment in (response, expected_path):
            require(
                fragment in validator_block,
                f"Dependabot workflow-definition contract is missing: {fragment}",
            )
        require(
            fetch_pos < validate_pos < consume_pos,
            "Dependabot workflow-definition evidence must be typed before ID consumption",
        )
        cursor = consume_pos

    run_fetch = (
        'python3 scripts/automation_github_read.py '
        '"repos/${TARGET_REPOSITORY}/actions/runs?head_sha=${HEAD_SHA}'
        '&event=pull_request&per_page=100"'
    )
    run_consume = (
        'total="$(jq -r .totalCount "$RUNNER_TEMP/dependabot-protected-workflow-runs-normalized.json")"'
    )
    for fragment in (
        '> "$RUNNER_TEMP/dependabot-protected-workflow-runs.json"',
        '--response "$RUNNER_TEMP/dependabot-protected-workflow-runs.json"',
        '--head-sha "$HEAD_SHA"',
        '--branch "$HEAD_REF"',
        '--codeql-workflow-id "$codeql_workflow_id"',
        '--dependency-workflow-id "$dependency_workflow_id"',
        '--profile-workflow-id "$profile_workflow_id"',
        '--out "$RUNNER_TEMP/dependabot-protected-workflow-runs-normalized.json"',
        run_consume,
        'runs="$(jq -c .runs "$RUNNER_TEMP/dependabot-protected-workflow-runs-normalized.json")"',
        '.workflowId == $workflow_id',
        '.checkSuiteId',
        '.runAttempt',
    ):
        require(
            fragment in block,
            f"Dependabot protected workflow-run contract is missing: {fragment}",
        )
    fetch_pos = block.index(run_fetch)
    validate_pos = block.index(run_validator, fetch_pos)
    consume_pos = block.index(run_consume, validate_pos)
    require(
        fetch_pos < validate_pos < consume_pos,
        "Dependabot protected workflow-run collection must be typed before scalar consumption",
    )
    require(
        "for attempt in $(seq 1 12); do" in block
        and 'gh api --include --method POST "repos/${TARGET_REPOSITORY}/actions/runs/${run_id}/approve"' in block,
        "Dependabot protected workflow approval retry/mutation authority changed",
    )



def validate_controller_profile_review_deadlock_contract(text: str) -> None:
    """Permit only the pre-review Profile Quality failure, never bypass protected checks."""
    start = "          approve_exact_pr_workflows() {\n"
    end = "\n\n          assert_transaction\n          approve_exact_pr_workflows\n"
    require(text.count(start) == 1 and text.count(end) == 1,
            "Dependabot canonical workflow approval boundary changed")
    block = text[text.index(start):text.index(end, text.index(start))]
    exception = (
        'elif [ "$name" = "Profile quality" ] && [ "$status" = "completed" ] '
        '&& [ "$conclusion" = "failure" ]; then'
    )
    fatal = 'elif [ "$status" = "completed" ] && [ "$conclusion" != "success" ]; then'
    require(block.count(exception) == 1 and block.count(fatal) == 1,
            "Dependabot must isolate exactly one pre-review Profile Quality failure")
    require(block.index(exception) < block.index(fatal),
            "Dependabot must preserve fatal handling of all other unsuccessful runs")
    require(
        "                    exit 1\n                  fi" in block[block.index(fatal):],
        "Dependabot must continue rejecting other canonical workflow failures",
    )
    proof = '          if checks_ready; then\n            READY=true\n          fi'
    reviewer = 'REVIEW_DISPATCH_RESPONSE="$(gh api --include --method POST '
    require(
        text.count(proof) == 1 and
        text.index(proof, text.index(end)) < text.index(reviewer, text.index(end)),
        "Dependabot must prove all six pre-review gates before reviewer dispatch",
    )
    require(
        "steps.checks.outputs.ready == 'true' && steps.checks.outputs.review_ready == 'true'"
        in text,
        "Dependabot protected merge must require both pre-review and review gates",
    )


def self_test_controller_profile_review_deadlock_contract(text: str) -> None:
    validate_controller_profile_review_deadlock_contract(text)
    exception = (
        'elif [ "$name" = "Profile quality" ] && [ "$status" = "completed" ] '
        '&& [ "$conclusion" = "failure" ]; then'
    )
    fatal = 'elif [ "$status" = "completed" ] && [ "$conclusion" != "success" ]; then'
    cases = (
        (exception, exception.replace('Profile quality', 'CodeQL')),
        (exception, exception.replace('"failure"', '"success"')),
        (exception, exception.replace('"failure"', '"success" or "failure"')),
        (fatal, fatal.replace('!= "success"', '= "success"')),
    )
    for original, replacement in cases:
        require(text.count(original) == 1, "Dependabot deadlock mutation anchor changed")
        mutated = text.replace(original, replacement, 1)
        require(mutated != text, "Dependabot deadlock mutation fixture was inert")
        try:
            validate_controller_profile_review_deadlock_contract(mutated)
        except ValueError as exc:
            require("Dependabot must" in str(exc),
                    f"Deadlock negative fixture failed for wrong reason: {exc}")
        else:
            fail("Dependabot deadlock contract accepted a weakened review exception")


def validate_controller_workflow_run_approval_status(text: str) -> None:
    endpoint = 'repos/${TARGET_REPOSITORY}/actions/runs/${run_id}/approve'
    response = (
        'approval_response="$(gh api --include --method POST '
        '"repos/${TARGET_REPOSITORY}/actions/runs/${run_id}/approve")"'
    )
    status = 'approval_status_line="$(head -n 1 <<<"$approval_response" | tr -d \'\\r\')"'
    guard = '[[ "$approval_status_line" =~ ^HTTP/[0-9.]+[[:space:]]+201([[:space:]]|$) ]] || {'
    downstream = 'echo "Approved exact canonical Dependabot PR workflow: ${name} run ${run_id}."'

    require(text.count(endpoint) == 1,
            "Dependabot protected-run approval endpoint inventory changed")
    require(text.count(response) == 1,
            "Dependabot protected-run approval must capture exactly one --include response")
    require(text.count(status) == 1,
            "Dependabot protected-run approval status extraction changed")
    require(text.count(guard) == 1,
            "Dependabot protected-run approval must require exact HTTP 201")
    require(
        "Dependabot protected-run approval returned unexpected status:" in text,
        "Dependabot protected-run approval failure must be explicit and fail closed",
    )
    require(
        'gh api --method POST "repos/${TARGET_REPOSITORY}/actions/runs/${run_id}/approve" >/dev/null'
        not in text,
        "Dependabot must not discard the protected-run approval response",
    )
    response_pos = text.index(response)
    status_pos = text.index(status, response_pos)
    guard_pos = text.index(guard, status_pos)
    downstream_pos = text.index(downstream, guard_pos)
    require(
        response_pos < status_pos < guard_pos < downstream_pos,
        "Dependabot must prove HTTP 201 before emitting protected-run approval success",
    )


def self_test_controller_workflow_run_approval_status(text: str) -> None:
    validate_controller_workflow_run_approval_status(text)

    response_blind = text.replace(
        'gh api --include --method POST "repos/${TARGET_REPOSITORY}/actions/runs/${run_id}/approve"',
        'gh api --method POST "repos/${TARGET_REPOSITORY}/actions/runs/${run_id}/approve"',
        1,
    )
    try:
        validate_controller_workflow_run_approval_status(response_blind)
    except ValueError as exc:
        require(
            "--include response" in str(exc),
            f"Dependabot protected-run approval response self-test failed for wrong reason: {exc}",
        )
    else:
        fail("Dependabot protected-run approval self-test accepted a response-blind mutation")

    wrong_status = text.replace(
        '[[ "$approval_status_line" =~ ^HTTP/[0-9.]+[[:space:]]+201([[:space:]]|$) ]] || {',
        '[[ "$approval_status_line" =~ ^HTTP/[0-9.]+[[:space:]]+200([[:space:]]|$) ]] || {',
        1,
    )
    try:
        validate_controller_workflow_run_approval_status(wrong_status)
    except ValueError as exc:
        require(
            "exact HTTP 201" in str(exc),
            f"Dependabot protected-run approval status self-test failed for wrong reason: {exc}",
        )
    else:
        fail("Dependabot protected-run approval self-test accepted a non-201 success class")


def validate_controller_git_read_response_contract(text: str) -> None:
    validators = {
        "git-commit-read-response": 2,
        "git-tree-read-response": 2,
        "git-blob-read-response": 2,
    }
    for command, expected_count in validators.items():
        require(
            text.count(f"python3 scripts/dependabot_controller.py {command}") == expected_count,
            f"Dependabot controller must validate {command} exactly {expected_count} time(s)",
        )

    for forbidden in (
        'gh api "repos/${TARGET_REPOSITORY}/git/commits/${HEAD_SHA}"',
        'gh api "repos/${TARGET_REPOSITORY}/git/trees/${TREE_SHA}?recursive=1"',
        'gh api "repos/${TARGET_REPOSITORY}/git/blobs/${BLOB_SHA}"',
    ):
        require(
            forbidden not in text,
            f"Dependabot controller regained direct candidate Git read transport: {forbidden}",
        )

    helper_pin = (
        'GOVERNED_READ_BLOB="$(git rev-parse HEAD:scripts/automation_github_read.py)"\n'
        '          test "$GOVERNED_READ_BLOB" = "1b779bcea0acd290826fef8f60fd01480113a31a"'
    )
    commit_fetch = (
        'python3 scripts/automation_github_read.py \\\n'
        '            "repos/${TARGET_REPOSITORY}/git/commits/${HEAD_SHA}"'
    )
    tree_fetch = (
        'python3 scripts/automation_github_read.py \\\n'
        '            "repos/${TARGET_REPOSITORY}/git/trees/${TREE_SHA}?recursive=1"'
    )
    blob_fetch = (
        'python3 scripts/automation_github_read.py \\\n'
        '              "repos/${TARGET_REPOSITORY}/git/blobs/${BLOB_SHA}"'
    )
    blocks = (
        (
            '      - name: Assemble exact candidate tree as data\n',
            '      - name: Prove bot identity, atomic pin closure, and public release provenance\n',
            "controller candidate assembly",
        ),
        (
            '      - name: Reconstruct exact reconciled candidate as data\n',
            '      - name: Independently re-prove deterministic reconciliation\n',
            "validation candidate reconstruction",
        ),
    )
    for start_marker, end_marker, label in blocks:
        require(
            text.count(start_marker) == 1 and text.count(end_marker) == 1,
            f"Dependabot {label} step anchors changed",
        )
        start = text.index(start_marker)
        end = text.index(end_marker, start)
        block = text[start:end]
        require(
            block.count("python3 scripts/automation_github_read.py") == 3,
            f"Dependabot {label} must use exactly three governed candidate Git reads",
        )
        require(
            block.count(helper_pin) == 1 and "GH_TOKEN: ${{ github.token }}" in block,
            f"Dependabot {label} governed candidate Git reads lost trusted helper/token binding",
        )
        required = (
            commit_fetch,
            '> "$RUNNER_TEMP/dependabot-candidate-commit-read.json"',
            'python3 scripts/dependabot_controller.py git-commit-read-response',
            '--response "$RUNNER_TEMP/dependabot-candidate-commit-read.json"',
            '--expected-sha "$HEAD_SHA"',
            '--out "$RUNNER_TEMP/dependabot-candidate-commit-read-normalized.json"',
            'COMMIT="$(cat "$RUNNER_TEMP/dependabot-candidate-commit-read-normalized.json")"',
            'TREE_SHA="$(jq -r .tree.sha <<<"$COMMIT")"',
            tree_fetch,
            '> "$RUNNER_TEMP/dependabot-candidate-tree-read.json"',
            'python3 scripts/dependabot_controller.py git-tree-read-response',
            '--response "$RUNNER_TEMP/dependabot-candidate-tree-read.json"',
            '--expected-sha "$TREE_SHA"',
            '--out "$RUNNER_TEMP/dependabot-candidate-tree-read-normalized.json"',
            'TREE="$(cat "$RUNNER_TEMP/dependabot-candidate-tree-read-normalized.json")"',
            'ENTRY="$(jq -c --arg path "$PATH_VALUE"',
            blob_fetch,
            '> "$RUNNER_TEMP/dependabot-candidate-blob-read.json"',
            'python3 scripts/dependabot_controller.py git-blob-read-response',
            '--response "$RUNNER_TEMP/dependabot-candidate-blob-read.json"',
            '--expected-sha "$BLOB_SHA"',
            '--out "$RUNNER_TEMP/dependabot-candidate-blob-read-normalized.json"',
            'BLOB="$(cat "$RUNNER_TEMP/dependabot-candidate-blob-read-normalized.json")"',
            'jq -r .content <<<"$BLOB" | base64 --decode',
        )
        for fragment in required:
            require(
                block.count(fragment) == 1,
                f"Dependabot {label} Git read boundary anchor changed: {fragment}",
            )
        ordered = (
            helper_pin,
            required[0],
            required[1],
            required[2],
            required[6],
            required[7],
            required[8],
            required[9],
            required[10],
            required[14],
            required[15],
            required[16],
            required[17],
            required[18],
            required[22],
            required[23],
        )
        cursor = -1
        for fragment in ordered:
            position = block.find(fragment, cursor + 1)
            require(
                position > cursor,
                f"Dependabot {label} Git read response validation moved out of reviewed order: {fragment}",
            )
            cursor = position


def validate_controller_git_mutation_response_contract(text: str) -> None:
    commands = {
        "git-blob-response": 1,
        "git-tree-response": 1,
        "git-commit-response": 1,
        "git-ref-response": 1,
    }
    for command, expected_count in commands.items():
        require(
            text.count(f"python3 scripts/dependabot_controller.py {command}") == expected_count,
            f"Dependabot controller must validate {command} exactly {expected_count} time(s)",
        )

    required_fragments = (
        '> git-blob-response.json',
        '--response git-blob-response.json',
        '--out git-blob-response-normalized.json',
        'BLOB_SHA="$(jq -r .sha git-blob-response-normalized.json)"',
        '> git-tree-response.json',
        '--response git-tree-response.json',
        '--out git-tree-response-normalized.json',
        'NEW_TREE_SHA="$(jq -r .sha git-tree-response-normalized.json)"',
        '> git-commit-response.json',
        '--response git-commit-response.json',
        '--expected-tree "$NEW_TREE_SHA"',
        '--expected-parent "$HEAD_SHA"',
        '--out git-commit-response-normalized.json',
        'NEW_HEAD_SHA="$(jq -r .sha git-commit-response-normalized.json)"',
        '> updated-ref.json',
        '--response updated-ref.json',
        '--expected-ref "refs/heads/${HEAD_REF}"',
        '--expected-sha "$NEW_HEAD_SHA"',
        '--out updated-ref-normalized.json',
        'test "$(jq -r .sha updated-ref-normalized.json)" = "$NEW_HEAD_SHA"',
    )
    for fragment in required_fragments:
        require(fragment in text, f"Dependabot Git mutation response contract is missing: {fragment}")

    forbidden_fragments = (
        'BLOB="$(gh api --method POST "repos/${TARGET_REPOSITORY}/git/blobs"',
        'NEW_TREE="$(gh api --method POST "repos/${TARGET_REPOSITORY}/git/trees"',
        'NEW_COMMIT="$(gh api --method POST "repos/${TARGET_REPOSITORY}/git/commits"',
        'test "$(jq -r .object.sha updated-ref.json)" = "$NEW_HEAD_SHA"',
    )
    for fragment in forbidden_fragments:
        require(fragment not in text,
                f"Dependabot controller regained direct consumption of unvalidated Git mutation evidence: {fragment}")

    ordered = (
        '> git-blob-response.json',
        'python3 scripts/dependabot_controller.py git-blob-response',
        'BLOB_SHA="$(jq -r .sha git-blob-response-normalized.json)"',
        '> git-tree-response.json',
        'python3 scripts/dependabot_controller.py git-tree-response',
        'NEW_TREE_SHA="$(jq -r .sha git-tree-response-normalized.json)"',
        '> git-commit-response.json',
        'python3 scripts/dependabot_controller.py git-commit-response',
        'NEW_HEAD_SHA="$(jq -r .sha git-commit-response-normalized.json)"',
        '> updated-ref.json',
        'python3 scripts/dependabot_controller.py git-ref-response',
        'test "$(jq -r .sha updated-ref-normalized.json)" = "$NEW_HEAD_SHA"',
        'repos/${TARGET_REPOSITORY}/dispatches',
    )
    cursor = -1
    for fragment in ordered:
        position = text.find(fragment, cursor + 1)
        require(position > cursor,
                f"Dependabot Git mutation response validation moved out of reviewed order: {fragment}")
        cursor = position


def validate_controller_git_mutation_status_contract(text: str) -> None:
    blob_request_fragments = (
        'base64 -w0 < "$FILE" | jq -Rs \'{content: ., encoding: "base64"}\' > git-blob-request.json',
        'jq -e \'type == "object" and keys == ["content", "encoding"] and .encoding == "base64" and (.content | type == "string" and length > 0)\' git-blob-request.json >/dev/null',
    )
    for fragment in blob_request_fragments:
        require(
            fragment in text,
            f"Dependabot Git blob request-body transport is missing: {fragment}",
        )
    for forbidden in (
        'CONTENT="$(base64 -w0 < "$FILE")"',
        '-f content="$CONTENT" -f encoding=base64',
    ):
        require(
            forbidden not in text,
            f"Dependabot Git blob mutation regained unbounded argv payload transport: {forbidden}",
        )

    specs = (
        (
            'gh api --include --method POST "repos/${TARGET_REPOSITORY}/git/blobs" --input git-blob-request.json > git-blob-http-response.txt',
            'GIT_BLOB_STATUS_LINE="$(head -n 1 git-blob-http-response.txt | tr -d \'\\r\')"',
            '[[ "$GIT_BLOB_STATUS_LINE" =~ ^HTTP/[0-9.]+[[:space:]]+201([[:space:]]|$) ]] || {',
            "Dependabot Git blob creation returned unexpected status:",
            "sed '1,/^[[:space:]]*$/d' git-blob-http-response.txt > git-blob-response.json",
            "python3 scripts/dependabot_controller.py git-blob-response",
        ),
        (
            'gh api --include --method POST "repos/${TARGET_REPOSITORY}/git/trees" --input tree-request.json > git-tree-http-response.txt',
            'GIT_TREE_STATUS_LINE="$(head -n 1 git-tree-http-response.txt | tr -d \'\\r\')"',
            '[[ "$GIT_TREE_STATUS_LINE" =~ ^HTTP/[0-9.]+[[:space:]]+201([[:space:]]|$) ]] || {',
            "Dependabot Git tree creation returned unexpected status:",
            "sed '1,/^[[:space:]]*$/d' git-tree-http-response.txt > git-tree-response.json",
            "python3 scripts/dependabot_controller.py git-tree-response",
        ),
        (
            'gh api --include --method POST "repos/${TARGET_REPOSITORY}/git/commits" --input commit-request.json > git-commit-http-response.txt',
            'GIT_COMMIT_STATUS_LINE="$(head -n 1 git-commit-http-response.txt | tr -d \'\\r\')"',
            '[[ "$GIT_COMMIT_STATUS_LINE" =~ ^HTTP/[0-9.]+[[:space:]]+201([[:space:]]|$) ]] || {',
            "Dependabot Git commit creation returned unexpected status:",
            "sed '1,/^[[:space:]]*$/d' git-commit-http-response.txt > git-commit-response.json",
            "python3 scripts/dependabot_controller.py git-commit-response",
        ),
        (
            'gh api --include --method PATCH "repos/${TARGET_REPOSITORY}/git/refs/heads/${HEAD_REF}"',
            'GIT_REF_UPDATE_STATUS_LINE="$(head -n 1 updated-ref-http-response.txt | tr -d \'\\r\')"',
            '[[ "$GIT_REF_UPDATE_STATUS_LINE" =~ ^HTTP/[0-9.]+[[:space:]]+200([[:space:]]|$) ]] || {',
            "Dependabot Git ref update returned unexpected status:",
            "sed '1,/^[[:space:]]*$/d' updated-ref-http-response.txt > updated-ref.json",
            "python3 scripts/dependabot_controller.py git-ref-response",
        ),
    )
    for mutation, status, guard, error, extract, validator in specs:
        for fragment, label in (
            (mutation, "mutation capture"),
            (status, "status extraction"),
            (guard, "status guard"),
            (extract, "body extraction"),
            (validator, "typed validator"),
        ):
            require(
                text.count(fragment) == 1,
                f"Dependabot Git publication {label} changed: {fragment}",
            )
        require(error in text,
                f"Dependabot Git publication fail-closed diagnostic changed: {error}")
        mutation_pos = text.index(mutation)
        status_pos = text.index(status)
        guard_pos = text.index(guard)
        extract_pos = text.index(extract)
        validator_pos = text.index(validator)
        require(
            mutation_pos < status_pos < guard_pos < extract_pos < validator_pos,
            f"Dependabot Git publication status/body validation moved out of reviewed order: {error}",
        )

    for legacy in (
        'gh api --method POST "repos/${TARGET_REPOSITORY}/git/blobs"',
        'gh api --method POST "repos/${TARGET_REPOSITORY}/git/trees"',
        'gh api --method POST "repos/${TARGET_REPOSITORY}/git/commits"',
        'gh api --method PATCH "repos/${TARGET_REPOSITORY}/git/refs/heads/${HEAD_REF}"',
    ):
        require(legacy not in text,
                f"Dependabot Git publication mutation regained response-blind transport: {legacy}")


def self_test_controller_git_mutation_status_contract(text: str) -> None:
    validate_controller_git_mutation_status_contract(text)
    mutations = (
        (
            text.replace(
                'gh api --include --method POST "repos/${TARGET_REPOSITORY}/git/blobs"',
                'gh api --method POST "repos/${TARGET_REPOSITORY}/git/blobs"',
                1,
            ),
            "mutation capture changed",
        ),
        (
            text.replace(
                '[[ "$GIT_COMMIT_STATUS_LINE" =~ ^HTTP/[0-9.]+[[:space:]]+201([[:space:]]|$) ]] || {',
                '[[ "$GIT_COMMIT_STATUS_LINE" =~ ^HTTP/[0-9.]+[[:space:]]+200([[:space:]]|$) ]] || {',
                1,
            ),
            "status guard changed",
        ),
        (
            text.replace(
                '[[ "$GIT_REF_UPDATE_STATUS_LINE" =~ ^HTTP/[0-9.]+[[:space:]]+200([[:space:]]|$) ]] || {',
                '[[ "$GIT_REF_UPDATE_STATUS_LINE" =~ ^HTTP/[0-9.]+[[:space:]]+201([[:space:]]|$) ]] || {',
                1,
            ),
            "status guard changed",
        ),
    )
    for mutated, expected in mutations:
        try:
            validate_controller_git_mutation_status_contract(mutated)
        except ValueError as exc:
            require(expected in str(exc),
                    f"Dependabot Git publication status self-test failed for wrong reason: {exc}")
        else:
            fail(f"Dependabot Git publication status self-test accepted weakened contract: {expected}")

    guard_block = (
        '          [[ "$GIT_TREE_STATUS_LINE" =~ ^HTTP/[0-9.]+[[:space:]]+201([[:space:]]|$) ]] || {\n'
        '            echo "ERROR: Dependabot Git tree creation returned unexpected status: ${GIT_TREE_STATUS_LINE}" >&2\n'
        '            exit 1\n'
        '          }\n'
        "          sed '1,/^[[:space:]]*$/d' git-tree-http-response.txt > git-tree-response.json\n"
    )
    reordered = (
        "          sed '1,/^[[:space:]]*$/d' git-tree-http-response.txt > git-tree-response.json\n"
        '          [[ "$GIT_TREE_STATUS_LINE" =~ ^HTTP/[0-9.]+[[:space:]]+201([[:space:]]|$) ]] || {\n'
        '            echo "ERROR: Dependabot Git tree creation returned unexpected status: ${GIT_TREE_STATUS_LINE}" >&2\n'
        '            exit 1\n'
        '          }\n'
    )
    mutated = text.replace(guard_block, reordered, 1)
    try:
        validate_controller_git_mutation_status_contract(mutated)
    except ValueError as exc:
        require("moved out of reviewed order" in str(exc),
                f"Dependabot Git publication reorder self-test failed for wrong reason: {exc}")
    else:
        fail("Dependabot Git publication status self-test accepted body extraction before status proof")


def self_test_controller_update_branch_status_contract(text: str) -> None:
    validate_controller_pr_response_contract(text)
    for before, after in (
        ('gh api --include graphql', 'gh api graphql'),
        ('[[ "$REBASE_STATUS_LINE" =~ ^HTTP/[0-9.]+[[:space:]]+200([[:space:]]|$) ]] || {',
         '[[ "$REBASE_STATUS_LINE" =~ ^HTTP/[0-9.]+[[:space:]]+202([[:space:]]|$) ]] || {'),
        ('--expected-main-sha "$MAIN_SHA"', '--expected-main-sha "$HEAD_SHA"'),
        ('-F expectedHead="$PRE_UPDATE_HEAD_SHA"', '-F expectedHead="$HEAD_SHA"'),
    ):
        require(before in text, "native rebase status negative fixture anchor missing")
        weakened = text.replace(before, after, 1)
        try:
            validate_controller_pr_response_contract(weakened)
            validate_controller_native_rebase_permission_defer_contract(weakened)
        except ValueError:
            pass
        else:
            raise ValueError(f"native rebase status test accepted weakened response binding: {before}")


def validate_controller_repository_dispatch_status(text: str) -> None:
    require(
        text.count('repos/${TARGET_REPOSITORY}/dispatches') == 3,
        "Dependabot repository-dispatch endpoint inventory changed",
    )
    specs = (
        (
            '\n          RECONCILED_ADMISSION_DISPATCH_RESPONSE="$(gh api --include --method POST "repos/${TARGET_REPOSITORY}/dispatches" --input admission-dispatch.json)"',
            '\n          RECONCILED_ADMISSION_DISPATCH_STATUS_LINE="$(head -n 1 <<<"$RECONCILED_ADMISSION_DISPATCH_RESPONSE" | tr -d \'\\r\')"',
            '[[ "$RECONCILED_ADMISSION_DISPATCH_STATUS_LINE" =~ ^HTTP/[0-9.]+[[:space:]]+204([[:space:]]|$) ]] || {',
            "Dependabot reconciled-head repository dispatch returned unexpected status:",
            'RECONCILED_VALIDATION_DISPATCH_RESPONSE="$(gh api --include --method POST "repos/${TARGET_REPOSITORY}/actions/workflows/dependabot-controller.yml/dispatches" -f ref="$HEAD_REF")"',
        ),
        (
            '\n              ADMISSION_DISPATCH_RESPONSE="$(gh api --include --method POST "repos/${TARGET_REPOSITORY}/dispatches" --input admission-dispatch.json)"',
            '\n              ADMISSION_DISPATCH_STATUS_LINE="$(head -n 1 <<<"$ADMISSION_DISPATCH_RESPONSE" | tr -d \'\\r\')"',
            '[[ "$ADMISSION_DISPATCH_STATUS_LINE" =~ ^HTTP/[0-9.]+[[:space:]]+204([[:space:]]|$) ]] || {',
            "Dependabot exact-head repository dispatch returned unexpected status:",
            'printf \'dispatched=true\\n\' >> "$GITHUB_OUTPUT"',
        ),
        (
            '\n              REVIEW_DISPATCH_RESPONSE="$(gh api --include --method POST "repos/${TARGET_REPOSITORY}/dispatches" --input dependabot-review-dispatch.json)"',
            '\n              REVIEW_DISPATCH_STATUS_LINE="$(head -n 1 <<<"$REVIEW_DISPATCH_RESPONSE" | tr -d \'\\r\')"',
            '[[ "$REVIEW_DISPATCH_STATUS_LINE" =~ ^HTTP/[0-9.]+[[:space:]]+204([[:space:]]|$) ]] || {',
            "Dependabot candidate-bound reviewer dispatch returned unexpected status:",
            'echo "Dispatched exact candidate-bound Dependabot reviewer evaluation after all six pre-review gates converged."',
        ),
    )
    for response, status, guard, error, downstream in specs:
        require(text.count(response) == 1,
                f"Dependabot repository dispatch response capture changed: {response}")
        require(text.count(status) == 1,
                f"Dependabot repository dispatch status extraction changed: {status}")
        require(text.count(guard) == 1,
                f"Dependabot repository dispatch HTTP 204 guard changed: {guard}")
        require(error in text,
                f"Dependabot repository dispatch fail-closed diagnostic changed: {error}")
        response_pos = text.index(response)
        status_pos = text.index(status, response_pos)
        guard_pos = text.index(guard, status_pos)
        downstream_pos = text.index(downstream, guard_pos)
        require(response_pos < status_pos < guard_pos < downstream_pos,
                "Dependabot repository dispatch must validate HTTP 204 before downstream continuation")

    require(
        'gh api --method POST "repos/${TARGET_REPOSITORY}/dispatches" --input admission-dispatch.json >/dev/null'
        not in text
        and 'gh api --method POST "repos/${TARGET_REPOSITORY}/dispatches" --input dependabot-review-dispatch.json >/dev/null'
        not in text,
        "Dependabot must not discard repository-dispatch responses",
    )

    for fragment in (
        'REVIEW_READY=false',
        'REVIEW_GATE_COUNT="$(jq \'[.check_runs[] | select(.name == "trusted-governed-bot-review")] | length\' <<<"$REVIEW_CHECKS")"',
        'if [ "$REVIEW_GATE_COUNT" -ge 1 ] &&',
        'REVIEW_READY=true',
        'jq -n --argjson prNumber "$PR_NUMBER" --arg baseSha "$BASE_SHA" --arg headSha "$HEAD_SHA" --arg headRef "$HEAD_REF"',
        '\'{event_type:"dependabot-review-wake",client_payload:{prNumber:$prNumber,baseSha:$baseSha,headSha:$headSha,headRef:$headRef,lane:"dependabot"}}\'',
        'printf \'review_ready=%s\\n\' "$REVIEW_READY" >> "$GITHUB_OUTPUT"',
        "steps.checks.outputs.ready == 'true' && steps.checks.outputs.review_ready == 'true'",
    ):
        require(fragment in text, f"Dependabot candidate-bound reviewer handoff contract is missing: {fragment}")

    ready_pos = text.index('printf \'ready=%s\\n\' "$READY" >> "$GITHUB_OUTPUT"')
    review_check_pos = text.index('REVIEW_CHECKS="$(python3 scripts/automation_github_read.py', ready_pos)
    review_dispatch_pos = text.index('REVIEW_DISPATCH_RESPONSE="$(gh api --include --method POST', review_check_pos)
    review_output_pos = text.index('printf \'review_ready=%s\\n\' "$REVIEW_READY" >> "$GITHUB_OUTPUT"', review_dispatch_pos)
    merge_pos = text.index("steps.checks.outputs.ready == 'true' && steps.checks.outputs.review_ready == 'true'", review_output_pos)
    require(
        ready_pos < review_check_pos < review_dispatch_pos < review_output_pos < merge_pos,
        "Dependabot reviewer handoff must occur only after six-gate convergence and before review-ready merge admission",
    )


def self_test_controller_repository_dispatch_status(text: str) -> None:
    validate_controller_repository_dispatch_status(text)
    response_blind = text.replace(
        'gh api --include --method POST "repos/${TARGET_REPOSITORY}/dispatches" --input admission-dispatch.json',
        'gh api --method POST "repos/${TARGET_REPOSITORY}/dispatches" --input admission-dispatch.json',
        1,
    )
    try:
        validate_controller_repository_dispatch_status(response_blind)
    except ValueError as exc:
        require("response capture changed" in str(exc),
                f"Dependabot repository-dispatch response self-test failed for wrong reason: {exc}")
    else:
        fail("Dependabot repository-dispatch self-test accepted response-blind mutation")

    wrong_status = text.replace(
        '[[ "$ADMISSION_DISPATCH_STATUS_LINE" =~ ^HTTP/[0-9.]+[[:space:]]+204([[:space:]]|$) ]] || {',
        '[[ "$ADMISSION_DISPATCH_STATUS_LINE" =~ ^HTTP/[0-9.]+[[:space:]]+200([[:space:]]|$) ]] || {',
        1,
    )
    try:
        validate_controller_repository_dispatch_status(wrong_status)
    except ValueError as exc:
        require("HTTP 204 guard changed" in str(exc),
                f"Dependabot repository-dispatch status self-test failed for wrong reason: {exc}")
    else:
        fail("Dependabot repository-dispatch self-test accepted non-204 success class")

    reviewer_response_blind = text.replace(
        'gh api --include --method POST "repos/${TARGET_REPOSITORY}/dispatches" --input dependabot-review-dispatch.json',
        'gh api --method POST "repos/${TARGET_REPOSITORY}/dispatches" --input dependabot-review-dispatch.json',
        1,
    )
    try:
        validate_controller_repository_dispatch_status(reviewer_response_blind)
    except ValueError as exc:
        require(
            "response capture changed" in str(exc),
            f"Dependabot reviewer-dispatch response self-test failed for wrong reason: {exc}",
        )
    else:
        fail("Dependabot reviewer-dispatch self-test accepted response-blind mutation")

    reviewer_wrong_status = text.replace(
        '[[ "$REVIEW_DISPATCH_STATUS_LINE" =~ ^HTTP/[0-9.]+[[:space:]]+204([[:space:]]|$) ]] || {',
        '[[ "$REVIEW_DISPATCH_STATUS_LINE" =~ ^HTTP/[0-9.]+[[:space:]]+200([[:space:]]|$) ]] || {',
        1,
    )
    try:
        validate_controller_repository_dispatch_status(reviewer_wrong_status)
    except ValueError as exc:
        require(
            "HTTP 204 guard changed" in str(exc),
            f"Dependabot reviewer-dispatch status self-test failed for wrong reason: {exc}",
        )
    else:
        fail("Dependabot reviewer-dispatch self-test accepted non-204 success class")




def validate_dispatch_codeql_static_checkout_contract(text: str) -> None:
    job_marker = "  dispatch_codeql:\n"
    require(
        text.count(job_marker) == 1,
        "Dependabot CodeQL dispatch job anchor changed",
    )
    block = text[text.index(job_marker) :]
    checkout = """      - name: Checkout static trusted validation base
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          ref: ${{ needs.validation_bind.outputs.base_sha }}
          persist-credentials: false
          fetch-depth: 1
"""
    verify = """      - name: Verify exact trusted validation base
        env:
          BASE_SHA: ${{ needs.validation_bind.outputs.base_sha }}
        run: test "$(git rev-parse HEAD)" = "$BASE_SHA"
"""
    dispatch = "      - name: Dispatch CodeQL after exact read-only validation\n"
    require(
        checkout in block,
        "Dependabot CodeQL dispatch job must checkout the exact trusted validation base",
    )
    require(
        verify in block,
        "Dependabot CodeQL dispatch job must verify the exact trusted validation base checkout",
    )
    require(
        dispatch in block
        and block.index(checkout) < block.index(verify) < block.index(dispatch),
        "Dependabot CodeQL dispatch job must establish the trusted workspace before governed reads",
    )


def self_test_dispatch_codeql_static_checkout_contract(text: str) -> None:
    validate_dispatch_codeql_static_checkout_contract(text)
    trusted_checkout = """      - name: Checkout static trusted validation base
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
"""
    require(
        text.count(trusted_checkout) == 1,
        "Dependabot CodeQL dispatch trusted-checkout self-test anchor changed",
    )
    wrong_checkout = text.replace(
        trusted_checkout,
        """      - name: Checkout static trusted validation base
        uses: actions/checkout@main
""",
        1,
    )
    try:
        validate_dispatch_codeql_static_checkout_contract(wrong_checkout)
    except ValueError as exc:
        require(
            "checkout the exact trusted validation base" in str(exc),
            f"Dependabot CodeQL dispatch trusted-checkout self-test failed for wrong reason: {exc}",
        )
    else:
        raise ValueError(
            "Dependabot CodeQL dispatch trusted-checkout self-test accepted an unpinned checkout"
        )


def validate_controller_workflow_dispatch_status(text: str) -> None:
    require(
        text.count('repos/${TARGET_REPOSITORY}/actions/workflows/dependabot-controller.yml/dispatches') == 3,
        "Dependabot validation workflow-dispatch endpoint inventory changed",
    )
    require(
        text.count('repos/${TARGET_REPOSITORY}/actions/workflows/codeql.yml/dispatches') == 2,
        "Dependabot CodeQL workflow-dispatch endpoint inventory changed",
    )
    specs = (
        (
            '\n          RECONCILED_VALIDATION_DISPATCH_RESPONSE="$(gh api --include --method POST "repos/${TARGET_REPOSITORY}/actions/workflows/dependabot-controller.yml/dispatches" -f ref="$HEAD_REF")"',
            '\n          RECONCILED_VALIDATION_DISPATCH_STATUS_LINE="$(head -n 1 <<<"$RECONCILED_VALIDATION_DISPATCH_RESPONSE" | tr -d \'\\r\')"',
            '[[ "$RECONCILED_VALIDATION_DISPATCH_STATUS_LINE" =~ ^HTTP/[0-9.]+[[:space:]]+204([[:space:]]|$) ]] || {',
            "Dependabot reconciled-head validation workflow dispatch returned unexpected status:",
            'echo "Reconciled exact derived governance files and dispatched admission plus read-only validation for the new immutable head."',
        ),
        (
            '\n              VALIDATION_DISPATCH_RESPONSE="$(gh api --include --method POST "repos/${TARGET_REPOSITORY}/actions/workflows/dependabot-controller.yml/dispatches" -f ref="$HEAD_REF")"',
            '\n              VALIDATION_DISPATCH_STATUS_LINE="$(head -n 1 <<<"$VALIDATION_DISPATCH_RESPONSE" | tr -d \'\\r\')"',
            '[[ "$VALIDATION_DISPATCH_STATUS_LINE" =~ ^HTTP/[0-9.]+[[:space:]]+204([[:space:]]|$) ]] || {',
            "Dependabot exact-head validation workflow dispatch returned unexpected status:",
            'jq -n --argjson prNumber "$PR_NUMBER" --arg baseSha "$BASE_SHA" --arg headSha "$HEAD_SHA"',
        ),
        (
            '\n          CODEQL_DISPATCH_RESPONSE="$(gh api --include --method POST "repos/${TARGET_REPOSITORY}/actions/workflows/codeql.yml/dispatches" -f ref="$HEAD_REF")"',
            '\n          CODEQL_DISPATCH_STATUS_LINE="$(head -n 1 <<<"$CODEQL_DISPATCH_RESPONSE" | tr -d \'\\r\')"',
            '[[ "$CODEQL_DISPATCH_STATUS_LINE" =~ ^HTTP/[0-9.]+[[:space:]]+204([[:space:]]|$) ]] || {',
            "Dependabot exact-head CodeQL workflow dispatch returned unexpected status:",
            'echo "Dispatched CodeQL only after exact read-only Dependabot validation succeeded."',
        ),
        (
            '\n          MAIN_RECOVERY_DISPATCH_RESPONSE="$(gh api --include --method POST "repos/${TARGET_REPOSITORY}/actions/workflows/dependabot-controller.yml/dispatches" -f ref=main)"',
            '\n          MAIN_RECOVERY_DISPATCH_STATUS_LINE="$(head -n 1 <<<"$MAIN_RECOVERY_DISPATCH_RESPONSE" | tr -d \'\\r\')"',
            '[[ "$MAIN_RECOVERY_DISPATCH_STATUS_LINE" =~ ^HTTP/[0-9.]+[[:space:]]+204([[:space:]]|$) ]] || {',
            "Dependabot exact-head post-CodeQL trusted-main recovery dispatch returned unexpected status:",
            'echo "Queued trusted-main exact-head convergence; no check, review or merge result was synthesized."',
        ),
    )
    for response, status, guard, error, downstream in specs:
        require(
            text.count(response) == 1,
            f"Dependabot workflow dispatch response capture changed: {response}",
        )
        require(
            text.count(status) == 1,
            f"Dependabot workflow dispatch status extraction changed: {status}",
        )
        require(
            text.count(guard) == 1,
            f"Dependabot workflow dispatch HTTP 204 guard changed: {guard}",
        )
        require(
            error in text,
            f"Dependabot workflow dispatch fail-closed diagnostic changed: {error}",
        )
        response_pos = text.index(response)
        status_pos = text.index(status, response_pos)
        guard_pos = text.index(guard, status_pos)
        downstream_pos = text.index(downstream, guard_pos)
        require(
            response_pos < status_pos < guard_pos < downstream_pos,
            "Dependabot workflow dispatch must validate HTTP 204 before downstream continuation",
        )

    for forbidden in (
        'actions/workflows/dependabot-controller.yml/dispatches" -f ref="$HEAD_REF" >/dev/null',
        'actions/workflows/codeql.yml/dispatches" -f ref="$HEAD_REF" >/dev/null',
    ):
        require(
            forbidden not in text,
            f"Dependabot must not discard workflow-dispatch responses: {forbidden}",
        )


def self_test_controller_workflow_dispatch_status(text: str) -> None:
    validate_controller_workflow_dispatch_status(text)

    response_blind = text.replace(
        'gh api --include --method POST "repos/${TARGET_REPOSITORY}/actions/workflows/dependabot-controller.yml/dispatches" -f ref="$HEAD_REF"',
        'gh api --method POST "repos/${TARGET_REPOSITORY}/actions/workflows/dependabot-controller.yml/dispatches" -f ref="$HEAD_REF"',
        1,
    )
    try:
        validate_controller_workflow_dispatch_status(response_blind)
    except ValueError as exc:
        require(
            "response capture changed" in str(exc),
            f"Dependabot workflow-dispatch response self-test failed for wrong reason: {exc}",
        )
    else:
        fail("Dependabot workflow-dispatch self-test accepted a response-blind mutation")

    wrong_status = text.replace(
        '[[ "$CODEQL_DISPATCH_STATUS_LINE" =~ ^HTTP/[0-9.]+[[:space:]]+204([[:space:]]|$) ]] || {',
        '[[ "$CODEQL_DISPATCH_STATUS_LINE" =~ ^HTTP/[0-9.]+[[:space:]]+200([[:space:]]|$) ]] || {',
        1,
    )
    try:
        validate_controller_workflow_dispatch_status(wrong_status)
    except ValueError as exc:
        require(
            "HTTP 204 guard changed" in str(exc),
            f"Dependabot workflow-dispatch status self-test failed for wrong reason: {exc}",
        )
    else:
        fail("Dependabot workflow-dispatch self-test accepted non-204 success class")

    # The reentry must never acknowledge a blind or non-204 main dispatch.
    # CodeQL success itself remains gated by the independent native checks.
    unverified_main = text.replace(
        '[[ "$MAIN_RECOVERY_DISPATCH_STATUS_LINE" =~ ^HTTP/[0-9.]+[[:space:]]+204([[:space:]]|$) ]] || {',
        '[[ "$MAIN_RECOVERY_DISPATCH_STATUS_LINE" =~ ^HTTP/[0-9.]+[[:space:]]+202([[:space:]]|$) ]] || {',
        1,
    )
    try:
        validate_controller_workflow_dispatch_status(unverified_main)
    except ValueError as exc:
        require(
            "HTTP 204 guard changed" in str(exc),
            f"Dependabot trusted-main wake negative fixture failed at wrong guard: {exc}",
        )
    else:
        fail("Dependabot main wake self-test accepted a non-204 response")


def validate_controller_merge_success_response_contract(text: str) -> None:
    require(
        text.count("python3 scripts/dependabot_controller.py merge-success-response") == 1,
        "Dependabot controller must validate exactly one terminal merge success response",
    )
    merge_fetch = 'gh api --include --method PUT "repos/${TARGET_REPOSITORY}/pulls/${PR_NUMBER}/merge"'
    merge_status = 'MERGE_STATUS_LINE="$(head -n 1 "$MERGE_HTTP_RESPONSE" | tr -d \'\\r\')"'
    merge_guard = '[[ "$MERGE_STATUS_LINE" =~ ^HTTP/[0-9.]+[[:space:]]+200([[:space:]]|$) ]] || {'
    merge_extract = 'sed \'1,/^[[:space:]]*$/d\' "$MERGE_HTTP_RESPONSE" > "$MERGE_BODY"'
    for fragment in (
        merge_fetch,
        'MERGE_HTTP_RESPONSE="$RUNNER_TEMP/dependabot-merge-http-response.txt"',
        merge_extract,
        merge_status,
        merge_guard,
        'Dependabot terminal merge returned unexpected status:',
        "if [ \"$(jq -r '.merged // false' <<<\"$MERGE\")\" != \"true\" ]; then",
        'Dependabot merge API rejected exact-head merge:',
        'python3 scripts/dependabot_controller.py merge-success-response',
        '--response "$MERGE_BODY"',
        '--out "$RUNNER_TEMP/dependabot-merge-success-normalized.json"',
        'MERGE_SHA="$(jq -r .sha "$RUNNER_TEMP/dependabot-merge-success-normalized.json")"',
        'assert_main_sha "$MERGE_SHA"',
        'POST_MERGE_CODEQL_DISPATCH_RESPONSE="$(gh api --include --method POST "repos/${TARGET_REPOSITORY}/actions/workflows/codeql.yml/dispatches" -f ref=main)"',
        'POST_MERGE_CODEQL_DISPATCH_STATUS_LINE="$(head -n 1 <<<"$POST_MERGE_CODEQL_DISPATCH_RESPONSE" | tr -d \'\\r\')"',
        '[[ "$POST_MERGE_CODEQL_DISPATCH_STATUS_LINE" =~ ^HTTP/[0-9.]+[[:space:]]+204([[:space:]]|$) ]] || {',
        'Dependabot post-merge CodeQL dispatch returned unexpected status:',
    ):
        require(fragment in text, f"Dependabot terminal merge response contract is missing: {fragment}")

    require(
        text.count(merge_extract) == 2,
        "Dependabot terminal merge must isolate one diagnostic body and one post-HTTP-200 success body",
    )
    require(
        'gh api --method PUT "repos/${TARGET_REPOSITORY}/pulls/${PR_NUMBER}/merge"' not in text,
        "Dependabot terminal merge must not discard HTTP transport status",
    )
    nonzero_pos = text.find('if [ "$MERGE_STATUS" -ne 0 ]; then')
    status_pos = text.find(merge_status, nonzero_pos + 1)
    guard_pos = text.find(merge_guard, status_pos + 1)
    success_extract_pos = text.find(merge_extract, guard_pos + 1)
    merged_check_pos = text.find(
        "if [ \"$(jq -r '.merged // false' <<<\"$MERGE\")\" != \"true\" ]; then",
        success_extract_pos + 1,
    )
    require(
        -1 < nonzero_pos < status_pos < guard_pos < success_extract_pos < merged_check_pos,
        "Dependabot terminal merge success validation moved out of reviewed order",
    )

    require(
        'MERGE_SHA="$(jq -r .sha <<<"$MERGE")"' not in text,
        "Dependabot controller must not consume terminal merge SHA before typed success validation",
    )
    require(
        'actions/workflows/codeql.yml/dispatches" -f ref=main >/dev/null' not in text,
        "Dependabot post-merge CodeQL dispatch must not discard its HTTP response",
    )

    ordered = (
        merge_fetch,
        'if [ "$MERGE_STATUS" -ne 0 ]; then',
        merge_status,
        merge_guard,
        merge_extract,
        "if [ \"$(jq -r '.merged // false' <<<\"$MERGE\")\" != \"true\" ]; then",
        'python3 scripts/dependabot_controller.py merge-success-response',
        'MERGE_SHA="$(jq -r .sha "$RUNNER_TEMP/dependabot-merge-success-normalized.json")"',
        'assert_main_sha "$MERGE_SHA"',
        'POST_MERGE_CODEQL_DISPATCH_RESPONSE="$(gh api --include --method POST "repos/${TARGET_REPOSITORY}/actions/workflows/codeql.yml/dispatches" -f ref=main)"',
        '[[ "$POST_MERGE_CODEQL_DISPATCH_STATUS_LINE" =~ ^HTTP/[0-9.]+[[:space:]]+204([[:space:]]|$) ]] || {',
    )
    cursor = -1
    for fragment in ordered:
        position = text.find(fragment, cursor + 1)
        require(position > cursor,
                f"Dependabot terminal merge success validation moved out of reviewed order: {fragment}")
        cursor = position


def self_test_controller_merge_success_response_contract(text: str) -> None:
    validate_controller_merge_success_response_contract(text)
    mutations = (
        (
            text.replace(
                'gh api --include --method PUT "repos/${TARGET_REPOSITORY}/pulls/${PR_NUMBER}/merge"',
                'gh api --method PUT "repos/${TARGET_REPOSITORY}/pulls/${PR_NUMBER}/merge"',
                1,
            ),
            "terminal merge response contract",
        ),
        (
            text.replace(
                '[[ "$MERGE_STATUS_LINE" =~ ^HTTP/[0-9.]+[[:space:]]+200([[:space:]]|$) ]] || {',
                '[[ "$MERGE_STATUS_LINE" =~ ^HTTP/[0-9.]+[[:space:]]+201([[:space:]]|$) ]] || {',
                1,
            ),
            "terminal merge response contract",
        ),
        (
            text.replace(
                '          [[ "$MERGE_STATUS_LINE" =~ ^HTTP/[0-9.]+[[:space:]]+200([[:space:]]|$) ]] || {\n'
                '            echo "ERROR: Dependabot terminal merge returned unexpected status: ${MERGE_STATUS_LINE}" >&2\n'
                '            exit 1\n'
                '          }\n'
                '          sed \'1,/^[[:space:]]*$/d\' "$MERGE_HTTP_RESPONSE" > "$MERGE_BODY"\n',
                '          sed \'1,/^[[:space:]]*$/d\' "$MERGE_HTTP_RESPONSE" > "$MERGE_BODY"\n'
                '          [[ "$MERGE_STATUS_LINE" =~ ^HTTP/[0-9.]+[[:space:]]+200([[:space:]]|$) ]] || {\n'
                '            echo "ERROR: Dependabot terminal merge returned unexpected status: ${MERGE_STATUS_LINE}" >&2\n'
                '            exit 1\n'
                '          }\n',
                1,
            ),
            "moved out of reviewed order",
        ),
        (
            text.replace(
                'gh api --include --method POST "repos/${TARGET_REPOSITORY}/actions/workflows/codeql.yml/dispatches" -f ref=main',
                'gh api --method POST "repos/${TARGET_REPOSITORY}/actions/workflows/codeql.yml/dispatches" -f ref=main',
                1,
            ),
            "terminal merge response contract",
        ),
        (
            text.replace(
                '[[ "$POST_MERGE_CODEQL_DISPATCH_STATUS_LINE" =~ ^HTTP/[0-9.]+[[:space:]]+204([[:space:]]|$) ]] || {',
                '[[ "$POST_MERGE_CODEQL_DISPATCH_STATUS_LINE" =~ ^HTTP/[0-9.]+[[:space:]]+200([[:space:]]|$) ]] || {',
                1,
            ),
            "terminal merge response contract",
        ),
    )
    for mutated, expected in mutations:
        try:
            validate_controller_merge_success_response_contract(mutated)
        except ValueError as exc:
            require(
                expected in str(exc),
                f"Dependabot post-merge dispatch-status self-test failed for the wrong reason: {exc}",
            )
        else:
            fail("Dependabot post-merge dispatch-status self-test accepted weakened response validation")


def validate_controller_approval_comment_contract(text: str) -> None:
    get_endpoint = 'repos/${TARGET_REPOSITORY}/issues/${PR_NUMBER}/comments?per_page=100'
    post_endpoint = 'repos/${TARGET_REPOSITORY}/issues/${PR_NUMBER}/comments'
    post_mutation = 'gh api --include --method POST "repos/${TARGET_REPOSITORY}/issues/${PR_NUMBER}/comments"'
    post_status = 'APPROVAL_COMMENT_STATUS_LINE="$(head -n 1 <<<"$APPROVAL_COMMENT_HTTP_RESPONSE" | tr -d \'\\r\')"'
    post_guard = '[[ "$APPROVAL_COMMENT_STATUS_LINE" =~ ^HTTP/[0-9.]+[[:space:]]+201([[:space:]]|$) ]] || {'
    post_extract = 'sed \'1,/^[[:space:]]*$/d\' <<<"$APPROVAL_COMMENT_HTTP_RESPONSE" > "$RUNNER_TEMP/dependabot-approval-comment-created.json"'
    require(
        text.count(get_endpoint) == 1,
        "Dependabot automation-approval comment read endpoint changed",
    )
    require(
        text.count(post_endpoint) == 2,
        "Dependabot automation-approval comment endpoint inventory changed",
    )
    require(
        text.count("python3 scripts/automation_approval_comment.py evidence") == 1,
        "Dependabot must validate exactly one automation-approval comment collection",
    )
    require(
        text.count("python3 scripts/automation_approval_comment.py created") == 1,
        "Dependabot must validate exactly one created automation-approval comment response",
    )
    require(text.count(post_mutation) == 1,
            "Dependabot automation-approval comment mutation capture changed")
    require(text.count(post_status) == 1 and text.count(post_guard) == 1,
            "Dependabot automation-approval comment mutation must require exact HTTP 201")
    require("Dependabot automation-approval comment returned unexpected status:" in text,
            "Dependabot automation-approval comment status failure must be explicit")
    require(text.count(post_extract) == 1,
            "Dependabot automation-approval comment response body extraction changed")
    for fragment in (
        "APPROVAL_COMMENT_EXISTS=false",
        "if python3 scripts/automation_approval_comment.py evidence",
        '--comments-file "$RUNNER_TEMP/dependabot-approval-comment-pages.json"',
        '--repository "$TARGET_REPOSITORY"',
        '--pr-number "$PR_NUMBER"',
        '--marker "$APPROVAL_MARKER"; then',
        "APPROVAL_COMMENT_EXISTS=true",
        'APPROVAL_EVIDENCE_STATUS="$?"',
        'if [ "$APPROVAL_EVIDENCE_STATUS" != "3" ]; then',
        'echo "ERROR: malformed Dependabot automation-approval comment evidence." >&2',
        'exit "$APPROVAL_EVIDENCE_STATUS"',
        'test "$APPROVAL_COMMENT_EXISTS" = "true" -o "$APPROVAL_COMMENT_EXISTS" = "false"',
        'if [ "$APPROVAL_COMMENT_EXISTS" = "false" ]; then',
        '--comment-file "$RUNNER_TEMP/dependabot-approval-comment-created.json"',
        '--expected-body "$APPROVAL_BODY"',
    ):
        require(
            fragment in text,
            f"Dependabot automation-approval comment contract is missing: {fragment}",
        )

    for forbidden in (
        'COMMENTS="$(gh api --paginate --slurp "repos/${TARGET_REPOSITORY}/issues/${PR_NUMBER}/comments?per_page=100")"',
        '[.[][] | select(.body | contains($marker))] | length > 0',
        'test "$(jq -r .body approval-comment.json | grep -Fxc "$APPROVAL_BODY")" = "1"',
        'dependabot-approval-comment-evidence.json',
        'dependabot-approval-comment-created-normalized.json',
        'jq -r .actor',
        'jq -r .prNumber',
    ):
        require(
            forbidden not in text,
            f"Dependabot regressed to output-bearing/raw automation-approval comment evidence: {forbidden}",
        )

    fetch_pos = text.index(get_endpoint)
    validate_pos = text.index("if python3 scripts/automation_approval_comment.py evidence", fetch_pos)
    present_pos = text.index("APPROVAL_COMMENT_EXISTS=true", validate_pos)
    status_pos = text.index('APPROVAL_EVIDENCE_STATUS="$?"', present_pos)
    absent_guard_pos = text.index(
        'if [ "$APPROVAL_EVIDENCE_STATUS" != "3" ]; then',
        status_pos,
    )
    decision_pos = text.index(
        'test "$APPROVAL_COMMENT_EXISTS" = "true" -o "$APPROVAL_COMMENT_EXISTS" = "false"',
        absent_guard_pos,
    )
    create_pos = text.index(post_mutation, decision_pos)
    create_status_pos = text.index(post_status)
    create_guard_pos = text.index(post_guard)
    create_extract_pos = text.index(post_extract)
    created_validate_pos = text.index(
        "python3 scripts/automation_approval_comment.py created",
        create_extract_pos,
    )
    merge_pos = text.index(
        'repos/${TARGET_REPOSITORY}/pulls/${PR_NUMBER}/merge',
        created_validate_pos,
    )
    require(
        fetch_pos < validate_pos < present_pos < status_pos < absent_guard_pos
        < decision_pos < create_pos < create_status_pos < create_guard_pos
        < create_extract_pos < created_validate_pos < merge_pos,
        "Dependabot automation-approval comment evidence/status moved out of fail-closed reviewed order",
    )



def self_test_controller_approval_comment_contract(text: str) -> None:
    validate_controller_approval_comment_contract(text)
    mutations = (
        (
            text.replace(
                'gh api --include --method POST "repos/${TARGET_REPOSITORY}/issues/${PR_NUMBER}/comments"',
                'gh api --method POST "repos/${TARGET_REPOSITORY}/issues/${PR_NUMBER}/comments"',
                1,
            ),
            "mutation capture changed",
        ),
        (
            text.replace(
                '[[ "$APPROVAL_COMMENT_STATUS_LINE" =~ ^HTTP/[0-9.]+[[:space:]]+201([[:space:]]|$) ]] || {',
                '[[ "$APPROVAL_COMMENT_STATUS_LINE" =~ ^HTTP/[0-9.]+[[:space:]]+200([[:space:]]|$) ]] || {',
                1,
            ),
            "exact HTTP 201",
        ),
        (
            text.replace(
                '            [[ "$APPROVAL_COMMENT_STATUS_LINE" =~ ^HTTP/[0-9.]+[[:space:]]+201([[:space:]]|$) ]] || {\n'
                '              echo "ERROR: Dependabot automation-approval comment returned unexpected status: ${APPROVAL_COMMENT_STATUS_LINE}" >&2\n'
                '              exit 1\n'
                '            }\n'
                '            sed \'1,/^[[:space:]]*$/d\' <<<"$APPROVAL_COMMENT_HTTP_RESPONSE" > "$RUNNER_TEMP/dependabot-approval-comment-created.json"\n',
                '            sed \'1,/^[[:space:]]*$/d\' <<<"$APPROVAL_COMMENT_HTTP_RESPONSE" > "$RUNNER_TEMP/dependabot-approval-comment-created.json"\n'
                '            [[ "$APPROVAL_COMMENT_STATUS_LINE" =~ ^HTTP/[0-9.]+[[:space:]]+201([[:space:]]|$) ]] || {\n'
                '              echo "ERROR: Dependabot automation-approval comment returned unexpected status: ${APPROVAL_COMMENT_STATUS_LINE}" >&2\n'
                '              exit 1\n'
                '            }\n',
                1,
            ),
            "moved out of fail-closed reviewed order",
        ),
    )
    for mutated, expected in mutations:
        try:
            validate_controller_approval_comment_contract(mutated)
        except ValueError as exc:
            require(expected in str(exc),
                    f"Dependabot approval-comment status self-test failed for wrong reason: {exc}")
        else:
            fail(f"Dependabot approval-comment status self-test accepted weakened contract: {expected}")


def validate_release_resolution_parity_contract(text: str) -> None:
    delegated_step_binding = (
        "      - name: Independently re-prove deterministic reconciliation\n"
        "        env:\n"
        "          GH_TOKEN: ${{ github.token }}\n"
        "          PR_NUMBER: ${{ steps.bind.outputs.pr_number }}\n"
        "          HEAD_SHA: ${{ steps.bind.outputs.head_sha }}\n"
        "          CANDIDATE_ROOT: ${{ steps.candidate_data.outputs.candidate_root }}\n"
    )
    require(
        text.count(delegated_step_binding) == 1,
        "delegated Dependabot release reproof must bind exact GitHub token once",
    )
    resolver = "python3 scripts/dependabot_release.py"
    helper_pin = (
        'test "$(git rev-parse HEAD:scripts/automation_github_read.py)" = '
        '"1b779bcea0acd290826fef8f60fd01480113a31a"'
    )
    repository_root_pin = (
        'test "$(git rev-parse HEAD:scripts/automation_github_repository_read.py)" = '
        '"12acd01e53c84558617e868e9f3489f9770c85d8"'
    )
    ls_remote = 'git ls-remote --tags "https://github.com/${DEPENDENCY_REPOSITORY}.git"'
    repository_get = (
        'python3 scripts/automation_github_repository_read.py '
        '"repos/${DEPENDENCY_REPOSITORY}" > release-repository.json'
    )
    release_get = (
        'python3 scripts/automation_github_read.py '
        '"repos/${DEPENDENCY_REPOSITORY}/releases/tags/${CANDIDATE_TAG}" > release.json'
    )
    repository_arg = "--repository-json release-repository.json"
    release_arg = "--release-json release.json"
    output_arg = "--out resolved-release.json"
    consume_sha = 'RESOLVED_SHA="$(jq -r .sha resolved-release.json)"'
    verify_sha = 'test "$RESOLVED_SHA" = "$CANDIDATE_SHA"'
    admit = "python3 scripts/dependabot_controller.py admit"
    resolved_arg = "--resolved-release resolved-release.json"

    for fragment, expected_count in (
        (helper_pin, 3),
        (repository_root_pin, 2),
        (ls_remote, 2),
        (repository_get, 2),
        (release_get, 2),
        (resolver, 2),
        (repository_arg, 2),
        (release_arg, 2),
        (output_arg, 2),
        (consume_sha, 2),
        (verify_sha, 2),
        (resolved_arg, 2),
    ):
        require(
            text.count(fragment) == expected_count,
            f"Dependabot canonical/delegated release reproof parity changed: {fragment}",
        )

    for forbidden in (
        "--resolved-release-sha",
        "resolved-release-sha.txt",
        'gh api "repos/${DEPENDENCY_REPOSITORY}"',
        'gh api "repos/${DEPENDENCY_REPOSITORY}/releases/tags/${CANDIDATE_TAG}"',
    ):
        require(
            forbidden not in text,
            f"Dependabot release reproof retained obsolete interface: {forbidden}",
        )

    cursor = -1
    for label in ("canonical controller", "delegated admission"):
        pin_pos = text.index(helper_pin, cursor + 1)
        repository_root_pin_pos = text.index(repository_root_pin, pin_pos)
        ls_pos = text.index(ls_remote, repository_root_pin_pos)
        repository_pos = text.index(repository_get, ls_pos)
        release_pos = text.index(release_get, repository_pos)
        resolver_pos = text.index(resolver, release_pos)
        repository_arg_pos = text.index(repository_arg, resolver_pos)
        release_arg_pos = text.index(release_arg, repository_arg_pos)
        output_pos = text.index(output_arg, release_arg_pos)
        consume_pos = text.index(consume_sha, output_pos)
        verify_pos = text.index(verify_sha, consume_pos)
        admit_pos = text.index(admit, verify_pos)
        resolved_arg_pos = text.index(resolved_arg, admit_pos)
        require(
            pin_pos < repository_root_pin_pos < ls_pos < repository_pos < release_pos < resolver_pos
            < repository_arg_pos < release_arg_pos < output_pos
            < consume_pos < verify_pos < admit_pos < resolved_arg_pos,
            f"Dependabot {label} release reproof ordering changed",
        )
        cursor = resolved_arg_pos



def validate_validation_contract_provenance_token_contract(text: str) -> None:
    job_marker = "  validate_contracts:\n"
    next_job_marker = "\n  integration:\n"
    require(
        text.count(job_marker) == 1,
        "Dependabot validation-contract job anchor changed",
    )
    job_start = text.index(job_marker)
    job_end = text.index(next_job_marker, job_start)
    block = text[job_start:job_end]
    step_marker = "      - name: Validate exact repository contracts\n"
    require(
        block.count(step_marker) == 1,
        "Dependabot exact repository-contract validation step anchor changed",
    )
    step = block[block.index(step_marker):]
    require(
        "          GH_TOKEN: ${{ github.token }}\n" in step,
        "Dependabot repository-contract validation must bind the reviewed GH_TOKEN credential for live Action provenance reads",
    )
    require(
        "          GITHUB_TOKEN: ${{ github.token }}\n" not in step,
        "Dependabot repository-contract validation must not substitute ambient GITHUB_TOKEN for the reviewed GH_TOKEN boundary",
    )
    require(
        step.count("python3 scripts/validate-action-release-provenance.py\n") == 1,
        "Dependabot repository-contract validation must execute live Action release provenance exactly once",
    )


def self_test_validation_contract_provenance_token_contract(text: str) -> None:
    validate_validation_contract_provenance_token_contract(text)
    trusted = (
        "      - name: Validate exact repository contracts\n"
        "        env:\n"
        "          GH_TOKEN: ${{ github.token }}\n"
    )
    require(
        text.count(trusted) == 1,
        "Dependabot provenance-token self-test fixture lost exact validation-step GH_TOKEN binding",
    )
    drift = text.replace(
        trusted,
        (
            "      - name: Validate exact repository contracts\n"
            "        env:\n"
            "          GITHUB_TOKEN: ${{ github.token }}\n"
        ),
        1,
    )
    try:
        validate_validation_contract_provenance_token_contract(drift)
    except ValueError as exc:
        require(
            "reviewed GH_TOKEN credential" in str(exc),
            f"Dependabot provenance-token self-test failed for wrong reason: {exc}",
        )
    else:
        fail("Dependabot provenance-token self-test accepted an unauthenticated live provenance caller")


def validate_controller_residual_read_transport_contract(text: str) -> None:
    singleton_reads = (
        'python3 scripts/automation_github_read.py "repos/${TARGET_REPOSITORY}/actions/runs?head_sha=${HEAD_SHA}&event=workflow_dispatch&per_page=100"',
        'python3 scripts/automation_github_read.py "repos/${TARGET_REPOSITORY}/actions/runs?head_sha=${HEAD_SHA}&event=pull_request&per_page=100"',
        'python3 scripts/automation_github_read.py "repos/${TARGET_REPOSITORY}/pulls?state=open&base=main&head=portyu9:${HEAD_REF}&per_page=10"',
    )
    for governed in singleton_reads:
        require(
            text.count(governed) == 1,
            f"Dependabot residual governed singleton snapshot topology changed: {governed}",
        )

    proof_snapshot = (
        'python3 scripts/automation_github_read.py '
        '"repos/${TARGET_REPOSITORY}/commits/${HEAD_SHA}/check-runs?'
        'app_id=15368&check_name=trusted-capability-admission-proof&filter=latest&per_page=100"'
    )
    require(
        text.count(proof_snapshot) == 2,
        "Dependabot delegated-admission proof snapshots must use exactly two governed singleton reads",
    )

    paginated_reads = (
        'python3 scripts/automation_github_paginated_read.py '
        '"repos/${TARGET_REPOSITORY}/pulls/${PR_NUMBER}/reviews?per_page=100"',
        'python3 scripts/automation_github_paginated_read.py \\\n'
        '            "repos/${TARGET_REPOSITORY}/issues/${PR_NUMBER}/comments?per_page=100"',
    )
    for governed in paginated_reads:
        require(
            text.count(governed) == 1,
            f"Dependabot residual governed pagination topology changed: {governed}",
        )

    raw_api_lines = [
        line.strip()
        for line in text.splitlines()
        if "gh api" in line
    ]
    require(raw_api_lines, "Dependabot controller unexpectedly lost all explicit mutation transports")
    # Both GraphQL mutation transport identities are reviewed independently.
    # Only the isolated App-scoped one is allowed to carry workflow write.
    graphql_transport = "gh api --include graphql \\"
    scoped_graphql_transport = 'GH_TOKEN="$WORKFLOW_TOKEN" gh api --include graphql \\'
    require(
        raw_api_lines.count(graphql_transport) == 1
        and raw_api_lines.count(scoped_graphql_transport) == 1,
        "Dependabot controller GraphQL mutation transport count changed",
    )
    require(
        text.count("updatePullRequestBranch(input:{pullRequestId:$prId, expectedHeadOid:$expectedHead, updateMethod:REBASE})") == 2
        and text.count('-F prId="$REBASING_PR_NODE_ID"') == 1
        and text.count('-F prId="$NODE_ID" -F expectedHead="$HEAD_SHA"') == 1,
        "Dependabot controller GraphQL transport lost exact bound rebase mutation",
    )
    for line in raw_api_lines:
        if line in (graphql_transport, scoped_graphql_transport):
            continue
        require(
            re.search(r"--method (?:POST|PUT|PATCH|DELETE)\b", line) is not None,
            f"Dependabot controller direct gh api transport must be mutation-only: {line}",
        )


def validate_approval_comment_helper_contract(text: str) -> None:
    for forbidden in (
        "def dump(",
        "def emit(",
        "Path(path).write_text(",
        "json.dumps(",
        'p.add_argument("--out"',
    ):
        require(
            forbidden not in text,
            f"automation-approval helper must not retain a clear-text output sink: {forbidden}",
        )
    for required in (
        "def load(path: str) -> Any:",
        'return json.loads(Path(path).read_text(encoding="utf-8"))',
        'decision = evidence(',
        'return 0 if decision["exists"] else 3',
        'validate_created(',
        'print("Governed automation-approval comment evidence self-test passed.")',
    ):
        require(
            required in text,
            f"automation-approval helper exit-only boundary changed: {required}",
        )


def validate_quality_contract(text: str) -> None:
    require(
        '- ".github/dependabot.yml"' in text,
        "Profile Quality push paths must include Dependabot governance changes",
    )
    require(
        '- ".github/workflows/**"' in text,
        "Profile Quality push paths must cover every current and future workflow",
    )
    require(
        "python3 scripts/validate-dependabot-contract.py" in text,
        "Profile Quality must execute the Dependabot governance validator",
    )

    start = text.index("\n  dependabot_admission:")
    end = text.index("\n  governed_bot_review:", start)
    block = text[start:end]
    # The native-proof inline interpreter imports trusted Python modules in
    # trusted-base/scripts before the next step asserts a byte-clean Git tree.
    # Without -B, __pycache__ is untracked and the source-identity gate fails.
    bytecode_guard = 'PYTHONPATH="$GITHUB_WORKSPACE/trusted-base/scripts" python3 -B - \\'
    require(
        block.count(bytecode_guard) == 1
        and 'PYTHONPATH="$GITHUB_WORKSPACE/trusted-base/scripts" python3 - \\' not in block,
        "Profile Quality PR-native admission must disable bytecode writes before its clean-checkout proof",
    )

    required_fragments = (
        "- name: Checkout exact accepted-base trusted admission source",
        "ref: ${{ github.event.pull_request.base.sha }}",
        "path: trusted-base",
        "- name: Set up Python",
        "- name: Verify resolved Python runtime",
        "- name: Verify exact accepted-base governed read transport identity",
        'test "$(git -C trusted-base rev-parse HEAD:scripts/automation_github_read.py)" = "1b779bcea0acd290826fef8f60fd01480113a31a"',
        'test "$(git -C trusted-base rev-parse HEAD:scripts/automation_github_repository_read.py)" = "12acd01e53c84558617e868e9f3489f9770c85d8"',
        'test "$(git -C trusted-base rev-parse HEAD:scripts/automation_github_paginated_read.py)" = "03c48844349950a1396c9b95290091076966226e"',
        "- name: Prove exact PR-native Dependabot context",
        '(has("maintainer_can_modify") and (.maintainer_can_modify == null or (.maintainer_can_modify | type == "boolean"))) and',
        'python3 trusted-base/scripts/automation_github_read.py "repos/${TARGET_REPOSITORY}/pulls/${PR_NUMBER}" > "$RUNNER_TEMP/dependabot-pr.json"',
        'validate_dependabot_pr_object "$PR"',
        'MAIN_REF_RESPONSE="$(python3 trusted-base/scripts/automation_github_read.py "repos/${TARGET_REPOSITORY}/git/ref/heads/main")"',
        'validate_git_ref_object "$MAIN_REF_RESPONSE" "refs/heads/main" "$BASE_SHA"',
        'HEAD_REF_RESPONSE="$(python3 trusted-base/scripts/automation_github_read.py "repos/${TARGET_REPOSITORY}/git/ref/heads/${HEAD_REF}")"',
        'validate_git_ref_object "$HEAD_REF_RESPONSE" "refs/heads/${HEAD_REF}" "$HEAD_SHA"',
        'BASE_GATE="$(python3 trusted-base/scripts/automation_github_read.py "repos/${TARGET_REPOSITORY}/contents/.github/workflows/profile-quality.yml?ref=${BASE_SHA}")"',
        'HEAD_GATE="$(python3 trusted-base/scripts/automation_github_read.py "repos/${TARGET_REPOSITORY}/contents/.github/workflows/profile-quality.yml?ref=${HEAD_SHA}")"',
        'validate_contents_file_object "$BASE_GATE" ".github/workflows/profile-quality.yml"',
        'validate_contents_file_object "$HEAD_GATE" ".github/workflows/profile-quality.yml"',
        'if [ "$BASE_GATE_BLOB" != "$HEAD_GATE_BLOB" ]; then',
        "- name: Checkout exact Dependabot candidate as inert data",
        "ref: ${{ github.event.pull_request.head.sha }}",
        "path: candidate-source",
        "- name: Verify exact accepted-base admission source identity",
        "- name: Fetch exact candidate release evidence",
        'python3 trusted-base/scripts/automation_github_paginated_read.py "repos/${TARGET_REPOSITORY}/pulls/${PR_NUMBER}/files?per_page=100" > "$RUNNER_TEMP/dependabot-file-pages.json"',
        "python3 trusted-base/scripts/workflow_capability_api_collection.py files",
        "python3 trusted-base/scripts/dependabot_controller.py probe",
        'git ls-remote --tags "https://github.com/${DEPENDENCY_REPOSITORY}.git" "refs/tags/${CANDIDATE_TAG}" "refs/tags/${CANDIDATE_TAG}^{}"',
        'python3 trusted-base/scripts/automation_github_repository_read.py "repos/${DEPENDENCY_REPOSITORY}" > "$RUNNER_TEMP/dependabot-release-repository.json"',
        'python3 trusted-base/scripts/automation_github_read.py "repos/${DEPENDENCY_REPOSITORY}/releases/tags/${CANDIDATE_TAG}" > "$RUNNER_TEMP/dependabot-release.json"',
        "python3 trusted-base/scripts/dependabot_release.py",
        "- name: Evaluate exact accepted-base semantic admission",
        "python3 trusted-base/scripts/dependabot_capability_admission.py",
        "candidate-source",
        '.decision.authorizationId == "delegated-dependabot-artifact-v1"',
        'echo "Exact accepted-base PR-native Dependabot semantic admission passed without cross-run proof polling."',
    )
    for fragment in required_fragments:
        require(
            fragment in block,
            f"Profile Quality PR-native Dependabot admission contract is missing: {fragment}",
        )
    require(
        '(.maintainer_can_modify | type == "boolean" and . == false)' not in block,
        "Profile Quality must not treat volatile Dependabot maintainer flag value as identity evidence",
    )

    paginated_helper_pin = (
        'test "$(git -C trusted-base rev-parse HEAD:scripts/automation_github_paginated_read.py)" '
        '= "03c48844349950a1396c9b95290091076966226e"'
    )
    governed_file_pages = (
        'python3 trusted-base/scripts/automation_github_paginated_read.py '
        '"repos/${TARGET_REPOSITORY}/pulls/${PR_NUMBER}/files?per_page=100" '
        '> "$RUNNER_TEMP/dependabot-file-pages.json"'
    )
    require(
        block.count(paginated_helper_pin) == 2,
        "Profile Quality PR-native Dependabot admission must byte-pin the governed paginated helper in both transport/source identity steps",
    )
    repository_root_helper_pin = (
        'test "$(git -C trusted-base rev-parse HEAD:scripts/automation_github_repository_read.py)" '
        '= "12acd01e53c84558617e868e9f3489f9770c85d8"'
    )
    require(
        block.count(repository_root_helper_pin) == 2,
        "Profile Quality PR-native Dependabot admission must byte-pin the root-only reader in both transport/source identity steps",
    )
    require(
        block.count(governed_file_pages) == 1,
        "Profile Quality PR-native Dependabot admission must use exactly one governed changed-file pagination call",
    )

    require(
        "permissions:\n      contents: read\n      pull-requests: read" in block,
        "Profile Quality PR-native Dependabot admission permissions changed",
    )
    for forbidden in (
        "checks: read",
        "actions: read",
        "checks: write",
        "actions: write",
        "contents: write",
        "pull-requests: write",
        "id-token: write",
        "trusted-capability-admission-proof",
        'for ATTEMPT in $(seq 1 36)',
        "trusted-main Dependabot admission proof has not materialized yet",
        "dependabot-delegated-admission:",
        'gh api "repos/${TARGET_REPOSITORY}/pulls/${PR_NUMBER}" > "$RUNNER_TEMP/dependabot-pr.json"',
        'MAIN_REF_RESPONSE="$(gh api "repos/${TARGET_REPOSITORY}/git/ref/heads/main")"',
        'HEAD_REF_RESPONSE="$(gh api "repos/${TARGET_REPOSITORY}/git/ref/heads/${HEAD_REF}")"',
        'BASE_GATE="$(gh api "repos/${TARGET_REPOSITORY}/contents/.github/workflows/profile-quality.yml?ref=${BASE_SHA}")"',
        'HEAD_GATE="$(gh api "repos/${TARGET_REPOSITORY}/contents/.github/workflows/profile-quality.yml?ref=${HEAD_SHA}")"',
        'gh api "repos/${DEPENDENCY_REPOSITORY}" > "$RUNNER_TEMP/dependabot-release-repository.json"',
        'gh api "repos/${DEPENDENCY_REPOSITORY}/releases/tags/${CANDIDATE_TAG}" > "$RUNNER_TEMP/dependabot-release.json"',
        'gh api --paginate --slurp "repos/${TARGET_REPOSITORY}/pulls/${PR_NUMBER}/files?per_page=100"',
    ):
        require(
            forbidden not in block,
            f"Profile Quality PR-native Dependabot admission retained forbidden relay/authority/direct-singleton surface: {forbidden}",
        )

    ordered = (
        "- name: Checkout exact accepted-base trusted admission source",
        "- name: Set up Python",
        "- name: Verify resolved Python runtime",
        "- name: Verify exact accepted-base governed read transport identity",
        'test "$(git -C trusted-base rev-parse HEAD:scripts/automation_github_read.py)" = "1b779bcea0acd290826fef8f60fd01480113a31a"',
        'test "$(git -C trusted-base rev-parse HEAD:scripts/automation_github_repository_read.py)" = "12acd01e53c84558617e868e9f3489f9770c85d8"',
        'test "$(git -C trusted-base rev-parse HEAD:scripts/automation_github_paginated_read.py)" = "03c48844349950a1396c9b95290091076966226e"',
        "- name: Prove exact PR-native Dependabot context",
        'python3 trusted-base/scripts/automation_github_read.py "repos/${TARGET_REPOSITORY}/pulls/${PR_NUMBER}" > "$RUNNER_TEMP/dependabot-pr.json"',
        'validate_dependabot_pr_object "$PR"',
        'MAIN_REF_RESPONSE="$(python3 trusted-base/scripts/automation_github_read.py "repos/${TARGET_REPOSITORY}/git/ref/heads/main")"',
        'validate_git_ref_object "$MAIN_REF_RESPONSE" "refs/heads/main" "$BASE_SHA"',
        'HEAD_REF_RESPONSE="$(python3 trusted-base/scripts/automation_github_read.py "repos/${TARGET_REPOSITORY}/git/ref/heads/${HEAD_REF}")"',
        'validate_git_ref_object "$HEAD_REF_RESPONSE" "refs/heads/${HEAD_REF}" "$HEAD_SHA"',
        'BASE_GATE="$(python3 trusted-base/scripts/automation_github_read.py "repos/${TARGET_REPOSITORY}/contents/.github/workflows/profile-quality.yml?ref=${BASE_SHA}")"',
        'HEAD_GATE="$(python3 trusted-base/scripts/automation_github_read.py "repos/${TARGET_REPOSITORY}/contents/.github/workflows/profile-quality.yml?ref=${HEAD_SHA}")"',
        'validate_contents_file_object "$BASE_GATE" ".github/workflows/profile-quality.yml"',
        'validate_contents_file_object "$HEAD_GATE" ".github/workflows/profile-quality.yml"',
        'if [ "$BASE_GATE_BLOB" != "$HEAD_GATE_BLOB" ]; then',
        "- name: Checkout exact Dependabot candidate as inert data",
        "- name: Verify exact accepted-base admission source identity",
        "- name: Fetch exact candidate release evidence",
        'python3 trusted-base/scripts/automation_github_paginated_read.py "repos/${TARGET_REPOSITORY}/pulls/${PR_NUMBER}/files?per_page=100" > "$RUNNER_TEMP/dependabot-file-pages.json"',
        "python3 trusted-base/scripts/workflow_capability_api_collection.py files",
        "python3 trusted-base/scripts/dependabot_controller.py probe",
        'git ls-remote --tags "https://github.com/${DEPENDENCY_REPOSITORY}.git" "refs/tags/${CANDIDATE_TAG}" "refs/tags/${CANDIDATE_TAG}^{}"',
        'python3 trusted-base/scripts/automation_github_repository_read.py "repos/${DEPENDENCY_REPOSITORY}" > "$RUNNER_TEMP/dependabot-release-repository.json"',
        'python3 trusted-base/scripts/automation_github_read.py "repos/${DEPENDENCY_REPOSITORY}/releases/tags/${CANDIDATE_TAG}" > "$RUNNER_TEMP/dependabot-release.json"',
        "python3 trusted-base/scripts/dependabot_release.py",
        "- name: Evaluate exact accepted-base semantic admission",
        "python3 trusted-base/scripts/dependabot_capability_admission.py",
        'echo "Exact accepted-base PR-native Dependabot semantic admission passed without cross-run proof polling."',
    )
    cursor = -1
    for fragment in ordered:
        position = block.index(fragment, cursor + 1)
        require(position > cursor, f"Profile Quality PR-native admission ordering changed: {fragment}")
        cursor = position

def validate_epoch_candidate_hydration(controller: str, capability: str) -> None:
    """Require both trusted readers to materialize the byte-exact derived source epoch."""
    for label, source, required in (
        ("controller", controller,
         "printf '%s\\n' scripts/dependabot_artifact_reconciliation.py scripts/profile-stats-source-epoch-v1.json"),
        ("capability-admission", capability,
         "printf '%s\\n' scripts/validate-privileged-workflow-identity.py scripts/profile-stats-source-epoch-v1.json"),
    ):
        require(source.count(required) == 1,
                f"{label}: candidate Git-blob hydration omitted the derived Profile Stats source epoch")


def validate_native_dependabot_rebase_marker(controller: str) -> None:
    """Keep GitHub's documented native rebase recovery on trusted generated commits."""
    exact_message = (
        "--arg message 'Reconcile exact attested Dependabot Action governance "
        "[dependabot skip]'"
    )
    require(controller.count(exact_message) == 1,
            "controller reconciliation commit must allow Dependabot-native rebase")
    require(controller.count("[dependabot skip]") == 1,
            "controller contains unexpected duplicate native-rebase skip markers")
    require(controller.index(exact_message) <
            controller.index('gh api --include --method POST "repos/${TARGET_REPOSITORY}/git/commits"'),
            "native rebase marker must be bound to the immutable Git commit payload")


def self_test_native_dependabot_rebase_marker(controller: str) -> None:
    validate_native_dependabot_rebase_marker(controller)
    tampered = controller.replace(" [dependabot skip]", "", 1)
    try:
        validate_native_dependabot_rebase_marker(tampered)
    except ValueError:
        pass
    else:
        raise ValueError("controller accepted a reconciliation commit without Dependabot-native rebase")


def validate_trusted_reference_hydration(controller: str) -> None:
    """Reject process substitution that silently swallows a trusted Python import failure."""
    capability = (ROOT / ".github/workflows/capability-admission.yml").read_text(encoding="utf-8")
    validate_epoch_candidate_hydration(controller, capability)
    # Regression: the live #1657 reconciled branch had a correct epoch Git blob,
    # but the controller's path allowlist silently omitted it from candidate reads.
    omitted = controller.replace(" scripts/profile-stats-source-epoch-v1.json", "", 1)
    try:
        validate_epoch_candidate_hydration(omitted, capability)
    except ValueError:
        pass
    else:
        raise ValueError("epoch candidate hydration regression accepted missing exact blob path")
    for label, source, inventory in (
        ("controller", controller, "FETCH_PATHS"),
        ("capability-admission", capability, "SUPPLEMENTAL_PATHS"),
    ):
        import_marker = (
            'REFERENCE_PATHS="$(PYTHONPATH="$GITHUB_WORKSPACE/scripts" python3 -c '
            "'import dependabot_artifact_reconciliation as reconciler; "
            "print(*reconciler.REFERENCE_SOURCES, sep=chr(10))')\""
        )
        nonempty_marker = 'test -n "$REFERENCE_PATHS"'
        mapfile_marker = f"mapfile -t {inventory} < <("
        require(source.count(import_marker) == 1,
                f"{label}: trusted artifact references must be imported synchronously")
        require(source.count(nonempty_marker) == 1,
                f"{label}: trusted artifact reference output must be nonempty")
        require(source.count(mapfile_marker) == 1,
                f"{label}: canonical inventory mapfile changed")
        require(source.count("printf '%s\\n' \"$REFERENCE_PATHS\"") == 1,
                f"{label}: trusted artifact references were omitted from candidate inventory")
        require(
            source.index(import_marker) < source.index(nonempty_marker)
            < source.index(mapfile_marker)
            < source.index("printf '%s\\n' \"$REFERENCE_PATHS\""),
            f"{label}: import must complete before process substitution starts",
        )
        require("python3 -c 'import dependabot_artifact_reconciliation" not in
                source[source.index(mapfile_marker):source.index(mapfile_marker) + 1050],
                f"{label}: process substitution must not conceal Python import errors")

    # Regression: the exact silent-failure shape from live controller run 38655020728.
    broken = controller.replace(
        'REFERENCE_PATHS="$(PYTHONPATH="$GITHUB_WORKSPACE/scripts" python3 -c ',
        'REFERENCE_PATHS="$(python3 -c ', 1,
    )
    try:
        validate_trusted_reference_hydration_single_controller(broken)
    except ValueError:
        pass
    else:
        raise ValueError("trusted hydration regression accepted unqualified Python imports")


def validate_trusted_reference_hydration_single_controller(text: str) -> None:
    require(
        'REFERENCE_PATHS="$(PYTHONPATH="$GITHUB_WORKSPACE/scripts" python3 -c ' in text,
        "trusted inventory Python must use reviewed scripts module root",
    )


def validate_isolated_rebase_main_push_wake_contract(text: str) -> None:
    """Fail closed if the extra wake can be reached from PRs or stale/non-main CI."""
    anchor = "  workflow_rebase:\n"
    require(text.count(anchor) == 1, "isolated rebase job anchor changed")
    section = text[text.index(anchor):]
    guard = "github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main') || (github.event_name == 'workflow_run' && github.ref == 'refs/heads/main' && github.event.workflow_run.event == 'push' && github.event.workflow_run.head_branch == 'main' && github.event.workflow_run.head_repository.full_name == github.repository && github.event.workflow_run.conclusion == 'success' && github.event.workflow_run.head_sha == github.sha && (github.event.workflow_run.name == 'Profile quality' || github.event.workflow_run.name == 'CodeQL'))"
    line = f"    if: {guard}"
    require(section.splitlines().count(line) == 1
            and section.index(line) < section.index("    name: trusted-dependabot-workflow-rebase"),
            "isolated rebase main-push wake must bind exact event/repo/sha/success")
    require("    environment: ruleset-admin-identity\n" in section
            and "    permissions:\n      contents: read\n      pull-requests: read\n" in section
            and "      group: dependabot-codeql-controller\n" in section,
            "isolated rebase lost existing environment, read-only job permissions or concurrency")


def self_test_isolated_rebase_main_push_wake_contract(text: str) -> None:
    validate_isolated_rebase_main_push_wake_contract(text)
    start = text.index("  workflow_rebase:\n")
    section = text[start:]
    for marker in (
        "github.ref == 'refs/heads/main'",
        "github.event.workflow_run.event == 'push'",
        "github.event.workflow_run.head_branch == 'main'",
        "github.event.workflow_run.head_repository.full_name == github.repository",
        "github.event.workflow_run.conclusion == 'success'",
        "github.event.workflow_run.head_sha == github.sha",
        "github.event.workflow_run.name == 'Profile quality'",
        "github.event.workflow_run.name == 'CodeQL'",
    ):
        require(marker in section, f"isolated rebase negative fixture anchor missing: {marker}")
        drift = text[:start] + section.replace(marker, "true", 1)
        try:
            validate_isolated_rebase_main_push_wake_contract(drift)
        except ValueError:
            pass
        else:
            raise ValueError(f"isolated rebase accepted weakened workflow_run guard: {marker}")



def validate_isolated_rebase_supersession_boundary(text: str) -> None:
    """An old main wake may exit only with verified read-only supersession."""
    require(text.count("  workflow_rebase:\n") == 1, "isolated rebase section changed")
    section = text.split("  workflow_rebase:\n", 1)[1]
    markers = (
        'CHECKED_OUT_MAIN_SHA="$(git rev-parse HEAD)"',
        'test "$(git rev-parse HEAD:scripts/automation_github_read.py)" = "1b779bcea0acd290826fef8f60fd01480113a31a"',
        'if [ "$CHECKED_OUT_MAIN_SHA" != "$TRUSTED_MAIN_SHA" ]; then',
        '"repos/${REPOSITORY}/git/ref/heads/main" > "$RUNNER_TEMP/workflow-rebase-superseded-main.json"',
        '"repos/${REPOSITORY}/compare/${TRUSTED_MAIN_SHA}...${CHECKED_OUT_MAIN_SHA}"',
        '"repos/${REPOSITORY}/pulls?state=open&per_page=100" > "$RUNNER_TEMP/workflow-rebase-superseded-prs.json"',
        "from dependabot_workflow_rebase_admission import verify_superseded_main_noop",
        "verify_superseded_main_noop(",
        "comparison=read(sys.argv[5]), open_prs=read(sys.argv[6]))",
        'echo "Authenticated superseded old-main rebase wake; no stale native candidate and no App token issued."',
        'exit 0\n          fi\n          python3 scripts/automation_github_read.py "repos/${REPOSITORY}/git/ref/heads/main"',
        'KEY="$RUNNER_TEMP/workflow-rebase-key.pem"',
        'GH_TOKEN="$APP_JWT" gh api',
        'GH_TOKEN="$WORKFLOW_TOKEN" gh api --include graphql',
    )
    for marker in markers:
        require(section.count(marker) == 1,
                f"isolated stale-main rebase proof anchor changed: {marker[:70]}")
    require([section.index(marker) for marker in markers] ==
            sorted(section.index(marker) for marker in markers),
            "isolated rebase token minted or mutation reached before no-op proof")
    require("      - name: Checkout exact main for isolated App authority" in section
            and "          ref: main" in section
            and '          test "$GITHUB_REF" = "refs/heads/main"' in section
            and '          test "$REPOSITORY" = "$GITHUB_REPOSITORY"' in section,
            "isolated supersession lost authenticated checkout/main source")


def self_test_isolated_rebase_supersession_boundary(text: str) -> None:
    validate_isolated_rebase_supersession_boundary(text)
    for old, new in (
        ('if [ "$CHECKED_OUT_MAIN_SHA" != "$TRUSTED_MAIN_SHA" ]; then',
         'if [ "$CHECKED_OUT_MAIN_SHA" = "$TRUSTED_MAIN_SHA" ]; then'),
        ('"repos/${REPOSITORY}/compare/${TRUSTED_MAIN_SHA}...${CHECKED_OUT_MAIN_SHA}"',
         '"repos/${REPOSITORY}/compare/main...main"'),
        ("from dependabot_workflow_rebase_admission import verify_superseded_main_noop",
         "from dependabot_workflow_rebase_admission import select_stale_native_pr"),
        ("comparison=read(sys.argv[5]), open_prs=read(sys.argv[6]))",
         "comparison={}, open_prs=[])"),
        ('KEY="$RUNNER_TEMP/workflow-rebase-key.pem"',
         'KEY="$(echo fabricated)"'),
    ):
        require(text.count(old) == 1, "isolated supersession negative fixture changed")
        try:
            validate_isolated_rebase_supersession_boundary(text.replace(old, new, 1))
        except ValueError:
            pass
        else:
            raise ValueError("isolated supersession proof accepted control-order bypass")



def validate_governance(text: str) -> None:
    for phrase in (
        "## Dependency update automation",
        ".github/dependabot.yml",
        "exact commit SHA",
        "separate pull request",
        "actions/attest",
        "actions/checkout",
        "shinpr/github-profile-stats",
        "Dependency review / dependency-review",
        "delegated Dependabot CodeQL",
        "workflow_run liveness",
        "newly advanced base",
        "stale native Dependabot PR",
        "eventual-consistency recovery trigger",
        "dependabot-dispatch-codeql",
        "candidate bytes as data",
        "static trusted `main`",
        "Dependabot alerts",
        "SHA-pinned GitHub Actions",
        "Profile quality / validate-contracts",
        "Profile quality / integration-pinned-upstream",
    ):
        require(phrase in text, f"Dependabot governance documentation is missing: {phrase}")


def self_test_discovery_policy() -> None:
    """Retain weekend discovery and a scanner-only cooldown exemption."""
    validate_dependabot(EXPECTED_DEPENDABOT)
    for clause in (
        '      interval: "cron"\n      cronjob: "0 9 * * *"\n',
        '      timezone: "America/New_York"\n',
        '      default-days: 7\n      exclude:\n        - "github/codeql-action/*"\n',
        '    rebase-strategy: "auto"\n',
        '    open-pull-requests-limit: 10\n',
    ):
        require(EXPECTED_DEPENDABOT.count(clause) == 1,
                "canonical scanner discovery contract lost a reviewed policy clause")
    mutations = (
        ('interval: "cron"', 'interval: "daily"'),
        ('interval: "cron"', 'interval: "weekly"'),
        ('0 9 * * *', '0 9 * * 1-5'),
        ('0 9 * * *', '0 9 * * 1'),
        ('America/New_York', 'UTC'),
        ('directory: "/"', 'directory: "/other"'),
        ('package-ecosystem: "github-actions"', 'package-ecosystem: "npm"'),
        ('default-days: 7', 'default-days: 0'),
        ('default-days: 7', 'default-days: true'),
        ('      exclude:\n        - "github/codeql-action/*"', '      exclude:\n        - "*"'),
        ('      exclude:\n        - "github/codeql-action/*"', '      include:\n        - "github/codeql-action/*"'),
        ('      exclude:\n        - "github/codeql-action/*"\n', ''),
        ('      exclude:\n', '      exclude:\n        - "actions/*"\n'),
        ('    rebase-strategy: "auto"', '    rebase-strategy: "disabled"'),
        ('    rebase-strategy: "auto"', '    target-branch: stale\n    rebase-strategy: "auto"'),
        ('open-pull-requests-limit: 10', 'open-pull-requests-limit: 0'),
        ('    schedule:\n', '    schedule:\n    schedule:\n'),
        ('    cooldown:\n', '    cooldown:\n    cooldown:\n'),
        ('    cooldown:\n', '    # cooldown:\n'),
        ('    cooldown:\n', '    cooldown: &hidden\n'),
        ('updates:\n', 'updates: []\nupdates:\n'),
        ('    groups:\n', '    <<: *hidden\n    groups:\n'),
        ('codeql-action-release:', 'unreviewed-group:'),
        ('applies-to: version-updates', 'applies-to: security-updates'),
    )
    for before, after in mutations:
        require(before in EXPECTED_DEPENDABOT, "discovery mutation anchor disappeared")
        changed = EXPECTED_DEPENDABOT.replace(before, after, 1)
        require(changed != EXPECTED_DEPENDABOT, "discovery fixture was not mutated")
        try:
            validate_dependabot(changed)
        except ValueError as exc:
            require("canonical GitHub-Actions-only policy" in str(exc),
                    "discovery mutation failed at an unexpected boundary")
        else:
            fail("scanner discovery self-test accepted unsafe schedule/cooldown/scope drift")


def self_test() -> None:
    self_test_discovery_policy()
    api_collection_self_test()
    pin_diff_self_test()
    pr_identity_self_test()
    admission_self_test()
    reconciliation_self_test()
    release_self_test()
    approval_comment_self_test()
    controller_self_test()
    rebase_permission_self_test()
    artifact_reconciliation_self_test()
    release_closure_simulation_self_test()
    artifact_delegation_contract_self_test()
    admission_proof_self_test()
    capability_admission_self_test()
    good_sha = "a" * 40
    observed = validate_uses_text(
        f"steps:\n  - uses: actions/checkout@{good_sha} # v7\n  - uses : ./.github/actions/local\n  - 'uses' : actions/setup-python@{good_sha} # v6\n",
        "self-test-good.yml",
    )
    require(
        observed == {"actions/checkout", "actions/setup-python"},
        "Action-pin self-test failed to identify immutable external actions",
    )

    for bad, expected in (
        ("steps:\n  - uses: actions/checkout@v7\n", "exact 40-character commit SHA"),
        ("steps:\n  - uses : docker://alpine:3.22\n", "external Docker action"),
        ("steps:\n  - \"uses\" : owner/repo\n", "repository@commit syntax"),
    ):
        try:
            validate_uses_text(bad, "self-test-bad.yml")
        except ValueError as exc:
            require(expected in str(exc), f"Action-pin self-test rejected input for the wrong reason: {exc}")
        else:
            fail(f"Action-pin self-test accepted forbidden reference: {bad.strip()}")


def self_test_profile_quality_setup_python_pin_gate(text: str) -> None:
    """Only native signed bot releases may change approved Profile Quality Action pins."""
    start = text.index("\n  dependabot_admission:")
    end = text.index("\n  governed_bot_review:", start)
    block = text[start:end]
    allowed = 'if action not in {"actions/upload-artifact", "actions/download-artifact", "actions/setup-python", "actions/dependency-review-action"}:'
    require(block.count(allowed) == 1, "native signed setup-python allowed actions changed")
    guards = (
        'test "$PR_AUTHOR" = "dependabot[bot]"',
        'test "$HEAD_REPOSITORY" = "$TARGET_REPOSITORY"',
        'test "$BASE_REF" = "main"',
        'validate_dependabot_pr_object "$PR"',
        'validate_git_ref_object "$MAIN_REF_RESPONSE" "refs/heads/main" "$BASE_SHA"',
        'old = parse_uses(before, f"base:{number}")',
        'new = parse_uses(after, f"head:{number}")',
        'lock = load_action_lock(Path("trusted-base/.github/action-lock.json"))',
        'new["action"] != action or old["prefix"] != new["prefix"]',
        'lock[action]["sha"] == old["sha"]',
        'lock[action]["tag"] == old["tag"]',
        'compare_semver(new["tag"], old["tag"]) > 0',
        'python3 trusted-base/scripts/dependabot_capability_admission.py',
    )
    for guard in guards:
        require(guard in block, f"signed native setup-python proof lost: {guard}")
    require(block.index('validate_dependabot_pr_object "$PR"') <
            block.index(allowed) <
            block.index("- name: Evaluate exact accepted-base semantic admission"),
            "native action gate escaped bot identity or independent admission")
    for illegal in ("actions/checkout", "actions/cache"):
        require(allowed.replace("actions/setup-python", illegal) not in block,
                "native setup-python provisional gate expanded to unrelated Action")


def self_test_profile_quality_signed_repository_inventory(text: str) -> None:
    """Only the reviewed official signed Action repositories may enter release proof."""
    begin = text.index("\n  dependabot_admission:")
    end = text.index("\n  governed_bot_review:", begin)
    block = text[begin:end]
    signed_case = "github/codeql-action|actions/upload-artifact|actions/download-artifact|actions/setup-python|actions/dependency-review-action) ;;"
    require(block.count(signed_case) == 1,
            "native signed release repository inventory changed")
    guards = (
        'DEPENDENCY_REPOSITORY="$(jq -r .dependencyRepository "$RUNNER_TEMP/dependabot-probe.json")"',
        'CANDIDATE_TAG="$(jq -r .after.tag "$RUNNER_TEMP/dependabot-probe.json")"',
        'CANDIDATE_SHA="$(jq -r .after.sha "$RUNNER_TEMP/dependabot-probe.json")"',
        'case "$DEPENDENCY_REPOSITORY" in',
        'git ls-remote --tags "https://github.com/${DEPENDENCY_REPOSITORY}.git"',
        'python3 trusted-base/scripts/dependabot_release.py',
        'python3 trusted-base/scripts/dependabot_capability_admission.py',
    )
    for marker in guards:
        require(marker in block, f"native signed release proof lost: {marker}")
    require(block.index('case "$DEPENDENCY_REPOSITORY" in') <
            block.index(signed_case) <
            block.index('git ls-remote --tags "https://github.com/${DEPENDENCY_REPOSITORY}.git"') <
            block.index("python3 trusted-base/scripts/dependabot_release.py") <
            block.index("python3 trusted-base/scripts/dependabot_capability_admission.py"),
            "native signed release proof ordering changed")
    for rogue in ("actions/checkout", "actions/cache", "thirdparty/random-action"):
        changed = block.replace(signed_case, signed_case.replace("actions/setup-python", rogue), 1)
        require(signed_case not in changed,
                "native signed release allowlist negative fixture remained unchanged")


def self_test_profile_quality_native_bytecode_guard(text: str) -> None:
    """Prevent a native bot PR from hiding a default-bytecode clean-tree failure."""
    guard = 'PYTHONPATH="$GITHUB_WORKSPACE/trusted-base/scripts" python3 -B - \\'
    unsafe = 'PYTHONPATH="$GITHUB_WORKSPACE/trusted-base/scripts" python3 - \\'
    require(text.count(guard) == 1, "PR-native clean-checkout guard fixture changed")
    validate_quality_contract(text)
    weakened = text.replace(guard, unsafe, 1)
    require(weakened != text, "PR-native clean-checkout negative fixture did not mutate")
    try:
        validate_quality_contract(weakened)
    except ValueError as exc:
        require(
            "must disable bytecode writes" in str(exc),
            f"PR-native bytecode negative fixture failed at wrong trust boundary: {exc}",
        )
    else:
        raise ValueError("PR-native admission accepted untracked bytecode generation")


def main() -> int:
    try:
        for path in (DEPENDABOT, QUALITY, CONTROLLER, GOVERNANCE, APPROVAL_COMMENT_HELPER):
            require(path.is_file(), f"Dependabot governance input is missing: {path.relative_to(ROOT)}")

        self_test()
        validate_dependabot(DEPENDABOT.read_text(encoding="utf-8"))
        validate_all_workflow_pins()
        controller_text = CONTROLLER.read_text(encoding="utf-8")
        validate_controller_wake_contract(controller_text)
        self_test_isolated_rebase_main_push_wake_contract(controller_text)
        self_test_isolated_rebase_supersession_boundary(controller_text)
        self_test_controller_wake_affinity_contract(controller_text)
        self_test_controller_scheduled_fairness_contract(controller_text)
        self_test_controller_native_rebase_permission_defer_contract(controller_text)
        validate_trusted_reference_hydration(controller_text)
        self_test_native_dependabot_rebase_marker(controller_text)
        validate_controller_read_ref_response_contract(controller_text)
        validate_controller_protected_workflow_evidence_contract(controller_text)
        self_test_controller_workflow_run_approval_status(controller_text)
        self_test_controller_profile_review_deadlock_contract(controller_text)
        validate_controller_pr_response_contract(controller_text)
        self_test_controller_update_branch_status_contract(controller_text)
        self_test_controller_reviewer_request_status(controller_text)
        validate_controller_collection_contract(controller_text)
        validate_controller_required_check_snapshot_contract(controller_text)
        self_test_controller_latest_check_proof(controller_text)
        validate_reviewer_latest_check_proof()
        latest_authentic_checks_self_test()
        self_test_controller_delegated_proof_collection_contract(controller_text)
        validate_controller_residual_read_transport_contract(controller_text)
        validate_controller_git_read_response_contract(controller_text)
        validate_controller_git_mutation_response_contract(controller_text)
        self_test_controller_git_mutation_status_contract(controller_text)
        self_test_controller_repository_dispatch_status(controller_text)
        self_test_controller_workflow_dispatch_status(controller_text)
        validate_dispatch_codeql_static_checkout_contract(controller_text)
        self_test_dispatch_codeql_static_checkout_contract(controller_text)
        validate_release_resolution_parity_contract(controller_text)
        validate_validation_contract_provenance_token_contract(controller_text)
        self_test_validation_contract_provenance_token_contract(controller_text)
        self_test_controller_merge_success_response_contract(controller_text)
        self_test_controller_approval_comment_contract(controller_text)
        validate_approval_comment_helper_contract(APPROVAL_COMMENT_HELPER.read_text(encoding="utf-8"))
        self_test_profile_quality_native_bytecode_guard(QUALITY.read_text(encoding="utf-8"))
        self_test_profile_quality_setup_python_pin_gate(QUALITY.read_text(encoding="utf-8"))
        self_test_profile_quality_signed_repository_inventory(QUALITY.read_text(encoding="utf-8"))
        validate_governance(GOVERNANCE.read_text(encoding="utf-8"))

        print(
            "Dependabot governance validation passed: canonical discovery/grouping remains locked; exact native bot identity, "
            "atomic single-repository pin closure, forward SemVer, public release tag-to-SHA provenance, deterministic governance "
            "reconciliation, fail-closed wake/ref, pull-list, singleton PR/update, exact HTTP-201-validated reviewer requests, and candidate Git read response evidence, fail-closed paginated PR/file collection evidence, fail-closed Git mutation response topology with exact HTTP-201/200 transport proof, exact HTTP-201-validated protected-run approvals, exact HTTP-204-validated repository and workflow dispatches, mirrored canonical/delegated public release reproof, typed terminal merge success evidence with exact HTTP-204-validated post-merge CodeQL dispatch, trusted-actor exact HTTP-201-validated automation-approval comment evidence, delegated CodeQL-only capability admission, single-snapshot exact protected checks, governed residual collection/snapshot reads, and exact-head merge are all "
            "self-tested while every external action remains pinned to one immutable commit SHA."
        )
        return 0
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
