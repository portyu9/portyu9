#!/usr/bin/env python3
"""Exact byte and trust-boundary contract for trusted capability admission."""
from __future__ import annotations

import hashlib
from pathlib import Path

import automation_pr_closing_directive_guard

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github/workflows/capability-admission.yml"
CLOSING_GUARD = ROOT / "scripts/automation_pr_closing_directive_guard.py"
EXPECTED_GIT_BLOB = "53a504ccb40f839a6643495ee8a240bb8f87f659"
EXPECTED_CLOSING_GUARD_GIT_BLOB = "f006aba7f00e860039b1c0f5f5372ab69eb06406"
CHECKOUT = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1"
SETUP_PYTHON = "actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0"

ORDINARY_EVALUATOR = """            python3 scripts/workflow_capability_admission.py \\
              candidate-capability-source \\
              --candidate-tree-sha "$TREE_SHA" \\
              > capability-admission.json
"""
DEPENDABOT_EVALUATOR = """            python3 scripts/dependabot_capability_admission.py \\
              candidate-capability-source \\
              --candidate-tree-sha "$TREE_SHA" \\
              --pr "$RUNNER_TEMP/dependabot-pr.json" \\
              --expected-head-sha "$HEAD_SHA" \\
              --resolved-release dependabot-release-identity.json \\
              --changed-paths dependabot-changed-paths.txt \\
              > capability-admission.json
"""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def git_blob_sha(data: bytes) -> str:
    header = f"blob {len(data)}\0".encode("ascii")
    return hashlib.sha1(header + data).hexdigest()  # noqa: S324 - Git object identity is SHA-1 by protocol.


def validate_text(text: str) -> None:
    require(text.startswith("name: Capability admission\n\non:\n  pull_request_target:\n"),
            "trusted capability admission trigger identity changed")
    for event_type in ("opened", "reopened", "synchronize", "ready_for_review", "edited"):
        require(text.count(f"      - {event_type}\n") == 1,
                f"trusted capability admission event type changed: {event_type}")
    require(
        "  repository_dispatch:\n    types:\n      - codeql-autofix-admission\n      - dependabot-admission\n" in text,
        "trusted capability admission repository_dispatch trigger changed",
    )
    require('  schedule:\n    - cron: "*/5 * * * *"\n' in text,
            "trusted capability admission scheduled Spotlight recovery trigger changed")
    require("workflow_run:" not in text,
            "trusted capability admission retained forbidden workflow_run authority")

    workflow_permissions = (
        "permissions:\n"
        "  actions: read\n"
        "  checks: write\n"
        "  contents: read\n"
        "  pull-requests: read\n"
    )
    job_permissions = (
        "    permissions:\n"
        "      actions: read\n"
        "      checks: write\n"
        "      contents: read\n"
        "      pull-requests: read\n"
    )
    require(text.count(workflow_permissions) == 1,
            "trusted capability admission workflow permission set changed")
    require(text.count(job_permissions) == 1,
            "trusted capability admission job permission set changed")
    for forbidden in (
        "contents: write", "actions: write", "pull-requests: write", "security-events: write",
        "id-token: write", "attestations: write", "--method PUT", "--method PATCH", "--method DELETE",
        "curl ", "wget ",
    ):
        require(forbidden not in text, f"trusted capability admission acquired forbidden authority: {forbidden}")
    require(text.count("--method POST") == 1,
            "trusted capability admission write-call count changed")

    require(text.count(f"uses: {CHECKOUT}") == 1,
            "trusted capability admission checkout pin changed")
    require(text.count(f"uses: {SETUP_PYTHON}") == 1,
            "trusted capability admission Python setup pin changed")
    require("ref: main" in text,
            "trusted capability admission no longer checks out static trusted main")
    require('run: test "$(git rev-parse HEAD)" = "$BASE_SHA"' in text,
            "trusted capability admission no longer re-proves the exact checked-out base SHA")
    require("persist-credentials: false" in text and "fetch-depth: 1" in text,
            "trusted capability admission checkout boundary changed")
    checkout_pos = text.index("- name: Checkout static trusted main")
    setup_pos = text.index("- name: Set up Python")
    runtime_pos = text.index("- name: Verify resolved Python runtime")
    governed_identity_pos = text.index("- name: Verify exact governed read transport identity")
    bind_pos = text.index("- name: Bind exact candidate context")
    spotlight_parser_pos = text.find(
        "python3 scripts/workflow_capability_api_collection.py pull-requests",
        bind_pos,
    )
    exact_base_pos = text.index("- name: Verify exact trusted base checkout", bind_pos)
    if spotlight_parser_pos >= 0:
        require(
            checkout_pos < setup_pos < runtime_pos < governed_identity_pos < bind_pos < spotlight_parser_pos < exact_base_pos,
            "trusted capability admission bootstrap ordering regressed",
        )
    require("ref: ${{ github.event.pull_request.head.sha }}" not in text and
            "ref: ${{ steps.candidate.outputs.head_sha }}" not in text,
            "trusted capability admission must never checkout candidate code")
    for forbidden_execution in (
        "python3 candidate-capability-source", "source candidate-capability-source", "bash candidate-capability-source",
    ):
        require(forbidden_execution not in text,
                "trusted capability admission must never execute candidate-controlled code")

    for binding in (
        "GH_TOKEN: ${{ github.token }}",
        "EVENT_NAME: ${{ github.event_name }}",
        "TARGET_REPOSITORY: ${{ github.repository }}",
        'PR="$(jq -c \'.pull_request\' "$GITHUB_EVENT_PATH")"',
        'ACTION="$(jq -r \'.action // ""\' "$GITHUB_EVENT_PATH")"',
        'test "$(git rev-parse HEAD:scripts/automation_github_read.py)" = "1b779bcea0acd290826fef8f60fd01480113a31a"',
        'test "$(git rev-parse HEAD:scripts/automation_github_repository_read.py)" = "12acd01e53c84558617e868e9f3489f9770c85d8"',
        'test "$(git rev-parse HEAD:scripts/automation_github_paginated_read.py)" = "03c48844349950a1396c9b95290091076966226e"',
        'test "$(git rev-parse HEAD:scripts/automation_github_artifact_download.py)" = "4e718d6268182d351e5913051206366e6eccd566"',
        'python3 scripts/automation_github_read.py "repos/${TARGET_REPOSITORY}/git/ref/heads/main"',
        'python3 scripts/automation_github_read.py "repos/${TARGET_REPOSITORY}/git/commits/${HEAD_SHA}"',
        'python3 scripts/automation_github_read.py "repos/${HEAD_REPOSITORY}/git/trees/${TREE_SHA}?recursive=1"',
        'python3 scripts/workflow_capability_tcb.py select',
        'TREE_SHA="$(cat candidate-capability-source/.candidate-tree-sha)"',
    ):
        require(binding in text, f"trusted capability admission identity binding changed: {binding}")

    identity_pos = text.index("- name: Verify exact governed read transport identity")
    identity_end = text.index("- name: Bind exact candidate context", identity_pos)
    identity_step = text[identity_pos:identity_end]
    expected_identity_run = (
        '- name: Verify exact governed read transport identity\n'
        '        run: |\n'
        '          set -euo pipefail\n'
        '          test "$(git rev-parse HEAD:scripts/automation_github_read.py)" = "1b779bcea0acd290826fef8f60fd01480113a31a"\n'
        '          test "$(git rev-parse HEAD:scripts/automation_github_repository_read.py)" = "12acd01e53c84558617e868e9f3489f9770c85d8"\n'
        '          test "$(git rev-parse HEAD:scripts/automation_github_paginated_read.py)" = "03c48844349950a1396c9b95290091076966226e"\n'
        '          test "$(git rev-parse HEAD:scripts/automation_github_artifact_download.py)" = "4e718d6268182d351e5913051206366e6eccd566"\n'
    )
    require(expected_identity_run in identity_step,
            "trusted Capability Admission governed-read identity commands must remain distinct shell lines")
    require("\\n          test " not in identity_step,
            "trusted Capability Admission governed-read identity block contains an escaped newline literal")

    bind_end = text.index("- name: Verify exact trusted base checkout", bind_pos)
    bind_step = text[bind_pos:bind_end]
    require(
        bind_step.count("python3 scripts/automation_github_read.py") == 11,
        "trusted Capability Admission candidate binding must use exactly eleven governed singleton GitHub reads",
    )
    preserved_pagination = (
        'python3 scripts/automation_github_paginated_read.py '
        '"repos/${TARGET_REPOSITORY}/pulls?state=open&base=main&per_page=100"'
    )
    require(
        bind_step.count("python3 scripts/automation_github_paginated_read.py") == 1
        and bind_step.count(preserved_pagination) == 1,
        "trusted Capability Admission candidate binding must use exactly one governed paginated GitHub collection",
    )
    require("gh api " not in bind_step,
            "trusted Capability Admission candidate binding regained direct gh api transport")
    for forbidden in (
        'PR="$(gh api "repos/${TARGET_REPOSITORY}/pulls/${PR_NUMBER}")"',
        'gh api "repos/${TARGET_REPOSITORY}/pulls/${PR_NUMBER}" > "$RUNNER_TEMP/dependabot-pr.json"',
        'MAIN_REF_RESPONSE="$(gh api "repos/${TARGET_REPOSITORY}/git/ref/heads/main")"',
        'HEAD_REF_RESPONSE="$(gh api "repos/${TARGET_REPOSITORY}/git/ref/heads/${HEAD_REF}")"',
        'CANDIDATE_COMMIT="$(gh api "repos/${TARGET_REPOSITORY}/git/commits/${HEAD_SHA}")"',
        'COMPARE="$(gh api "repos/${TARGET_REPOSITORY}/compare/${BASE_SHA}...${HEAD_SHA}")"',
        'GENERATED_REF_RESPONSE="$(gh api "repos/${TARGET_REPOSITORY}/git/ref/heads/generated")"',
        'README_CONTENTS_RESPONSE="$(gh api "repos/${TARGET_REPOSITORY}/contents/README.md?ref=${HEAD_SHA}")"',
    ):
        require(
            forbidden not in bind_step,
            f"trusted Capability Admission candidate binding regained direct singleton transport: {forbidden}",
        )

    closing_guard = (
        "python3 scripts/automation_pr_closing_directive_guard.py \\\n"
        "                --event \"$GITHUB_EVENT_PATH\" \\\n"
        "                --repository \"$TARGET_REPOSITORY\""
    )
    require(text.count(closing_guard) == 1,
            "trusted Capability Admission must run exactly one PR closing-directive guard")
    pull_target_case = text.index("            pull_request_target)")
    closing_guard_pos = text.index(closing_guard, pull_target_case)
    pull_event_consumer = text.index(
        "PR=\"$(jq -c '.pull_request' \"$GITHUB_EVENT_PATH\")\"",
        pull_target_case,
    )
    require(
        pull_target_case < closing_guard_pos < pull_event_consumer,
        "trusted PR closing-directive guard must run before ordinary PR metadata consumption",
    )

    for pr_schema_fragment in (
        'validate_api_pr_object() {',
        '--argjson number "$number"',
        '(.number | type == "number" and . == floor and . > 0 and . == $number) and',
        '(.user | (type == "object") and (.login | (type == "string") and length > 0)) and',
        '(.state == "open") and',
        '(.draft | type == "boolean") and',
        '(has("maintainer_can_modify") and (.maintainer_can_modify == null or (.maintainer_can_modify | type == "boolean"))) and',
        '(.base | type == "object" and',
        '(.head | type == "object" and',
        '(.repo | type == "object" and',
        '(.title | type == "string" and length > 0) and',
        'has("body") and',
        '(.body == null or (.body | type == "string"))',
        'ERROR: malformed CodeQL Autofix capability-admission PR evidence for #${PR_NUMBER}.',
        'ERROR: malformed delegated Dependabot capability-admission PR evidence for #${PR_NUMBER}.',
        'ERROR: malformed Spotlight capability-admission PR evidence for #${PR_NUMBER}.',
    ):
        require(
            pr_schema_fragment in text,
            f"trusted capability admission PR-object schema contract is missing: {pr_schema_fragment}",
        )
    schema_call = 'validate_api_pr_object "$PR" "$PR_NUMBER"'
    require(
        text.count(schema_call) == 3,
        "trusted capability admission must schema-validate exactly all three API-hydrated PR objects",
    )

    codeql_lane = text.index("codeql-autofix-admission)")
    codeql_fetch = text.index('PR="$(python3 scripts/automation_github_read.py "repos/${TARGET_REPOSITORY}/pulls/${PR_NUMBER}")"', codeql_lane)
    codeql_schema = text.index(schema_call, codeql_fetch)
    codeql_consumer = text.index('test "$(jq -r .state <<<"$PR")" = "open"', codeql_schema)
    require(
        codeql_fetch < codeql_schema < codeql_consumer,
        "trusted capability admission must validate CodeQL Autofix PR evidence before field consumption",
    )

    dependabot_lane = text.index("dependabot-admission)")
    dependabot_fetch = text.index(
        'python3 scripts/automation_github_read.py "repos/${TARGET_REPOSITORY}/pulls/${PR_NUMBER}" > "$RUNNER_TEMP/dependabot-pr.json"',
        dependabot_lane,
    )
    dependabot_assign = text.index('PR="$(cat "$RUNNER_TEMP/dependabot-pr.json")"', dependabot_fetch)
    dependabot_schema = text.index(schema_call, dependabot_assign)
    dependabot_consumer = text.index('test "$(jq -r .state <<<"$PR")" = "open"', dependabot_schema)
    require(
        dependabot_fetch < dependabot_assign < dependabot_schema < dependabot_consumer,
        "trusted capability admission must validate delegated Dependabot PR evidence before field consumption",
    )

    spotlight_lane = text.index("workflow_dispatch|schedule)")
    spotlight_fetch = text.index('PR="$(python3 scripts/automation_github_read.py "repos/${TARGET_REPOSITORY}/pulls/${PR_NUMBER}")"', spotlight_lane)
    spotlight_schema = text.index(schema_call, spotlight_fetch)
    spotlight_consumer = text.index('test "$(jq -r .number <<<"$PR")" = "$PR_NUMBER"', spotlight_schema)
    require(
        spotlight_fetch < spotlight_schema < spotlight_consumer,
        "trusted capability admission must validate Spotlight PR evidence before field consumption",
    )

    ref_schema_start = text.index("          validate_git_ref_object() {")
    ref_schema_end = text.index("          validate_readme_contents_object() {", ref_schema_start)
    ref_schema = text[ref_schema_start:ref_schema_end]
    for schema_fragment in (
        'local ref_json="$1" expected_ref="$2" expected_sha="${3:-}"',
        '(type == "object") and',
        '(.ref | type == "string" and . == $ref) and',
        '(.object | type == "object" and',
        '(.type | type == "string" and . == "commit") and',
        '(.sha | type == "string" and test("^[0-9a-f]{40}$"))) and',
        '($sha == "" or .object.sha == $sha)',
    ):
        require(
            schema_fragment in ref_schema,
            f"trusted capability admission Git-ref response schema changed: {schema_fragment}",
        )

    contents_schema_start = ref_schema_end
    contents_schema_end = text.index('          case "$EVENT_NAME" in', contents_schema_start)
    contents_schema = text[contents_schema_start:contents_schema_end]
    for schema_fragment in (
        'local contents_json="$1" expected_blob_sha="$2"',
        '(type == "object") and',
        '(.type | type == "string" and . == "file") and',
        '(.name | type == "string" and . == "README.md") and',
        '(.path | type == "string" and . == "README.md") and',
        '(.sha | type == "string" and test("^[0-9a-f]{40}$") and . == $blob) and',
        '(.size | type == "number" and . == floor and . >= 0) and',
        '(.encoding | type == "string" and . == "base64") and',
        '(.content | type == "string" and length > 0)',
    ):
        require(
            schema_fragment in contents_schema,
            f"trusted capability admission README Contents response schema changed: {schema_fragment}",
        )

    discovery_lane = text.index("workflow_dispatch|schedule)")
    discovery_ref_call = text.index(
        'MAIN_REF_RESPONSE="$(python3 scripts/automation_github_read.py "repos/${TARGET_REPOSITORY}/git/ref/heads/main")"',
        discovery_lane,
    )
    discovery_ref_schema = text.index(
        'validate_git_ref_object "$MAIN_REF_RESPONSE" "refs/heads/main" || {',
        discovery_ref_call,
    )
    discovery_ref_consume = text.index(
        'MAIN_SHA="$(jq -r .object.sha <<<"$MAIN_REF_RESPONSE")"',
        discovery_ref_call,
    )
    common_ref_call = text.index(
        'MAIN_REF_RESPONSE="$(python3 scripts/automation_github_read.py "repos/${TARGET_REPOSITORY}/git/ref/heads/main")"',
        discovery_ref_call + 1,
    )
    common_ref_schema = text.index(
        'validate_git_ref_object "$MAIN_REF_RESPONSE" "refs/heads/main" "$BASE_SHA" || {',
        common_ref_call,
    )
    common_ref_consume = text.index(
        'test "$(jq -r .object.sha <<<"$MAIN_REF_RESPONSE")" = "$BASE_SHA"',
        common_ref_call,
    )
    head_ref_call = text.index(
        'HEAD_REF_RESPONSE="$(python3 scripts/automation_github_read.py "repos/${TARGET_REPOSITORY}/git/ref/heads/${HEAD_REF}")"',
        common_ref_consume,
    )
    head_ref_schema = text.index(
        'validate_git_ref_object "$HEAD_REF_RESPONSE" "refs/heads/${HEAD_REF}" "$HEAD_SHA" || {',
        head_ref_call,
    )
    head_ref_consume = text.index(
        'test "$(jq -r .object.sha <<<"$HEAD_REF_RESPONSE")" = "$HEAD_SHA"',
        head_ref_call,
    )
    generated_ref_call = text.index(
        'GENERATED_REF_RESPONSE="$(python3 scripts/automation_github_read.py "repos/${TARGET_REPOSITORY}/git/ref/heads/generated")"',
        head_ref_consume,
    )
    generated_ref_schema = text.index(
        'validate_git_ref_object "$GENERATED_REF_RESPONSE" "refs/heads/generated" || {',
        generated_ref_call,
    )
    generated_ref_consume = text.index(
        'GENERATED_SHA="$(jq -r .object.sha <<<"$GENERATED_REF_RESPONSE")"',
        generated_ref_call,
    )
    require(
        discovery_ref_call < discovery_ref_schema < discovery_ref_consume
        < common_ref_call < common_ref_schema < common_ref_consume
        < head_ref_call < head_ref_schema < head_ref_consume
        < generated_ref_call < generated_ref_schema < generated_ref_consume,
        "trusted capability admission Git-ref schemas must precede scalar consumption",
    )

    readme_call = text.index(
        'README_CONTENTS_RESPONSE="$(python3 scripts/automation_github_read.py "repos/${TARGET_REPOSITORY}/contents/README.md?ref=${HEAD_SHA}")"',
        generated_ref_consume,
    )
    readme_schema = text.index(
        'validate_readme_contents_object "$README_CONTENTS_RESPONSE" "$README_BLOB_SHA" || {',
        readme_call,
    )
    readme_path_consume = text.index(
        'test "$(jq -r .path <<<"$README_CONTENTS_RESPONSE")" = "README.md"',
        readme_call,
    )
    readme_sha_consume = text.index(
        'test "$(jq -r .sha <<<"$README_CONTENTS_RESPONSE")" = "$README_BLOB_SHA"',
        readme_call,
    )
    readme_content_consume = text.index(
        'jq -r .content <<<"$README_CONTENTS_RESPONSE" \\',
        readme_call,
    )
    require(
        readme_call < readme_schema < readme_path_consume < readme_sha_consume < readme_content_consume,
        "trusted capability admission README Contents schema must precede scalar consumption",
    )
    require(
        "README_BLOB_SHA=\"$(jq -r '.files[0].sha' <<<\"$COMPARE\")\"" in text,
        "trusted capability admission README blob identity is no longer bound to typed compare evidence",
    )
    require(
        "malformed Capability Admission main-ref discovery evidence." in text
        and "malformed or stale Capability Admission main-ref evidence." in text
        and "malformed or mismatched Capability Admission Spotlight candidate-ref evidence." in text
        and "malformed Capability Admission generated-ref evidence." in text,
        "trusted capability admission Git-ref schema failures must remain visible",
    )
    require(
        "malformed or mismatched Capability Admission Spotlight README evidence." in text,
        "trusted capability admission README Contents schema failure must remain visible",
    )

    require(text.count(ORDINARY_EVALUATOR) == 1,
            "ordinary evaluator lost exact candidate tree binding")
    require(text.count(DEPENDABOT_EVALUATOR) == 1,
            "delegated evaluator lost exact candidate tree binding")

    for autofix_binding in (
        "codeql-autofix-admission)",
        '"codeql-autofix/alert-${ALERT_NUMBER}/run-${ORIGIN_RUN_ID}"',
        "python3 scripts/codeql_autofix_controller.py artifact",
        'test "$(jq -r .status origin-run.json)" = "in_progress"',
        'EXTERNAL_ID="codeql-autofix-admission:${ORIGIN_RUN_ID}:${PR_NUMBER}:${HEAD_SHA}"',
    ):
        require(autofix_binding in text,
                f"trusted capability admission Autofix proof changed: {autofix_binding}")

    autofix_step_start = text.index("      - name: Verify immutable Autofix controller provenance")
    autofix_step_end = text.index("\n      - name:", autofix_step_start + 8)
    autofix_step = text[autofix_step_start:autofix_step_end]
    require(
        autofix_step.count("python3 scripts/automation_github_read.py") == 2,
        "trusted Capability Admission Autofix provenance must use exactly two governed singleton JSON reads",
    )
    binary_zip = (
        "python3 scripts/automation_github_artifact_download.py "
        + "\\"
        + "\n            "
        + '"repos/${TARGET_REPOSITORY}/actions/artifacts/${ARTIFACT_ID}/zip"'
        + " "
        + "\\"
        + "\n            receipt.zip"
    )
    raw_binary_zip = 'gh api "repos/${TARGET_REPOSITORY}/actions/artifacts/${ARTIFACT_ID}/zip" > receipt.zip'
    require(
        autofix_step.count("python3 scripts/automation_github_artifact_download.py") == 1
        and autofix_step.count(binary_zip) == 1,
        "trusted Capability Admission Autofix provenance must use exactly one governed artifact ZIP read",
    )
    require(
        raw_binary_zip not in autofix_step and "gh api " not in autofix_step,
        "trusted Capability Admission Autofix provenance regained direct artifact ZIP transport",
    )
    for forbidden in (
        'gh api "repos/${TARGET_REPOSITORY}/actions/runs/${ORIGIN_RUN_ID}/artifacts?per_page=100" > artifacts.json',
        'gh api "repos/${TARGET_REPOSITORY}/actions/runs/${ORIGIN_RUN_ID}/attempts/${RECEIPT_ATTEMPT}" > origin-run.json',
    ):
        require(
            forbidden not in autofix_step,
            f"trusted Capability Admission Autofix provenance regained direct singleton JSON transport: {forbidden}",
        )

    artifact_list_call = (
        'python3 scripts/automation_github_read.py '
        '"repos/${TARGET_REPOSITORY}/actions/runs/${ORIGIN_RUN_ID}/artifacts?per_page=100" '
        '> artifacts.json'
    )
    artifact_select = "python3 scripts/codeql_autofix_controller.py artifact"
    artifact_id = 'ARTIFACT_ID="$(jq -r .id artifact.json)"'
    unzip_receipt = "unzip -p receipt.zip codeql-autofix-receipt.json > verified-receipt.json"
    artifact_list_pos = autofix_step.index(artifact_list_call)
    artifact_select_pos = autofix_step.index(artifact_select, artifact_list_pos)
    artifact_id_pos = autofix_step.index(artifact_id, artifact_select_pos)
    binary_zip_pos = autofix_step.index(binary_zip, artifact_id_pos)
    unzip_pos = autofix_step.index(unzip_receipt, binary_zip_pos)
    require(
        artifact_list_pos < artifact_select_pos < artifact_id_pos < binary_zip_pos < unzip_pos,
        "trusted Capability Admission Autofix artifact ZIP moved out of typed receipt order",
    )

    origin_call = 'python3 scripts/automation_github_read.py "repos/${TARGET_REPOSITORY}/actions/runs/${ORIGIN_RUN_ID}/attempts/${RECEIPT_ATTEMPT}" > origin-run.json'
    origin_schema_marker = '--argjson run "$ORIGIN_RUN_ID"'
    origin_schema_end_marker = "' origin-run.json >/dev/null || {"
    origin_consume_marker = 'test "$(jq -r .id origin-run.json)" = "$ORIGIN_RUN_ID"'
    for marker, label in (
        (origin_call, "Autofix origin-run call"),
        (origin_schema_marker, "Autofix origin-run schema"),
        (origin_schema_end_marker, "Autofix origin-run schema end"),
        (origin_consume_marker, "Autofix origin-run scalar consumption"),
    ):
        require(text.count(marker) == 1,
                f"trusted capability admission candidate-source anchor changed: {label}")
    origin_call_pos = text.index(origin_call)
    origin_schema_pos = text.index(origin_schema_marker, origin_call_pos)
    origin_schema_end_pos = text.index(origin_schema_end_marker, origin_schema_pos) + len(origin_schema_end_marker)
    origin_consume_pos = text.index(origin_consume_marker, origin_call_pos)
    require(
        origin_call_pos < origin_schema_pos < origin_schema_end_pos < origin_consume_pos,
        "trusted capability admission Autofix origin-run schema must precede scalar consumption",
    )
    origin_schema = text[origin_call_pos:origin_consume_pos]
    for schema_fragment in (
        'RECEIPT_EVENT="$(jq -r .event verified-receipt.json)"',
        'test -n "$RECEIPT_EVENT"',
        '--argjson run "$ORIGIN_RUN_ID"',
        '--argjson attempt "$RECEIPT_ATTEMPT"',
        '--arg event "$RECEIPT_EVENT"',
        '--arg base "$BASE_SHA"',
        '--arg repo "$TARGET_REPOSITORY"',
        '(type == "object") and',
        '(.id | type == "number" and . == floor and . > 0 and . == $run) and',
        '(.run_attempt | type == "number" and . == floor and . > 0 and . == $attempt) and',
        '(.workflow_id | type == "number" and . == floor and . > 0) and',
        '(.run_number | type == "number" and . == floor and . > 0) and',
        '(.check_suite_id | type == "number" and . == floor and . > 0) and',
        '(.name | type == "string" and . == "CodeQL Autofix controller") and',
        '(.path | type == "string" and . == ".github/workflows/codeql-autofix.yml") and',
        '(.event | type == "string" and . == $event) and',
        '(.head_branch | type == "string" and . == "main") and',
        '(.head_sha | type == "string" and test("^[0-9a-f]{40}$") and . == $base) and',
        '(.status | type == "string" and . == "in_progress") and',
        '(.conclusion == null) and',
        '(.repository | type == "object" and',
        '(.head_repository | type == "object" and',
        '(.full_name | type == "string" and . == $repo))',
        'malformed or mismatched Capability Admission CodeQL Autofix origin-run evidence.',
    ):
        require(
            schema_fragment in origin_schema,
            f"trusted capability admission Autofix origin-run response schema changed: {schema_fragment}",
        )

    commit_validator = '          validate_candidate_commit_response() {'
    tree_validator = '          validate_candidate_tree_response() {'
    blob_validator = '          validate_candidate_blob_response() {'
    source_reset = '          rm -rf candidate-capability-source'
    for marker, label in (
        (commit_validator, "candidate commit validator"),
        (tree_validator, "candidate tree validator"),
        (blob_validator, "candidate blob validator"),
        (source_reset, "candidate source reset"),
    ):
        require(text.count(marker) == 1,
                f"trusted capability admission candidate-source validator anchor changed: {label}")

    commit_schema = text[text.index(commit_validator):text.index(tree_validator)]
    for schema_fragment in (
        '(type == "object") and',
        '(.sha | type == "string" and test("^[0-9a-f]{40}$") and . == $head) and',
        '(.url | type == "string" and length > 0) and',
        '(.tree | type == "object" and',
        '(.parents | type == "array" and',
        'all(.[];',
        '(.author | type == "object" and',
        '(.committer | type == "object" and',
        '(.message | type == "string" and length > 0)',
    ):
        require(
            schema_fragment in commit_schema,
            f"trusted capability admission candidate Git commit response schema changed: {schema_fragment}",
        )

    tree_schema = text[text.index(tree_validator):text.index(blob_validator)]
    for schema_fragment in (
        '(type == "object") and',
        '(.sha | type == "string" and test("^[0-9a-f]{40}$") and . == $expected) and',
        '(.url | type == "string" and length > 0) and',
        '(.truncated | type == "boolean" and . == false) and',
        '(.tree | type == "array" and length > 0 and length <= 100000 and',
        '(.path | type == "string" and length > 0 and',
        '(startswith("/") | not) and',
        '(contains("//") | not) and',
        '(contains("\\u0000") | not) and',
        '(test("(^|/)\\\\.\\\\.?(/|$)") | not)) and',
        '(.type == "tree" and .mode == "040000") or',
        '(.type == "blob" and',
        '(.mode == "100644" or .mode == "100755" or .mode == "120000")) or',
        '(.type == "commit" and .mode == "160000")',
        '(.size | type == "number" and . == floor and . >= 0)',
        '(([.tree[].path] | length) == ([.tree[].path] | unique | length))',
    ):
        require(
            schema_fragment in tree_schema,
            f"trusted capability admission candidate Git tree response schema changed: {schema_fragment}",
        )

    blob_schema = text[text.index(blob_validator):text.index(source_reset)]
    for schema_fragment in (
        '(type == "object") and',
        '(.sha | type == "string" and test("^[0-9a-f]{40}$") and . == $expected) and',
        '(.url | type == "string" and length > 0) and',
        '(.size | type == "number" and . == floor and . >= 0) and',
        '(.encoding | type == "string" and . == "base64") and',
        '(.content | type == "string" and length > 0)',
    ):
        require(
            schema_fragment in blob_schema,
            f"trusted capability admission candidate Git blob response schema changed: {schema_fragment}",
        )

    candidate_source_step_start = text.index("      - name: Fetch exact candidate capability source as data")
    candidate_source_step_end = text.index("\n      - name:", candidate_source_step_start + 8)
    candidate_source_step = text[candidate_source_step_start:candidate_source_step_end]
    require(
        candidate_source_step.count("python3 scripts/automation_github_read.py") == 4,
        "trusted Capability Admission candidate source must use exactly four governed singleton JSON reads",
    )
    candidate_source_paginated_files = (
        'python3 scripts/automation_github_paginated_read.py '
        '"repos/${TARGET_REPOSITORY}/pulls/${PR_NUMBER}/files?per_page=100"'
    )
    require(
        candidate_source_step.count("python3 scripts/automation_github_paginated_read.py") == 1
        and candidate_source_step.count(candidate_source_paginated_files) == 1,
        "trusted Capability Admission candidate source must use exactly one governed paginated PR-files collection",
    )
    require("gh api " not in candidate_source_step,
            "trusted Capability Admission candidate source regained direct gh api transport")
    for forbidden in (
        'COMMIT="$(gh api "repos/${HEAD_REPOSITORY}/git/commits/${HEAD_SHA}")"',
        'TREE="$(gh api "repos/${HEAD_REPOSITORY}/git/trees/${TREE_SHA}?recursive=1")"',
        'BLOB="$(gh api "repos/${HEAD_REPOSITORY}/git/blobs/${BLOB_SHA}")"',
    ):
        require(
            forbidden not in candidate_source_step,
            f"trusted Capability Admission candidate source regained direct singleton JSON transport: {forbidden}",
        )
    require(
        "GH_TOKEN: ${{ github.token }}" in candidate_source_step,
        "trusted Capability Admission candidate-source governed reads lost run-scoped token binding",
    )

    source_commit_call = '          COMMIT="$(python3 scripts/automation_github_read.py "repos/${HEAD_REPOSITORY}/git/commits/${HEAD_SHA}")"'
    source_commit_validate = '          validate_candidate_commit_response "$COMMIT" "$HEAD_SHA" || {'
    source_commit_consume = '          test "$(jq -r .sha <<<"$COMMIT")" = "$HEAD_SHA"'
    source_tree_call = '          TREE="$(python3 scripts/automation_github_read.py "repos/${HEAD_REPOSITORY}/git/trees/${TREE_SHA}?recursive=1")"'
    source_tree_validate = '          validate_candidate_tree_response "$TREE" "$TREE_SHA" || {'
    source_tree_consume = '          test "$(jq -r .truncated <<<"$TREE")" = "false"'
    for marker, label in (
        (source_commit_call, "candidate commit fetch"),
        (source_commit_validate, "candidate commit validation"),
        (source_commit_consume, "candidate commit consumption"),
        (source_tree_call, "candidate tree fetch"),
        (source_tree_validate, "candidate tree validation"),
        (source_tree_consume, "candidate tree consumption"),
    ):
        require(text.count(marker) == 1,
                f"trusted capability admission candidate-source ordering anchor changed: {label}")
    source_commit_call_pos = text.index(source_commit_call)
    source_commit_validate_pos = text.index(source_commit_validate, source_commit_call_pos)
    source_commit_consume_pos = text.index(source_commit_consume, source_commit_call_pos)
    source_tree_call_pos = text.index(source_tree_call, source_commit_consume_pos)
    source_tree_validate_pos = text.index(source_tree_validate, source_tree_call_pos)
    source_tree_consume_pos = text.index(source_tree_consume, source_tree_call_pos)
    require(
        source_commit_call_pos < source_commit_validate_pos < source_commit_consume_pos
        < source_tree_call_pos < source_tree_validate_pos < source_tree_consume_pos,
        "trusted capability admission candidate commit/tree schemas must precede scalar consumption",
    )

    selected_loop = '          for PATH_VALUE in "${SELECTED_PATHS[@]}"; do'
    dependabot_source = '          if [ "$DEPENDABOT" = "true" ]; then'
    selected_loop_pos = text.index(selected_loop, source_tree_consume_pos)
    dependabot_source_pos = text.index(dependabot_source, selected_loop_pos)
    primary_blob_call = '            BLOB="$(python3 scripts/automation_github_read.py "repos/${HEAD_REPOSITORY}/git/blobs/${BLOB_SHA}")"'
    primary_blob_validate = '            validate_candidate_blob_response "$BLOB" "$BLOB_SHA" || {'
    primary_blob_consume = '            test "$(jq -r .sha <<<"$BLOB")" = "$BLOB_SHA"'
    primary_blob_decode = '            jq -r .content <<<"$BLOB" | tr -d \'\\n\' | base64 --decode > "candidate-capability-source/$PATH_VALUE"'
    primary_blob_call_pos = text.index(primary_blob_call, selected_loop_pos, dependabot_source_pos)
    primary_blob_validate_pos = text.index(primary_blob_validate, primary_blob_call_pos, dependabot_source_pos)
    primary_blob_consume_pos = text.index(primary_blob_consume, primary_blob_call_pos, dependabot_source_pos)
    primary_blob_decode_pos = text.index(primary_blob_decode, primary_blob_call_pos, dependabot_source_pos)
    require(
        primary_blob_call_pos < primary_blob_validate_pos < primary_blob_consume_pos < primary_blob_decode_pos,
        "trusted capability admission candidate blob schema must precede scalar/content consumption",
    )

    supplemental_blob_call = '              BLOB="$(python3 scripts/automation_github_read.py "repos/${HEAD_REPOSITORY}/git/blobs/${BLOB_SHA}")"'
    supplemental_blob_validate = '              validate_candidate_blob_response "$BLOB" "$BLOB_SHA" || {'
    supplemental_blob_consume = '              test "$(jq -r .sha <<<"$BLOB")" = "$BLOB_SHA"'
    supplemental_blob_decode = '              jq -r .content <<<"$BLOB" | tr -d \'\\n\' | base64 --decode > "candidate-capability-source/$PATH_VALUE"'
    supplemental_blob_call_pos = text.index(supplemental_blob_call, dependabot_source_pos)
    supplemental_blob_validate_pos = text.index(supplemental_blob_validate, supplemental_blob_call_pos)
    supplemental_blob_consume_pos = text.index(supplemental_blob_consume, supplemental_blob_call_pos)
    supplemental_blob_decode_pos = text.index(supplemental_blob_decode, supplemental_blob_call_pos)
    require(
        supplemental_blob_call_pos < supplemental_blob_validate_pos
        < supplemental_blob_consume_pos < supplemental_blob_decode_pos,
        "trusted capability admission Dependabot supplemental blob schema must precede scalar/content consumption",
    )
    for error_fragment in (
        "malformed or mismatched Capability Admission candidate Git commit evidence.",
        "malformed or ambiguous Capability Admission candidate Git tree evidence.",
        "malformed or mismatched Capability Admission candidate Git blob evidence.",
        "malformed or mismatched Capability Admission Dependabot supplemental Git blob evidence.",
    ):
        require(error_fragment in text,
                f"trusted capability admission candidate-source schema must fail visibly: {error_fragment}")

    delegated_release_step_start = text.index("      - name: Verify delegated Dependabot release provenance")
    delegated_release_step_end = text.index("\n      - name:", delegated_release_step_start + 8)
    delegated_release_step = text[delegated_release_step_start:delegated_release_step_end]
    require(
        delegated_release_step.count("github/codeql-action|actions/upload-artifact|actions/download-artifact|actions/setup-python|actions/dependency-review-action) ;;") == 1,
        "trusted Capability Admission delegated Dependabot proof allowlist must include only the approved canonical Action repositories exactly once",
    )
    require(
        delegated_release_step.count("python3 scripts/automation_github_repository_read.py") == 1
        and delegated_release_step.count("python3 scripts/automation_github_read.py") == 1,
        "trusted Capability Admission delegated release proof must use exactly one repository-root and one canonical governed JSON read",
    )
    require(
        "gh api " not in delegated_release_step,
        "trusted Capability Admission delegated release proof regained direct gh api transport",
    )
    for forbidden in (
        'gh api "repos/${DEPENDENCY_REPOSITORY}" > dependabot-release-repository.json',
        'gh api "repos/${DEPENDENCY_REPOSITORY}/releases/tags/${CANDIDATE_TAG}" > dependabot-release.json',
    ):
        require(
            forbidden not in delegated_release_step,
            f"trusted Capability Admission delegated release proof regained direct singleton transport: {forbidden}",
        )
    require(
        "GH_TOKEN: ${{ github.token }}" in delegated_release_step,
        "trusted Capability Admission delegated release governed reads lost run-scoped token binding",
    )

    publisher_step_start = text.index("      - name: Publish exact candidate trusted admission check")
    publisher_step = text[publisher_step_start:]
    require(
        publisher_step.count("python3 scripts/automation_github_read.py") == 1,
        "trusted Capability Admission prior-attempt proof must use exactly one governed singleton JSON read call site",
    )
    require(
        publisher_step.count("gh api ") == 1,
        "trusted Capability Admission publisher must retain exactly one raw GitHub mutation surface and no raw reads",
    )
    require(
        'gh api "repos/${TARGET_REPOSITORY}/actions/runs/${GITHUB_RUN_ID}/attempts/${HISTORY_ATTEMPT}"'
        not in publisher_step,
        "trusted Capability Admission prior-attempt proof regained direct singleton transport",
    )
    require(
        "for HISTORY_ATTEMPT in $(seq 1 20); do" in publisher_step and "sleep 1" in publisher_step,
        "trusted Capability Admission prior-attempt bounded observation semantics changed",
    )
    require(
        "GH_TOKEN: ${{ github.token }}" in publisher_step,
        "trusted Capability Admission prior-attempt governed read lost run-scoped token binding",
    )

    dependabot_case_start = text.index("              dependabot-admission)")
    dependabot_case_end = text.index("                  ;;", dependabot_case_start)
    dependabot_case = text[dependabot_case_start:dependabot_case_end]
    require(
        'test "$(jq -r .maintainer_can_modify <<<"$PR")" = "false"' not in dependabot_case,
        "delegated Dependabot admission must not bind authorization to volatile maintainer flag value",
    )

    for dependabot_binding in (
        "dependabot-admission)",
        'test "$(jq -r \'.sender.login // ""\' "$GITHUB_EVENT_PATH")" = "github-actions[bot]"',
        'python3 scripts/automation_github_read.py "repos/${TARGET_REPOSITORY}/pulls/${PR_NUMBER}" > "$RUNNER_TEMP/dependabot-pr.json"',
        'PR="$(cat "$RUNNER_TEMP/dependabot-pr.json")"',
        'validate_api_pr_object "$PR" "$PR_NUMBER"',
        '[[ "$HEAD_REF" =~ ^dependabot/github_actions/[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*$ ]]',
        'python3 scripts/automation_github_paginated_read.py "repos/${TARGET_REPOSITORY}/pulls/${PR_NUMBER}/files?per_page=100" > dependabot-file-pages.json',
        "python3 scripts/workflow_capability_api_collection.py files",
        "--input dependabot-file-pages.json",
        "--out dependabot-changed-paths.txt",
        'for PATH_VALUE in "${SUPPLEMENTAL_PATHS[@]}"; do',
        "python3 scripts/dependabot_controller.py probe",
        'github/codeql-action|actions/upload-artifact|actions/download-artifact|actions/setup-python|actions/dependency-review-action) ;;',
        'git ls-remote --tags "https://github.com/${DEPENDENCY_REPOSITORY}.git"',
        "python3 scripts/dependabot_release.py",
        'python3 scripts/automation_github_repository_read.py "repos/${DEPENDENCY_REPOSITORY}" > dependabot-release-repository.json',
        'python3 scripts/automation_github_read.py "repos/${DEPENDENCY_REPOSITORY}/releases/tags/${CANDIDATE_TAG}" > dependabot-release.json',
        '--repository-json dependabot-release-repository.json',
        '--release-json dependabot-release.json',
        'test "$(jq -r .sha dependabot-release-identity.json)" = "$CANDIDATE_SHA"',
        '--resolved-release dependabot-release-identity.json',
        'test "$ADMITTED_DELEGATION" = "delegated-dependabot-artifact-v1"',
        '[[ "$GITHUB_RUN_ID" =~ ^[1-9][0-9]*$ ]]',
        '[[ "$GITHUB_RUN_ATTEMPT" =~ ^[1-9][0-9]*$ ]]',
        'for HISTORY_ATTEMPT in $(seq 1 20); do',
        'python3 scripts/automation_github_read.py "repos/${TARGET_REPOSITORY}/actions/runs/${GITHUB_RUN_ID}/attempts/${HISTORY_ATTEMPT}"',
        "python3 scripts/dependabot_admission_proof.py build",
        '--summary-out dependabot-admission-proof-summary.json',
        '--meta-out dependabot-admission-proof-meta.json',
        'SUMMARY_SHA256="$(jq -r .summarySha256 dependabot-admission-proof-meta.json)"',
        'EXTERNAL_ID="dependabot-delegated-admission:${GITHUB_RUN_ID}:${GITHUB_RUN_ATTEMPT}:${SUMMARY_SHA256}:${PR_NUMBER}:${BASE_SHA}:${HEAD_SHA}"',
    ):
        require(dependabot_binding in text,
                f"trusted capability admission delegated Dependabot proof changed: {dependabot_binding}")

    for spotlight_binding in (
        '    - cron: "*/5 * * * *"',
        "  workflow_dispatch:",
        'test "$ACTOR" = "github-actions[bot]"',
        'workflow_dispatch|schedule)',
        'SPOTLIGHT_MODE="delegated"',
        "python3 scripts/workflow_capability_api_collection.py pull-requests",
        "--input spotlight-open-pr-pages.json",
        "--out spotlight-open-prs.json",
        '.user.login == "github-actions[bot]"',
        'test("^automation/spotlight-links/[0-9a-f]{64}$")',
        'test "$MATCH_COUNT" -le 1',
        'DISCOVERED_PR="$(jq -c \'.[0]\' <<<"$MATCHES")"',
        'PR="$(python3 scripts/automation_github_read.py "repos/${TARGET_REPOSITORY}/pulls/${PR_NUMBER}")"',
        'test "$(jq -r .maintainer_can_modify <<<"$PR")" = "false"',
        'test "$(jq -r .message <<<"$CANDIDATE_COMMIT")" = "chore: sync rotating Spotlight links"',
        'test "$(jq -r .total_commits <<<"$COMPARE")" = "1"',
        'test "$(jq -r \'.files[0].filename\' <<<"$COMPARE")" = "README.md"',
        'test "$HEAD_REF" = "automation/spotlight-links/${CANDIDATE_ID}"',
        '[[ "$GITHUB_RUN_ID" =~ ^[1-9][0-9]*$ ]]',
        '[[ "$GITHUB_RUN_ATTEMPT" =~ ^[1-9][0-9]*$ ]]',
        'EXTERNAL_ID="spotlight-admission:${GITHUB_RUN_ID}:${GITHUB_RUN_ATTEMPT}:${PR_NUMBER}:${BASE_SHA}:${HEAD_SHA}"',
    ):
        require(spotlight_binding in text,
                f"trusted capability admission Spotlight proof changed: {spotlight_binding}")

    candidate_call = 'CANDIDATE_COMMIT="$(python3 scripts/automation_github_read.py "repos/${TARGET_REPOSITORY}/git/commits/${HEAD_SHA}")"'
    candidate_schema_marker = 'jq -e --arg head "$HEAD_SHA" --arg base "$BASE_SHA" \\'
    candidate_schema_end_marker = "' <<<\"$CANDIDATE_COMMIT\" >/dev/null || {"
    candidate_consume_marker = 'test "$(jq \'.parents | length\' <<<"$CANDIDATE_COMMIT")" = "1"'
    compare_call = 'COMPARE="$(python3 scripts/automation_github_read.py "repos/${TARGET_REPOSITORY}/compare/${BASE_SHA}...${HEAD_SHA}")"'
    compare_schema_marker = 'jq -e --arg base "$BASE_SHA" --arg head "$HEAD_SHA" \''
    compare_schema_end_marker = "' <<<\"$COMPARE\" >/dev/null || {"
    compare_consume_marker = 'test "$(jq -r .status <<<"$COMPARE")" = "ahead"'
    for marker, label in (
        (candidate_call, "candidate commit call"),
        (candidate_schema_marker, "candidate commit schema"),
        (candidate_schema_end_marker, "candidate commit schema end"),
        (candidate_consume_marker, "candidate commit scalar consumption"),
        (compare_call, "compare call"),
        (compare_schema_marker, "compare schema"),
        (compare_schema_end_marker, "compare schema end"),
        (compare_consume_marker, "compare scalar consumption"),
    ):
        require(text.count(marker) == 1,
                f"trusted capability admission Spotlight topology anchor changed: {label}")

    candidate_call_pos = text.index(candidate_call)
    candidate_schema_pos = text.index(candidate_schema_marker, candidate_call_pos)
    candidate_schema_end_pos = text.index(candidate_schema_end_marker, candidate_schema_pos) + len(candidate_schema_end_marker)
    candidate_consume_pos = text.index(candidate_consume_marker, candidate_call_pos)
    compare_call_pos = text.index(compare_call, candidate_call_pos)
    compare_schema_pos = text.index(compare_schema_marker, compare_call_pos)
    compare_schema_end_pos = text.index(compare_schema_end_marker, compare_schema_pos) + len(compare_schema_end_marker)
    compare_consume_pos = text.index(compare_consume_marker, compare_call_pos)
    require(
        candidate_call_pos < candidate_schema_pos < candidate_schema_end_pos < candidate_consume_pos
        < compare_call_pos < compare_schema_pos < compare_schema_end_pos < compare_consume_pos,
        "trusted capability admission Spotlight topology schemas must precede scalar consumption",
    )

    candidate_schema = text[candidate_schema_pos:candidate_schema_end_pos]
    for schema_fragment in (
        '(type == "object") and',
        '(.sha | type == "string" and test("^[0-9a-f]{40}$") and . == $head) and',
        '(.tree | type == "object" and',
        '(.parents | type == "array" and length == 1 and',
        '(.sha | type == "string" and test("^[0-9a-f]{40}$") and . == $base))) and',
        '(.author | type == "object" and\n'
        '                (.name | type == "string" and . == $name) and\n'
        '                (.email | type == "string" and . == $email)) and',
        '(.committer | type == "object" and\n'
        '                (.name | type == "string" and . == $name) and\n'
        '                (.email | type == "string" and . == $email) and\n'
        '                (.date | type == "string" and length > 0)) and',
        '(.message | type == "string" and . == "chore: sync rotating Spotlight links")',
    ):
        require(
            schema_fragment in candidate_schema,
            f"trusted capability admission Spotlight candidate commit response schema changed: {schema_fragment}",
        )
    require(
        "malformed or mismatched Capability Admission Spotlight candidate commit evidence." in text,
        "trusted capability admission Spotlight candidate commit response schema must fail visibly",
    )

    compare_schema = text[compare_schema_pos:compare_schema_end_pos]
    for schema_fragment in (
        '(type == "object") and',
        '(.status | type == "string" and . == "ahead") and',
        '(.base_commit | type == "object" and\n'
        '                (.sha | type == "string" and test("^[0-9a-f]{40}$") and . == $base)) and',
        '(.merge_base_commit | type == "object" and\n'
        '                (.sha | type == "string" and test("^[0-9a-f]{40}$") and . == $base)) and',
        '(.ahead_by | type == "number" and . == floor and . == 1) and',
        '(.behind_by | type == "number" and . == floor and . == 0) and',
        '(.total_commits | type == "number" and . == floor and . == 1) and',
        '(.commits | type == "array" and length == 1 and\n'
        '                (.[0] | type == "object" and\n'
        '                  (.sha | type == "string" and test("^[0-9a-f]{40}$") and . == $head))) and',
        '(.files | type == "array" and length == 1 and',
        '(.filename | type == "string" and . == "README.md") and',
        '(.status | type == "string" and . == "modified") and',
        '(.sha | type == "string" and test("^[0-9a-f]{40}$")) and',
        '(.additions | type == "number" and . == floor and . >= 0) and',
        '(.deletions | type == "number" and . == floor and . >= 0) and',
        '(.changes | type == "number" and . == floor and . >= 0)))',
    ):
        require(
            schema_fragment in compare_schema,
            f"trusted capability admission Spotlight compare response schema changed: {schema_fragment}",
        )
    require(
        "malformed or mismatched Capability Admission Spotlight compare evidence." in text,
        "trusted capability admission Spotlight compare response schema must fail visibly",
    )

    publisher = 'gh api --include --method POST "repos/${TARGET_REPOSITORY}/check-runs"'
    legacy_publisher = 'gh api --method POST "repos/${TARGET_REPOSITORY}/check-runs"'
    status_marker = 'CHECK_STATUS_LINE="$(head -n 1 <<<"$CHECK_RESPONSE" | tr -d \'\\r\')"'
    status_guard = '[[ "$CHECK_STATUS_LINE" =~ ^HTTP/[0-9.]+[[:space:]]+201([[:space:]]|$) ]] || {'
    body_marker = 'CHECK="$(sed \'1,/^[[:space:]]*$/d\' <<<"$CHECK_RESPONSE")"'
    body_guard = 'test "$CHECK" != "$CHECK_RESPONSE"'
    schema_marker = "jq -e --arg name \"$CHECK_NAME\" --arg head \"$HEAD_SHA\" --arg external \"$EXTERNAL_ID\" --arg summary \"$SUMMARY\" '"
    schema_end_marker = "' <<<\"$CHECK\" >/dev/null || {"
    consume_marker = '[[ "$(jq -r .id <<<"$CHECK")" =~ ^[1-9][0-9]*$ ]]'
    require(text.count(publisher) == 1 and legacy_publisher not in text,
            "trusted capability admission exact candidate-check publisher surface changed")
    require(text.count(status_marker) == 1,
            "trusted capability admission check-run response status extraction changed")
    require(text.count(status_guard) == 1,
            "trusted capability admission check-run HTTP 201 guard changed")
    require(
        "trusted capability-admission check-run creation returned unexpected status:" in text,
        "trusted capability admission check-run status failure must be explicit and fail closed",
    )
    require(text.count(body_marker) == 1 and text.count(body_guard) == 1,
            "trusted capability admission check-run response body extraction changed")
    require(text.count(schema_marker) == 1 and text.count(schema_end_marker) == 1,
            "trusted capability admission check-run response schema anchor changed")
    require(text.count(consume_marker) == 1,
            "trusted capability admission check-run response scalar-consumption anchor changed")
    publisher_pos = text.index(publisher)
    status_pos = text.index(status_marker, publisher_pos)
    guard_pos = text.index(status_guard, publisher_pos)
    body_pos = text.index(body_marker, publisher_pos)
    body_guard_pos = text.index(body_guard, publisher_pos)
    schema_pos = text.index(schema_marker, publisher_pos)
    schema_end_pos = text.index(schema_end_marker, schema_pos) + len(schema_end_marker)
    consume_pos = text.index(consume_marker, publisher_pos)
    require(
        publisher_pos < status_pos < guard_pos < body_pos < body_guard_pos
        < schema_pos < schema_end_pos < consume_pos,
        "trusted capability admission check-run HTTP 201 status and body schema must precede scalar consumption",
    )
    schema = text[schema_pos:schema_end_pos]
    for schema_fragment in (
        '(type == "object") and',
        '(.id | type == "number" and . == floor and . > 0) and',
        '(.name | type == "string" and . == $name) and',
        '(.head_sha | type == "string" and test("^[0-9a-f]{40}$") and . == $head) and',
        '(.status | type == "string" and . == "completed") and',
        '(.conclusion | type == "string" and . == "success") and',
        '(.external_id | type == "string" and length > 0 and . == $external) and',
        '(.details_url | type == "string" and test("^https://github\\\\.com/portyu9/portyu9/runs/[1-9][0-9]*$")) and',
        '(.output | type == "object" and',
        '(.title | type == "string" and . == "Trusted capability admission passed") and',
        '(.summary | type == "string" and . == $summary)) and',
        '(.app | type == "object" and',
        '(.id | type == "number" and . == floor and . == 15368) and',
        '(.slug | type == "string" and . == "github-actions"))',
    ):
        require(
            schema_fragment in schema,
            f"trusted capability admission check-run response schema changed: {schema_fragment}",
        )
    require(
        "malformed or mismatched trusted capability-admission check-run creation response." in text,
        "trusted capability admission check-run response schema must fail visibly",
    )
    for publisher_binding in (
        '-f name="$CHECK_NAME"',
        '-f head_sha="$HEAD_SHA"',
        "-f status=completed",
        "-f conclusion=success",
        '-f external_id="$EXTERNAL_ID"',
        'test "$(jq -r .name <<<"$CHECK")" = "$CHECK_NAME"',
        'CHECK_NAME="trusted-capability-admission-proof"',
        'CHECK_NAME="trusted-capability-admission"',
        'test "$(jq -r .app.id <<<"$CHECK")" = "15368"',
    ):
        require(publisher_binding in text,
                f"trusted capability admission candidate-check binding changed: {publisher_binding}")
    require(
        "if: steps.candidate.outputs.dispatch == 'true' || steps.candidate.outputs.dependabot == 'true' || steps.candidate.outputs.spotlight == 'true'"
        in text,
        "trusted capability admission check write is no longer bound to reviewed bot paths",
    )


def validate() -> None:
    require(WORKFLOW.is_file() and not WORKFLOW.is_symlink(),
            "trusted capability admission workflow is missing or aliased")
    require(CLOSING_GUARD.is_file() and not CLOSING_GUARD.is_symlink(),
            "trusted PR closing-directive guard is missing or aliased")
    data = WORKFLOW.read_bytes()
    observed = git_blob_sha(data)
    require(observed == EXPECTED_GIT_BLOB,
            f"trusted capability admission workflow bytes changed: expected={EXPECTED_GIT_BLOB} observed={observed}")
    guard_data = CLOSING_GUARD.read_bytes()
    guard_observed = git_blob_sha(guard_data)
    require(
        guard_observed == EXPECTED_CLOSING_GUARD_GIT_BLOB,
        "trusted PR closing-directive guard bytes changed: "
        f"expected={EXPECTED_CLOSING_GUARD_GIT_BLOB} observed={guard_observed}",
    )
    validate_text(data.decode("utf-8"))


def expect_failure(text: str, old: str, new: str, expected: str, *, count: int = 1) -> None:
    require(text.count(old) == count,
            f"capability admission self-test fixture anchor count changed: expected={count} observed={text.count(old)}")
    mutated = text.replace(old, new, 1)
    try:
        validate_text(mutated)
    except ValueError as exc:
        require(expected in str(exc),
                f"trusted capability admission self-test failed for wrong reason: expected={expected!r} observed={exc}")
    else:
        raise ValueError(f"trusted capability admission contract accepted forbidden mutation: {expected}")


def expect_check_schema_failure(text: str, old: str, new: str) -> None:
    schema_marker = "jq -e --arg name \"$CHECK_NAME\" --arg head \"$HEAD_SHA\" --arg external \"$EXTERNAL_ID\" --arg summary \"$SUMMARY\" '"
    consume_marker = '[[ "$(jq -r .id <<<"$CHECK")" =~ ^[1-9][0-9]*$ ]]'
    schema_start = text.index(schema_marker)
    schema_end = text.index(consume_marker, schema_start)
    schema = text[schema_start:schema_end]
    require(schema.count(old) == 1,
            f"capability admission check-schema self-test anchor count changed: {old!r}")
    mutated_schema = schema.replace(old, new, 1)
    mutated = text[:schema_start] + mutated_schema + text[schema_end:]
    try:
        validate_text(mutated)
    except ValueError as exc:
        require("check-run response schema" in str(exc),
                f"trusted capability admission check-schema self-test failed for wrong reason: {exc}")
    else:
        raise ValueError("trusted capability admission contract accepted malformed check-run response schema")


def expect_check_schema_reorder_failure(text: str) -> None:
    schema_marker = "jq -e --arg name \"$CHECK_NAME\" --arg head \"$HEAD_SHA\" --arg external \"$EXTERNAL_ID\" --arg summary \"$SUMMARY\" '"
    consume_marker = '[[ "$(jq -r .id <<<"$CHECK")" =~ ^[1-9][0-9]*$ ]]'
    schema_start = text.index(schema_marker)
    consume_start = text.index(consume_marker, schema_start)
    schema_block = text[schema_start:consume_start]
    without_schema = text[:schema_start] + text[consume_start:]
    relocated_consume = without_schema.index(consume_marker)
    consume_end = without_schema.index("\n", relocated_consume) + 1
    mutated = without_schema[:consume_end] + schema_block + without_schema[consume_end:]
    try:
        validate_text(mutated)
    except ValueError as exc:
        require("must precede scalar consumption" in str(exc),
                f"trusted capability admission schema-reordering self-test failed for wrong reason: {exc}")
    else:
        raise ValueError("trusted capability admission contract accepted schema-after-consumption reordering")


def expect_check_status_reorder_failure(text: str) -> None:
    status_marker = 'CHECK_STATUS_LINE="$(head -n 1 <<<"$CHECK_RESPONSE" | tr -d \'\\r\')"'
    body_marker = 'CHECK="$(sed \'1,/^[[:space:]]*$/d\' <<<"$CHECK_RESPONSE")"'
    status_start = text.index(status_marker)
    status_end_marker = "          }\n"
    status_end = text.index(status_end_marker, status_start) + len(status_end_marker)
    status_block = text[status_start:status_end]
    without_status = text[:status_start] + text[status_end:]
    relocated_body = without_status.index(body_marker, status_start)
    body_end = without_status.index("\n", relocated_body) + 1
    mutated = without_status[:body_end] + status_block + without_status[body_end:]
    try:
        validate_text(mutated)
    except ValueError as exc:
        require(
            "HTTP 201 status and body schema must precede scalar consumption" in str(exc),
            f"trusted capability admission status-reordering self-test failed for wrong reason: {exc}",
        )
    else:
        raise ValueError("trusted capability admission contract accepted status-after-body extraction")


def expect_spotlight_topology_schema_failure(
    text: str,
    *,
    schema_marker: str,
    consume_marker: str,
    old: str,
    new: str,
    expected: str,
) -> None:
    schema_start = text.index(schema_marker)
    schema_end = text.index(consume_marker, schema_start)
    schema = text[schema_start:schema_end]
    require(schema.count(old) == 1,
            f"Capability Admission Spotlight topology self-test anchor count changed: {old!r}")
    mutated_schema = schema.replace(old, new, 1)
    mutated = text[:schema_start] + mutated_schema + text[schema_end:]
    try:
        validate_text(mutated)
    except ValueError as exc:
        require(expected in str(exc),
                f"Capability Admission Spotlight topology self-test failed for wrong reason: {exc}")
    else:
        raise ValueError(f"Capability Admission accepted malformed Spotlight topology response schema: {expected}")


def expect_spotlight_topology_schema_reorder_failure(
    text: str,
    *,
    schema_marker: str,
    consume_marker: str,
) -> None:
    schema_start = text.index(schema_marker)
    consume_start = text.index(consume_marker, schema_start)
    schema_block = text[schema_start:consume_start]
    without_schema = text[:schema_start] + text[consume_start:]
    relocated_consume = without_schema.index(consume_marker)
    consume_end = without_schema.index("\n", relocated_consume) + 1
    mutated = without_schema[:consume_end] + schema_block + without_schema[consume_end:]
    try:
        validate_text(mutated)
    except ValueError as exc:
        require("schemas must precede scalar consumption" in str(exc),
                f"Capability Admission Spotlight topology reorder self-test failed for wrong reason: {exc}")
    else:
        raise ValueError("Capability Admission accepted Spotlight topology schema-after-consumption reordering")


def expect_scoped_schema_failure(
    text: str,
    *,
    start_marker: str,
    end_marker: str,
    old: str,
    new: str,
    expected: str,
) -> None:
    start = text.index(start_marker)
    end = text.index(end_marker, start)
    scope = text[start:end]
    require(scope.count(old) == 1,
            f"Capability Admission scoped schema self-test anchor count changed: {old!r}")
    mutated_scope = scope.replace(old, new, 1)
    mutated = text[:start] + mutated_scope + text[end:]
    try:
        validate_text(mutated)
    except ValueError as exc:
        require(expected in str(exc),
                f"Capability Admission scoped schema self-test failed for wrong reason: {exc}")
    else:
        raise ValueError(f"Capability Admission accepted malformed scoped response schema: {expected}")


def expect_runtime_schema_reorder_failure(
    text: str,
    *,
    call_marker: str,
    schema_marker: str,
    consume_marker: str,
    expected: str,
) -> None:
    call_start = text.index(call_marker)
    schema_start = text.index(schema_marker, call_start)
    consume_start = text.index(consume_marker, schema_start)
    schema_block = text[schema_start:consume_start]
    without_schema = text[:schema_start] + text[consume_start:]
    relocated_consume = without_schema.index(consume_marker, call_start)
    consume_end = without_schema.index("\n", relocated_consume) + 1
    mutated = without_schema[:consume_end] + schema_block + without_schema[consume_end:]
    try:
        validate_text(mutated)
    except ValueError as exc:
        require(expected in str(exc),
                f"Capability Admission runtime schema reorder self-test failed for wrong reason: {exc}")
    else:
        raise ValueError("Capability Admission accepted runtime schema-after-consumption reordering")

def expect_validator_reorder_failure(
    text: str,
    *,
    call_marker: str,
    validator_marker: str,
    consume_marker: str,
    validator_end_marker: str,
    expected: str,
) -> None:
    call_start = text.index(call_marker)
    validator_start = text.index(validator_marker, call_start)
    consume_start = text.index(consume_marker, call_start)
    validator_end = text.index(validator_end_marker, validator_start) + len(validator_end_marker)
    require(
        call_start < validator_start < validator_end <= consume_start,
        "Capability Admission validator reorder self-test source ordering changed",
    )
    validator_block = text[validator_start:validator_end]
    without_validator = text[:validator_start] + text[validator_end:]
    relocated_consume = without_validator.index(consume_marker, call_start)
    consume_end = without_validator.index("\n", relocated_consume) + 1
    mutated = without_validator[:consume_end] + validator_block + without_validator[consume_end:]
    try:
        validate_text(mutated)
    except ValueError as exc:
        require(expected in str(exc),
                f"Capability Admission validator reorder self-test failed for wrong reason: {exc}")
    else:
        raise ValueError(f"Capability Admission accepted validation-after-consumption ordering: {expected}")


def self_test() -> None:
    automation_pr_closing_directive_guard.self_test()
    text = WORKFLOW.read_text(encoding="utf-8")
    validate_text(text)
    expect_failure(text, "checks: write", "contents: write", "permission set changed", count=2)
    expect_failure(
        text,
        "python3 scripts/workflow_capability_api_collection.py pull-requests",
        "python3 scripts/broken_api_collection.py pull-requests",
        "Spotlight proof changed",
    )
    expect_failure(
        text,
        "python3 scripts/workflow_capability_api_collection.py files",
        "python3 scripts/broken_api_collection.py files",
        "delegated Dependabot proof changed",
    )
    expect_failure(
        text,
        'python3 scripts/automation_github_read.py "repos/${TARGET_REPOSITORY}/pulls/${PR_NUMBER}" > "$RUNNER_TEMP/dependabot-pr.json"',
        'gh api "repos/${TARGET_REPOSITORY}/pulls/${PR_NUMBER}" > "$RUNNER_TEMP/dependabot-pr.json"',
        "must use exactly eleven governed singleton GitHub reads",
    )
    expect_failure(
        text,
        'gh api --include --method POST "repos/${TARGET_REPOSITORY}/check-runs"',
        'gh api --method POST "repos/${TARGET_REPOSITORY}/check-runs"',
        "candidate-check publisher",
    )
    expect_failure(
        text,
        '[[ "$CHECK_STATUS_LINE" =~ ^HTTP/[0-9.]+[[:space:]]+201([[:space:]]|$) ]] || {',
        '[[ "$CHECK_STATUS_LINE" =~ ^HTTP/[0-9.]+[[:space:]]+200([[:space:]]|$) ]] || {',
        "HTTP 201 guard changed",
    )
    expect_check_status_reorder_failure(text)
    expect_scoped_schema_failure(
        text,
        start_marker="          validate_git_ref_object() {",
        end_marker="          validate_readme_contents_object() {",
        old='(.ref | type == "string" and . == $ref) and',
        new='(.ref == $ref) and',
        expected="Git-ref response schema",
    )
    expect_scoped_schema_failure(
        text,
        start_marker="          validate_git_ref_object() {",
        end_marker="          validate_readme_contents_object() {",
        old='(.type | type == "string" and . == "commit") and',
        new='(.type == "commit") and',
        expected="Git-ref response schema",
    )
    expect_scoped_schema_failure(
        text,
        start_marker="          validate_git_ref_object() {",
        end_marker="          validate_readme_contents_object() {",
        old='($sha == "" or .object.sha == $sha)',
        new='true',
        expected="Git-ref response schema",
    )
    expect_scoped_schema_failure(
        text,
        start_marker="          validate_readme_contents_object() {",
        end_marker='          case "$EVENT_NAME" in',
        old='(.path | type == "string" and . == "README.md") and',
        new='(.path == "README.md") and',
        expected="README Contents response schema",
    )
    expect_scoped_schema_failure(
        text,
        start_marker="          validate_readme_contents_object() {",
        end_marker='          case "$EVENT_NAME" in',
        old='(.sha | type == "string" and test("^[0-9a-f]{40}$") and . == $blob) and',
        new='(.sha | type == "string" and test("^[0-9a-f]{40}$")) and',
        expected="README Contents response schema",
    )
    expect_scoped_schema_failure(
        text,
        start_marker="          validate_readme_contents_object() {",
        end_marker='          case "$EVENT_NAME" in',
        old='(.encoding | type == "string" and . == "base64") and',
        new='(.encoding == "base64") and',
        expected="README Contents response schema",
    )
    expect_scoped_schema_failure(
        text,
        start_marker="          validate_readme_contents_object() {",
        end_marker='          case "$EVENT_NAME" in',
        old='(.content | type == "string" and length > 0)',
        new='(.content != null)',
        expected="README Contents response schema",
    )
    expect_runtime_schema_reorder_failure(
        text,
        call_marker='HEAD_REF_RESPONSE="$(python3 scripts/automation_github_read.py "repos/${TARGET_REPOSITORY}/git/ref/heads/${HEAD_REF}")"',
        schema_marker='validate_git_ref_object "$HEAD_REF_RESPONSE" "refs/heads/${HEAD_REF}" "$HEAD_SHA" || {',
        consume_marker='test "$(jq -r .object.sha <<<"$HEAD_REF_RESPONSE")" = "$HEAD_SHA"',
        expected="Git-ref schemas must precede scalar consumption",
    )
    expect_runtime_schema_reorder_failure(
        text,
        call_marker='README_CONTENTS_RESPONSE="$(python3 scripts/automation_github_read.py "repos/${TARGET_REPOSITORY}/contents/README.md?ref=${HEAD_SHA}")"',
        schema_marker='validate_readme_contents_object "$README_CONTENTS_RESPONSE" "$README_BLOB_SHA" || {',
        consume_marker='test "$(jq -r .path <<<"$README_CONTENTS_RESPONSE")" = "README.md"',
        expected="README Contents schema must precede scalar consumption",
    )
    candidate_schema_marker = 'jq -e --arg head "$HEAD_SHA" --arg base "$BASE_SHA" \\'
    candidate_consume_marker = 'test "$(jq \'.parents | length\' <<<"$CANDIDATE_COMMIT")" = "1"'
    compare_schema_marker = 'jq -e --arg base "$BASE_SHA" --arg head "$HEAD_SHA" \''
    compare_consume_marker = 'test "$(jq -r .status <<<"$COMPARE")" = "ahead"'
    expect_spotlight_topology_schema_failure(
        text,
        schema_marker=candidate_schema_marker,
        consume_marker=candidate_consume_marker,
        old='(type == "object") and\n              (.sha | type == "string" and test("^[0-9a-f]{40}$") and . == $head) and',
        new='(type != "null") and\n              (.sha | type == "string" and . == $head) and',
        expected="Spotlight candidate commit response schema",
    )
    expect_spotlight_topology_schema_failure(
        text,
        schema_marker=candidate_schema_marker,
        consume_marker=candidate_consume_marker,
        old='(.sha | type == "string" and test("^[0-9a-f]{40}$") and . == $base))) and',
        new='(.sha == $base))) and',
        expected="Spotlight candidate commit response schema",
    )
    expect_spotlight_topology_schema_failure(
        text,
        schema_marker=candidate_schema_marker,
        consume_marker=candidate_consume_marker,
        old='(.author | type == "object" and\n                (.name | type == "string" and . == $name) and',
        new='(.author | type == "object" and\n                (.name == $name) and',
        expected="Spotlight candidate commit response schema",
    )
    expect_spotlight_topology_schema_failure(
        text,
        schema_marker=candidate_schema_marker,
        consume_marker=candidate_consume_marker,
        old='(.committer | type == "object" and\n                (.name | type == "string" and . == $name) and',
        new='(.committer | type == "object" and\n                (.name == $name) and',
        expected="Spotlight candidate commit response schema",
    )
    expect_spotlight_topology_schema_failure(
        text,
        schema_marker=compare_schema_marker,
        consume_marker=compare_consume_marker,
        old='(type == "object") and\n              (.status | type == "string" and . == "ahead") and',
        new='(type != "null") and\n              (.status == "ahead") and',
        expected="Spotlight compare response schema",
    )
    expect_spotlight_topology_schema_failure(
        text,
        schema_marker=compare_schema_marker,
        consume_marker=compare_consume_marker,
        old='(.ahead_by | type == "number" and . == floor and . == 1) and',
        new='(.ahead_by == 1) and',
        expected="Spotlight compare response schema",
    )
    expect_spotlight_topology_schema_failure(
        text,
        schema_marker=compare_schema_marker,
        consume_marker=compare_consume_marker,
        old='(.base_commit | type == "object" and\n                (.sha | type == "string" and test("^[0-9a-f]{40}$") and . == $base)) and',
        new='(.base_commit | type == "object" and\n                (.sha == $base)) and',
        expected="Spotlight compare response schema",
    )
    expect_spotlight_topology_schema_failure(
        text,
        schema_marker=compare_schema_marker,
        consume_marker=compare_consume_marker,
        old='(.commits | type == "array" and length == 1 and\n                (.[0] | type == "object" and\n                  (.sha | type == "string" and test("^[0-9a-f]{40}$") and . == $head))) and',
        new='(.commits | type == "array" and length == 1 and\n                (.[0] | type == "object" and\n                  (.sha == $head))) and',
        expected="Spotlight compare response schema",
    )
    expect_spotlight_topology_schema_failure(
        text,
        schema_marker=compare_schema_marker,
        consume_marker=compare_consume_marker,
        old='(.filename | type == "string" and . == "README.md") and',
        new='(.filename == "README.md") and',
        expected="Spotlight compare response schema",
    )
    expect_spotlight_topology_schema_failure(
        text,
        schema_marker=compare_schema_marker,
        consume_marker=compare_consume_marker,
        old='(.additions | type == "number" and . == floor and . >= 0) and',
        new='(.additions >= 0) and',
        expected="Spotlight compare response schema",
    )
    expect_spotlight_topology_schema_reorder_failure(
        text,
        schema_marker=candidate_schema_marker,
        consume_marker=candidate_consume_marker,
    )
    expect_spotlight_topology_schema_reorder_failure(
        text,
        schema_marker=compare_schema_marker,
        consume_marker=compare_consume_marker,
    )
    expect_failure(
        text,
        'python3 scripts/automation_github_read.py "repos/${TARGET_REPOSITORY}/actions/runs/${ORIGIN_RUN_ID}/attempts/${RECEIPT_ATTEMPT}" > origin-run.json',
        'gh api "repos/${TARGET_REPOSITORY}/actions/runs/${ORIGIN_RUN_ID}/attempts/${RECEIPT_ATTEMPT}" > origin-run.json',
        "must use exactly two governed singleton JSON reads",
    )
    origin_call = 'python3 scripts/automation_github_read.py "repos/${TARGET_REPOSITORY}/actions/runs/${ORIGIN_RUN_ID}/attempts/${RECEIPT_ATTEMPT}" > origin-run.json'
    origin_consume = 'test "$(jq -r .id origin-run.json)" = "$ORIGIN_RUN_ID"'
    expect_scoped_schema_failure(
        text,
        start_marker=origin_call,
        end_marker=origin_consume,
        old='(type == "object") and\n              (.id | type == "number" and . == floor and . > 0 and . == $run) and',
        new='(type != "null") and\n              (.id == $run) and',
        expected="Autofix origin-run response schema",
    )
    expect_scoped_schema_failure(
        text,
        start_marker=origin_call,
        end_marker=origin_consume,
        old='(.status | type == "string" and . == "in_progress") and',
        new='(.status == "in_progress") and',
        expected="Autofix origin-run response schema",
    )
    expect_scoped_schema_failure(
        text,
        start_marker=origin_call,
        end_marker=origin_consume,
        old='(.conclusion == null) and',
        new='has("conclusion") and',
        expected="Autofix origin-run response schema",
    )

    expect_failure(
        text,
        'COMMIT="$(python3 scripts/automation_github_read.py "repos/${HEAD_REPOSITORY}/git/commits/${HEAD_SHA}")"',
        'COMMIT="$(gh api "repos/${HEAD_REPOSITORY}/git/commits/${HEAD_SHA}")"',
        "must use exactly four governed singleton JSON reads",
    )

    commit_validator = '          validate_candidate_commit_response() {'
    tree_validator = '          validate_candidate_tree_response() {'
    blob_validator = '          validate_candidate_blob_response() {'
    source_reset = '          rm -rf candidate-capability-source'
    expect_scoped_schema_failure(
        text,
        start_marker=commit_validator,
        end_marker=tree_validator,
        old='(.sha | type == "string" and test("^[0-9a-f]{40}$") and . == $head) and',
        new='(.sha == $head) and',
        expected="candidate Git commit response schema",
    )
    expect_scoped_schema_failure(
        text,
        start_marker=tree_validator,
        end_marker=blob_validator,
        old='(.truncated | type == "boolean" and . == false) and',
        new='(.truncated == false) and',
        expected="candidate Git tree response schema",
    )
    expect_scoped_schema_failure(
        text,
        start_marker=tree_validator,
        end_marker=blob_validator,
        old='(([.tree[].path] | length) == ([.tree[].path] | unique | length))',
        new='([.tree[].path] | length) > 0',
        expected="candidate Git tree response schema",
    )
    expect_scoped_schema_failure(
        text,
        start_marker=blob_validator,
        end_marker=source_reset,
        old='(.encoding | type == "string" and . == "base64") and',
        new='(.encoding == "base64") and',
        expected="candidate Git blob response schema",
    )
    expect_scoped_schema_failure(
        text,
        start_marker=blob_validator,
        end_marker=source_reset,
        old='(.content | type == "string" and length > 0)',
        new='(.content != null)',
        expected="candidate Git blob response schema",
    )

    expect_validator_reorder_failure(
        text,
        call_marker='          COMMIT="$(python3 scripts/automation_github_read.py "repos/${HEAD_REPOSITORY}/git/commits/${HEAD_SHA}")"',
        validator_marker='          validate_candidate_commit_response "$COMMIT" "$HEAD_SHA" || {',
        consume_marker='          test "$(jq -r .sha <<<"$COMMIT")" = "$HEAD_SHA"',
        validator_end_marker='            exit 1\n          }\n',
        expected="candidate commit/tree schemas must precede scalar consumption",
    )
    expect_validator_reorder_failure(
        text,
        call_marker='          TREE="$(python3 scripts/automation_github_read.py "repos/${HEAD_REPOSITORY}/git/trees/${TREE_SHA}?recursive=1")"',
        validator_marker='          validate_candidate_tree_response "$TREE" "$TREE_SHA" || {',
        consume_marker='          test "$(jq -r .truncated <<<"$TREE")" = "false"',
        validator_end_marker='            exit 1\n          }\n',
        expected="candidate commit/tree schemas must precede scalar consumption",
    )
    expect_validator_reorder_failure(
        text,
        call_marker='            BLOB="$(python3 scripts/automation_github_read.py "repos/${HEAD_REPOSITORY}/git/blobs/${BLOB_SHA}")"',
        validator_marker='            validate_candidate_blob_response "$BLOB" "$BLOB_SHA" || {',
        consume_marker='            test "$(jq -r .sha <<<"$BLOB")" = "$BLOB_SHA"',
        validator_end_marker='              exit 1\n            }\n',
        expected="candidate blob schema must precede scalar/content consumption",
    )

    expect_check_schema_failure(text, '(type == "object") and', '(type != "null") and')
    expect_check_schema_failure(
        text,
        '(.id | type == "number" and . == floor and . > 0) and',
        '(.id | . > 0) and',
    )
    expect_check_schema_failure(
        text,
        '(.name | type == "string" and . == $name) and',
        '(.name == $name) and',
    )
    expect_check_schema_failure(
        text,
        '(.head_sha | type == "string" and test("^[0-9a-f]{40}$") and . == $head) and',
        '(.head_sha == $head) and',
    )
    expect_check_schema_failure(
        text,
        '(.status | type == "string" and . == "completed") and',
        '(.status == "completed") and',
    )
    expect_check_schema_failure(
        text,
        '(.conclusion | type == "string" and . == "success") and',
        '(.conclusion == "success") and',
    )
    expect_check_schema_failure(
        text,
        '(.external_id | type == "string" and length > 0 and . == $external) and',
        '(.external_id == $external) and',
    )
    expect_check_schema_failure(
        text,
        '(.app | type == "object" and',
        '(.app != null and',
    )
    expect_check_schema_failure(
        text,
        '(.id | type == "number" and . == floor and . == 15368) and',
        '(.id == 15368) and',
    )
    expect_check_schema_reorder_failure(text)
    expect_failure(
        text,
        "ref: main",
        "ref: ${{ steps.candidate.outputs.head_sha }}",
        "static trusted main",
    )
    expect_failure(
        text,
        'run: test "$(git rev-parse HEAD)" = "$BASE_SHA"',
        'run: test -n "$BASE_SHA"',
        "exact checked-out base SHA",
    )
    ordinary_bad = ORDINARY_EVALUATOR.replace('--candidate-tree-sha "$TREE_SHA"', '--candidate-tree-sha "$HEAD_SHA"')
    expect_failure(text, ORDINARY_EVALUATOR, ordinary_bad, "ordinary evaluator lost exact candidate tree binding")
    delegated_bad = DEPENDABOT_EVALUATOR.replace('--candidate-tree-sha "$TREE_SHA"', '--candidate-tree-sha "$HEAD_SHA"')
    expect_failure(text, DEPENDABOT_EVALUATOR, delegated_bad, "delegated evaluator lost exact candidate tree binding")
    expect_failure(
        text,
        'EXTERNAL_ID="codeql-autofix-admission:${ORIGIN_RUN_ID}:${PR_NUMBER}:${HEAD_SHA}"',
        'EXTERNAL_ID="codeql-autofix-unbound:${PR_NUMBER}"',
        "Autofix proof",
    )
    expect_failure(
        text,
        '    - cron: "*/5 * * * *"',
        '    - cron: "17 * * * *"',
        "scheduled Spotlight recovery trigger changed",
    )
    expect_failure(
        text,
        'test "$(jq -r \'.sender.login // ""\' "$GITHUB_EVENT_PATH")" = "github-actions[bot]"',
        'test "$(jq -r \'.sender.login // ""\' "$GITHUB_EVENT_PATH")" = "dependabot[bot]"',
        "delegated Dependabot proof",
    )
    expect_failure(
        text,
        'python3 scripts/automation_github_repository_read.py "repos/${DEPENDENCY_REPOSITORY}" > dependabot-release-repository.json',
        'gh api "repos/${DEPENDENCY_REPOSITORY}" > dependabot-release-repository.json',
        "must use exactly one repository-root and one canonical governed JSON read",
    )
    expect_failure(
        text,
        'python3 scripts/automation_github_read.py "repos/${TARGET_REPOSITORY}/actions/runs/${GITHUB_RUN_ID}/attempts/${HISTORY_ATTEMPT}"',
        'gh api "repos/${TARGET_REPOSITORY}/actions/runs/${GITHUB_RUN_ID}/attempts/${HISTORY_ATTEMPT}"',
        "must use exactly one governed singleton JSON read call site",
    )
    expect_failure(text, 'github/codeql-action|actions/upload-artifact|actions/download-artifact|actions/setup-python|actions/dependency-review-action) ;;',
                   'test -n "$DEPENDENCY_REPOSITORY"', "delegated Dependabot proof")
    expect_failure(
        text,
        'test "$ADMITTED_DELEGATION" = "delegated-dependabot-artifact-v1"',
        'test "$(jq -r .decision.allowed capability-admission.json)" = "true"',
        "delegated Dependabot proof",
    )
    expect_failure(
        text,
        'EXTERNAL_ID="dependabot-delegated-admission:${GITHUB_RUN_ID}:${GITHUB_RUN_ATTEMPT}:${SUMMARY_SHA256}:${PR_NUMBER}:${BASE_SHA}:${HEAD_SHA}"',
        'EXTERNAL_ID="dependabot-unbound:${PR_NUMBER}"',
        "delegated Dependabot proof",
    )


if __name__ == "__main__":
    self_test()
    validate()
    print(
        "Trusted capability admission workflow contract passed: exact bytes; base-only execution; distinct exact ordinary and "
        "delegated evaluator tree bindings; immutable Autofix provenance with typed origin-run evidence; deterministic Spotlight recovery with typed pre-consumption candidate topology evidence; exact native "
        "Dependabot release/delegation reproof; typed commit/tree/blob boundaries before data-only candidate TCB materialization; and one bounded exact-head check publisher with a typed pre-consumption creation-response boundary."
    )
