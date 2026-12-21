#!/usr/bin/env python3
"""Compile Automation Policy IR concurrency classes against canonical workflow source."""
from __future__ import annotations

import copy
from pathlib import Path
import re
from typing import Any

WORKFLOW_LEVEL_CONCURRENCY = re.compile(r"(?m)^concurrency:\s*$")
SPOTLIGHT_AUTHORIZATION = ".github/SPOTLIGHT_UI_MERGE_AUTHORIZATION.md"
REQUIRED_AUTHORIZATION_PHRASES = (
    "scheduling isolation is explicit",
    "not authorization",
    "spotlight-link-sync-planning",
    "non-cancellable serialized terminal",
    "spotlight-link-sync-terminal",
    "queue: max",
    "concurrency only controls scheduling",
)


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def job_block(text: str, job_id: str, next_job_id: str | None) -> str:
    marker = f"  {job_id}:\n"
    require(text.count(marker) == 1, f"concurrency compiler cannot isolate job: {job_id}")
    start = text.index(marker)
    if next_job_id is None:
        end = len(text)
    else:
        next_marker = f"  {next_job_id}:\n"
        require(text.count(next_marker) == 1,
                f"concurrency compiler cannot isolate next job: {next_job_id}")
        end = text.index(next_marker, start + len(marker))
    return text[start:end]


# These scheduling invariants preserve the existing authority-sharing groups.
PENDING_CONTROLLER_JOBS = {
    "dependabot-controller.yml": {
        "controller": "dependabot-codeql-controller",
        "workflow_rebase": "dependabot-codeql-controller",
    },
    "codeql-autofix.yml": {"controller": "codeql-autofix-controller"},
}


def validate_controller_pending_queue_text(filename: str, text: str) -> None:
    """Reject lost pending work or split/canceling privileged controller mutexes."""
    require(filename in PENDING_CONTROLLER_JOBS, "unreviewed pending-controller workflow")
    reviewed = PENDING_CONTROLLER_JOBS[filename]
    require(len(re.findall(r"(?m)^jobs:\s*$", text)) == 1,
            f"{filename}: canonical jobs mapping is missing or duplicated")
    require(re.search(r'''(?m)^(?:concurrency|'concurrency'|"concurrency")\s*:''', text) is None,
            f"{filename}: workflow-wide concurrency can cancel or starve controller jobs")
    body = text.split("\njobs:\n", 1)
    require(len(body) == 2, f"{filename}: jobs mapping is not canonical")
    source = body[1]
    headers = list(re.finditer(r"(?m)^  ([A-Za-z_][A-Za-z0-9_-]*):\n", source))
    names = [match.group(1) for match in headers]
    require(len(names) == len(set(names)), f"{filename}: duplicate controller job identity")
    blocks = {
        match.group(1): source[match.start():headers[index + 1].start() if index + 1 < len(headers) else len(source)]
        for index, match in enumerate(headers)
    }
    require(set(reviewed).issubset(blocks), f"{filename}: reviewed controller job is missing")
    mutex_key = r'''(?m)^    (?:concurrency|'concurrency'|"concurrency")\s*:'''
    queue_key = r'''(?m)^[ \t]*(?:queue|'queue'|"queue")\s*:'''
    require(len(re.findall(mutex_key, text)) == len(reviewed),
            f"{filename}: controller concurrency inventory changed")
    require(len(re.findall(queue_key, text)) == len(reviewed),
            f"{filename}: pending queue inventory changed")
    for job_id, group in reviewed.items():
        block = blocks[job_id]
        require(len(re.findall(mutex_key, block)) == 1,
                f"{filename}/{job_id}: exactly one controller mutex is required")
        lines = block.splitlines()
        starts = [index for index, line in enumerate(lines) if line == "    concurrency:"]
        require(len(starts) == 1, f"{filename}/{job_id}: controller mutex is not canonical")
        rows = []
        for line in lines[starts[0] + 1:]:
            if line.strip() and not line.startswith("      "):
                break
            if line.strip():
                rows.append(line)
        require(rows == [f"      group: {group}", "      cancel-in-progress: false", "      queue: max"],
                f"{filename}/{job_id}: retain exact shared group, noncancellation and queue:max")


def validate_controller_pending_queues(root: Path) -> None:
    directory = root / ".github/workflows"
    require(directory.is_dir() and not directory.is_symlink(),
            "controller workflow directory must be repository-owned")
    for filename in PENDING_CONTROLLER_JOBS:
        path = directory / filename
        require(path.is_file() and not path.is_symlink(),
                f"pending-controller workflow missing or aliased: {filename}")
        validate_controller_pending_queue_text(filename, path.read_text(encoding="utf-8"))


def expect_controller_queue_failure(filename: str, source: str) -> None:
    try:
        validate_controller_pending_queue_text(filename, source)
    except ValueError:
        return
    raise ValueError(f"pending-controller regression admitted unsafe policy: {filename}")


def self_test_controller_pending_queues(root: Path) -> None:
    """Mutate each actual controller job without replacing its authorization tests."""
    validate_controller_pending_queues(root)
    for filename, jobs in PENDING_CONTROLLER_JOBS.items():
        source = (root / ".github/workflows" / filename).read_text(encoding="utf-8")
        for job_id, group in jobs.items():
            marker = f"  {job_id}:\n"
            require(source.count(marker) == 1, "controller queue fixture job became ambiguous")
            begin = source.index(marker)
            following = re.search(r"(?m)^  [A-Za-z_][A-Za-z0-9_-]*:\n", source[begin + len(marker):])
            end = begin + len(marker) + following.start() if following else len(source)
            block = source[begin:end]
            for before, after in (
                ("      queue: max\n", ""),
                ("      queue: max", "      queue: single"),
                ("      queue: max", "      queue: ${{ inputs.queue }}"),
                ("      queue: max", "      queue: max\n      queue: single"),
                ("      queue: max", "      'queue': max"),
                ("      queue: max", "      # queue: max"),
                ("      cancel-in-progress: false", "      cancel-in-progress: true"),
                ("      cancel-in-progress: false", "      cancel-in-progress: 'false'"),
                (f"      group: {group}", f"      group: {group}-parallel"),
                (f"      group: {group}", f"      group: {group}-${{{{ github.run_id }}}}"),
                ("    concurrency:\n", "    concurrency: &hidden\n"),
                ("    concurrency:\n", "    'concurrency':\n"),
                ("    concurrency:\n", "    concurrency:\n    concurrency:\n"),
                ("      queue: max", "      <<: *hidden\n      queue: max"),
            ):
                require(before in block, "controller queue mutation anchor disappeared")
                changed = source[:begin] + block.replace(before, after, 1) + source[end:]
                require(changed != source, "controller queue fixture did not mutate")
                expect_controller_queue_failure(filename, changed)
            expect_controller_queue_failure(filename, source[:begin] + source[end:])
        for root_key in ("concurrency", "'concurrency'", '"concurrency"'):
            expect_controller_queue_failure(
                filename, root_key + ":\n  group: whole-workflow\n  cancel-in-progress: true\n" + source,
            )
        expect_controller_queue_failure(
            filename,
            source + "\n  extra_mutex:\n    concurrency:\n      group: unreviewed\n      cancel-in-progress: false\n      queue: max\n",
        )
        expect_controller_queue_failure(filename, source + "\nqueue: max\n")


def validate_workflow_source(workflow_id: str, workflow: dict[str, Any], text: str) -> None:
    label = f"automation policy workflow {workflow_id} concurrency source"
    require(WORKFLOW_LEVEL_CONCURRENCY.search(text) is None,
            f"{label} must not use workflow-level concurrency")

    classes = workflow["concurrency"]
    membership: dict[str, tuple[str, dict[str, Any]]] = {}
    for class_id in ("planning", "terminal"):
        spec = classes[class_id]
        for job_id in spec["jobs"]:
            require(job_id not in membership, f"{label} class overlap reached source compiler: {job_id}")
            membership[job_id] = (class_id, spec)

    job_ids = list(workflow["jobs"])
    require(set(membership) == set(job_ids), f"{label} job membership differs from workflow inventory")
    require(text.count("    concurrency:\n") == len(job_ids),
            f"{label} must define exactly one job-level concurrency block per job")

    for index, job_id in enumerate(job_ids):
        next_job = job_ids[index + 1] if index + 1 < len(job_ids) else None
        block = job_block(text, job_id, next_job)
        class_id, spec = membership[job_id]
        require(block.count("    concurrency:\n") == 1,
                f"{label} job {job_id} must define exactly one concurrency block")
        require(block.count("      cancel-in-progress:") == 1,
                f"{label} job {job_id} must define exactly one cancellation policy")

        cancel = "true" if spec["cancelInProgress"] else "false"
        expected = (
            "    concurrency:\n"
            f"      group: {spec['group']}\n"
            f"      cancel-in-progress: {cancel}\n"
        )
        require(expected in block,
                f"{label} job {job_id} differs from {class_id} IR group/cancellation policy")

        if spec["queue"] == "max":
            require(block.count("      queue: max\n") == 1,
                    f"{label} job {job_id} must retain queue: max")
            require("      queue: single\n" not in block,
                    f"{label} job {job_id} cannot replace pending terminal work")
        else:
            require("      queue:" not in block,
                    f"{label} job {job_id} planning queue must retain GitHub single-pending latest-wins default")


def validate_authorization_policy(text: str) -> None:
    lower = text.lower()
    for phrase in REQUIRED_AUTHORIZATION_PHRASES:
        require(phrase in lower,
                f"autonomous concurrency standing authorization is missing: {phrase}")


def validate(policy: dict[str, Any], root: Path) -> None:
    candidate_prefix = policy["branches"]["spotlightCandidatePrefix"]
    require("//" not in candidate_prefix,
            "automation policy Spotlight candidate prefix cannot contain an empty path segment")

    observed_groups: set[str] = set()
    validated = 0
    for workflow_id, workflow in policy["workflows"].items():
        concurrency = workflow.get("concurrency")
        if concurrency is None:
            continue
        path = root / workflow["path"]
        require(path.is_file() and not path.is_symlink(),
                f"concurrency-governed workflow is missing or aliased: {workflow['path']}")
        text = path.read_text(encoding="utf-8")
        validate_workflow_source(workflow_id, workflow, text)
        for spec in concurrency.values():
            folded = spec["group"].casefold()
            require(folded not in observed_groups,
                    f"concurrency compiler observed duplicate group across workflows: {spec['group']}")
            observed_groups.add(folded)
        validated += 1
    require(validated == 2, f"concurrency compiler workflow inventory changed: {validated}")
    require(len(observed_groups) == 4, f"concurrency compiler group inventory changed: {len(observed_groups)}")

    policy_path = root / SPOTLIGHT_AUTHORIZATION
    require(policy_path.is_file() and not policy_path.is_symlink(),
            f"concurrency standing authorization is missing or aliased: {SPOTLIGHT_AUTHORIZATION}")
    validate_authorization_policy(policy_path.read_text(encoding="utf-8"))
    validate_controller_pending_queues(root)


def expect_source_failure(
    workflow_id: str,
    workflow: dict[str, Any],
    text: str,
    expected: str,
) -> None:
    try:
        validate_workflow_source(workflow_id, workflow, text)
    except ValueError as exc:
        require(expected in str(exc), f"concurrency source self-test failed for wrong reason: {exc}")
    else:
        raise ValueError(f"concurrency source self-test accepted forbidden drift: {expected}")


def expect_policy_failure(text: str, expected: str) -> None:
    try:
        validate_authorization_policy(text)
    except ValueError as exc:
        require(expected in str(exc), f"concurrency authorization self-test failed for wrong reason: {exc}")
    else:
        raise ValueError(f"concurrency authorization self-test accepted forbidden drift: {expected}")


def self_test(policy: dict[str, Any], root: Path) -> None:
    validate(policy, root)
    self_test_controller_pending_queues(root)

    malformed_prefix = copy.deepcopy(policy)
    malformed_prefix["branches"]["spotlightCandidatePrefix"] = "automation//spotlight-links/"
    try:
        validate(malformed_prefix, root)
    except ValueError as exc:
        require("empty path segment" in str(exc),
                f"candidate-prefix normalization self-test failed for wrong reason: {exc}")
    else:
        raise ValueError("candidate-prefix normalization self-test accepted an empty path segment")

    profile = policy["workflows"]["profile-stats"]
    profile_text = (root / profile["path"]).read_text(encoding="utf-8")
    expect_source_failure(
        "profile-stats",
        profile,
        profile_text.replace(
            "permissions:\n  contents: read\n",
            "permissions:\n  contents: read\n\nconcurrency:\n  group: retired-whole-workflow\n  cancel-in-progress: true\n",
            1,
        ),
        "must not use workflow-level concurrency",
    )
    expect_source_failure(
        "profile-stats",
        profile,
        profile_text.replace("      queue: max\n", "", 1),
        "must retain queue: max",
    )

    spotlight = policy["workflows"]["spotlight-link-sync"]
    spotlight_text = (root / spotlight["path"]).read_text(encoding="utf-8")
    expect_source_failure(
        "spotlight-link-sync",
        spotlight,
        spotlight_text.replace(
            "      group: spotlight-link-sync-planning-${{ github.event_name == 'push' && 'main-lineage' || github.run_id }}\n      cancel-in-progress: true\n",
            "      group: spotlight-link-sync-planning-${{ github.event_name == 'push' && 'main-lineage' || github.run_id }}\n      cancel-in-progress: false\n",
            1,
        ),
        "differs from planning IR group/cancellation policy",
    )
    expect_source_failure(
        "spotlight-link-sync",
        spotlight,
        spotlight_text.replace(
            "      group: spotlight-link-sync-terminal\n",
            "      group: profile-stats-terminal\n",
            1,
        ),
        "differs from terminal IR group/cancellation policy",
    )

    authorization = (root / SPOTLIGHT_AUTHORIZATION).read_text(encoding="utf-8")
    expect_policy_failure(
        re.sub(r"non-cancellable serialized terminal", "terminal", authorization, flags=re.IGNORECASE),
        "non-cancellable serialized terminal",
    )
