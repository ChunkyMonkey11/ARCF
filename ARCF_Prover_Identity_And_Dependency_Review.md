# ARCF prover identity and dependency review

This review records the implementation on `dev/prover-identity-and-dependencies`. It separates results that were run from guarantees the host trust model does not provide.

## 1. Executive summary

The collector was hashing the installed `openshell-prover` and then executing that path. A replacement of the path between those two steps could run bytes the record did not hash. The collector now copies the regular file into the snapshot directory, sets the macOS user-immutable flag, hashes the copy from its held descriptor, and executes that copy for `--version` and for `check`. The original path is stored and is not a fallback. If the lock cannot be established, collection raises `SnapshotError` and starts no prover process.

Dependency comparison uses identities. The model id is `arcf-host-prover-v1`. The only completeness claim that can participate in reuse is the string `complete-for-arcf-host-prover-v1`, and only together with one well-formed record for each model name. An empty inventory does not pass. A boolean flag does not pass. A matching identity does not pass while coverage, assumptions, or another required field is missing. A confirmed identity difference is `stale`. Unknown, missing, malformed, duplicate, conflicting, and non-execution-bound records are `unresolved`.

The real OpenShell 0.1.12 run of `read/candidate-within.yaml` against `read/boundary.yaml` executed the protected copy, returned `within_boundary`, and was classified `unresolved`. Run-specific coverage and assumptions are absent. Direct shared libraries could not be opened. Transitive libraries and other files the prover may open are unknown. The completeness field on that record is `incomplete`.

Historical replay is unchanged: 21 findings, 385 unresolved assessments, 0 reusable, 0 stale, and no modification under `cases/`. The unit suite is 91 tests, all passing. The previous suite was 80 tests. The 11 additional tests are in `assurance/test_collect.py`.

## 2. Problems addressed

The executable identity gap is the time-of-check/time-of-use gap in section 4 of `ARCF_Verification_Dependency_Research.md`. The digest was taken from a descriptor that was closed before `exec`. The kernel executed the path.

The dependency gap is the classifier in `classify_request`. An empty `dependencies` tuple skipped the incomplete-status loop and could satisfy the dependency check. Status labels were not identities. A completeness bit was not defined, so there was nothing to reject except the statuses that happened to be present.

The input-validation crash fixed in the research note remains fixed: `classify_request` checks that its first argument is `VerificationEvidence` before reading an outcome. A request that is not a `VerificationRequest` now returns `unresolved` with the reason `request is malformed`.

## 3. Architectural decisions and justification

The research note compared three approaches and recommended a narrow form of explicit capture: copy the prover into the existing immutable directory, hash the copy, and execute the copy. This milestone does that. It does not add a container, a remote attestation service, or a general dependency tracker.

The snapshot directory was already the protection accepted for policy bytes. Extending it to the executable uses the same flag and the same limit: the owner and root can clear `UF_IMMUTABLE`. Python 3.9 on this machine has no `fexecve`. Executing the held descriptor was not available, so the recorded digest is the digest of the path passed as `argv[0]`.

The dependency model names five roles the collector can justify on this host: the child environment, the dyld file, the direct shared libraries, and two explicit absences (`sandbox_image`, `gateway_configuration`). Roles that cannot be given an identity stay outside a complete inventory. `transitive_dynamic_libraries` and `other_files_opened_by_the_prover` are recorded as `unknown`. On this Mac the direct library install names do not open, so `direct_shared_libraries` is `known_not_captured` and the real record's completeness claim is `incomplete`.

`reported_coverage` remains the static domain list printed by OpenShell 0.1.12. It is not written into `actual_coverage`. Assumptions stay missing when the result JSON has no assumptions field. Neither gap is filled by the executable digest.

## 4. Updated repository tree

The tree below is the working tree that this milestone commits, omitting `.git`, `__pycache__`, and the gitignored prover copy.

```
.gitignore
ARCF_Development_Checkpoint.md
ARCF_Formal_Evidence_Collection_Review.md
ARCF_Prover_Identity_And_Dependency_Review.md
ARCF_Verification_Dependency_Research.md
README.md
agent.md
assurance/__init__.py
assurance/collect.py
assurance/evidence.py
assurance/replay.py
assurance/test_collect.py
assurance/test_replay.py
assurance/test_validity.py
assurance/tracker.py
cases/filesystem-boundary/error/candidate.yaml
cases/filesystem-boundary/error/results/error.json
cases/filesystem-boundary/error/results/error.txt
cases/filesystem-boundary/nested-write/boundary.yaml
cases/filesystem-boundary/nested-write/candidate.yaml
cases/filesystem-boundary/nested-write/results/unsupported.json
cases/filesystem-boundary/nested-write/results/unsupported.txt
cases/filesystem-boundary/prover-version.txt
cases/filesystem-boundary/read/boundary.yaml
cases/filesystem-boundary/read/candidate-exceeds.yaml
cases/filesystem-boundary/read/candidate-within.yaml
cases/filesystem-boundary/read/results/effective-policy-exceeds.yaml
cases/filesystem-boundary/read/results/effective-policy.yaml
cases/filesystem-boundary/read/results/exceeds.json
cases/filesystem-boundary/read/results/exceeds.txt
cases/filesystem-boundary/read/results/runtime-environment.txt
cases/filesystem-boundary/read/results/runtime-exceeds-check.txt
cases/filesystem-boundary/read/results/runtime-exceeds-environment.txt
cases/filesystem-boundary/read/results/runtime-exceeds-logs.txt
cases/filesystem-boundary/read/results/runtime-exceeds-read.txt
cases/filesystem-boundary/read/results/runtime-exceeds-write.txt
cases/filesystem-boundary/read/results/runtime-logs.txt
cases/filesystem-boundary/read/results/runtime-read.txt
cases/filesystem-boundary/read/results/runtime-write.txt
cases/filesystem-boundary/read/results/within.json
cases/filesystem-boundary/read/results/within.txt
cases/filesystem-boundary/rule-limit/candidate.yaml
cases/filesystem-boundary/rule-limit/results/inconclusive.json
cases/filesystem-boundary/rule-limit/results/inconclusive.txt
cases/filesystem-boundary/run.sh
cases/network-boundary/boundary.yaml
cases/network-boundary/candidate-exceeds.yaml
cases/network-boundary/candidate-within.yaml
cases/network-boundary/hold-base.yaml
cases/network-boundary/hold-profile.yaml
cases/network-boundary/results/boundary-plus-baseline.yaml
cases/network-boundary/results/cleanup.txt
cases/network-boundary/results/conclusions.txt
cases/network-boundary/results/environment.txt
cases/network-boundary/results/exceeds-effective-prover.json
cases/network-boundary/results/exceeds-effective-prover.txt
cases/network-boundary/results/exceeds-effective-vs-baseline.json
cases/network-boundary/results/exceeds-effective-vs-baseline.txt
cases/network-boundary/results/exceeds-effective.json
cases/network-boundary/results/exceeds-logs-tail.txt
cases/network-boundary/results/exceeds-logs.txt
cases/network-boundary/results/exceeds-policy-base.json
cases/network-boundary/results/exceeds-policy-full.json
cases/network-boundary/results/exceeds-policy-list.json
cases/network-boundary/results/exceeds-policy-rev1.json
cases/network-boundary/results/exceeds-runtime.txt
cases/network-boundary/results/exceeds-sandbox-create.err
cases/network-boundary/results/exceeds-sandbox-create.json
cases/network-boundary/results/exceeds.json
cases/network-boundary/results/exceeds.txt
cases/network-boundary/results/hold-attach.err
cases/network-boundary/results/hold-attach.json
cases/network-boundary/results/hold-detach-time.txt
cases/network-boundary/results/hold-detach.err
cases/network-boundary/results/hold-detach.json
cases/network-boundary/results/hold-existing-curl.txt
cases/network-boundary/results/hold-logs.txt
cases/network-boundary/results/hold-policy-attached-base.json
cases/network-boundary/results/hold-policy-attached-full.json
cases/network-boundary/results/hold-policy-attached-list.json
cases/network-boundary/results/hold-policy-before-full.json
cases/network-boundary/results/hold-policy-before-list.json
cases/network-boundary/results/hold-policy-detached-full.json
cases/network-boundary/results/hold-policy-detached-list.json
cases/network-boundary/results/hold-provider-setup.txt
cases/network-boundary/results/hold-runtime-attached-fresh.txt
cases/network-boundary/results/hold-runtime-before.txt
cases/network-boundary/results/hold-runtime-detached-fresh.txt
cases/network-boundary/results/hold-sandbox-create.err
cases/network-boundary/results/hold-sandbox-create.json
cases/network-boundary/results/hold2-attach.json
cases/network-boundary/results/hold2-detach-time.txt
cases/network-boundary/results/hold2-detach.json
cases/network-boundary/results/hold2-existing-curl.txt
cases/network-boundary/results/hold2-logs.txt
cases/network-boundary/results/hold2-policy-attached-full.json
cases/network-boundary/results/hold2-policy-attached-list.json
cases/network-boundary/results/hold2-policy-detached-full.json
cases/network-boundary/results/hold2-policy-detached-list.json
cases/network-boundary/results/hold2-runtime-fresh-after.txt
cases/network-boundary/results/observations.txt
cases/network-boundary/results/prover-control.txt
cases/network-boundary/results/server-trial1.log
cases/network-boundary/results/server-trial2.log
cases/network-boundary/results/server.log
cases/network-boundary/results/within-effective-prover.json
cases/network-boundary/results/within-effective-prover.txt
cases/network-boundary/results/within-effective-vs-baseline.json
cases/network-boundary/results/within-effective-vs-baseline.txt
cases/network-boundary/results/within-effective.json
cases/network-boundary/results/within-filesystem.txt
cases/network-boundary/results/within-logs.txt
cases/network-boundary/results/within-policy-base.json
cases/network-boundary/results/within-policy-full.json
cases/network-boundary/results/within-policy-list.json
cases/network-boundary/results/within-policy-rev1.json
cases/network-boundary/results/within-runtime.txt
cases/network-boundary/results/within-sandbox-create.err
cases/network-boundary/results/within-sandbox-create.json
cases/network-boundary/results/within.json
cases/network-boundary/results/within.txt
cases/provider-attachment/boundary.yaml
cases/provider-attachment/candidate-etc.yaml
cases/provider-attachment/candidate-with-example.yaml
cases/provider-attachment/candidate.yaml
cases/provider-attachment/mock-profile.yaml
cases/provider-attachment/results/attach.err
cases/provider-attachment/results/attach.json
cases/provider-attachment/results/base-after.json
cases/provider-attachment/results/base-after.yaml
cases/provider-attachment/results/detach-attach.err
cases/provider-attachment/results/detach-attach.json
cases/provider-attachment/results/detach-base-attached.json
cases/provider-attachment/results/detach-base-before.json
cases/provider-attachment/results/detach-base-detached.json
cases/provider-attachment/results/detach-cleanup.txt
cases/provider-attachment/results/detach-conclusions.txt
cases/provider-attachment/results/detach-detach.err
cases/provider-attachment/results/detach-detach.json
cases/provider-attachment/results/detach-effective-attached.json
cases/provider-attachment/results/detach-effective-before.json
cases/provider-attachment/results/detach-effective-detached.json
cases/provider-attachment/results/detach-environment.txt
cases/provider-attachment/results/detach-logs-attached.txt
cases/provider-attachment/results/detach-logs-before.txt
cases/provider-attachment/results/detach-logs-detached-tail.txt
cases/provider-attachment/results/detach-logs-detached.txt
cases/provider-attachment/results/detach-observations.txt
cases/provider-attachment/results/detach-policy-attached-base.json
cases/provider-attachment/results/detach-policy-attached-full.json
cases/provider-attachment/results/detach-policy-attached-list.json
cases/provider-attachment/results/detach-policy-before-base.json
cases/provider-attachment/results/detach-policy-before-full.json
cases/provider-attachment/results/detach-policy-before-list.json
cases/provider-attachment/results/detach-policy-detached-base.json
cases/provider-attachment/results/detach-policy-detached-full.json
cases/provider-attachment/results/detach-policy-detached-list.json
cases/provider-attachment/results/detach-prover-attached.txt
cases/provider-attachment/results/detach-prover-before.txt
cases/provider-attachment/results/detach-prover-detached.txt
cases/provider-attachment/results/detach-provider-setup.txt
cases/provider-attachment/results/detach-providers-attached.json
cases/provider-attachment/results/detach-providers-before.json
cases/provider-attachment/results/detach-providers-detached.json
cases/provider-attachment/results/detach-runtime-attached.txt
cases/provider-attachment/results/detach-runtime-before.txt
cases/provider-attachment/results/detach-runtime-detached.txt
cases/provider-attachment/results/detach-sandbox-create.err
cases/provider-attachment/results/detach-sandbox-create.json
cases/provider-attachment/results/dns-attach.json
cases/provider-attachment/results/dns-effective-after.json
cases/provider-attachment/results/dns-logs-after.txt
cases/provider-attachment/results/dns-logs-allow.txt
cases/provider-attachment/results/dns-logs-before.txt
cases/provider-attachment/results/dns-policy-after-base.json
cases/provider-attachment/results/dns-policy-after-full.json
cases/provider-attachment/results/dns-policy-after-list.json
cases/provider-attachment/results/dns-policy-before-full.json
cases/provider-attachment/results/dns-policy-before-list.json
cases/provider-attachment/results/dns-prover-after.txt
cases/provider-attachment/results/dns-runtime-after.txt
cases/provider-attachment/results/dns-runtime-before.txt
cases/provider-attachment/results/dns-runtime-status.txt
cases/provider-attachment/results/effective-after.json
cases/provider-attachment/results/effective-after.yaml
cases/provider-attachment/results/environment.txt
cases/provider-attachment/results/logs-after-connect.txt
cases/provider-attachment/results/logs-etc.txt
cases/provider-attachment/results/observations.txt
cases/provider-attachment/results/policy-after-base.json
cases/provider-attachment/results/policy-after-full.json
cases/provider-attachment/results/policy-after-list.json
cases/provider-attachment/results/policy-before-base.json
cases/provider-attachment/results/policy-before-full.json
cases/provider-attachment/results/policy-before-list.json
cases/provider-attachment/results/policy-etc-base.json
cases/provider-attachment/results/policy-etc-full.json
cases/provider-attachment/results/policy-etc-list.json
cases/provider-attachment/results/policy-set-etc.txt
cases/provider-attachment/results/prover-after.txt
cases/provider-attachment/results/prover-before.txt
cases/provider-attachment/results/provider-get.txt
cases/provider-attachment/results/provider-setup.txt
cases/provider-attachment/results/runtime-after-verbose.txt
cases/provider-attachment/results/runtime-after.txt
cases/provider-attachment/results/runtime-before-dns.txt
cases/provider-attachment/results/runtime-before-org.txt
cases/provider-attachment/results/runtime-before.txt
cases/provider-attachment/results/runtime-etc.txt
cases/provider-attachment/results/sandbox-create.err
cases/provider-attachment/results/sandbox-create.json
cases/provider-attachment/results/sandbox-dns-create.err
cases/provider-attachment/results/sandbox-dns-create.json
collection/filesystem-boundary/baseline/evidence.json
collection/filesystem-boundary/baseline/prover-version.txt
collection/filesystem-boundary/baseline/snapshots/boundary.snapshot
collection/filesystem-boundary/baseline/snapshots/candidate.snapshot
collection/filesystem-boundary/baseline/stderr.bin
collection/filesystem-boundary/baseline/stdout.bin
collection/filesystem-boundary/mutation/boundary.yaml
collection/filesystem-boundary/mutation/candidate.yaml
collection/filesystem-boundary/mutation/evidence.json
collection/filesystem-boundary/mutation/prover-version.txt
collection/filesystem-boundary/mutation/snapshots/boundary.snapshot
collection/filesystem-boundary/mutation/snapshots/candidate.snapshot
collection/filesystem-boundary/mutation/stderr.bin
collection/filesystem-boundary/mutation/stdout.bin
collection/prover-identity/within/evidence.json
collection/prover-identity/within/prover-version.txt
collection/prover-identity/within/snapshots/boundary.snapshot
collection/prover-identity/within/snapshots/candidate.snapshot
collection/prover-identity/within/stderr.bin
collection/prover-identity/within/stdout.bin
```

`collection/prover-identity/within/snapshots/prover.snapshot` is created by the real run and is about 19 MB. `.gitignore` excludes `collection/**/prover.snapshot`. The evidence record stores the digest and the path.

These untracked review drafts are not part of the commit. They duplicate earlier source snapshots:

- `ARCF_Correctness_Patch_Review.md`
- `ARCF_Final_Correctness_Review.md`
- `ARCF_Implementation_Review.md`
- `ARCF_Provenance_Correctness_Review.md`

## 5. Complete source of new and modified implementation and test files

The files follow in full. `assurance/replay.py` and `assurance/tracker.py` also contain the earlier input-validation corrections that were uncommitted on `dev/evidence-validity`: whitespace-only check types and coverage domains are malformed, and a non-map `inputs` field does not crash ingestion.

### `assurance/evidence.py`

```python
"""Verification requests and execution-bound evidence.

A request describes work that has not been run. Evidence describes one
collector execution. Historical replay still compares two saved records
through classify_formal, which requires an outcome on both. This module
answers whether one collected execution applies to a new request.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

from assurance.tracker import Applicability, Missing, _assumption_value, _coverage_value

EVIDENCE_SCHEMA_VERSION = 1
COLLECTOR_VERSION = "2"
DIGEST_ALGORITHM = "sha256"

PROVENANCE_CAPTURED = "captured"
PROVENANCE_REPORTED = "reported_by_prover"
PROVENANCE_DERIVED = "derived"
PROVENANCE_REQUEST = "request_parameter"
PROVENANCE_RETROSPECTIVE = "retrospective"
PROVENANCE_MISSING = "missing"

# Values the collector measured or the prover reported during the run.
# A request parameter and a later reconstruction are not execution-bound.
EXECUTION_BOUND = {
    PROVENANCE_CAPTURED,
    PROVENANCE_REPORTED,
    PROVENANCE_DERIVED,
}

COMPLETED_VERDICTS = {"within_boundary", "exceeds_boundary"}
UNSUCCESSFUL_VERDICTS = {"error", "unsupported", "inconclusive"}

# Statuses that do not identify a dependency. A matching status word is not an identity.
UNRESOLVED_DEPENDENCY_STATUS = {"known_not_captured", "identified"}
UNKNOWN_DEPENDENCY_STATUS = {"unknown"}

# Closed set of environment dependencies this milestone can justify.
# The prover executable, the policies, the check, the timeout, the coverage,
# and the assumptions are compared as their own fields. They are not this set.
# transitive libraries and files the prover may open are outside the set.
# Recording one of those names does not make it complete.
VERIFICATION_DEPENDENCY_MODEL = "arcf-host-prover-v1"
DEPENDENCY_COMPLETENESS_CLAIM = "complete-for-arcf-host-prover-v1"
DEPENDENCY_MODEL_ROLES = (
    ("child_environment", "digest"),
    ("dynamic_linker", "digest"),
    ("direct_shared_libraries", "digest"),
    ("sandbox_image", "absence"),
    ("gateway_configuration", "absence"),
)
ABSENCE_IDENTITIES = {
    "sandbox_image": "absent:sandbox_image:check-has-no-image-argument",
    "gateway_configuration": "absent:gateway_configuration:check-has-no-gateway-argument",
}
_MODEL_ROLE = {name: kind for name, kind in DEPENDENCY_MODEL_ROLES}

_SHA256 = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class VerificationRequest:
    """What should be verified. It has no verification outcome."""

    candidate_digest: object = None
    boundary_digest: object = None
    prover_digest: object = None
    check_type: object = None
    timeout: object = None
    required_coverage: object = None
    assumptions: object = None
    digest_algorithm: str = DIGEST_ALGORITHM
    dependencies: object = None
    dependency_model: object = None
    dependency_completeness: object = None
    source: str = ""


@dataclass(frozen=True)
class Dependency:
    """One environment fact and how far the collector got with it.

    status is not the identity. identity is a sha256 digest token or a
    model absence token. provenance says whether this run established it.
    """

    name: str
    status: str
    detail: str
    digest: str | None = None
    identity: str | None = None
    provenance: str | None = None


@dataclass
class VerificationEvidence:
    """One prover execution and the provenance of each stored fact."""

    schema_version: int
    execution_id: str
    collector_version: str
    source_commit: str
    source_commit_contains_collector: bool
    started_at: str
    completed_at: str
    monotonic_elapsed_seconds: object
    digest_algorithm: str
    candidate_digest: object
    boundary_digest: object
    candidate_snapshot: str
    boundary_snapshot: str
    source_candidate_path: str
    source_boundary_path: str
    prover_name: object
    prover_version: object
    prover_discovered_path: object
    prover_resolved_path: object
    prover_snapshot: str
    prover_digest: object
    argv: tuple
    requested_check_type: object
    actual_check_type: object
    timeout: object
    reported_coverage: object
    actual_coverage: object
    assumptions: object
    dependencies: tuple
    dependency_model: str
    dependency_completeness: object
    stdout: str
    stderr: str
    exit_code: object
    parsed_outcome: object
    execution_status: str
    parse_errors: tuple
    prover_document: object
    provenance: dict
    integrity_ok: bool
    integrity: dict
    environment: dict
    input_selection: dict
    source: str = ""
    # Set only by this process. evidence_document does not preserve it,
    # and load_evidence does not read it back.
    _in_process_trust: bool = field(default=False, repr=False)

    @property
    def trusted_local(self):
        return bool(self._in_process_trust)


def evidence_document(evidence):
    """JSON-ready record. The in-process trust flag is not a field."""

    def dependency_row(item):
        return {
            "name": item.name,
            "status": item.status,
            "detail": item.detail,
            "digest": item.digest,
            "identity": item.identity,
            "provenance": item.provenance,
        }

    return {
        "evidence_schema_version": evidence.schema_version,
        "execution": {
            "id": evidence.execution_id,
            "collector_version": evidence.collector_version,
            "source_commit": evidence.source_commit,
            "source_commit_contains_collector": evidence.source_commit_contains_collector,
            "started_at": evidence.started_at,
            "completed_at": evidence.completed_at,
            "monotonic_elapsed_seconds": evidence.monotonic_elapsed_seconds,
        },
        "inputs": {
            "digest_algorithm": evidence.digest_algorithm,
            "candidate": {
                "digest": evidence.candidate_digest,
                "snapshot_path": evidence.candidate_snapshot,
                "source_path": evidence.source_candidate_path,
            },
            "boundary": {
                "digest": evidence.boundary_digest,
                "snapshot_path": evidence.boundary_snapshot,
                "source_path": evidence.source_boundary_path,
            },
            "selection": evidence.input_selection,
        },
        "prover": {
            "executable_name": evidence.prover_name,
            "version": evidence.prover_version,
            "discovered_path": evidence.prover_discovered_path,
            "resolved_path": evidence.prover_resolved_path,
            "snapshot_path": evidence.prover_snapshot,
            "digest_algorithm": evidence.digest_algorithm,
            "digest": evidence.prover_digest,
            "argv": list(evidence.argv),
        },
        "configuration": {
            "requested_check_type": evidence.requested_check_type,
            "actual_check_type": evidence.actual_check_type,
            "timeout": evidence.timeout,
            "reported_coverage": _json_sequence(evidence.reported_coverage),
            "actual_coverage": _json_sequence(evidence.actual_coverage),
            "assumptions": evidence.assumptions,
            "dependency_model": evidence.dependency_model,
            "dependency_completeness": evidence.dependency_completeness,
            "dependencies": [dependency_row(item) for item in evidence.dependencies],
            "environment": evidence.environment,
        },
        "result": {
            "stdout": evidence.stdout,
            "stderr": evidence.stderr,
            "exit_code": evidence.exit_code,
            "parsed_outcome": evidence.parsed_outcome,
            "execution_status": evidence.execution_status,
            "parse_errors": list(evidence.parse_errors),
            "prover_output": evidence.prover_document,
        },
        "provenance": dict(evidence.provenance),
        "integrity": dict(evidence.integrity),
        "integrity_ok": evidence.integrity_ok,
        "source": evidence.source,
    }


def dump_evidence(evidence, path):
    document = evidence_document(evidence)
    path.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return document


def load_evidence(path):
    """Load a saved record. The file cannot grant local trust."""

    text = path.read_text(encoding="utf-8")
    document = json.loads(text)
    if not isinstance(document, dict):
        raise ValueError("evidence document is not an object")
    evidence = evidence_from_document(document)
    evidence.source = str(path)
    evidence._in_process_trust = False
    return evidence


def evidence_from_document(document):
    """Build evidence from JSON. A trusted_local field in the file is ignored."""

    if not isinstance(document, dict):
        document = {}
    execution = _mapping(document.get("execution"))
    inputs = _mapping(document.get("inputs"))
    candidate = _mapping(inputs.get("candidate"))
    boundary = _mapping(inputs.get("boundary"))
    prover = _mapping(document.get("prover"))
    configuration = _mapping(document.get("configuration"))
    result = _mapping(document.get("result"))
    provenance = document.get("provenance")
    if not isinstance(provenance, dict):
        provenance = {}
    provenance = {key: value for key, value in provenance.items() if isinstance(key, str)}
    integrity = document.get("integrity")
    if not isinstance(integrity, dict):
        integrity = {}
    environment = configuration.get("environment")
    if not isinstance(environment, dict):
        environment = {}
    selection = inputs.get("selection")
    if not isinstance(selection, dict):
        selection = {}
    dependencies = []
    raw_dependencies = configuration.get("dependencies")
    if isinstance(raw_dependencies, list):
        for item in raw_dependencies:
            if not isinstance(item, dict):
                dependencies.append(Dependency("malformed", "unknown", "dependency entry is not an object"))
                continue
            name = item.get("name") if isinstance(item.get("name"), str) else "malformed"
            status = item.get("status") if isinstance(item.get("status"), str) else "unknown"
            detail = item.get("detail") if isinstance(item.get("detail"), str) else ""
            digest = item.get("digest") if isinstance(item.get("digest"), str) else None
            identity = item.get("identity") if isinstance(item.get("identity"), str) else None
            item_provenance = item.get("provenance") if isinstance(item.get("provenance"), str) else None
            dependencies.append(Dependency(name, status, detail, digest, identity, item_provenance))
    argv = prover.get("argv")
    if not isinstance(argv, list) or not all(isinstance(item, str) for item in argv):
        argv = ()
    else:
        argv = tuple(argv)
    parse_errors = result.get("parse_errors")
    if not isinstance(parse_errors, list) or not all(isinstance(item, str) for item in parse_errors):
        parse_errors = ("parse_errors is malformed",)
    else:
        parse_errors = tuple(parse_errors)
    schema = document.get("evidence_schema_version")
    if not isinstance(schema, int):
        schema = 0
    return VerificationEvidence(
        schema_version=schema,
        execution_id=_text_or_blank(execution.get("id")),
        collector_version=_text_or_blank(execution.get("collector_version")),
        source_commit=_text_or_blank(execution.get("source_commit")),
        source_commit_contains_collector=execution.get("source_commit_contains_collector") is True,
        started_at=_text_or_blank(execution.get("started_at")),
        completed_at=_text_or_blank(execution.get("completed_at")),
        monotonic_elapsed_seconds=execution.get("monotonic_elapsed_seconds"),
        digest_algorithm=_text_or_blank(inputs.get("digest_algorithm")) or _text_or_blank(prover.get("digest_algorithm")),
        candidate_digest=candidate.get("digest"),
        boundary_digest=boundary.get("digest"),
        candidate_snapshot=_text_or_blank(candidate.get("snapshot_path")),
        boundary_snapshot=_text_or_blank(boundary.get("snapshot_path")),
        source_candidate_path=_text_or_blank(candidate.get("source_path")),
        source_boundary_path=_text_or_blank(boundary.get("source_path")),
        prover_name=prover.get("executable_name"),
        prover_version=prover.get("version"),
        prover_discovered_path=prover.get("discovered_path"),
        prover_resolved_path=prover.get("resolved_path"),
        prover_snapshot=_text_or_blank(prover.get("snapshot_path")),
        prover_digest=prover.get("digest"),
        argv=argv,
        requested_check_type=configuration.get("requested_check_type"),
        actual_check_type=configuration.get("actual_check_type"),
        timeout=configuration.get("timeout"),
        reported_coverage=_sequence_or_none(configuration.get("reported_coverage")),
        actual_coverage=_sequence_or_none(configuration.get("actual_coverage")),
        assumptions=configuration.get("assumptions"),
        dependencies=tuple(dependencies),
        dependency_model=_text_or_blank(configuration.get("dependency_model")),
        dependency_completeness=configuration.get("dependency_completeness"),
        stdout=result.get("stdout") if isinstance(result.get("stdout"), str) else "",
        stderr=result.get("stderr") if isinstance(result.get("stderr"), str) else "",
        exit_code=result.get("exit_code"),
        parsed_outcome=result.get("parsed_outcome"),
        execution_status=_text_or_blank(result.get("execution_status")) or "missing",
        parse_errors=parse_errors,
        prover_document=result.get("prover_output"),
        provenance=provenance,
        integrity_ok=document.get("integrity_ok") is True,
        integrity=integrity,
        environment=environment,
        input_selection=selection,
        source=_text_or_blank(document.get("source")),
        _in_process_trust=False,
    )


def classify_request(evidence, request):
    """Decide whether collected evidence applies to a request.

    The request does not need an outcome. A saved JSON document is not
    trusted just because its digests are well formed. Missing assumptions,
    missing run-specific coverage, and incomplete environment dependencies
    stay unresolved. error, unsupported, and inconclusive are not success.
    exceeds_boundary can match and is still not an authorization.
    """

    if not isinstance(evidence, VerificationEvidence):
        return _verdict(
            "unresolved",
            "",
            "evidence record is not a collected execution",
            "",
            getattr(request, "source", "") if request is not None else "",
            "missing",
        )
    if not isinstance(request, VerificationRequest):
        return _verdict(
            "unresolved",
            evidence.parsed_outcome if _plain_text(evidence.parsed_outcome) else "",
            "request is malformed",
            evidence.source,
            "",
            "missing",
        )
    outcome = evidence.parsed_outcome if _plain_text(evidence.parsed_outcome) else ""
    if evidence.schema_version != EVIDENCE_SCHEMA_VERSION:
        return _verdict(
            "unresolved",
            outcome,
            "evidence schema is not supported",
            evidence.source,
            request.source,
            "missing",
        )
    if not evidence.trusted_local:
        return _verdict(
            "unresolved",
            outcome,
            "evidence authenticity is not established",
            evidence.source,
            request.source,
            "missing",
        )
    if evidence.execution_status != "completed":
        return _verdict(
            "unresolved",
            outcome,
            "prover execution failed",
            evidence.source,
            request.source,
            "recorded",
        )
    if evidence.parse_errors:
        return _verdict(
            "unresolved",
            outcome,
            "prover output could not be parsed",
            evidence.source,
            request.source,
            "recorded",
        )
    if not evidence.integrity_ok:
        return _verdict(
            "unresolved",
            outcome,
            "snapshot integrity failed",
            evidence.source,
            request.source,
            "recorded",
        )

    mismatches = []
    missing = []
    compared = False

    def compare_digest(label, field, request_value):
        nonlocal compared
        if not _bound(evidence, field):
            missing.append(label)
            return
        if evidence.digest_algorithm != DIGEST_ALGORITHM or request.digest_algorithm != DIGEST_ALGORITHM:
            missing.append(label)
            return
        left = evidence_value(evidence, field)
        right = request_value
        if not _sha256(left) or not _sha256(right):
            missing.append(label)
            return
        compared = True
        if left != right:
            mismatches.append(label)

    compare_digest("candidate content", "candidate_digest", request.candidate_digest)
    compare_digest("boundary content", "boundary_digest", request.boundary_digest)
    compare_digest("prover identity", "prover_digest", request_prover_digest(request))

    compared = _compare_text(
        evidence,
        request,
        "actual_check_type",
        request.check_type,
        "check type",
        mismatches,
        missing,
    ) or compared
    compared = _compare_text(
        evidence,
        request,
        "timeout",
        request.timeout,
        "verification configuration",
        mismatches,
        missing,
    ) or compared
    compared = _compare_coverage(evidence, request, mismatches, missing) or compared
    compared = _compare_assumptions(evidence, request, mismatches, missing) or compared
    compared = _compare_dependencies(evidence, request, mismatches, missing) or compared

    basis = "recorded" if compared else "missing"
    if mismatches:
        return _verdict(
            "stale",
            outcome,
            "confirmed mismatch: " + _join(mismatches),
            evidence.source,
            request.source,
            basis,
        )
    if missing:
        return _verdict(
            "unresolved",
            outcome,
            "missing " + _join(missing),
            evidence.source,
            request.source,
            basis,
        )
    if outcome in UNSUCCESSFUL_VERDICTS:
        return _verdict(
            "unresolved",
            outcome,
            "this result is not a successful verification",
            evidence.source,
            request.source,
            basis,
        )
    if outcome not in COMPLETED_VERDICTS:
        return _verdict(
            "unresolved",
            outcome,
            "no outcome recorded",
            evidence.source,
            request.source,
            basis,
        )
    if outcome == "exceeds_boundary":
        reason = "recorded formal inputs match; exceeds_boundary is not authorization"
    else:
        reason = "recorded formal inputs match"
    return _verdict("reusable", outcome, reason, evidence.source, request.source, basis)


def evidence_value(evidence, field):
    return getattr(evidence, field)


def request_prover_digest(request):
    return request.prover_digest


def _compare_text(evidence, request, field, request_value, label, mismatches, missing):
    if not _bound(evidence, field):
        missing.append(label)
        return False
    left = _plain_text(getattr(evidence, field))
    right = _plain_text(request_value)
    if left is None or right is None:
        missing.append(label)
        return False
    if left != right:
        mismatches.append(label)
    return True


def _compare_coverage(evidence, request, mismatches, missing):
    if not _bound(evidence, "actual_coverage"):
        missing.append("required coverage")
        return False
    left = _coverage_or_mark(evidence.actual_coverage)
    right = _coverage_or_mark(request.required_coverage)
    if left is None or right is None or left == "malformed" or right == "malformed":
        missing.append("required coverage")
        return False
    if left != right:
        mismatches.append("coverage")
    return True


def _compare_assumptions(evidence, request, mismatches, missing):
    if not _bound(evidence, "assumptions"):
        missing.append("assumptions")
        return False
    left = _assumptions_or_mark(evidence.assumptions)
    right = _assumptions_or_mark(request.assumptions)
    if left is None or right is None or left == "malformed" or right == "malformed":
        missing.append("assumptions")
        return False
    if left != right:
        mismatches.append("assumptions")
    return True


def _coverage_or_mark(value):
    if value is None:
        return None
    normalized = _coverage_value(value)
    if isinstance(normalized, Missing):
        return "malformed"
    return normalized


def _assumptions_or_mark(value):
    if value is None:
        return None
    normalized = _assumption_value(value)
    if isinstance(normalized, Missing):
        return "malformed"
    return normalized


def _compare_dependencies(evidence, request, mismatches, missing):
    """Compare dependency identities for the host prover model.

    A match is one compared identity. It does not decide reusable.
    Confirmed identity differences are mismatches. Missing, unknown,
    malformed, duplicate, and untrusted records are gaps.
    """

    compared = False
    evidence_map, evidence_gaps, evidence_blocked = _inventory(getattr(evidence, "dependencies", None))
    request_map, request_gaps, request_blocked = _inventory(getattr(request, "dependencies", None))
    for gap in evidence_gaps + request_gaps:
        missing.append(gap)
    if not _accepted_completeness(evidence) or not _accepted_completeness(request):
        missing.append("dependency completeness")
    if evidence_map is None or request_map is None:
        return False
    for name in list(evidence_map) + list(request_map):
        if name not in _MODEL_ROLE:
            missing.append("unknown dependencies")
    for name, kind in DEPENDENCY_MODEL_ROLES:
        if name in evidence_blocked or name in request_blocked:
            continue
        left = evidence_map.get(name)
        right = request_map.get(name)
        if left is None or right is None:
            missing.append("missing dependencies")
            continue
        left_gap = _dependency_gap(left, kind, evidence)
        right_gap = _dependency_gap(right, kind, None)
        if left_gap == "untrusted dependency evidence":
            missing.append(left_gap)
            status_gap = _status_gap(left.status)
            if status_gap:
                missing.append(status_gap)
            continue
        if left_gap or right_gap:
            missing.append(left_gap or right_gap)
            continue
        compared = True
        if _dependency_identity(left) != _dependency_identity(right):
            mismatches.append("dependency " + name)
    return compared


def _accepted_completeness(record):
    """A completeness flag authorizes nothing by itself.

    Only the model id together with the exact claim string reaches the
    inventory check. True, False, an empty string, and any other claim do not.
    The inventory check can still reject the record.
    """

    model = getattr(record, "dependency_model", None)
    claim = getattr(record, "dependency_completeness", None)
    if claim is True or claim is False or not isinstance(claim, str):
        return False
    return model == VERIFICATION_DEPENDENCY_MODEL and claim == DEPENDENCY_COMPLETENESS_CLAIM


def _inventory(items):
    """Return name map, gap labels, and names that must not be compared."""

    if items is None:
        return {}, ["missing dependency inventory"], set()
    if not isinstance(items, tuple):
        return None, ["malformed dependencies"], set()
    if len(items) == 0:
        return {}, ["missing dependency inventory"], set()
    found = {}
    gaps = []
    blocked = set()
    for item in items:
        if not isinstance(item, Dependency) or not isinstance(item.name, str) or item.name.strip() == "":
            gaps.append("malformed dependencies")
            continue
        if not isinstance(item.status, str) or not isinstance(item.detail, str):
            gaps.append("malformed dependencies")
            continue
        name = item.name
        if name in found or name in blocked:
            previous = found.pop(name, None)
            blocked.add(name)
            if previous is not None and _dependency_identity(previous) != _dependency_identity(item):
                gaps.append("conflicting dependencies")
            elif previous is None:
                gaps.append("conflicting dependencies")
            else:
                gaps.append("duplicate dependencies")
            continue
        found[name] = item
    return found, gaps, blocked


def _dependency_gap(item, kind, evidence):
    if evidence is not None:
        provenance = _dependency_provenance(evidence, item)
        if provenance == "malformed":
            return "malformed dependencies"
        if provenance not in EXECUTION_BOUND:
            return "untrusted dependency evidence"
    status_gap = _status_gap(item.status)
    if kind == "digest":
        if item.status != "captured":
            return status_gap or "unresolved dependencies"
        identity = _dependency_identity(item)
        if identity == "malformed" or not _digest_identity(identity):
            return "malformed dependencies" if identity == "malformed" else "unresolved dependencies"
        return None
    if kind == "absence":
        if item.status != "not_used_by_this_prover":
            return status_gap or "unresolved dependencies"
        if _dependency_identity(item) != ABSENCE_IDENTITIES.get(item.name):
            return "unresolved dependencies"
        return None
    return "unresolved dependencies"


def _status_gap(status):
    if status in UNKNOWN_DEPENDENCY_STATUS:
        return "unknown dependencies"
    if status in UNRESOLVED_DEPENDENCY_STATUS:
        return "unresolved dependencies"
    if status not in {"captured", "not_used_by_this_prover"}:
        return "malformed dependencies"
    return None


def _dependency_provenance(evidence, item):
    item_provenance = item.provenance if isinstance(item.provenance, str) else None
    mapped = None
    provenance = evidence.provenance if isinstance(evidence.provenance, dict) else None
    if provenance is None:
        return "malformed"
    if "dependency:" + item.name in provenance:
        mapped = provenance["dependency:" + item.name]
        if not isinstance(mapped, str):
            return "malformed"
    if item_provenance and mapped and item_provenance != mapped:
        return "malformed"
    return item_provenance or mapped or "missing"


def _dependency_identity(item):
    digest = item.digest if isinstance(item.digest, str) else None
    identity = item.identity if isinstance(item.identity, str) and item.identity.strip() != "" else None
    if digest is not None and not _sha256(digest):
        return "malformed"
    if identity is not None and digest is not None and identity != "sha256:" + digest:
        return "malformed"
    if identity is not None:
        return identity
    if digest is not None:
        return "sha256:" + digest
    return None


def _digest_identity(identity):
    return isinstance(identity, str) and identity.startswith("sha256:") and _sha256(identity[7:])


def _bound(evidence, field):
    provenance = evidence.provenance if isinstance(evidence.provenance, dict) else None
    if provenance is None:
        return False
    return provenance.get(field) in EXECUTION_BOUND


def _sha256(value):
    return isinstance(value, str) and _SHA256.fullmatch(value) is not None


def _plain_text(value):
    if isinstance(value, str) and value.strip() != "":
        return value
    return None


def _text_or_blank(value):
    if isinstance(value, str):
        return value
    return ""


def _mapping(value):
    if isinstance(value, dict):
        return value
    return {}


def _sequence_or_none(value):
    if value is None:
        return None
    if isinstance(value, list):
        return tuple(value)
    return value


def _json_sequence(value):
    if value is None:
        return None
    if isinstance(value, tuple):
        return list(value)
    return value


def _join(items):
    seen = []
    for item in items:
        if item not in seen:
            seen.append(item)
    return ", ".join(seen)


def _verdict(status, outcome, reason, evidence_source, subject_source, basis):
    return Applicability(
        status=status,
        outcome=outcome if isinstance(outcome, str) else "",
        reason=reason,
        basis=basis,
        evidence_source=evidence_source,
        subject_source=subject_source,
    )
```

### `assurance/collect.py`

```python
"""Capture protected policy snapshots and run the installed policy prover.

The prover opens paths itself. This module copies the candidate and the
boundary into a new directory, locks that directory with the macOS user
immutable flag, and passes those paths to the prover. The administrator's
original files are not held locked.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import stat
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from assurance.evidence import (
    ABSENCE_IDENTITIES,
    COLLECTOR_VERSION,
    DIGEST_ALGORITHM,
    EVIDENCE_SCHEMA_VERSION,
    PROVENANCE_CAPTURED,
    PROVENANCE_DERIVED,
    PROVENANCE_MISSING,
    PROVENANCE_REPORTED,
    PROVENANCE_REQUEST,
    VERIFICATION_DEPENDENCY_MODEL,
    Dependency,
    VerificationEvidence,
    dump_evidence,
)

ROOT = Path(__file__).resolve().parents[1]
CHILD_ENVIRONMENT = {"LC_ALL": "C"}
SNAPSHOT_PROTECTION = (
    "The collector reads each source file without following a symlink, writes those "
    "bytes into a new directory with O_EXCL, and closes the writable descriptor. The "
    "prover executable is copied the same way and stored as prover.snapshot. The copy "
    "is created executable. UF_IMMUTABLE is then set on the candidate, the boundary, "
    "the prover copy, and the snapshot directory. The collector reopens each snapshot "
    "read-only and holds that descriptor. The recorded prover digest is the SHA-256 of "
    "the held prover copy. Version identification and the check both execute that copy. "
    "The original prover path is recorded and is not executed. If the copy cannot be "
    "locked, collection stops and does not fall back to the original. While the flag "
    "stays set, write, unlink, rename, create, and chmod fail for any process that has "
    "not cleared the flag. The file owner and root can clear UF_IMMUTABLE. Mode bits "
    "are not that protection. A matching digest of the original path is not the binding. "
    "The host kernel, the collector user, dyld, and the shared cache remain trusted. "
    "The copy does not include them."
)


class SnapshotError(Exception):
    """The inputs could not be captured as protected regular files."""


@dataclass
class HeldSnapshot:
    label: str
    source_path: str
    snapshot_path: str
    digest: str
    nbytes: int
    fd: int
    inode: int
    device: int


@dataclass
class SnapshotPair:
    directory: str
    candidate: HeldSnapshot
    boundary: HeldSnapshot
    candidate_read_at: str
    boundary_read_at: str
    prover: HeldSnapshot = None


def capture_pair(candidate, boundary, snapshot_dir, prover_source=None):
    """Copy regular files into a new immutable snapshot directory.

    The reads are separate. This does not claim the two policy files are one
    OpenShell configuration revision. When prover_source is set, the prover
    bytes are copied before the directory is locked. A failure to lock that
    copy raises SnapshotError and does not return a path to execute.
    """

    snapshot_dir = Path(snapshot_dir)
    if snapshot_dir.exists():
        raise SnapshotError(f"snapshot directory already exists: {snapshot_dir}")
    candidate_read_at = _now()
    candidate_bytes = read_regular_file(candidate)
    boundary_read_at = _now()
    boundary_bytes = read_regular_file(boundary)
    prover_bytes = None
    if prover_source is not None:
        prover_bytes = read_regular_file(prover_source)
    os.mkdir(snapshot_dir, 0o700)
    try:
        _write_new_file(snapshot_dir, "candidate.snapshot", candidate_bytes, 0o400)
        _write_new_file(snapshot_dir, "boundary.snapshot", boundary_bytes, 0o400)
        prover_path = None
        if prover_bytes is not None:
            prover_path = snapshot_dir / "prover.snapshot"
            _write_new_file(snapshot_dir, "prover.snapshot", prover_bytes, 0o555)
        _fsync_directory(snapshot_dir)
        candidate_path = snapshot_dir / "candidate.snapshot"
        boundary_path = snapshot_dir / "boundary.snapshot"
        os.chflags(candidate_path, stat.UF_IMMUTABLE)
        os.chflags(boundary_path, stat.UF_IMMUTABLE)
        if prover_path is not None:
            os.chflags(prover_path, stat.UF_IMMUTABLE)
        os.chflags(snapshot_dir, stat.UF_IMMUTABLE)
    except OSError as error:
        raise SnapshotError(f"snapshot protection could not be established: {error.strerror}") from error
    held_candidate = _reopen_snapshot("candidate", candidate, candidate_path, candidate_bytes)
    held_boundary = None
    held_prover = None
    try:
        held_boundary = _reopen_snapshot("boundary", boundary, boundary_path, boundary_bytes)
        if prover_bytes is not None:
            held_prover = _reopen_snapshot("prover", prover_source, prover_path, prover_bytes)
    except Exception:
        os.close(held_candidate.fd)
        if held_boundary is not None:
            os.close(held_boundary.fd)
        if held_prover is not None:
            os.close(held_prover.fd)
        raise
    return SnapshotPair(
        directory=str(snapshot_dir),
        candidate=held_candidate,
        boundary=held_boundary,
        candidate_read_at=candidate_read_at,
        boundary_read_at=boundary_read_at,
        prover=held_prover,
    )


def read_regular_file(path):
    """Read a regular file without following a symlink at the final path.

    The parent directory is resolved once, then opened without following any
    remaining symlink. A symlink as the policy file itself is refused. This
    does not claim that a resolved parent was free of symlinks before that
    one resolution.
    """

    path = Path(os.path.abspath(path))
    if path.parent == path:
        raise SnapshotError("refusing the filesystem root")
    directory_fd = _open_directory(os.path.realpath(path.parent))
    try:
        info = os.lstat(path.name, dir_fd=directory_fd)
        if stat.S_ISLNK(info.st_mode):
            raise SnapshotError(f"refusing symlink policy file: {path}")
        if not stat.S_ISREG(info.st_mode):
            raise SnapshotError(f"not a regular file: {path}")
        try:
            file_fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=directory_fd)
        except OSError as error:
            raise SnapshotError(f"policy file changed while opening {path}: {error.strerror}") from error
        try:
            held = os.fstat(file_fd)
            if (held.st_ino, held.st_dev) != (info.st_ino, info.st_dev):
                raise SnapshotError(f"file changed while opening {path}")
            return _read_all(file_fd)
        finally:
            os.close(file_fd)
    finally:
        os.close(directory_fd)


def _open_directory(directory):
    """Open a resolved directory. A symlink component here is a substitution."""

    directory = Path(directory)
    directory_fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in directory.parts[1:]:
            info = os.lstat(part, dir_fd=directory_fd)
            if stat.S_ISLNK(info.st_mode):
                raise SnapshotError(f"refusing symlink while opening {directory}")
            if not stat.S_ISDIR(info.st_mode):
                raise SnapshotError(f"not a directory while opening {directory}")
            next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory_fd)
            os.close(directory_fd)
            directory_fd = next_fd
        return directory_fd
    except Exception:
        os.close(directory_fd)
        raise


def verify_held_snapshots(pair):
    """Re-read the held snapshot descriptors. This is a diagnostic."""

    inspection = {
        "candidate": _inspect_held(pair.candidate),
        "boundary": _inspect_held(pair.boundary),
    }
    if pair.prover is not None:
        inspection["prover"] = _inspect_held(pair.prover)
    return inspection


def snapshots_intact(inspection):
    intact = True
    labels = ["candidate", "boundary"]
    if "prover" in inspection:
        labels.append("prover")
    for label in labels:
        row = inspection[label]
        if not row["matches_captured_bytes"] or not row["path_inode_matches_held_descriptor"]:
            intact = False
        if not row["user_immutable"]:
            intact = False
    return intact


def close_snapshots(pair):
    items = [pair.candidate, pair.boundary]
    if pair.prover is not None:
        items.append(pair.prover)
    for item in items:
        if item.fd is not None and item.fd >= 0:
            os.close(item.fd)
            item.fd = -1


def executed_prover_path(pair):
    """Return the protected prover copy. Never the discovered or resolved path."""

    if pair.prover is None or not pair.prover.snapshot_path:
        raise SnapshotError("refusing to run the original prover without a protected snapshot")
    return pair.prover.snapshot_path


def clear_user_immutable(root):
    """Let the snapshot owner delete a directory this collector locked.

    Clearing the flag is possible because this process owns the files.
    That is the trust boundary, not a second protection mechanism.
    """

    root = Path(root)
    if not root.exists() and not root.is_symlink():
        return
    _clear_flag(root)
    if root.is_dir() and not root.is_symlink():
        for dirpath, dirnames, filenames in os.walk(root):
            for name in list(dirnames) + list(filenames):
                _clear_flag(Path(dirpath) / name)


def interpret_prover_output(stdout, stderr, exit_code):
    """Separate the process result from the formal verdict."""

    errors = []
    stdout_text, stdout_error = _decode(stdout)
    stderr_text, stderr_error = _decode(stderr)
    if stdout_error:
        errors.append("stdout is not valid UTF-8")
    if stderr_error:
        errors.append("stderr is not valid UTF-8")
    document = None
    if not stdout_error:
        try:
            document = json.loads(stdout_text)
        except json.JSONDecodeError:
            errors.append("stdout is not JSON")
    if document is not None and not isinstance(document, dict):
        errors.append("prover JSON is not an object")
        document = None
    outcome = None
    actual_check = None
    reported_coverage = None
    assumptions = None
    assumptions_present = False
    version = None
    if isinstance(document, dict):
        raw_result = document.get("result")
        if isinstance(raw_result, str) and raw_result.strip() != "":
            outcome = raw_result
        else:
            errors.append("prover JSON has no result string")
        raw_check = document.get("check")
        if isinstance(raw_check, str) and raw_check.strip() != "":
            actual_check = raw_check
        coverage = document.get("coverage")
        if isinstance(coverage, dict) and isinstance(coverage.get("domains"), list):
            domains = coverage.get("domains")
            if domains and all(isinstance(item, str) and item.strip() != "" for item in domains):
                reported_coverage = tuple(domains)
            else:
                errors.append("prover coverage domains are malformed")
        elif coverage is not None:
            errors.append("prover coverage is not a domain list")
        if "assumptions" in document:
            assumptions_present = True
            assumptions = document.get("assumptions")
        raw_version = document.get("prover_version")
        if isinstance(raw_version, str) and raw_version.strip() != "":
            version = raw_version
        json_exit = document.get("exit_code")
        if isinstance(exit_code, int) and isinstance(json_exit, int) and json_exit != exit_code:
            errors.append("prover JSON exit_code does not match the process exit code")
    return {
        "stdout": stdout_text,
        "stderr": stderr_text,
        "document": document,
        "parsed_outcome": outcome,
        "actual_check_type": actual_check,
        "reported_coverage": reported_coverage,
        "assumptions": assumptions,
        "assumptions_present": assumptions_present,
        "prover_version": version,
        "parse_errors": tuple(errors),
    }


def collect_evidence(candidate, boundary, destination, timeout="10s", check_type="boundary"):
    """Snapshot the policies and the prover, then invoke the protected copy."""

    destination = Path(destination)
    destination.mkdir(parents=True, exist_ok=True)
    located = locate_prover()
    pair = capture_pair(
        candidate,
        boundary,
        destination / "snapshots",
        prover_source=located["resolved_path"],
    )
    try:
        return execute_captured(
            pair,
            destination,
            located,
            timeout=timeout,
            check_type=check_type,
        )
    finally:
        close_snapshots(pair)


def execute_captured(pair, destination, located=None, timeout="10s", check_type="boundary"):
    """Run the protected prover copy and write the record.

    located describes the original path. It is not an execution path.
    A pair without a prover snapshot raises SnapshotError before any process starts.
    """

    destination = Path(destination)
    destination.mkdir(parents=True, exist_ok=True)
    executable = executed_prover_path(pair)
    if located is None:
        located = {
            "name": "openshell-prover",
            "discovered_path": "",
            "resolved_path": pair.prover.source_path,
            "inode": None,
            "device": None,
        }
    commit, commit_contains_collector = source_revision(ROOT)
    version_exit, version_stdout, version_stderr, version_error = _run_snapshot([executable, "--version"])
    version_text = version_stdout.decode("utf-8", errors="replace").strip()
    library_rows = _direct_libraries(executable)
    linker_digest, linker_path, linker_error = _hash_library("/usr/lib/dyld")
    dependencies = _verification_dependencies(library_rows, linker_digest, linker_path, linker_error)
    argv = [
        executable,
        "check",
        pair.candidate.snapshot_path,
        "--boundary",
        pair.boundary.snapshot_path,
        "--output",
        "json",
        "--timeout",
        timeout,
    ]
    started_at = _now()
    started = time.monotonic()
    execution_status = "completed"
    exit_code, stdout, stderr, start_error = _run_snapshot(argv)
    if start_error is not None:
        execution_status = "failed_to_start"
    elapsed = time.monotonic() - started
    completed_at = _now()
    original_after = None
    if located.get("resolved_path"):
        try:
            original_after = _path_inode(located["resolved_path"])
        except OSError:
            original_after = None
    original_before = (located.get("inode"), located.get("device"))
    inspection = verify_held_snapshots(pair)
    snapshot_ok = snapshots_intact(inspection) and "prover" in inspection
    interpreted = interpret_prover_output(stdout, stderr, exit_code)
    if version_error is not None:
        interpreted["parse_errors"] = interpreted["parse_errors"] + (
            "prover snapshot version command failed",
        )
    if (
        interpreted["prover_version"]
        and version_text
        and interpreted["prover_version"] not in version_text.split()
    ):
        interpreted["parse_errors"] = interpreted["parse_errors"] + (
            "prover version command and JSON prover_version differ",
        )
    provenance = {
        "candidate_digest": PROVENANCE_CAPTURED,
        "boundary_digest": PROVENANCE_CAPTURED,
        "prover_digest": PROVENANCE_CAPTURED,
        "argv": PROVENANCE_CAPTURED,
        "timeout": PROVENANCE_CAPTURED,
        "exit_code": PROVENANCE_CAPTURED,
        "requested_check_type": PROVENANCE_REQUEST,
        "actual_check_type": PROVENANCE_REPORTED if interpreted["actual_check_type"] else PROVENANCE_MISSING,
        "reported_coverage": PROVENANCE_REPORTED if interpreted["reported_coverage"] is not None else PROVENANCE_MISSING,
        "actual_coverage": PROVENANCE_MISSING,
        "assumptions": PROVENANCE_REPORTED if interpreted["assumptions_present"] else PROVENANCE_MISSING,
        "parsed_outcome": PROVENANCE_REPORTED if interpreted["parsed_outcome"] else PROVENANCE_MISSING,
        "prover_version": PROVENANCE_REPORTED if interpreted["prover_version"] else PROVENANCE_MISSING,
    }
    for item in dependencies:
        provenance["dependency:" + item.name] = item.provenance or PROVENANCE_MISSING
    integrity = {
        "mechanism": "UF_IMMUTABLE",
        "owner_can_clear_flag": True,
        "root_can_clear_flag": True,
        "mode_bits_are_not_the_protection": True,
        "held_read_only_descriptors": True,
        "writable_descriptor_closed_before_lock": True,
        "candidate": inspection["candidate"],
        "boundary": inspection["boundary"],
        "prover": inspection.get("prover"),
        "executed_path_is_snapshot": argv[0] == pair.prover.snapshot_path,
        "original_prover_path": located.get("resolved_path"),
        "prover_snapshot_path": pair.prover.snapshot_path,
        "original_prover_inode_unchanged": original_after == original_before and original_before[0] is not None,
        "snapshot_candidate_read_at": pair.candidate_read_at,
        "snapshot_boundary_read_at": pair.boundary_read_at,
        "detail": SNAPSHOT_PROTECTION,
    }
    evidence = VerificationEvidence(
        schema_version=EVIDENCE_SCHEMA_VERSION,
        execution_id=uuid.uuid4().hex,
        collector_version=COLLECTOR_VERSION,
        source_commit=commit,
        source_commit_contains_collector=commit_contains_collector,
        started_at=started_at,
        completed_at=completed_at,
        monotonic_elapsed_seconds=elapsed,
        digest_algorithm=DIGEST_ALGORITHM,
        candidate_digest=pair.candidate.digest,
        boundary_digest=pair.boundary.digest,
        candidate_snapshot=pair.candidate.snapshot_path,
        boundary_snapshot=pair.boundary.snapshot_path,
        source_candidate_path=pair.candidate.source_path,
        source_boundary_path=pair.boundary.source_path,
        prover_name=located.get("name") or "openshell-prover",
        prover_version=interpreted["prover_version"],
        prover_discovered_path=located.get("discovered_path"),
        prover_resolved_path=located.get("resolved_path"),
        prover_snapshot=pair.prover.snapshot_path,
        prover_digest=pair.prover.digest,
        argv=tuple(argv),
        requested_check_type=check_type,
        actual_check_type=interpreted["actual_check_type"],
        timeout=timeout,
        reported_coverage=interpreted["reported_coverage"],
        actual_coverage=None,
        assumptions=interpreted["assumptions"],
        dependencies=tuple(dependencies),
        dependency_model=VERIFICATION_DEPENDENCY_MODEL,
        dependency_completeness="incomplete",
        stdout=interpreted["stdout"],
        stderr=interpreted["stderr"],
        exit_code=exit_code,
        parsed_outcome=interpreted["parsed_outcome"],
        execution_status=execution_status,
        parse_errors=interpreted["parse_errors"],
        prover_document=interpreted["document"],
        provenance=provenance,
        integrity_ok=bool(snapshot_ok and execution_status == "completed" and argv[0] == pair.prover.snapshot_path),
        integrity=integrity,
        environment={
            "child_environment": dict(CHILD_ENVIRONMENT),
            "parent_environment_forwarded": False,
            "platform": platform.platform(),
            "machine": platform.machine(),
            "python": sys.version.split()[0],
            "prover_version_command": version_text,
            "prover_version_command_exit": version_exit,
            "prover_version_command_error": None if version_error is None else str(version_error),
            "prover_identity_limit": (
                "The executed file is prover.snapshot inside the immutable snapshot directory. "
                "Its SHA-256 was read from the held read-only descriptor of that copy. "
                "The discovered path and the resolved original path are recorded separately "
                "and are not executed. The copy does not identify dyld or the shared cache. "
                "A digest is not an authentication of the publisher. The owner and root can "
                "clear UF_IMMUTABLE."
            ),
        },
        input_selection={
            "method": "caller_selected_paths",
            "atomic_configuration_capture": False,
            "candidate_read_at": pair.candidate_read_at,
            "boundary_read_at": pair.boundary_read_at,
            "detail": (
                "The candidate and the boundary are read as two separate files, "
                "in that order. This run does not capture one live OpenShell "
                "configuration revision atomically."
            ),
        },
        source="",
        _in_process_trust=True,
    )
    (destination / "stdout.bin").write_bytes(stdout)
    (destination / "stderr.bin").write_bytes(stderr)
    (destination / "prover-version.txt").write_text(version_text + "\n", encoding="utf-8")
    evidence.source = str(destination / "evidence.json")
    dump_evidence(evidence, destination / "evidence.json")
    return evidence


def locate_prover():
    """Find the installed prover. Do not hash it as the executed identity and do not run it."""

    discovered = shutil.which("openshell-prover")
    if not discovered:
        raise SnapshotError("openshell-prover is not on PATH")
    resolved = os.path.realpath(discovered)
    listed = os.lstat(resolved)
    if stat.S_ISLNK(listed.st_mode) or not stat.S_ISREG(listed.st_mode):
        raise SnapshotError(f"prover path is not a regular file: {resolved}")
    return {
        "name": "openshell-prover",
        "discovered_path": discovered,
        "resolved_path": resolved,
        "inode": listed.st_ino,
        "device": listed.st_dev,
    }


def _run_snapshot(argv):
    """Execute argv as given. The caller supplies the snapshot path."""

    try:
        completed = subprocess.run(
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=CHILD_ENVIRONMENT,
            check=False,
        )
    except OSError as error:
        return None, b"", str(error).encode("utf-8"), error
    return completed.returncode, completed.stdout, completed.stderr, None


def source_revision(root):
    commit = _git(root, ["git", "rev-parse", "HEAD"])
    contains = _git(root, ["git", "cat-file", "-e", "HEAD:assurance/collect.py"])
    return commit["text"] if commit["code"] == 0 else "", contains["code"] == 0


def _verification_dependencies(library_rows, linker_digest, linker_path, linker_error):
    """Record the host model. This inventory is not complete.

    direct shared libraries on this OS are shared-cache paths that do not open.
    Transitive libraries and other files the prover may open stay unknown.
    Those facts keep the completeness claim at incomplete.
    """

    environment_bytes = json.dumps(CHILD_ENVIRONMENT, sort_keys=True, separators=(",", ":")).encode("utf-8")
    environment_digest = hashlib.sha256(environment_bytes).hexdigest()
    if linker_digest:
        linker = Dependency(
            name="dynamic_linker",
            status="captured",
            detail=(
                "SHA-256 of the dyld file at /usr/lib/dyld. "
                f"Resolved path: {linker_path}. This digest does not identify the dyld shared cache."
            ),
            digest=linker_digest,
            identity="sha256:" + linker_digest,
            provenance=PROVENANCE_CAPTURED,
        )
    else:
        linker = Dependency(
            name="dynamic_linker",
            status="known_not_captured",
            detail=linker_error or "dyld could not be hashed",
            digest=None,
            identity=None,
            provenance=PROVENANCE_CAPTURED,
        )
    captured_libraries = [
        item for item in library_rows if item.status == "captured" and isinstance(item.digest, str)
    ]
    if library_rows and len(captured_libraries) == len(library_rows):
        lines = [f"{item.name} {item.digest}" for item in sorted(captured_libraries, key=lambda item: item.name)]
        library_digest = hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()
        libraries = Dependency(
            name="direct_shared_libraries",
            status="captured",
            detail="SHA-256 of the sorted name and digest lines for the direct otool -L libraries.",
            digest=library_digest,
            identity="sha256:" + library_digest,
            provenance=PROVENANCE_CAPTURED,
        )
    else:
        details = []
        for item in library_rows:
            details.append(f"{item.name}: {item.status}: {item.detail}")
        libraries = Dependency(
            name="direct_shared_libraries",
            status="known_not_captured",
            detail=(
                "Direct otool -L install names were not all readable regular files. "
                + " ".join(details)
            ).strip(),
            digest=None,
            identity=None,
            provenance=PROVENANCE_CAPTURED,
        )
    return (
        Dependency(
            name="child_environment",
            status="captured",
            detail=(
                "SHA-256 of the canonical JSON object passed to the child. "
                "The child environment was not read back from the process."
            ),
            digest=environment_digest,
            identity="sha256:" + environment_digest,
            provenance=PROVENANCE_CAPTURED,
        ),
        linker,
        libraries,
        Dependency(
            name="sandbox_image",
            status="not_used_by_this_prover",
            detail=(
                "openshell-prover check does not take a sandbox image. This run does "
                "not establish the sandbox filesystem."
            ),
            digest=None,
            identity=ABSENCE_IDENTITIES["sandbox_image"],
            provenance=PROVENANCE_DERIVED,
        ),
        Dependency(
            name="gateway_configuration",
            status="not_used_by_this_prover",
            detail=(
                "openshell-prover check does not read the OpenShell gateway. Gateway "
                "configuration was not an input to this execution."
            ),
            digest=None,
            identity=ABSENCE_IDENTITIES["gateway_configuration"],
            provenance=PROVENANCE_DERIVED,
        ),
        Dependency(
            name="transitive_dynamic_libraries",
            status="unknown",
            detail=(
                "otool -L names the direct libraries. Libraries loaded later were not "
                "identified during this execution and are not hashed here."
            ),
            digest=None,
            identity=None,
            provenance=PROVENANCE_CAPTURED,
        ),
        Dependency(
            name="other_files_opened_by_the_prover",
            status="unknown",
            detail=(
                "The check command is given two snapshot paths. Files the prover may "
                "open besides those paths, the prover copy, and its direct libraries "
                "were not traced."
            ),
            digest=None,
            identity=None,
            provenance=PROVENANCE_CAPTURED,
        ),
    )


def _direct_libraries(resolved):
    completed = subprocess.run(
        ["/usr/bin/otool", "-L", resolved],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=CHILD_ENVIRONMENT,
        check=False,
    )
    if completed.returncode != 0:
        detail = completed.stderr.decode("utf-8", errors="replace").strip()
        return [
            Dependency(
                name="direct_dynamic_libraries",
                status="known_not_captured",
                detail=detail or "otool -L failed",
            )
        ]
    found = []
    text = completed.stdout.decode("utf-8", errors="replace")
    for line in text.splitlines()[1:]:
        stripped = line.strip()
        if not stripped:
            continue
        library = stripped.split(" (", 1)[0]
        if not library.startswith("/"):
            continue
        digest, resolved_library, error = _hash_library(library)
        if error:
            found.append(Dependency(library, "known_not_captured", error))
            continue
        found.append(
            Dependency(
                name=library,
                status="captured",
                detail=(
                    "SHA-256 of the resolved library file, hashed by the collector from "
                    f"the otool path. Resolved path: {resolved_library}. This is not a "
                    "measurement from inside the prover process."
                ),
                digest=digest,
            )
        )
    if not found:
        found.append(
            Dependency(
                name="direct_dynamic_libraries",
                status="unknown",
                detail="otool -L produced no library paths",
            )
        )
    return found


def _hash_library(path):
    try:
        resolved = os.path.realpath(path)
        file_fd = os.open(resolved, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as error:
        return None, path, f"library could not be opened: {error.strerror}"
    try:
        info = os.fstat(file_fd)
        if not stat.S_ISREG(info.st_mode):
            return None, resolved, "library path is not a regular file"
        digest = hashlib.sha256(_read_all(file_fd)).hexdigest()
    finally:
        os.close(file_fd)
    return digest, resolved, ""


def _reopen_snapshot(label, source, snapshot_path, expected):
    file_fd = os.open(snapshot_path, os.O_RDONLY | os.O_NOFOLLOW)
    info = os.fstat(file_fd)
    data = _read_all(file_fd)
    if data != expected:
        os.close(file_fd)
        raise SnapshotError(f"{label} snapshot bytes changed before the prover was started")
    if not info.st_flags & stat.UF_IMMUTABLE:
        os.close(file_fd)
        raise SnapshotError(f"{label} snapshot is not user-immutable")
    os.lseek(file_fd, 0, os.SEEK_SET)
    return HeldSnapshot(
        label=label,
        source_path=str(Path(source).resolve()),
        snapshot_path=str(Path(snapshot_path).resolve()),
        digest=hashlib.sha256(data).hexdigest(),
        nbytes=len(data),
        fd=file_fd,
        inode=info.st_ino,
        device=info.st_dev,
    )


def _inspect_held(snapshot):
    os.lseek(snapshot.fd, 0, os.SEEK_SET)
    data = _read_all(snapshot.fd)
    info = os.fstat(snapshot.fd)
    try:
        listed = os.lstat(snapshot.snapshot_path)
        inode_matches = (listed.st_ino, listed.st_dev) == (info.st_ino, info.st_dev)
        listed_immutable = bool(listed.st_flags & stat.UF_IMMUTABLE)
    except OSError:
        inode_matches = False
        listed_immutable = False
    os.lseek(snapshot.fd, 0, os.SEEK_SET)
    return {
        "fd_digest": hashlib.sha256(data).hexdigest(),
        "captured_digest": snapshot.digest,
        "matches_captured_bytes": hashlib.sha256(data).hexdigest() == snapshot.digest,
        "path_inode_matches_held_descriptor": inode_matches,
        "user_immutable": bool(info.st_flags & stat.UF_IMMUTABLE) and listed_immutable,
        "nbytes": len(data),
    }


def _write_new_file(directory, name, data, mode):
    directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        file_fd = os.open(
            name,
            os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW,
            mode,
            dir_fd=directory_fd,
        )
        try:
            view = memoryview(data)
            while view:
                written = os.write(file_fd, view)
                view = view[written:]
            os.fsync(file_fd)
        finally:
            os.close(file_fd)
    finally:
        os.close(directory_fd)


def _fsync_directory(directory):
    directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)


def _path_inode(path):
    listed = os.lstat(path)
    return listed.st_ino, listed.st_dev


def _read_all(file_fd):
    chunks = []
    while True:
        block = os.read(file_fd, 1024 * 1024)
        if not block:
            break
        chunks.append(block)
    return b"".join(chunks)


def _decode(payload):
    if isinstance(payload, str):
        return payload, False
    try:
        return payload.decode("utf-8"), False
    except UnicodeError:
        return payload.decode("utf-8", errors="replace"), True


def _clear_flag(path):
    try:
        os.chflags(path, 0)
    except OSError:
        return


def _git(root, argv):
    completed = subprocess.run(argv, cwd=root, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    return {"code": completed.returncode, "text": completed.stdout.strip()}


def _now():
    return datetime.now(timezone.utc).isoformat()


def _print_evidence(evidence):
    print(f"execution_id {evidence.execution_id}")
    print(f"started_at {evidence.started_at}")
    print(f"completed_at {evidence.completed_at}")
    print(f"monotonic_elapsed_seconds {evidence.monotonic_elapsed_seconds}")
    print(f"candidate_digest {evidence.candidate_digest}")
    print(f"boundary_digest {evidence.boundary_digest}")
    print(f"candidate_snapshot {evidence.candidate_snapshot}")
    print(f"boundary_snapshot {evidence.boundary_snapshot}")
    print(f"prover_discovered_path {evidence.prover_discovered_path}")
    print(f"prover_resolved_path {evidence.prover_resolved_path}")
    print(f"prover_snapshot {evidence.prover_snapshot}")
    print(f"prover_digest {evidence.prover_digest}")
    print(f"argv0_is_snapshot {bool(evidence.argv) and evidence.argv[0] == evidence.prover_snapshot}")
    print(f"dependency_model {evidence.dependency_model}")
    print(f"dependency_completeness {evidence.dependency_completeness}")
    print(f"prover_version {evidence.prover_version}")
    print(f"argv {' '.join(evidence.argv)}")
    print(f"exit_code {evidence.exit_code}")
    print(f"execution_status {evidence.execution_status}")
    print(f"parsed_outcome {evidence.parsed_outcome}")
    print(f"parse_errors {list(evidence.parse_errors)}")
    print(f"integrity_ok {evidence.integrity_ok}")
    print(f"actual_check_type {evidence.actual_check_type}")
    print(f"reported_coverage {evidence.reported_coverage}")
    print(f"actual_coverage {evidence.actual_coverage}")
    print(f"assumptions {evidence.assumptions}")
    print(f"assumptions_provenance {evidence.provenance.get('assumptions')}")
    print(f"actual_coverage_provenance {evidence.provenance.get('actual_coverage')}")
    print("stdout")
    print(evidence.stdout)
    print("stderr")
    print(evidence.stderr)


def _print_applicability(evidence, classify_request, verification_request):
    from assurance.evidence import DEPENDENCY_COMPLETENESS_CLAIM

    copied = tuple(evidence.dependencies)
    same_request = verification_request(
        candidate_digest=evidence.candidate_digest,
        boundary_digest=evidence.boundary_digest,
        prover_digest=evidence.prover_digest,
        check_type=evidence.actual_check_type,
        timeout=evidence.timeout,
        required_coverage=evidence.reported_coverage,
        assumptions=None,
        dependencies=copied,
        dependency_model=evidence.dependency_model,
        dependency_completeness=evidence.dependency_completeness,
        source="request-same-dependencies",
    )
    forced_request = verification_request(
        candidate_digest=evidence.candidate_digest,
        boundary_digest=evidence.boundary_digest,
        prover_digest=evidence.prover_digest,
        check_type=evidence.actual_check_type,
        timeout=evidence.timeout,
        required_coverage=evidence.reported_coverage,
        assumptions=None,
        dependencies=copied,
        dependency_model=evidence.dependency_model,
        dependency_completeness=DEPENDENCY_COMPLETENESS_CLAIM,
        source="request-forced-completeness",
    )
    for label, request in (
        ("in_process_same_dependencies", same_request),
        ("in_process_forced_completeness_claim", forced_request),
    ):
        verdict = classify_request(evidence, request)
        print(
            f"{label} status={verdict.status} outcome={verdict.outcome} "
            f"basis={verdict.basis} reason={verdict.reason}"
        )
    print(f"actual_coverage_is_reported_list {evidence.actual_coverage == evidence.reported_coverage}")
    print(f"assumptions_recorded {evidence.assumptions is not None}")


def main():
    from assurance.evidence import VerificationRequest, classify_request, load_evidence

    if len(sys.argv) == 3 and sys.argv[1] == "--destination":
        destination = Path(sys.argv[2])
        if destination.exists():
            raise SystemExit(f"{destination} already exists; not overwriting collected evidence")
        candidate = ROOT / "cases" / "filesystem-boundary" / "read" / "candidate-within.yaml"
        boundary = ROOT / "cases" / "filesystem-boundary" / "read" / "boundary.yaml"
        evidence = collect_evidence(candidate, boundary, destination)
        _print_evidence(evidence)
        snapshot_digest = hashlib.sha256(Path(evidence.prover_snapshot).read_bytes()).hexdigest()
        print(f"snapshot_file_digest {snapshot_digest}")
        print(f"snapshot_digest_matches_record {snapshot_digest == evidence.prover_digest}")
        print(f"snapshot_path_differs_from_original {evidence.prover_snapshot != evidence.prover_resolved_path}")
        print(f"original_not_in_argv {evidence.prover_resolved_path not in evidence.argv}")
        _print_applicability(evidence, classify_request, VerificationRequest)
        return

    destination_root = ROOT / "collection" / "filesystem-boundary"
    if destination_root.exists():
        raise SystemExit(f"{destination_root} already exists; not overwriting collected evidence")
    candidate = ROOT / "cases" / "filesystem-boundary" / "read" / "candidate-within.yaml"
    boundary = ROOT / "cases" / "filesystem-boundary" / "read" / "boundary.yaml"
    before_candidate = hashlib.sha256(candidate.read_bytes()).hexdigest()
    before_boundary = hashlib.sha256(boundary.read_bytes()).hexdigest()
    located = locate_prover()
    print("experiment 1 baseline")
    print(f"source_candidate {candidate}")
    print(f"source_boundary {boundary}")
    print(f"source_candidate_digest_before {before_candidate}")
    print(f"source_boundary_digest_before {before_boundary}")
    baseline_dir = destination_root / "baseline"
    evidence = collect_evidence(candidate, boundary, baseline_dir)
    _print_evidence(evidence)
    recomputed_candidate = hashlib.sha256(Path(evidence.candidate_snapshot).read_bytes()).hexdigest()
    recomputed_boundary = hashlib.sha256(Path(evidence.boundary_snapshot).read_bytes()).hexdigest()
    print(f"recomputed_candidate_digest {recomputed_candidate}")
    print(f"recomputed_boundary_digest {recomputed_boundary}")
    print(f"recompute_matches {recomputed_candidate == evidence.candidate_digest and recomputed_boundary == evidence.boundary_digest}")
    after_candidate = hashlib.sha256(candidate.read_bytes()).hexdigest()
    after_boundary = hashlib.sha256(boundary.read_bytes()).hexdigest()
    print(f"source_candidate_digest_after {after_candidate}")
    print(f"source_boundary_digest_after {after_boundary}")
    print(f"historical_sources_unchanged {before_candidate == after_candidate and before_boundary == after_boundary}")

    print("experiment 2 mutation after snapshot and before prover start")
    print(
        "The prover returns too quickly to prove that a write raced the solver. "
        "This run mutates a disposable copy after the snapshot is locked and "
        "before the prover process is started. It does not claim the write "
        "happened while the prover was running."
    )
    mutation_dir = destination_root / "mutation"
    mutation_dir.mkdir(parents=True)
    disposable_candidate = mutation_dir / "candidate.yaml"
    disposable_boundary = mutation_dir / "boundary.yaml"
    disposable_candidate.write_bytes(candidate.read_bytes())
    disposable_boundary.write_bytes(boundary.read_bytes())
    pair = capture_pair(
        disposable_candidate,
        disposable_boundary,
        mutation_dir / "snapshots",
        prover_source=located["resolved_path"],
    )
    captured_digest = pair.candidate.digest
    mutation_at = _now()
    disposable_candidate.write_bytes(disposable_candidate.read_bytes() + b"\n# mutated after snapshot\n")
    mutated_digest = hashlib.sha256(disposable_candidate.read_bytes()).hexdigest()
    print(f"mutation_at {mutation_at}")
    print(f"snapshot_candidate_digest {captured_digest}")
    print(f"mutated_original_digest {mutated_digest}")
    try:
        mutation_evidence = execute_captured(pair, mutation_dir, located)
    finally:
        close_snapshots(pair)
    print(f"prover_started_at {mutation_evidence.started_at}")
    print(f"mutation_before_prover_start {mutation_at < mutation_evidence.started_at}")
    _print_evidence(mutation_evidence)
    print(f"evidence_digest_is_snapshot {mutation_evidence.candidate_digest == captured_digest}")
    print(f"evidence_digest_is_mutated_original {mutation_evidence.candidate_digest == mutated_digest}")
    prover_inputs = {}
    if isinstance(mutation_evidence.prover_document, dict):
        prover_inputs = mutation_evidence.prover_document.get("inputs") or {}
    print(f"prover_reported_candidate {prover_inputs.get('candidate')}")
    print(f"prover_reported_boundary {prover_inputs.get('boundary')}")

    print("experiment 3 applicability")
    same_request = VerificationRequest(
        candidate_digest=evidence.candidate_digest,
        boundary_digest=evidence.boundary_digest,
        prover_digest=evidence.prover_digest,
        check_type=evidence.actual_check_type,
        timeout=evidence.timeout,
        required_coverage=("filesystem",),
        assumptions=None,
        source="request-same",
    )
    same_verdict = classify_request(evidence, same_request)
    print(
        "in_process_same "
        f"status={same_verdict.status} outcome={same_verdict.outcome} "
        f"basis={same_verdict.basis} reason={same_verdict.reason}"
    )
    changed_request = VerificationRequest(
        candidate_digest=mutated_digest,
        boundary_digest=evidence.boundary_digest,
        prover_digest=evidence.prover_digest,
        check_type=evidence.actual_check_type,
        timeout=evidence.timeout,
        required_coverage=("filesystem",),
        assumptions=None,
        source="request-changed-candidate",
    )
    changed_verdict = classify_request(evidence, changed_request)
    print(
        "in_process_changed_candidate "
        f"status={changed_verdict.status} outcome={changed_verdict.outcome} "
        f"basis={changed_verdict.basis} reason={changed_verdict.reason}"
    )
    loaded = load_evidence(baseline_dir / "evidence.json")
    loaded_verdict = classify_request(loaded, same_request)
    print(
        "reloaded_json "
        f"status={loaded_verdict.status} outcome={loaded_verdict.outcome} "
        f"basis={loaded_verdict.basis} reason={loaded_verdict.reason}"
    )
    print("dependencies")
    for item in evidence.dependencies:
        print(f"dependency {item.status} {item.identity} {item.name} {item.detail}")


if __name__ == "__main__":
    main()
```

### `assurance/test_collect.py`

```python
"""Synthetic checks for snapshot capture and collected-evidence applicability.

These tests do not invoke openshell-prover. The real prover run is
`python3 -m assurance.collect`.
"""

import hashlib
import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

from assurance.collect import (
    SnapshotError,
    capture_pair,
    clear_user_immutable,
    close_snapshots,
    execute_captured,
    interpret_prover_output,
    snapshots_intact,
    verify_held_snapshots,
)
from assurance.evidence import (
    ABSENCE_IDENTITIES,
    DEPENDENCY_COMPLETENESS_CLAIM,
    PROVENANCE_CAPTURED,
    PROVENANCE_DERIVED,
    PROVENANCE_MISSING,
    VERIFICATION_DEPENDENCY_MODEL,
    Dependency,
    VerificationEvidence,
    VerificationRequest,
    classify_request,
    evidence_document,
    evidence_from_document,
)
from assurance.replay import _formal_check
from assurance.tracker import Missing, classify_formal
from assurance.test_validity import _formal

CANDIDATE = "11" * 32
BOUNDARY = "22" * 32
PROVER = "aa" * 32
OTHER = "bb" * 32
CANDIDATE_BYTES = b"version: 1\nfilesystem_policy:\n  read_only:\n    - /usr\n"
BOUNDARY_BYTES = b"version: 1\nfilesystem_policy:\n  read_only:\n    - /usr\n    - /etc\n"


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="arcf-collect-"))
        self.candidate = self.root / "candidate.yaml"
        self.boundary = self.root / "boundary.yaml"
        self.candidate.write_bytes(CANDIDATE_BYTES)
        self.boundary.write_bytes(BOUNDARY_BYTES)

    def tearDown(self):
        clear_user_immutable(self.root)
        shutil.rmtree(self.root)

    def test_snapshot_digest_matches_the_captured_bytes(self):
        """Fails if the recorded digest is not the SHA-256 of the captured bytes."""
        pair = capture_pair(self.candidate, self.boundary, self.root / "snapshots")
        try:
            inspection = verify_held_snapshots(pair)
        finally:
            close_snapshots(pair)
        self.assertEqual(pair.candidate.digest, hashlib.sha256(CANDIDATE_BYTES).hexdigest())
        self.assertEqual(pair.boundary.digest, hashlib.sha256(BOUNDARY_BYTES).hexdigest())
        self.assertNotEqual(pair.candidate.digest, pair.boundary.digest)
        self.assertEqual(inspection["candidate"]["fd_digest"], pair.candidate.digest)
        self.assertEqual(inspection["boundary"]["fd_digest"], pair.boundary.digest)
        self.assertEqual(Path(pair.candidate.snapshot_path).read_bytes(), CANDIDATE_BYTES)
        self.assertEqual(Path(pair.boundary.snapshot_path).read_bytes(), BOUNDARY_BYTES)
        self.assertTrue(snapshots_intact(inspection))

    def test_original_mutation_after_snapshot_leaves_snapshot_bytes(self):
        """Fails if a later write to the source file changes the snapshot."""
        pair = capture_pair(self.candidate, self.boundary, self.root / "snapshots")
        try:
            self.candidate.write_bytes(CANDIDATE_BYTES + b"\n# mutated\n")
            inspection = verify_held_snapshots(pair)
        finally:
            close_snapshots(pair)
        self.assertEqual(inspection["candidate"]["fd_digest"], hashlib.sha256(CANDIDATE_BYTES).hexdigest())
        self.assertNotEqual(
            hashlib.sha256(self.candidate.read_bytes()).hexdigest(),
            inspection["candidate"]["fd_digest"],
        )
        self.assertEqual(inspection["boundary"]["fd_digest"], hashlib.sha256(BOUNDARY_BYTES).hexdigest())
        self.assertTrue(inspection["candidate"]["matches_captured_bytes"])

    def test_immutable_snapshot_rejects_write_replace_and_chmod(self):
        """Fails if a process that does not clear UF_IMMUTABLE can change the snapshot."""
        pair = capture_pair(self.candidate, self.boundary, self.root / "snapshots")
        try:
            with self.assertRaises(PermissionError):
                os.chmod(pair.candidate.snapshot_path, 0o600)
            with self.assertRaises(PermissionError):
                with open(pair.candidate.snapshot_path, "ab") as handle:
                    handle.write(b"x")
            with self.assertRaises(PermissionError):
                os.unlink(pair.candidate.snapshot_path)
            directory_fd = os.open(pair.directory, os.O_RDONLY | os.O_DIRECTORY)
            try:
                with self.assertRaises(PermissionError):
                    os.open(
                        "other.snapshot",
                        os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                        0o600,
                        dir_fd=directory_fd,
                    )
            finally:
                os.close(directory_fd)
            inspection = verify_held_snapshots(pair)
        finally:
            close_snapshots(pair)
        self.assertTrue(snapshots_intact(inspection))

    def test_mode_0400_without_the_flag_does_not_stop_the_owner(self):
        """Fails if mode 0400 is treated as protection against the file owner."""
        path = self.root / "plain.yaml"
        file_fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o400)
        os.write(file_fd, b"abc")
        os.close(file_fd)
        os.chmod(path, 0o600)
        with open(path, "ab") as handle:
            handle.write(b"d")
        self.assertEqual(path.read_bytes(), b"abcd")

    def test_content_change_and_inode_replacement_fail_integrity(self):
        """Fails if restored or replaced snapshot bytes still count as intact."""
        pair = capture_pair(self.candidate, self.boundary, self.root / "snapshots")
        try:
            os.chflags(pair.candidate.snapshot_path, 0)
            os.chmod(pair.candidate.snapshot_path, 0o600)
            with open(pair.candidate.snapshot_path, "r+b") as handle:
                handle.write(b"changed-snapshot")
            changed = verify_held_snapshots(pair)
            self.assertFalse(changed["candidate"]["matches_captured_bytes"])
            self.assertFalse(snapshots_intact(changed))
            os.chflags(pair.directory, 0)
            os.chflags(pair.boundary.snapshot_path, 0)
            os.unlink(pair.boundary.snapshot_path)
            replacement = os.open(
                pair.boundary.snapshot_path,
                os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                0o400,
            )
            os.write(replacement, BOUNDARY_BYTES)
            os.close(replacement)
            replaced = verify_held_snapshots(pair)
        finally:
            close_snapshots(pair)
        self.assertEqual(Path(pair.boundary.snapshot_path).read_bytes(), BOUNDARY_BYTES)
        self.assertFalse(replaced["boundary"]["path_inode_matches_held_descriptor"])
        self.assertEqual(replaced["boundary"]["fd_digest"], hashlib.sha256(BOUNDARY_BYTES).hexdigest())
        self.assertFalse(snapshots_intact(replaced))

    def test_symlink_policy_is_refused(self):
        """Fails if a symlink is followed and snapshotted as the policy."""
        target = self.root / "target.yaml"
        target.write_bytes(b"followed\n")
        link = self.root / "candidate-link.yaml"
        link.symlink_to(target)
        with self.assertRaises(SnapshotError):
            capture_pair(link, self.boundary, self.root / "snapshots")
        self.assertFalse((self.root / "snapshots").exists())

    def test_replacing_the_original_executable_leaves_the_protected_copy(self):
        """Fails if a later replacement of the source executable changes the executed bytes."""
        original = b"#!/bin/sh\nprintf 'snapshot-copy\\n'\n"
        source = self.root / "tool.sh"
        source.write_bytes(original)
        os.chmod(source, 0o755)
        pair = capture_pair(
            self.candidate,
            self.boundary,
            self.root / "snapshots",
            prover_source=source,
        )
        try:
            source.write_bytes(b"#!/bin/sh\nprintf 'replaced-original\\n'\n")
            os.chmod(source, 0o755)
            completed = subprocess.run(
                [pair.prover.snapshot_path],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
            inspection = verify_held_snapshots(pair)
        finally:
            close_snapshots(pair)
        self.assertEqual(completed.returncode, 0)
        self.assertEqual(completed.stdout, b"snapshot-copy\n")
        self.assertEqual(pair.prover.digest, hashlib.sha256(original).hexdigest())
        self.assertNotEqual(pair.prover.snapshot_path, str(source.resolve()))
        self.assertEqual(pair.prover.source_path, str(source.resolve()))
        self.assertTrue(pair.prover.snapshot_path.endswith("prover.snapshot"))
        self.assertTrue(inspection["prover"]["user_immutable"])
        self.assertTrue(inspection["prover"]["matches_captured_bytes"])
        self.assertEqual(inspection["prover"]["fd_digest"], pair.prover.digest)
        self.assertTrue(snapshots_intact(inspection))
        self.assertNotEqual(hashlib.sha256(source.read_bytes()).hexdigest(), pair.prover.digest)

    def test_symlink_prover_is_refused(self):
        """Fails if a symlink is followed and snapshotted as the prover."""
        source = self.root / "tool.sh"
        source.write_bytes(b"#!/bin/sh\nprintf 'followed\\n'\n")
        os.chmod(source, 0o755)
        link = self.root / "tool-link.sh"
        link.symlink_to(source)
        with self.assertRaises(SnapshotError):
            capture_pair(self.candidate, self.boundary, self.root / "snapshots", prover_source=link)
        self.assertFalse((self.root / "snapshots").exists())

    def test_missing_prover_snapshot_is_not_executed(self):
        """Fails if collection runs the original executable when no protected copy exists."""
        pair = capture_pair(self.candidate, self.boundary, self.root / "snapshots")
        marker = self.root / "ran-original"
        source = self.root / "original.sh"
        source.write_text("#!/bin/sh\ntouch '%s'\n" % marker, encoding="utf-8")
        os.chmod(source, 0o755)
        try:
            with self.assertRaises(SnapshotError):
                execute_captured(
                    pair,
                    self.root / "destination",
                    {
                        "name": "original",
                        "discovered_path": str(source),
                        "resolved_path": str(source.resolve()),
                        "inode": None,
                        "device": None,
                    },
                )
        finally:
            close_snapshots(pair)
        self.assertFalse(marker.exists())
        self.assertIsNone(pair.prover)


class CollectedApplicabilityTests(unittest.TestCase):
    def test_matching_complete_dependencies_are_reusable(self):
        """Fails if a complete in-process record cannot apply to a request with no outcome."""
        request = _request()
        self.assertNotIn("outcome", VerificationRequest.__dataclass_fields__)
        verdict = classify_request(_evidence(), request)
        self.assertEqual(verdict.status, "reusable")
        self.assertEqual(verdict.outcome, "within_boundary")
        self.assertEqual(verdict.basis, "recorded")
        self.assertEqual(verdict.reason, "recorded formal inputs match")

    def test_changed_candidate_boundary_prover_and_timeout_are_stale(self):
        """Fails if a changed captured dependency is not stale."""
        cases = (
            ("candidate content", {"candidate_digest": OTHER}),
            ("boundary content", {"boundary_digest": OTHER}),
            ("prover identity", {"prover_digest": OTHER}),
            ("verification configuration", {"timeout": "5s"}),
        )
        for label, request_change in cases:
            with self.subTest(label=label):
                verdict = classify_request(_evidence(), _request(**request_change))
                self.assertEqual(verdict.status, "stale")
                self.assertEqual(verdict.outcome, "within_boundary")
                self.assertIn(label, verdict.reason)
                self.assertNotEqual(verdict.status, "reusable")

    def test_missing_assumptions_coverage_and_dependencies_are_unresolved(self):
        """Fails if a missing assumption, coverage, or dependency becomes reuse or a mismatch."""
        missing_assumptions = classify_request(
            _evidence(assumptions=None, provenance={"assumptions": "missing"}),
            _request(assumptions=None),
        )
        self.assertEqual(missing_assumptions.status, "unresolved")
        self.assertIn("assumptions", missing_assumptions.reason)
        self.assertNotIn("confirmed mismatch", missing_assumptions.reason)
        missing_coverage = classify_request(
            _evidence(
                actual_coverage=None,
                reported_coverage=("filesystem", "network_l4", "network_rest", "process", "landlock"),
                provenance={"actual_coverage": "missing", "reported_coverage": "reported_by_prover"},
            ),
            _request(required_coverage=("filesystem",)),
        )
        self.assertEqual(missing_coverage.status, "unresolved")
        self.assertIn("required coverage", missing_coverage.reason)
        self.assertNotEqual(missing_coverage.status, "reusable")
        unknown = classify_request(
            _evidence(
                dependencies=(
                    Dependency("transitive_dynamic_libraries", "unknown", "not traced during the run"),
                )
            ),
            _request(),
        )
        self.assertEqual(unknown.status, "unresolved")
        self.assertIn("unknown dependencies", unknown.reason)
        self.assertNotEqual(unknown.status, "reusable")

    def test_missing_and_retrospective_provenance_are_unresolved(self):
        """Fails if a retrospective digest or a missing field authorizes reuse or staleness."""
        retrospective = classify_request(
            _evidence(
                candidate_digest=OTHER,
                provenance={"candidate_digest": "retrospective"},
            ),
            _request(),
        )
        self.assertEqual(retrospective.status, "unresolved")
        self.assertIn("candidate content", retrospective.reason)
        self.assertNotIn("confirmed mismatch", retrospective.reason)
        self.assertNotEqual(retrospective.status, "stale")
        missing_digest = classify_request(
            _evidence(candidate_digest=None),
            _request(candidate_digest=None),
        )
        self.assertEqual(missing_digest.status, "unresolved")
        self.assertNotIn("confirmed mismatch", missing_digest.reason)
        unsupported_schema = classify_request(_evidence(schema_version=99), _request())
        self.assertEqual(unsupported_schema.status, "unresolved")
        self.assertIn("schema", unsupported_schema.reason)

    def test_untrusted_document_with_sha256_strings_is_not_reusable(self):
        """Fails if a well-formed saved document is trusted because its digests look valid."""
        document = evidence_document(_evidence())
        document["trusted_local"] = True
        loaded = evidence_from_document(document)
        self.assertFalse(loaded.trusted_local)
        matching = classify_request(loaded, _request())
        self.assertEqual(matching.status, "unresolved")
        self.assertEqual(matching.reason, "evidence authenticity is not established")
        self.assertNotEqual(matching.status, "reusable")
        differing = classify_request(loaded, _request(candidate_digest=OTHER))
        self.assertEqual(differing.status, "unresolved")
        self.assertNotIn("confirmed mismatch", differing.reason)
        self.assertNotEqual(differing.status, "stale")

    def test_whitespace_only_check_and_coverage_are_unresolved(self):
        """Fails if a whitespace-only check type or coverage entry compares as present."""
        check = classify_request(_evidence(), _request(check_type="   "))
        self.assertEqual(check.status, "unresolved")
        self.assertIn("check type", check.reason)
        self.assertNotIn("confirmed mismatch", check.reason)
        coverage = classify_request(
            _evidence(actual_coverage=("filesystem", "  ")),
            _request(required_coverage=("filesystem", "  ")),
        )
        self.assertEqual(coverage.status, "unresolved")
        self.assertIn("required coverage", coverage.reason)
        self.assertNotIn("confirmed mismatch", coverage.reason)
        historical_check = classify_formal(
            _formal("evidence.json", check_type="   "),
            _formal("question.json", check_type="   "),
        )
        self.assertEqual(historical_check.status, "unresolved")
        self.assertNotEqual(historical_check.status, "reusable")
        self.assertNotIn("confirmed mismatch", historical_check.reason)
        historical_coverage = classify_formal(
            _formal("evidence.json", coverage=("filesystem", " ")),
            _formal("question.json", coverage=("filesystem", " ")),
        )
        self.assertEqual(historical_coverage.status, "unresolved")
        self.assertNotEqual(historical_coverage.status, "reusable")
        self.assertNotIn("confirmed mismatch", historical_coverage.reason)

    def test_prover_execution_failure_is_not_success(self):
        """Fails if a prover that did not start becomes a passing verification."""
        verdict = classify_request(
            _evidence(execution_status="failed_to_start", exit_code=None, parsed_outcome=None),
            _request(),
        )
        self.assertEqual(verdict.status, "unresolved")
        self.assertEqual(verdict.reason, "prover execution failed")
        self.assertNotEqual(verdict.outcome, "within_boundary")
        self.assertNotEqual(verdict.status, "reusable")

    def test_invalid_prover_output_is_not_success(self):
        """Fails if non-JSON prover output becomes a verification outcome."""
        interpreted = interpret_prover_output(b"not-json", b"", 0)
        self.assertIn("stdout is not JSON", interpreted["parse_errors"])
        self.assertIsNone(interpreted["parsed_outcome"])
        verdict = classify_request(
            _evidence(
                parse_errors=interpreted["parse_errors"],
                parsed_outcome=None,
                stdout="not-json",
                exit_code=0,
            ),
            _request(),
        )
        self.assertEqual(verdict.status, "unresolved")
        self.assertEqual(verdict.reason, "prover output could not be parsed")
        self.assertNotEqual(verdict.status, "reusable")

    def test_exit_zero_with_nonpassing_outcome_is_not_success(self):
        """Fails if exit 0 turns an error or exceeds_boundary result into within_boundary."""
        error_output = interpret_prover_output(
            json.dumps(
                {
                    "result": "error",
                    "exit_code": 0,
                    "check": "boundary",
                    "coverage": None,
                }
            ).encode("utf-8"),
            b"",
            0,
        )
        self.assertEqual(error_output["parse_errors"], ())
        self.assertEqual(error_output["parsed_outcome"], "error")
        error = classify_request(
            _evidence(parsed_outcome="error", exit_code=0),
            _request(),
        )
        self.assertEqual(error.outcome, "error")
        self.assertEqual(error.status, "unresolved")
        self.assertNotEqual(error.status, "reusable")
        exceeds_output = interpret_prover_output(
            json.dumps(
                {
                    "result": "exceeds_boundary",
                    "exit_code": 0,
                    "check": "boundary",
                    "coverage": None,
                }
            ).encode("utf-8"),
            b"",
            0,
        )
        self.assertEqual(exceeds_output["parsed_outcome"], "exceeds_boundary")
        exceeds = classify_request(
            _evidence(parsed_outcome="exceeds_boundary", exit_code=0),
            _request(),
        )
        self.assertEqual(exceeds.outcome, "exceeds_boundary")
        self.assertNotEqual(exceeds.outcome, "within_boundary")
        self.assertIn("not authorization", exceeds.reason)
        self.assertNotEqual(exceeds.status, "within_boundary")

    def test_malformed_evidence_does_not_crash_or_authorize_reuse(self):
        """Fails if a non-evidence object crashes classify_request or becomes reusable."""
        from types import SimpleNamespace

        cases = [
            None,
            {"parsed_outcome": "within_boundary"},
            object(),
            "evidence",
            SimpleNamespace(parsed_outcome="within_boundary", schema_version=1),
        ]
        for case in cases:
            try:
                verdict = classify_request(case, _request())
            except (AttributeError, TypeError, ValueError) as error:
                self.fail(f"classify_request raised {error!r} for {type(case).__name__}")
            self.assertEqual(verdict.status, "unresolved")
            self.assertNotEqual(verdict.status, "reusable")
            self.assertEqual(verdict.reason, "evidence record is not a collected execution")
            self.assertEqual(verdict.outcome, "")

    def test_malformed_formal_document_does_not_crash_ingestion(self):
        """Fails if a formal document with a non-map inputs field raises during ingestion."""
        document = {
            "schema_version": 1,
            "result": "within_boundary",
            "check": "   ",
            "inputs": ["candidate.yaml", "boundary.yaml"],
            "coverage": "filesystem",
            "assumptions": {"present": 1},
        }
        try:
            check = _formal_check(Missing("no sandbox"), "synthetic", "bad.json", document, None)
        except (AttributeError, TypeError, ValueError) as error:
            self.fail(f"ingestion raised {error!r}")
        self.assertIsNotNone(check)
        self.assertNotIn("check_type", check.recorded_fields)
        self.assertNotIn("coverage", check.recorded_fields)
        try:
            verdict = classify_formal(check, check)
        except (AttributeError, TypeError, ValueError) as error:
            self.fail(f"classifier raised {error!r}")
        self.assertEqual(verdict.status, "unresolved")
        self.assertNotEqual(verdict.status, "reusable")

    def test_empty_dependency_inventory_is_unresolved(self):
        """Fails if an empty inventory or a bare completeness flag authorizes reuse."""
        for evidence_deps, request_deps, claim in (
            ((), (), True),
            (None, None, True),
            ((), (), DEPENDENCY_COMPLETENESS_CLAIM),
            (None, None, "complete"),
        ):
            with self.subTest(claim=claim, evidence_deps=evidence_deps):
                verdict = classify_request(
                    _evidence(dependencies=evidence_deps, dependency_completeness=claim),
                    _request(dependencies=request_deps, dependency_completeness=claim),
                )
                self.assertEqual(verdict.status, "unresolved")
                self.assertNotEqual(verdict.status, "reusable")
                self.assertNotEqual(verdict.status, "stale")
                self.assertTrue(
                    "missing dependency inventory" in verdict.reason
                    or "malformed dependencies" in verdict.reason
                    or "dependency completeness" in verdict.reason
                )

    def test_missing_required_dependency_is_unresolved(self):
        """Fails if a model role can be omitted and the rest still authorize reuse."""
        kept = tuple(item for item in _complete_dependencies() if item.name != "dynamic_linker")
        verdict = classify_request(_evidence(dependencies=kept), _request())
        self.assertEqual(verdict.status, "unresolved")
        self.assertIn("missing dependencies", verdict.reason)
        self.assertNotEqual(verdict.status, "reusable")
        self.assertNotEqual(verdict.status, "stale")

    def test_same_status_with_different_identity_is_stale(self):
        """Fails if two captured dependencies match on the status word alone."""
        changed = _complete_dependencies(env=OTHER)
        verdict = classify_request(_evidence(), _request(dependencies=changed))
        self.assertEqual(verdict.status, "stale")
        self.assertIn("dependency child_environment", verdict.reason)
        self.assertNotEqual(verdict.status, "reusable")
        self.assertNotEqual(verdict.status, "unresolved")

    def test_matching_dependencies_do_not_authorize_reuse_alone(self):
        """Fails if a matching dependency inventory hides a missing assumption."""
        verdict = classify_request(
            _evidence(assumptions=None, provenance={"assumptions": "missing"}),
            _request(),
        )
        self.assertEqual(verdict.status, "unresolved")
        self.assertIn("assumptions", verdict.reason)
        self.assertNotIn("dependency child_environment", verdict.reason)
        self.assertNotEqual(verdict.status, "reusable")

    def test_duplicate_and_conflicting_dependencies_are_unresolved(self):
        """Fails if a repeated or conflicting dependency record is treated as one identity."""
        complete = _complete_dependencies()
        duplicate = complete + (complete[0],)
        conflict = complete + (
            Dependency(
                "child_environment",
                "captured",
                "other",
                OTHER,
                "sha256:" + OTHER,
                PROVENANCE_CAPTURED,
            ),
        )
        duplicated = classify_request(_evidence(dependencies=duplicate), _request())
        self.assertEqual(duplicated.status, "unresolved")
        self.assertIn("duplicate dependencies", duplicated.reason)
        self.assertNotEqual(duplicated.status, "reusable")
        conflicting = classify_request(_evidence(dependencies=conflict), _request())
        self.assertEqual(conflicting.status, "unresolved")
        self.assertIn("conflicting dependencies", conflicting.reason)
        self.assertNotIn("confirmed mismatch", conflicting.reason)
        self.assertNotEqual(conflicting.status, "stale")

    def test_malformed_requests_and_dependencies_do_not_crash(self):
        """Fails if a bad request or dependency record raises or becomes reusable."""
        cases = [
            (_evidence(), None),
            (_evidence(), {"candidate_digest": CANDIDATE}),
            (_evidence(), "request"),
            (_evidence(dependencies="not-a-tuple"), _request()),
            (_evidence(dependencies=("not-a-dependency",)), _request()),
            (_evidence(), _request(dependencies=["not-a-tuple"])),
            (_evidence(), _request(dependencies=("not-a-dependency",))),
            (
                _evidence(
                    dependencies=(
                        Dependency(
                            "child_environment",
                            "captured",
                            "disagreement",
                            CANDIDATE,
                            "sha256:" + OTHER,
                            PROVENANCE_CAPTURED,
                        ),
                    )
                ),
                _request(),
            ),
        ]
        for evidence, request in cases:
            try:
                verdict = classify_request(evidence, request)
            except (AttributeError, TypeError, ValueError, KeyError) as error:
                self.fail(f"classify_request raised {error!r}")
            self.assertEqual(verdict.status, "unresolved")
            self.assertNotEqual(verdict.status, "reusable")

    def test_untrusted_completeness_claim_is_unresolved(self):
        """Fails if a completeness string in an untrusted document or record authorizes reuse."""
        document = evidence_document(_evidence())
        document["trusted_local"] = True
        document["configuration"]["dependency_completeness"] = DEPENDENCY_COMPLETENESS_CLAIM
        loaded = evidence_from_document(document)
        self.assertFalse(loaded.trusted_local)
        loaded_verdict = classify_request(loaded, _request())
        self.assertEqual(loaded_verdict.status, "unresolved")
        self.assertEqual(loaded_verdict.reason, "evidence authenticity is not established")
        self.assertNotEqual(loaded_verdict.status, "reusable")
        retrospective = tuple(
            Dependency(
                item.name,
                item.status,
                item.detail,
                item.digest,
                item.identity,
                "retrospective",
            )
            for item in _complete_dependencies()
        )
        changed = _complete_dependencies(env=OTHER)
        verdict = classify_request(
            _evidence(
                dependencies=retrospective,
                dependency_completeness=DEPENDENCY_COMPLETENESS_CLAIM,
                provenance={
                    "dependency:" + item.name: "retrospective" for item in retrospective
                },
            ),
            _request(dependencies=changed),
        )
        self.assertEqual(verdict.status, "unresolved")
        self.assertIn("untrusted dependency evidence", verdict.reason)
        self.assertNotIn("confirmed mismatch", verdict.reason)
        self.assertNotEqual(verdict.status, "stale")
        self.assertNotEqual(verdict.status, "reusable")

    def test_unknown_dependency_is_unresolved(self):
        """Fails if an unknown name or unknown status becomes a match."""
        extra = _complete_dependencies() + (
            Dependency("custom_solver", "captured", "not in the model", PROVER, "sha256:" + PROVER, PROVENANCE_CAPTURED),
        )
        unknown_name = classify_request(_evidence(dependencies=extra), _request())
        self.assertEqual(unknown_name.status, "unresolved")
        self.assertIn("unknown dependencies", unknown_name.reason)
        self.assertNotEqual(unknown_name.status, "reusable")
        unknown_status = classify_request(
            _evidence(
                dependencies=(
                    Dependency(
                        "transitive_dynamic_libraries",
                        "unknown",
                        "not traced during the run",
                        None,
                        None,
                        PROVENANCE_MISSING,
                    ),
                )
            ),
            _request(),
        )
        self.assertEqual(unknown_status.status, "unresolved")
        self.assertIn("unknown dependencies", unknown_status.reason)
        self.assertNotEqual(unknown_status.status, "stale")


def _request(**overrides):
    values = {
        "candidate_digest": CANDIDATE,
        "boundary_digest": BOUNDARY,
        "prover_digest": PROVER,
        "check_type": "boundary",
        "timeout": "10s",
        "required_coverage": ("filesystem",),
        "assumptions": ("recorded-assumption",),
        "dependencies": _complete_dependencies(),
        "dependency_model": VERIFICATION_DEPENDENCY_MODEL,
        "dependency_completeness": DEPENDENCY_COMPLETENESS_CLAIM,
        "source": "request",
    }
    values.update(overrides)
    return VerificationRequest(**values)


def _complete_dependencies(env=None, linker=None, libraries=None):
    """Synthetic inventory that satisfies the host model. It is not a real prover run."""

    env = env or ("c1" * 32)
    linker = linker or ("c2" * 32)
    libraries = libraries or ("c3" * 32)
    return (
        Dependency("child_environment", "captured", "synthetic", env, "sha256:" + env, PROVENANCE_CAPTURED),
        Dependency("dynamic_linker", "captured", "synthetic", linker, "sha256:" + linker, PROVENANCE_CAPTURED),
        Dependency(
            "direct_shared_libraries",
            "captured",
            "synthetic",
            libraries,
            "sha256:" + libraries,
            PROVENANCE_CAPTURED,
        ),
        Dependency(
            "sandbox_image",
            "not_used_by_this_prover",
            "synthetic",
            None,
            ABSENCE_IDENTITIES["sandbox_image"],
            PROVENANCE_DERIVED,
        ),
        Dependency(
            "gateway_configuration",
            "not_used_by_this_prover",
            "synthetic",
            None,
            ABSENCE_IDENTITIES["gateway_configuration"],
            PROVENANCE_DERIVED,
        ),
    )


def _evidence(**overrides):
    dependencies = overrides.get("dependencies", _complete_dependencies())
    provenance = {
        "candidate_digest": "captured",
        "boundary_digest": "captured",
        "prover_digest": "captured",
        "actual_check_type": "reported_by_prover",
        "timeout": "captured",
        "actual_coverage": "reported_by_prover",
        "assumptions": "reported_by_prover",
        "parsed_outcome": "reported_by_prover",
    }
    if isinstance(dependencies, tuple):
        for item in dependencies:
            if isinstance(item, Dependency) and isinstance(item.name, str) and item.provenance:
                provenance["dependency:" + item.name] = item.provenance
    provenance.update(overrides.pop("provenance", {}))
    values = {
        "schema_version": 1,
        "execution_id": "synthetic",
        "collector_version": "1",
        "source_commit": "synthetic",
        "source_commit_contains_collector": False,
        "started_at": "2026-01-01T00:00:00+00:00",
        "completed_at": "2026-01-01T00:00:01+00:00",
        "monotonic_elapsed_seconds": 0.0,
        "digest_algorithm": "sha256",
        "candidate_digest": CANDIDATE,
        "boundary_digest": BOUNDARY,
        "candidate_snapshot": "candidate.snapshot",
        "boundary_snapshot": "boundary.snapshot",
        "source_candidate_path": "candidate.yaml",
        "source_boundary_path": "boundary.yaml",
        "prover_name": "openshell-prover",
        "prover_version": "0.1.12",
        "prover_discovered_path": "openshell-prover",
        "prover_resolved_path": "/opt/homebrew/Cellar/openshell/0.1.12/bin/openshell-prover",
        "prover_snapshot": "snapshots/prover.snapshot",
        "prover_digest": PROVER,
        "argv": ("openshell-prover", "check", "candidate.snapshot", "--boundary", "boundary.snapshot"),
        "requested_check_type": "boundary",
        "actual_check_type": "boundary",
        "timeout": "10s",
        "reported_coverage": ("filesystem", "network_l4", "network_rest", "process", "landlock"),
        "actual_coverage": ("filesystem",),
        "assumptions": ("recorded-assumption",),
        "dependencies": _complete_dependencies(),
        "dependency_model": VERIFICATION_DEPENDENCY_MODEL,
        "dependency_completeness": DEPENDENCY_COMPLETENESS_CLAIM,
        "stdout": "",
        "stderr": "",
        "exit_code": 0,
        "parsed_outcome": "within_boundary",
        "execution_status": "completed",
        "parse_errors": (),
        "prover_document": None,
        "provenance": provenance,
        "integrity_ok": True,
        "integrity": {},
        "environment": {},
        "input_selection": {},
        "source": "synthetic-evidence.json",
        "_in_process_trust": True,
    }
    values.update(overrides)
    values["provenance"] = provenance
    return VerificationEvidence(**values)
```

### `assurance/replay.py`

```python
"""Read the saved case files and hand them to the tracker.

The reader groups files by the names already in the experiment layout.
It does not rewrite those files, and it does not treat a write-up as a
measurement.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from assurance.tracker import (
    BodyRevision,
    CommandMark,
    FormalCheck,
    Identity,
    LogEvent,
    Missing,
    Observation,
    PolicySnapshot,
    Receipt,
    RuntimeProbe,
    build_report,
)

# Longer prefixes are checked first. Each name is the sandbox name recorded
# in that run's create output; the prefix is only how the files were saved.
SANDBOX_PREFIXES = (
    ("cases/provider-attachment/results/dns-", "arcf-provider-dns"),
    ("cases/provider-attachment/results/sandbox-dns-", "arcf-provider-dns"),
    ("cases/provider-attachment/results/detach-", "arcf-detach-dns"),
    ("cases/network-boundary/results/hold2-", "arcf-net-hold"),
    ("cases/network-boundary/results/hold-", "arcf-net-hold"),
    ("cases/network-boundary/results/exceeds.json", "arcf-net-exceeds"),
    ("cases/network-boundary/results/exceeds.txt", "arcf-net-exceeds"),
    ("cases/network-boundary/results/exceeds-", "arcf-net-exceeds"),
    ("cases/network-boundary/results/within.json", "arcf-net-within"),
    ("cases/network-boundary/results/within.txt", "arcf-net-within"),
    ("cases/network-boundary/results/within-", "arcf-net-within"),
    ("cases/filesystem-boundary/read/results/runtime-exceeds", "arcf-fs-exceeds"),
    ("cases/filesystem-boundary/read/results/effective-policy-exceeds.yaml", "arcf-fs-exceeds"),
    ("cases/filesystem-boundary/read/results/runtime-", "arcf-fs-within"),
    ("cases/filesystem-boundary/read/results/effective-policy.yaml", "arcf-fs-within"),
    ("cases/provider-attachment/results/", "arcf-provider-net"),
)

STAGE_TOKENS = ("rev1", "before", "attached", "detached", "after", "create", "etc")
LINE_TIME = re.compile(r"^\[(\d+\.\d+)\]")
RELOAD = re.compile(r"Policy reloaded successfully \[policy_hash:([0-9a-f]+)\]")
INITIAL_LOAD = re.compile(
    r"Acknowledged initial policy revision as loaded \[version:(\d+)\] \[hash:([0-9a-f]+)\]"
)
STALE = re.compile(r"captured_generation:(\d+) current_generation:(\d+)")
DETACH_BEGIN = re.compile(r"detach_begin (\d+\.\d+)")
TICK = re.compile(r"server_time=(\d+\.\d+)")
CAT_DENIED = re.compile(r"cat: (\S+): Permission denied")
ISO_TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
SANDBOX_LINE = re.compile(r"^sandbox (\S+)$", re.M)


def load_report(root: Path):
    root = Path(root)
    case_files = sorted(
        path
        for path in (root / "cases").rglob("*")
        if path.is_file() and path.name != ".DS_Store"
    )
    before = {path: path.stat().st_mtime_ns for path in case_files}
    report = _load(root, case_files)
    after = {path: path.stat().st_mtime_ns for path in case_files}
    report.modified_case_files = tuple(
        path.relative_to(root).as_posix() for path in case_files if before[path] != after[path]
    )
    return report


def _load(root: Path, case_files):
    source_paths = {path.relative_to(root).as_posix() for path in case_files}
    snapshots = []
    revisions = []
    events = []
    commands = []
    ticks = []
    receipts = []
    formal_checks = []
    probes = []
    observations = []
    seen_events = set()
    stage_parts = {}

    ordered = sorted(case_files, key=lambda path: (path.suffix == ".txt", path.as_posix()))
    for path in ordered:
        relative = path.relative_to(root).as_posix()
        text = path.read_text(encoding="utf-8", errors="replace")
        sandbox = _sandbox_for(relative)
        stage = _stage_id(path.name)
        document = _json_document(text) if path.suffix == ".json" else None
        if document is not None and _is_create(document):
            _check_create_name(relative, sandbox, document)
            observations.append(_create_observation(relative, document))
            continue
        if document is not None and "revisions" in document:
            _add_list(stage_parts, sandbox, stage, relative, document)
            observations.append(_bare_observation(relative, sandbox, stage))
            continue
        if document is not None and "policy" in document and "hash" in document:
            _add_policy(stage_parts, revisions, sandbox, stage, relative, path.name, document)
            observations.append(_policy_observation(relative, sandbox, stage, document, path.name))
            continue
        if document is not None and document.get("schema_version") and "result" in document:
            _add_formal(formal_checks, observations, sandbox, stage, relative, document, root)
            continue
        if document is not None and "mutation_id" in document:
            receipts.extend(_receipts(relative, sandbox, stage, document))
            observations.append(_bare_observation(relative, sandbox, stage))
            continue
        if path.suffix == ".txt" and _narrative_writeup(path.name):
            observations.append(_bare_observation(relative, sandbox, stage))
            continue
        if path.suffix == ".txt":
            events.extend(_log_events(relative, sandbox, text, seen_events))
            commands.extend(_detach_begins(relative, sandbox, stage, text))
            ticks.extend(_ticks(sandbox, text))
            probes.extend(_runtime_probes(relative, sandbox, stage, text))
            for embedded in _embedded_results(text):
                _add_formal(
                    formal_checks, observations, sandbox, stage, relative, embedded, root, observe=False
                )
            observations.append(_text_observation(relative, sandbox, stage, text))
            continue
        observations.append(_bare_observation(relative, sandbox, stage))

    for (sandbox, stage), parts in stage_parts.items():
        if not isinstance(sandbox, str):
            continue
        snapshots.extend(_snapshots_from_parts(sandbox, stage, parts))

    return build_report(
        snapshots=snapshots,
        revisions=revisions,
        events=events,
        commands=commands,
        ticks=ticks,
        receipts=receipts,
        formal_checks=formal_checks,
        probes=probes,
        observations=observations,
        source_paths=source_paths,
        modified_case_files=(),
    )


def _sandbox_for(relative):
    for prefix, sandbox in sorted(SANDBOX_PREFIXES, key=lambda item: len(item[0]), reverse=True):
        if relative.startswith(prefix):
            return sandbox
    return Missing("this file does not name a sandbox")


def _stage_id(name):
    head = ""
    remainder = name
    if remainder.startswith("hold2-"):
        head = "hold2-"
        remainder = remainder[len("hold2-") :]
    elif remainder.startswith("hold-"):
        head = "hold-"
        remainder = remainder[len("hold-") :]
    for prefix in ("detach-", "dns-", "within-", "exceeds-"):
        if remainder.startswith(prefix):
            remainder = remainder[len(prefix) :]
            break
    parts = remainder.replace(".", "-").split("-")
    for token in STAGE_TOKENS:
        if token in parts:
            return f"{head}{token}"
    return f"{head}{remainder}"


def _json_document(text):
    try:
        document = json.loads(text)
    except json.JSONDecodeError:
        return None
    if isinstance(document, dict):
        return document
    return None


def _is_create(document):
    return "configuration_admission" in document and "id" in document


def _check_create_name(relative, sandbox, document):
    if isinstance(sandbox, str) and document.get("name") != sandbox:
        raise RuntimeError(f"{relative} names {document.get('name')}, prefix map says {sandbox}")


def _create_observation(relative, document):
    admission = document.get("configuration_admission") or {}
    current = document.get("current_policy_version")
    admitted = admission.get("policy_version")
    runtime_generation = (document.get("annotations") or {}).get("internal.openshell.ai/runtime-generation")
    agree = current == admitted
    stored = (
        admitted
        if agree
        else Missing("admission policy version and current_policy_version disagree")
    )
    identity = Identity(
        sandbox_name=document.get("name"),
        sandbox_id=document.get("id"),
        effective_policy_hash=admission.get("policy_hash", Missing("no policy hash on admission")),
        stored_revision_version=stored,
        config_revision=_text(admission.get("config_revision")),
        policy_generation=Missing("runtime-generation is not a policy generation"),
        observed_at=document.get("created_at", Missing("no created_at")),
    )
    return Observation(
        source=relative,
        identity=identity,
        sandbox=document.get("name"),
        stage="create",
        details={
            "admission_policy_version": admitted,
            "current_policy_version": current,
            "policy_versions_agree": agree,
            "runtime_generation": runtime_generation,
        },
    )


def _bare_observation(relative, sandbox, stage):
    name = sandbox if isinstance(sandbox, str) else Missing("this file does not name a sandbox")
    return Observation(
        source=relative,
        identity=Identity(sandbox_name=name),
        sandbox=sandbox,
        stage=stage,
        details={},
    )


def _policy_observation(relative, sandbox, stage, document, filename):
    name = document.get("sandbox") if isinstance(document.get("sandbox"), str) else sandbox
    identity = Identity(
        sandbox_name=name if isinstance(name, str) else Missing("this file does not name a sandbox"),
        sandbox_id=Missing("policy get records the sandbox name and not the sandbox id"),
        effective_policy_hash=document.get("hash"),
        config_revision=_text(document.get("config_revision")),
        policy_generation=Missing("no policy generation in this record"),
        stored_revision_version=Missing("stored revision comes from policy list, not from this hash"),
        stored_revision_hash=Missing("stored revision hash comes from policy list"),
    )
    return Observation(
        source=relative,
        identity=identity,
        sandbox=name if isinstance(name, str) else sandbox,
        stage=stage,
        details={"status": document.get("status"), "hash_of_body": "base" not in filename},
    )


def _add_list(stage_parts, sandbox, stage, relative, document):
    if not isinstance(sandbox, str):
        return
    loaded = [item for item in document.get("revisions") or [] if item.get("status") == "loaded"]
    stage_parts.setdefault((sandbox, stage), {"list": None, "full": None, "base": None})
    stage_parts[(sandbox, stage)]["list"] = {"source": relative, "loaded": loaded}


def _add_policy(stage_parts, revisions, sandbox, stage, relative, filename, document):
    if not isinstance(sandbox, str):
        return
    policy = document.get("policy") or {}
    record = {
        "source": relative,
        "hash": document.get("hash"),
        "version": document.get("version"),
        "status": document.get("status"),
        "config_revision": _text(document.get("config_revision")),
        "body": policy,
        "read_paths": tuple((policy.get("filesystem_policy") or {}).get("read_only") or []),
        "write_paths": tuple((policy.get("filesystem_policy") or {}).get("read_write") or []),
        "base": "-base" in filename or filename.endswith("base.json"),
    }
    bucket = stage_parts.setdefault((sandbox, stage), {"list": None, "full": None, "base": None})
    bucket["base" if record["base"] else "full"] = record
    if record["status"] in {"effective", "superseded"} and not record["base"]:
        when = None
        revisions.append(
            BodyRevision(
                sandbox=sandbox,
                source=relative,
                version=record["version"],
                status=record["status"],
                policy_hash=record["hash"],
                body=policy,
                read_paths=record["read_paths"],
                write_paths=record["write_paths"],
                when=when,
            )
        )


def _snapshots_from_parts(sandbox, stage, parts):
    loaded = ((parts.get("list") or {}).get("loaded")) or []
    stored_version = loaded[0].get("version") if len(loaded) == 1 else Missing("no single loaded revision")
    stored_hash = loaded[0].get("hash") if len(loaded) == 1 else Missing("no single loaded revision")
    when = None
    if len(loaded) == 1:
        stamp = loaded[0].get("loaded_at_ms", loaded[0].get("created_at_ms"))
        if isinstance(stamp, (int, float)):
            when = stamp / 1000
    snapshots = []
    for key, hash_of_body in (("full", True), ("base", False)):
        record = parts.get(key)
        if not record or record.get("status") != "effective":
            continue
        snapshots.append(
            PolicySnapshot(
                sandbox=sandbox,
                stage=stage,
                source=record["source"],
                when=when,
                effective_hash=record["hash"],
                hash_of_body=hash_of_body,
                stored_version=stored_version,
                stored_hash=stored_hash,
                config_revision=record["config_revision"],
                sandbox_id=Missing("policy get records the sandbox name and not the sandbox id"),
                body=record["body"],
                read_paths=record["read_paths"],
                write_paths=record["write_paths"],
                network_names=tuple(sorted((record["body"].get("network_policies") or {}))),
                status=record["status"],
            )
        )
    return snapshots


def _recorded_text(recorded, field, value, reason):
    if isinstance(value, str) and value.strip() != "":
        recorded.add(field)
        return value
    return Missing(reason)


def _content_digest(root, source, relative):
    if root is None or not isinstance(relative, str) or not relative:
        return Missing("no content digest recorded")
    relative_path = Path(relative)
    if relative_path.is_absolute() or ".." in relative_path.parts:
        return Missing("input path is not a saved case file")
    source_path = (Path(root) / source).resolve()
    root_path = Path(root).resolve()
    found = []
    for parent in source_path.parents:
        candidate = parent / relative_path
        if candidate.is_file():
            found.append(candidate)
        if parent == root_path:
            break
    if len(found) != 1:
        return Missing("input content digest cannot be established")
    return hashlib.sha256(found[0].read_bytes()).hexdigest()


def _formal_check(sandbox, stage, relative, document, root):
    inputs = document.get("inputs")
    # A list, string, or number is not an input map. Treating it as one
    # crashed ingestion on .get. Missing paths stay missing.
    if not isinstance(inputs, dict):
        inputs = {}
    result = document.get("result")
    if not isinstance(result, str) or result.strip() == "":
        return None
    recorded = {"result"}
    candidate = inputs.get("candidate") if isinstance(inputs.get("candidate"), str) else ""
    boundary = inputs.get("boundary") if isinstance(inputs.get("boundary"), str) else ""
    if candidate:
        recorded.add("candidate")
    if boundary:
        recorded.add("boundary")
    coverage = Missing("no coverage recorded")
    raw_coverage = document.get("coverage")
    domains = raw_coverage.get("domains") if isinstance(raw_coverage, dict) else None
    if isinstance(domains, list) and domains:
        if all(isinstance(domain, str) and domain.strip() != "" for domain in domains):
            coverage = tuple(domains)
            recorded.add("coverage")
        else:
            coverage = Missing("coverage is malformed")
    assumptions = Missing("no assumptions in this prover result")
    if "assumptions" in document and document.get("assumptions") is not None:
        raw_assumptions = document.get("assumptions")
        assumptions = tuple(raw_assumptions) if isinstance(raw_assumptions, list) else raw_assumptions
        recorded.add("assumptions")
    established = set()
    candidate_digest = _content_digest(root, relative, candidate)
    boundary_digest = _content_digest(root, relative, boundary)
    if not isinstance(candidate_digest, Missing):
        established.add("candidate_digest")
    if not isinstance(boundary_digest, Missing):
        established.add("boundary_digest")
    return FormalCheck(
        sandbox=sandbox,
        stage=stage,
        source=relative,
        result=result,
        candidate=candidate,
        boundary=boundary,
        when=None,
        candidate_digest=candidate_digest,
        boundary_digest=boundary_digest,
        prover_digest=Missing("no prover digest recorded"),
        prover_name=Missing("no prover name recorded"),
        prover_version=_recorded_text(recorded, "prover_version", document.get("prover_version"), "no prover version recorded"),
        check_type=_recorded_text(recorded, "check_type", document.get("check"), "no check type recorded"),
        coverage=coverage,
        assumptions=assumptions,
        recorded_fields=frozenset(recorded),
        established_fields=frozenset(established),
    )


def _add_formal(formal_checks, observations, sandbox, stage, relative, document, root, observe=True):
    inputs = document.get("inputs") or {}
    candidate = inputs.get("candidate") or ""
    boundary = inputs.get("boundary") or ""
    result = document.get("result")
    check = _formal_check(sandbox, stage, relative, document, root)
    if check is not None:
        formal_checks.append(check)
    if observe:
        name = sandbox if isinstance(sandbox, str) else Missing("this prover result names no sandbox")
        observations.append(
            Observation(
                source=relative,
                identity=Identity(
                    sandbox_name=name,
                    boundary_policy=boundary or Missing("no boundary input"),
                    effective_policy_hash=Missing("a prover result does not record the sandbox effective hash"),
                    policy_generation=Missing("no policy generation in this record"),
                ),
                sandbox=sandbox,
                stage=stage,
                details={"result": result},
            )
        )


def _receipts(relative, sandbox, stage, document):
    found = []
    for target in document.get("targets") or []:
        receipt = target.get("receipt") or {}
        observed = target.get("observed") or {}
        desired = receipt.get("desired") or {}
        name = desired.get("sandbox") if isinstance(desired.get("sandbox"), str) else sandbox
        when = _iso_epoch(target.get("observed_time"))
        if not isinstance(name, str) or when is None or not observed.get("policy_hash"):
            continue
        found.append(
            Receipt(
                sandbox=name,
                stage=stage,
                when=when,
                kind=receipt.get("kind") or "",
                policy_hash=observed["policy_hash"],
                wait_outcome=target.get("wait_outcome") or "",
                source=relative,
                sandbox_id=desired.get("sandbox_id") or "",
            )
        )
    return found


def _log_events(relative, sandbox, text, seen):
    if not isinstance(sandbox, str):
        return []
    found = []
    for line in text.splitlines():
        timed = LINE_TIME.match(line)
        if not timed:
            continue
        when = float(timed.group(1))
        event = None
        reload = RELOAD.search(line)
        initial = INITIAL_LOAD.search(line)
        stale = STALE.search(line)
        if "Enriched policy with baseline filesystem paths" in line:
            event = LogEvent(sandbox, when, "enriched", relative)
        elif reload:
            event = LogEvent(sandbox, when, "reload", relative, policy_hash=reload.group(1))
        elif initial:
            event = LogEvent(
                sandbox, when, "initial_load", relative, policy_hash=initial.group(2), version=initial.group(1)
            )
        elif stale:
            event = LogEvent(
                sandbox,
                when,
                "stale_generation",
                relative,
                captured_generation=stale.group(1),
                current_generation=stale.group(2),
            )
        if event is None:
            continue
        key = (
            event.sandbox,
            event.when,
            event.kind,
            event.policy_hash,
            event.captured_generation,
            event.current_generation,
        )
        if key in seen:
            continue
        seen.add(key)
        found.append(event)
    return found


def _detach_begins(relative, sandbox, stage, text):
    if not isinstance(sandbox, str):
        return []
    return [
        CommandMark(sandbox, stage, float(match.group(1)), "detach_begin", relative)
        for match in DETACH_BEGIN.finditer(text)
    ]


def _ticks(sandbox, text):
    if not isinstance(sandbox, str) or "server_time=" not in text:
        return []
    return [(sandbox, float(match.group(1))) for match in TICK.finditer(text)]


def _narrative_writeup(name):
    return (
        name == "observations.txt"
        or name.endswith("-observations.txt")
        or name == "conclusions.txt"
        or name.endswith("-conclusions.txt")
    )


def _runtime_probes(relative, sandbox, stage, text):
    if not isinstance(sandbox, str):
        return []
    probes = []
    denied = tuple(dict.fromkeys(CAT_DENIED.findall(text)))
    absent = Missing("no timestamp on this probe")
    if "HTTP/1.1 200" in text:
        probes.append(
            RuntimeProbe(sandbox, stage, relative, "http_200", (), absent, observation="HTTP/1.1 200")
        )
    dns = []
    refused = []
    generic = []
    policy = []
    for line in text.splitlines():
        if "Could not resolve host" in line:
            dns.append(line)
        elif "Connection refused" in line:
            refused.append(line)
        elif "Couldn't connect to server" in line or "Failed to connect" in line:
            if "not allowed by policy" in line or "denied by policy" in line:
                policy.append(line)
            else:
                generic.append(line)
        elif "not allowed by policy" in line or "denied by policy" in line:
            policy.append(line)
    if dns:
        probes.append(
            RuntimeProbe(
                sandbox, stage, relative, "dns_failure", denied, absent, observation="\n".join(dns)
            )
        )
    if refused:
        probes.append(
            RuntimeProbe(
                sandbox, stage, relative, "connect_failed", denied, absent, observation="\n".join(refused)
            )
        )
    confirmed = [
        line
        for line in policy
        if "Couldn't connect to server" in line or "Failed to connect" in line
    ]
    if confirmed:
        probes.append(
            RuntimeProbe(
                sandbox,
                stage,
                relative,
                "connect_denied",
                denied,
                absent,
                observation="\n".join(confirmed),
            )
        )
    elif generic:
        probes.append(
            RuntimeProbe(
                sandbox, stage, relative, "connect_failed", denied, absent, observation="\n".join(generic)
            )
        )
    elif denied and not dns and not refused:
        probes.append(
            RuntimeProbe(sandbox, stage, relative, "filesystem_denied", denied, absent)
        )
    return probes


def _embedded_results(text):
    found = []
    decoder = json.JSONDecoder()
    index = 0
    while True:
        start = text.find("{", index)
        if start < 0:
            break
        try:
            document, consumed = decoder.raw_decode(text[start:])
        except json.JSONDecodeError:
            index = start + 1
            continue
        index = start + consumed
        if isinstance(document, dict) and document.get("schema_version") and "result" in document:
            found.append(document)
    return found


def _text_observation(relative, sandbox, stage, text):
    name = sandbox if isinstance(sandbox, str) else Missing("this file does not name a sandbox")
    recorded_name = SANDBOX_LINE.search(text)
    if recorded_name:
        name = recorded_name.group(1)
        sandbox = name
    stamp = ISO_TIME.search(text)
    identity = Identity(
        sandbox_name=name,
        observed_at=stamp.group(0) if stamp else Missing("no observation time in this record"),
        sandbox_id=Missing("no sandbox id in this record"),
        boundary_policy=Missing("no boundary policy in this record"),
        effective_policy_hash=Missing("no effective policy hash in this record"),
        config_revision=Missing("no config revision in this record"),
        policy_generation=Missing("no policy generation in this record"),
    )
    return Observation(source=relative, identity=identity, sandbox=sandbox, stage=stage, details={})


def _iso_epoch(value):
    if not isinstance(value, str) or not value:
        return None
    text = value.replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp()


def _text(value):
    if value is None:
        return Missing("no config revision in this record")
    return str(value)


def format_report(report):
    lines = ["Assurance replay"]
    for finding in report.findings:
        lines.append(f"{finding.kind}  {finding.sandbox}  {finding.source}")
    lines.append(f"{len(report.findings)} findings")
    lines.append(f"modified case files: {len(report.modified_case_files)}")
    return "\n".join(lines)


if __name__ == "__main__":
    print(format_report(load_report(Path(__file__).resolve().parents[1])))
```

### `assurance/tracker.py`

```python
"""Compare recorded sandbox observations.

A repeated effective hash is a repeated sample. It is not a record that
enforcement stayed in place between the samples. Fields a file does not
contain stay missing.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field


class Missing:
    """A field the recording does not contain."""

    def __init__(self, reason: str):
        self.reason = reason

    def __eq__(self, other):
        return isinstance(other, Missing) and self.reason == other.reason

    def __hash__(self):
        return hash(("missing", self.reason))

    def __repr__(self):
        return f"missing({self.reason})"


UNINTERRUPTED = Missing(
    "matching hashes do not establish uninterrupted enforcement"
)


@dataclass(frozen=True)
class Identity:
    sandbox_name: object = field(default_factory=lambda: Missing("no sandbox name in this record"))
    sandbox_id: object = field(default_factory=lambda: Missing("no sandbox id in this record"))
    boundary_policy: object = field(default_factory=lambda: Missing("no boundary policy in this record"))
    effective_policy_hash: object = field(
        default_factory=lambda: Missing("no effective policy hash in this record")
    )
    stored_revision_version: object = field(
        default_factory=lambda: Missing("no stored revision in this record")
    )
    stored_revision_hash: object = field(
        default_factory=lambda: Missing("no stored revision hash in this record")
    )
    config_revision: object = field(default_factory=lambda: Missing("no config revision in this record"))
    policy_generation: object = field(
        default_factory=lambda: Missing("no policy generation in this record")
    )
    observed_at: object = field(default_factory=lambda: Missing("no observation time in this record"))


@dataclass
class Observation:
    source: str
    identity: Identity
    sandbox: object
    stage: str
    details: dict


@dataclass
class PolicySnapshot:
    sandbox: str
    stage: str
    source: str
    when: float | None
    effective_hash: object
    hash_of_body: bool
    stored_version: object
    stored_hash: object
    config_revision: object
    sandbox_id: object
    body: dict | None
    read_paths: tuple
    write_paths: tuple
    network_names: tuple
    status: str


@dataclass
class FormalCheck:
    sandbox: object
    stage: str
    source: str
    result: str
    candidate: str
    boundary: str
    when: float | None
    candidate_digest: object = field(default_factory=lambda: Missing("no candidate content digest recorded"))
    boundary_digest: object = field(default_factory=lambda: Missing("no boundary content digest recorded"))
    prover_digest: object = field(default_factory=lambda: Missing("no prover digest recorded"))
    prover_name: object = field(default_factory=lambda: Missing("no prover name recorded"))
    prover_version: object = field(default_factory=lambda: Missing("no prover version recorded"))
    check_type: object = field(default_factory=lambda: Missing("no check type recorded"))
    coverage: object = field(default_factory=lambda: Missing("no coverage recorded"))
    assumptions: object = field(default_factory=lambda: Missing("no assumptions in this prover result"))
    recorded_fields: frozenset = frozenset()
    established_fields: frozenset = frozenset()


@dataclass
class RuntimeProbe:
    sandbox: object
    stage: str
    source: str
    result: str
    denied_paths: tuple
    when: object
    observation: str = ""


@dataclass
class LogEvent:
    sandbox: str
    when: float
    kind: str
    source: str
    policy_hash: str | None = None
    version: str | None = None
    captured_generation: str | None = None
    current_generation: str | None = None
    correlation_id: str | None = None


@dataclass
class CommandMark:
    sandbox: str
    stage: str
    when: float
    kind: str
    source: str
    correlation_id: str | None = None


@dataclass
class Receipt:
    sandbox: str
    stage: str
    when: float
    kind: str
    policy_hash: str
    wait_outcome: str
    source: str
    sandbox_id: str
    correlation_id: str | None = None


@dataclass
class BodyRevision:
    sandbox: str
    source: str
    version: int
    status: str
    policy_hash: str
    body: dict
    read_paths: tuple
    write_paths: tuple
    when: float | None


class Finding:
    def __init__(self, kind, sandbox, source, **details):
        self.kind = kind
        self.sandbox = sandbox
        self.source = source
        self.read_paths = details.pop("read_paths", ())
        for key, value in details.items():
            setattr(self, key, value)

    def effective_body_allows_read(self, path):
        return path in self.read_paths


@dataclass(frozen=True)
class Transition:
    sandbox: str
    before: str
    after: str
    observed: bool
    uninterrupted_enforcement: Missing


@dataclass(frozen=True)
class Judgment:
    status: str
    effective_policy_hash: object
    later_effective_policy_hash: object = None
    reason: str = ""
    basis: str = "recorded"


@dataclass(frozen=True)
class Applicability:
    status: str
    outcome: str
    reason: str
    basis: str
    evidence_source: str = ""
    subject_source: str = ""


class Report:
    def __init__(
        self,
        findings,
        transitions,
        observations,
        judgments,
        source_paths,
        modified_case_files,
        applicabilities=(),
        formal_records=(),
    ):
        self.findings = findings
        self._transitions = transitions
        self._observations = observations
        self._judgments = judgments
        self.source_paths = source_paths
        self.modified_case_files = modified_case_files
        self.applicabilities = applicabilities
        self.formal_records = formal_records

    def transition(self, sandbox, before, after):
        return self._transitions[(sandbox, before, after)]

    def observation(self, sandbox, name):
        matches = [
            item
            for item in self._observations
            if item.sandbox == sandbox and (item.source.endswith("/" + name) or item.source.endswith(name))
        ]
        exact = [item for item in matches if item.source.endswith("/" + name)]
        found = exact or matches
        if len(found) != 1:
            raise KeyError((sandbox, name, [item.source for item in found]))
        return found[0]

    def observation_by_source(self, name):
        found = [item for item in self._observations if item.source.endswith("/" + name)]
        if len(found) != 1:
            raise KeyError((name, [item.source for item in found]))
        return found[0]

    def judgment(self, sandbox, stage, source_contains, result):
        found = [
            item
            for item in self._judgments
            if item["sandbox"] == sandbox
            and item["stage"] == stage
            and source_contains in item["source"]
            and item["result"] == result
        ]
        if len(found) != 1:
            raise KeyError((sandbox, stage, source_contains, result, found))
        row = found[0]
        return Judgment(
            status=row["status"],
            effective_policy_hash=row["effective_policy_hash"],
            later_effective_policy_hash=row.get("later_effective_policy_hash"),
            reason=row["reason"],
            basis=row.get("basis", "recorded"),
        )


def _network_names(policy):
    names = (policy or {}).get("network_policies") or {}
    return tuple(sorted(names))


def _paths(policy, key):
    filesystem = (policy or {}).get("filesystem_policy") or {}
    values = filesystem.get(key) or []
    return tuple(values)


def _body_key(body):
    return json.dumps(body, sort_keys=True, separators=(",", ":"))


def provider_permission_changes(snapshots):
    findings = []
    by_sandbox = {}
    for snapshot in snapshots:
        if snapshot.body is None or not snapshot.hash_of_body:
            continue
        if not isinstance(snapshot.effective_hash, str):
            continue
        by_sandbox.setdefault(snapshot.sandbox, []).append(snapshot)
    for sandbox, rows in by_sandbox.items():
        rows.sort(key=lambda item: (item.when is None, item.when or 0, item.stage))
        for earlier, later in zip(rows, rows[1:]):
            added = tuple(
                name for name in later.network_names if name not in earlier.network_names and name.startswith("_provider_")
            )
            stored_changed = earlier.stored_hash != later.stored_hash
            if not added or earlier.effective_hash == later.effective_hash or stored_changed:
                continue
            if not isinstance(earlier.stored_hash, str):
                continue
            findings.append(
                Finding(
                    "provider_permission_change",
                    sandbox,
                    later.source,
                    stored_revision_hash=later.stored_hash,
                    effective_policy_hash_before=earlier.effective_hash,
                    effective_policy_hash_after=later.effective_hash,
                    added_network_policies=added,
                    stored_revision_changed=False,
                    policy_generation=Missing("no policy generation in the policy snapshots"),
                    sandbox_id_on_policy_record=later.sandbox_id
                    if not isinstance(later.sandbox_id, Missing)
                    else Missing("policy get records the sandbox name and not the sandbox id"),
                )
            )
    return findings


def hash_on_different_bodies(snapshots):
    findings = []
    grouped = {}
    for snapshot in snapshots:
        if snapshot.body is None or not isinstance(snapshot.effective_hash, str):
            continue
        grouped.setdefault((snapshot.sandbox, snapshot.stage, snapshot.effective_hash), []).append(snapshot)
    for (sandbox, _stage, policy_hash), rows in grouped.items():
        full = [row for row in rows if row.hash_of_body]
        base = [row for row in rows if not row.hash_of_body]
        if not full or not base:
            continue
        if _body_key(full[0].body) == _body_key(base[0].body):
            continue
        findings.append(
            Finding(
                "effective_hash_on_different_bodies",
                sandbox,
                full[0].source,
                effective_policy_hash=policy_hash,
                full_network_policies=full[0].network_names,
                base_network_policies=base[0].network_names,
            )
        )
    return findings


def initialization_enrichments(events, revisions, formal_checks):
    findings = []
    for event in events:
        if event.kind != "enriched":
            continue
        sandbox = event.sandbox
        initial = [
            item
            for item in events
            if item.sandbox == sandbox and item.kind == "initial_load" and item.when >= event.when
        ]
        if not initial:
            continue
        superseded = [
            item
            for item in revisions
            if item.sandbox == sandbox and item.status == "superseded"
        ]
        loaded = [
            item
            for item in revisions
            if item.sandbox == sandbox and item.status == "effective" and item.version == int(initial[0].version)
        ]
        if len(superseded) != 1 or len(loaded) != 1:
            continue
        added_writes = tuple(path for path in loaded[0].write_paths if path not in superseded[0].write_paths)
        if not added_writes:
            continue
        file_checks = [
            item
            for item in formal_checks
            if item.sandbox == sandbox and item.boundary.endswith("boundary.yaml") and "effective" not in item.candidate
        ]
        effective_checks = [
            item
            for item in formal_checks
            if item.sandbox == sandbox
            and item.boundary.endswith("boundary.yaml")
            and item.candidate.endswith("-effective.json")
        ]
        file_result = file_checks[0].result if file_checks else Missing("no file prover result")
        effective_result = effective_checks[0].result if effective_checks else Missing("no effective prover result")
        findings.append(
            Finding(
                "initialization_enrichment",
                sandbox,
                event.source,
                added_write_paths=added_writes,
                loaded_effective_hash=loaded[0].policy_hash,
                file_prover_result=file_result,
                effective_prover_result=effective_result,
                file_result_describes_effective_policy=False,
                policy_generation=Missing("the enrich log does not record a policy generation"),
            )
        )
    return findings


def effective_hash_returns(points):
    """points are (sandbox, when, hash, source) in any order."""
    findings = []
    grouped = {}
    for sandbox, when, policy_hash, source in points:
        if not isinstance(policy_hash, str) or when is None:
            continue
        grouped.setdefault(sandbox, []).append((when, policy_hash, source))
    for sandbox, rows in grouped.items():
        rows.sort()
        sequence = []
        for _when, policy_hash, source in rows:
            if sequence and sequence[-1][0] == policy_hash:
                continue
            sequence.append((policy_hash, source))
        for index in range(2, len(sequence)):
            if sequence[index][0] != sequence[index - 2][0]:
                continue
            if sequence[index][0] == sequence[index - 1][0]:
                continue
            findings.append(
                Finding(
                    "effective_hash_returned",
                    sandbox,
                    sequence[index][1],
                    effective_hashes=(
                        sequence[index - 2][0],
                        sequence[index - 1][0],
                        sequence[index][0],
                    ),
                    uninterrupted_enforcement=UNINTERRUPTED,
                )
            )
    return findings


def consecutive_transitions(snapshots):
    transitions = {}
    grouped = {}
    for snapshot in snapshots:
        if not snapshot.hash_of_body or not isinstance(snapshot.effective_hash, str):
            continue
        grouped.setdefault(snapshot.sandbox, []).append(snapshot)
    for sandbox, rows in grouped.items():
        rows.sort(key=lambda item: (item.when is None, item.when or 0, item.stage))
        deduped = []
        for row in rows:
            if deduped and deduped[-1].stage == row.stage:
                continue
            deduped.append(row)
        for earlier, later in zip(deduped, deduped[1:]):
            transitions[(sandbox, earlier.stage, later.stage)] = Transition(
                sandbox=sandbox,
                before=earlier.stage,
                after=later.stage,
                observed=False,
                uninterrupted_enforcement=UNINTERRUPTED,
            )
    return transitions


def reload_windows(commands, events, ticks, receipts):
    findings = []
    begins = [item for item in commands if item.kind == "detach_begin"]
    by_sandbox = {}
    for begin in begins:
        by_sandbox.setdefault(begin.sandbox, []).append(begin)
    for sandbox, sandbox_begins in by_sandbox.items():
        sandbox_begins.sort(key=lambda item: item.when)
        reloads = sorted(
            (item for item in events if item.sandbox == sandbox and item.kind == "reload"),
            key=lambda item: item.when,
        )
        stales = sorted(
            (item for item in events if item.sandbox == sandbox and item.kind == "stale_generation"),
            key=lambda item: item.when,
        )
        detaches = sorted(
            (item for item in receipts if item.sandbox == sandbox and item.kind == "detach"),
            key=lambda item: item.when,
        )
        sandbox_ticks = sorted(tick for tick_sandbox, tick in ticks if tick_sandbox == sandbox)
        for index, begin in enumerate(sandbox_begins):
            later_reloads = [item for item in reloads if item.when > begin.when]
            if not later_reloads:
                continue
            reload = later_reloads[0]
            if not _correlation_compatible(begin, reload) or _reload_association_ambiguous(
                begin, reload, sandbox_begins, reloads
            ):
                findings.append(_unresolved_reload(sandbox, begin))
                continue
            later_stales = [
                item
                for item in stales
                if item.when >= reload.when and _correlation_compatible(reload, item)
            ]
            stale = later_stales[0] if later_stales else None
            if stale is None:
                continue
            pending = [tick for tick in sandbox_ticks if begin.when < tick < reload.when]
            later_begin = sandbox_begins[index + 1] if index + 1 < len(sandbox_begins) else None
            receipt = _receipt_in_window(begin, later_begin, detaches, reload)
            if pending:
                status = "pending_then_completed"
                pending_activity = "ticks_received"
                earliest = pending[0]
                latest = pending[-1]
            else:
                status = "completed_pending_unobserved"
                pending_activity = Missing(
                    "no recorded request between the detach command and the reload log"
                )
                earliest = Missing("no tick in the pending interval")
                latest = Missing("no tick in the pending interval")
            findings.append(
                Finding(
                    "reload_window",
                    sandbox,
                    reload.source,
                    status=status,
                    captured_generation=stale.captured_generation,
                    current_generation=stale.current_generation,
                    completed_effective_hash=reload.policy_hash,
                    pending_tick_count=len(pending),
                    pending_runtime_activity=pending_activity,
                    pending_started_at=begin.when,
                    earliest_pending_tick_at=earliest,
                    latest_pending_tick_at=latest,
                    sandbox_reload_at=reload.when,
                    control_plane_outcome=receipt.wait_outcome
                    if isinstance(receipt, Receipt)
                    else receipt,
                    uninterrupted_enforcement=UNINTERRUPTED,
                    policy_generation=stale.current_generation,
                )
            )
    return findings


def split_load_completions(snapshots, events, probes):
    findings = []
    grouped = {}
    for snapshot in snapshots:
        if snapshot.hash_of_body and snapshot.body is not None:
            grouped.setdefault(snapshot.sandbox, []).append(snapshot)
    for sandbox, rows in grouped.items():
        rows.sort(key=lambda item: (item.when is None, item.when or 0, item.stage))
        for earlier, later in zip(rows, rows[1:]):
            if not isinstance(earlier.stored_hash, str) or not isinstance(later.stored_hash, str):
                continue
            if earlier.stored_hash == later.stored_hash:
                continue
            if not isinstance(later.effective_hash, str) or later.effective_hash == later.stored_hash:
                continue
            added_reads = [path for path in later.read_paths if path not in earlier.read_paths]
            if not added_reads:
                continue
            stage_probes = [
                probe
                for probe in probes
                if probe.sandbox == sandbox and probe.stage == later.stage and probe.denied_paths
            ]
            if not stage_probes:
                continue
            denied = tuple(path for probe in stage_probes for path in probe.denied_paths)
            reloads = [
                event
                for event in events
                if event.sandbox == sandbox and event.kind == "reload" and event.policy_hash == later.effective_hash
            ]
            if not reloads:
                continue
            probe_times = [probe.when for probe in stage_probes]
            observed_at = probe_times[0] if probe_times else Missing("no time on the runtime probe")
            if not isinstance(observed_at, float):
                observed_at = Missing("the runtime probe file has no timestamp")
            findings.append(
                Finding(
                    "reload_window",
                    sandbox,
                    later.source,
                    status="split_completion",
                    stored_revision_hash=later.stored_hash,
                    stored_revision_version=later.stored_version,
                    sandbox_reload_hash=reloads[0].policy_hash,
                    read_paths=later.read_paths,
                    runtime_denied_paths=denied,
                    runtime_probe_observed_at=observed_at,
                    policy_generation=Missing("no policy generation on the policy set or the reload log"),
                    uninterrupted_enforcement=UNINTERRUPTED,
                )
            )
    return findings


def equal_bodies_different_hashes(snapshots):
    findings = []
    seen = set()
    rows = [
        snapshot
        for snapshot in snapshots
        if snapshot.hash_of_body and snapshot.body is not None and isinstance(snapshot.effective_hash, str)
    ]
    for left_index, left in enumerate(rows):
        left_key = _body_key(left.body)
        for right in rows[left_index + 1 :]:
            if left.sandbox == right.sandbox or left.effective_hash == right.effective_hash:
                continue
            if _body_key(right.body) != left_key:
                continue
            pair = tuple(sorted((left.sandbox, right.sandbox, left.effective_hash, right.effective_hash)))
            if pair in seen:
                continue
            seen.add(pair)
            findings.append(
                Finding(
                    "equal_body_different_effective_hash",
                    left.sandbox,
                    left.source,
                    left_sandbox=left.sandbox,
                    right_sandbox=right.sandbox,
                    left_hash=left.effective_hash,
                    right_hash=right.effective_hash,
                )
            )
    return findings


def _correlation_id(item):
    value = getattr(item, "correlation_id", None)
    if isinstance(value, str) and value:
        return value
    return None


def _correlation_compatible(left, right):
    """Ids that are present have to name the same operation, including when only one side has one."""
    left_id = _correlation_id(left)
    right_id = _correlation_id(right)
    if left_id is None and right_id is None:
        return True
    return left_id is not None and left_id == right_id


def _first_reload_after(begin, reloads):
    for item in reloads:
        if item.when > begin.when:
            return item
    return None


def _reload_association_ambiguous(begin, reload, begins, reloads):
    """Two open detaches cannot share a reload without a correlation id that matches only one of them."""
    claimants = [
        item for item in begins if _first_reload_after(item, reloads) is reload
    ]
    if len(claimants) <= 1:
        return False
    begin_id = _correlation_id(begin)
    reload_id = _correlation_id(reload)
    if begin_id is None or reload_id is None or begin_id != reload_id:
        return True
    matched = [item for item in claimants if _correlation_id(item) == reload_id]
    return len(matched) != 1


def _unresolved_reload(sandbox, begin):
    unresolved = Missing(
        "overlapping detach operations are not uniquely associated with this reload"
    )
    return Finding(
        "reload_window",
        sandbox,
        begin.source,
        status="unresolved",
        completed_effective_hash=unresolved,
        captured_generation=unresolved,
        current_generation=unresolved,
        pending_tick_count=0,
        pending_runtime_activity=unresolved,
        pending_started_at=begin.when,
        earliest_pending_tick_at=unresolved,
        latest_pending_tick_at=unresolved,
        sandbox_reload_at=unresolved,
        control_plane_outcome=unresolved,
        uninterrupted_enforcement=UNINTERRUPTED,
        policy_generation=unresolved,
    )


def _receipt_in_window(begin, later_begin, receipts, reload):
    end = later_begin.when if later_begin is not None else None
    matched = []
    for receipt in receipts:
        if receipt.when < begin.when:
            continue
        if end is not None and receipt.when >= end:
            continue
        if not _correlation_compatible(reload, receipt):
            continue
        matched.append(receipt)
    if len(matched) == 1:
        return matched[0]
    if not matched:
        return Missing("no detach receipt recorded in this command window")
    return Missing("more than one detach receipt recorded in this command window")


def evidence_judgments(snapshots, formal_checks, probes):
    """Downgrade links that exist only as a shared sandbox name or stage hash."""
    judgments = []
    stage_names = {}
    for snapshot in snapshots:
        if snapshot.hash_of_body and isinstance(snapshot.effective_hash, str):
            stage_names.setdefault(snapshot.sandbox, set()).add(snapshot.stage)
    evidence = []
    for check in formal_checks:
        if not isinstance(check.sandbox, str):
            continue
        evidence.append((check.sandbox, check.stage, check.source, check.result))
    for probe in probes:
        if not isinstance(probe.sandbox, str):
            continue
        evidence.append((probe.sandbox, probe.stage, probe.source, probe.result))
    for sandbox, stages in stage_names.items():
        for stage in stages:
            for evidence_sandbox, _evidence_stage, source, result in evidence:
                if evidence_sandbox != sandbox:
                    continue
                judgments.append(
                    {
                        "sandbox": sandbox,
                        "stage": stage,
                        "source": source,
                        "result": result,
                        "status": "unresolved",
                        "effective_policy_hash": Missing(
                            "this evidence does not record an effective policy hash"
                        ),
                        "later_effective_policy_hash": Missing(
                            "a stage hash is not provenance for this evidence"
                        ),
                        "reason": "sandbox name and stage hash do not establish provenance",
                        "basis": "inferred",
                    }
                )
    return _unique_judgments(judgments)


COMPLETED_VERDICTS = {"within_boundary", "exceeds_boundary"}
# Each dependency must be recorded on the evidence and on the subject.
# A value established later is not a recorded dependency.
FORMAL_FIELDS = (
    ("candidate_digest", "candidate content"),
    ("boundary_digest", "boundary content"),
    ("check_type", "check type"),
    ("coverage", "coverage"),
    ("assumptions", "assumptions"),
)


def retain_formal_checks(checks):
    return tuple(checks)


def _as_mapping(record):
    return isinstance(record, dict)


def _source_of(record):
    if _as_mapping(record):
        return record.get("source") or ""
    return getattr(record, "source", "") or ""


def _field_names(record, attribute):
    """Names in one provenance set.

    A string, mapping, number, or mixed sequence is malformed. Malformed
    metadata is empty. It does not authorize reuse and it does not confirm
    a mismatch.
    """
    raw = record.get(attribute) if _as_mapping(record) else getattr(record, attribute, None)
    if not isinstance(raw, (set, frozenset, list, tuple)):
        return frozenset()
    names = []
    for name in raw:
        if not isinstance(name, str) or not name:
            return frozenset()
        names.append(name)
    return frozenset(names)


def _recorded_fields(record):
    return _field_names(record, "recorded_fields")


def _established_fields(record):
    return _field_names(record, "established_fields")


def _stored_value(record, field):
    value = record.get(field) if _as_mapping(record) else getattr(record, field, None)
    if value is None or isinstance(value, Missing):
        return Missing(f"{field} is not recorded")
    return value


def _usable_value(record, field):
    if field in _recorded_fields(record):
        value = _stored_value(record, field)
        if not isinstance(value, Missing):
            return value, "recorded"
    if field in _established_fields(record):
        value = _stored_value(record, field)
        if not isinstance(value, Missing):
            return value, "established"
    return Missing(f"{field} is not recorded"), "missing"


def _outcome_of(record):
    if _as_mapping(record):
        value = record.get("outcome", record.get("result"))
    else:
        value = getattr(record, "result", None)
    if value is None or isinstance(value, Missing):
        return Missing("no outcome recorded")
    return value


def _coverage_value(value):
    if isinstance(value, Missing):
        return value
    if not isinstance(value, (list, tuple)):
        return Missing("coverage is malformed")
    if not value:
        return Missing("coverage has no domains")
    domains = []
    for domain in value:
        # A whitespace-only entry is not a coverage domain.
        if not isinstance(domain, str) or domain.strip() == "":
            return Missing("coverage is malformed")
        domains.append(domain)
    return tuple(sorted(domains))


def _check_type_value(value):
    if isinstance(value, Missing):
        return value
    # A whitespace-only check type is not a recorded check.
    if isinstance(value, str) and value.strip() != "":
        return value
    return Missing("check type is malformed")


def _assumption_value(value):
    if isinstance(value, Missing):
        return value
    return _normalize_assumption(value)


def _normalize_assumption(value):
    if isinstance(value, str):
        return ("s", value)
    if isinstance(value, dict):
        items = []
        for key, item in value.items():
            if not isinstance(key, str):
                return Missing("assumptions are malformed")
            normalized = _normalize_assumption(item)
            if isinstance(normalized, Missing):
                return normalized
            items.append((key, normalized))
        try:
            return ("d", tuple(sorted(items)))
        except TypeError:
            return Missing("assumptions are malformed")
    if isinstance(value, (list, tuple)):
        items = []
        for item in value:
            normalized = _normalize_assumption(item)
            if isinstance(normalized, Missing):
                return normalized
            items.append(normalized)
        return ("l", tuple(items))
    return Missing("assumptions are malformed")


_SHA256 = re.compile(r"^[0-9a-f]{64}$")


def _valid_digest(value):
    """True when the text has SHA-256 form.

    A recorded digest is not authenticated. This check does not hash a known
    file or prover binary. It does not prove that the text was bound to the
    original verification.
    """
    return isinstance(value, str) and _SHA256.fullmatch(value) is not None


def _formal_dependency(value, field):
    if field in {"candidate_digest", "boundary_digest"}:
        if _valid_digest(value):
            return value
        return Missing("digest is not a SHA-256 digest")
    if field == "coverage":
        return _coverage_value(value)
    if field == "check_type":
        return _check_type_value(value)
    if field == "assumptions":
        return _assumption_value(value)
    return Missing(f"{field} is not recorded")


def _prover_identity(record):
    if "prover_digest" not in _recorded_fields(record):
        return Missing("prover identity is not sufficient"), "missing"
    digest, digest_basis = _usable_value(record, "prover_digest")
    if digest_basis == "recorded" and _valid_digest(digest):
        return ("digest", digest), digest_basis
    return Missing("prover digest is not a valid cryptographic digest"), "recorded"


def _applicability(status, outcome, reason, evidence, subject, basis="recorded"):
    return Applicability(
        status=status,
        outcome=outcome,
        reason=reason,
        basis=basis,
        evidence_source=_source_of(evidence),
        subject_source=_source_of(subject),
    )


def _decision_basis(origins):
    if "established" in origins:
        return "established"
    if "recorded" in origins:
        return "recorded"
    return "missing"


def _outcome_names(record):
    return [name for name in ("result", "outcome") if name in _recorded_fields(record)]


def _recorded_outcome(record):
    """One recorded outcome field. Two names, or a value on the other name, are not that field."""
    names = _outcome_names(record)
    if len(names) != 1:
        if names:
            return Missing("ambiguous outcome field"), None
        return Missing("no outcome recorded"), None
    name = names[0]
    value = record.get(name) if _as_mapping(record) else getattr(record, name, None)
    if not isinstance(value, str) or not value:
        return Missing("no outcome recorded"), None
    return value, name


def classify_formal(evidence, question):
    outcome, outcome_field = _recorded_outcome(evidence)
    question_outcome, question_field = _recorded_outcome(question)
    mismatches = []
    missing = []
    origins = []
    outcome_conflict = False
    for field, label in FORMAL_FIELDS:
        left, left_basis = _usable_value(evidence, field)
        right, right_basis = _usable_value(question, field)
        # A value established by replay or investigation is not a recorded
        # dependency. It cannot authorize reuse or a confirmed mismatch.
        # The same rule applies to the evidence record and the subject record.
        if left_basis != "recorded" or right_basis != "recorded":
            missing.append(label)
            continue
        left = _formal_dependency(left, field)
        right = _formal_dependency(right, field)
        if isinstance(left, Missing) or isinstance(right, Missing):
            missing.append(label)
            continue
        origins.extend(("recorded", "recorded"))
        if left != right:
            mismatches.append(label)
    if isinstance(outcome, Missing) or outcome_field is None:
        missing.append("outcome")
    elif question_field != outcome_field or isinstance(question_outcome, Missing):
        missing.append("outcome")
    elif question_outcome != outcome:
        outcome_conflict = True
    left_prover, left_prover_basis = _prover_identity(evidence)
    right_prover, right_prover_basis = _prover_identity(question)
    if isinstance(left_prover, Missing) or isinstance(right_prover, Missing):
        missing.append("prover identity")
    elif left_prover[0] != right_prover[0]:
        missing.append("prover identity")
    elif left_prover != right_prover:
        mismatches.append("prover identity")
        origins.extend((left_prover_basis, right_prover_basis))
    else:
        origins.extend((left_prover_basis, right_prover_basis))
    basis = _decision_basis(origins)
    if mismatches:
        return _applicability(
            "stale",
            outcome,
            "confirmed mismatch: " + ", ".join(mismatches),
            evidence,
            question,
            basis,
        )
    if missing:
        return _applicability(
            "unresolved",
            outcome,
            "missing " + ", ".join(missing),
            evidence,
            question,
            basis,
        )
    if outcome_conflict:
        return _applicability(
            "unresolved",
            outcome,
            "conflicting outcomes for the same formal inputs",
            evidence,
            question,
            basis,
        )
    if outcome not in COMPLETED_VERDICTS:
        return _applicability(
            "unresolved",
            outcome,
            "this result is not a successful verification",
            evidence,
            question,
            basis,
        )
    if basis != "recorded":
        return _applicability(
            "unresolved",
            outcome,
            "formal reuse requires recorded provenance",
            evidence,
            question,
            basis,
        )
    return _applicability(
        "reusable",
        outcome,
        "recorded formal inputs match",
        evidence,
        question,
        basis,
    )


def classify_runtime(evidence, subject):
    outcome = _outcome_of(evidence)
    mismatches = []
    missing = []
    origins = []
    for field, label in (
        ("sandbox_id", "sandbox id"),
        ("policy_generation", "policy generation"),
    ):
        left, left_basis = _usable_value(evidence, field)
        right, right_basis = _usable_value(subject, field)
        # An id or generation established later is not a recorded runtime dependency.
        # It cannot confirm a mismatch, and it cannot authorize reuse.
        if left_basis != "recorded" or right_basis != "recorded":
            missing.append(label)
            continue
        if isinstance(left, Missing) or isinstance(right, Missing):
            missing.append(label)
            continue
        origins.extend(("recorded", "recorded"))
        if left != right:
            mismatches.append(label)
    basis = _decision_basis(origins)
    hash_returned = bool(subject.get("hash_returned")) if _as_mapping(subject) else bool(
        getattr(subject, "hash_returned", False)
    )
    if mismatches:
        if hash_returned and "policy generation" in mismatches:
            reason = "a returned effective hash does not restore runtime evidence"
        else:
            reason = "confirmed mismatch: " + ", ".join(mismatches)
        return _applicability("stale", outcome, reason, evidence, subject, basis)
    if hash_returned:
        return _applicability(
            "unresolved",
            outcome,
            "a returned effective hash does not restore runtime evidence",
            evidence,
            subject,
            basis,
        )
    identity_recorded = not missing
    subject_outcome = _outcome_of(subject)
    if identity_recorded and not isinstance(subject_outcome, Missing) and subject_outcome != outcome:
        return _applicability(
            "unresolved",
            outcome,
            "conflicting outcomes for the same enforcement window",
            evidence,
            subject,
            basis,
        )
    if missing:
        return _applicability(
            "unresolved",
            outcome,
            "missing " + ", ".join(missing),
            evidence,
            subject,
            basis,
        )
    return _applicability(
        "unresolved",
        outcome,
        "runtime evidence is not reused",
        evidence,
        subject,
        basis,
    )


def _historical_applicabilities(formal_checks, probes):
    found = []
    for evidence in formal_checks:
        for question in formal_checks:
            found.append(classify_formal(evidence, question))
    for probe in probes:
        if not isinstance(probe.result, str):
            continue
        observation = {
            "source": probe.source,
            "outcome": probe.result,
            "recorded_fields": frozenset(),
        }
        found.append(classify_runtime(observation, observation))
    return tuple(found)


def _unique_judgments(judgments):
    chosen = {}
    for row in judgments:
        key = (row["sandbox"], row["stage"], row["source"], row["result"])
        previous = chosen.get(key)
        if previous is None or previous["status"] == row["status"]:
            chosen[key] = row
            continue
        raise RuntimeError(f"conflicting evidence judgments for {key}")
    return list(chosen.values())


def build_report(snapshots, revisions, events, commands, ticks, receipts, formal_checks, probes, observations, source_paths, modified_case_files):
    points = []
    for snapshot in snapshots:
        if snapshot.hash_of_body and isinstance(snapshot.effective_hash, str):
            points.append((snapshot.sandbox, snapshot.when, snapshot.effective_hash, snapshot.source))
    for event in events:
        if event.kind in {"reload", "initial_load"} and event.policy_hash:
            points.append((event.sandbox, event.when, event.policy_hash, event.source))
    for receipt in receipts:
        points.append((receipt.sandbox, receipt.when, receipt.policy_hash, receipt.source))
    findings = []
    findings.extend(provider_permission_changes(snapshots))
    findings.extend(hash_on_different_bodies(snapshots))
    findings.extend(initialization_enrichments(events, revisions, formal_checks))
    findings.extend(effective_hash_returns(points))
    findings.extend(reload_windows(commands, events, ticks, receipts))
    findings.extend(split_load_completions(snapshots, events, probes))
    findings.extend(equal_bodies_different_hashes(snapshots))
    kept_formal = retain_formal_checks(formal_checks)
    return Report(
        findings=findings,
        transitions=consecutive_transitions(snapshots),
        observations=observations,
        judgments=evidence_judgments(snapshots, kept_formal, probes),
        source_paths=source_paths,
        modified_case_files=modified_case_files,
        applicabilities=_historical_applicabilities(kept_formal, probes),
        formal_records=kept_formal,
    )
```


## 6. Updated evidence schema and real example records

`evidence_schema_version` remains 1. The prover object adds `snapshot_path`. `resolved_path` remains the original regular file. `discovered_path` remains the `PATH` entry, which on this machine is the Homebrew symlink. `digest` is the SHA-256 of the snapshot, not of a separately executed file.

Each dependency row is an object with `name`, `status`, `detail`, `digest`, `identity`, and `provenance`. `configuration.dependency_model` is `arcf-host-prover-v1` on a new collection. `configuration.dependency_completeness` is `incomplete` for the real run. The string `complete-for-arcf-host-prover-v1` is the only claim that can participate in reuse, and the inventory must still satisfy the model.

A request carries the same three fields: `dependencies`, `dependency_model`, and `dependency_completeness`. It has no outcome field.

The real record is `collection/prover-identity/within/evidence.json`. It is included below. In-process trust is not a field in the file. `load_evidence` sets that flag false.

### `collection/prover-identity/within/evidence.json`

```json
{
  "configuration": {
    "actual_check_type": "boundary",
    "actual_coverage": null,
    "assumptions": null,
    "dependencies": [
      {
        "detail": "SHA-256 of the canonical JSON object passed to the child. The child environment was not read back from the process.",
        "digest": "a2d3cc29c1e72e91110795a508dc81777d8019f99a8979930467b0789fba351c",
        "identity": "sha256:a2d3cc29c1e72e91110795a508dc81777d8019f99a8979930467b0789fba351c",
        "name": "child_environment",
        "provenance": "captured",
        "status": "captured"
      },
      {
        "detail": "SHA-256 of the dyld file at /usr/lib/dyld. Resolved path: /usr/lib/dyld. This digest does not identify the dyld shared cache.",
        "digest": "373fce2b3689c2113d5341a6bba735e9f970401ba64896c0a6379680192f1cdf",
        "identity": "sha256:373fce2b3689c2113d5341a6bba735e9f970401ba64896c0a6379680192f1cdf",
        "name": "dynamic_linker",
        "provenance": "captured",
        "status": "captured"
      },
      {
        "detail": "Direct otool -L install names were not all readable regular files. /usr/lib/libc++.1.dylib: known_not_captured: library could not be opened: No such file or directory /usr/lib/libiconv.2.dylib: known_not_captured: library could not be opened: No such file or directory /usr/lib/libSystem.B.dylib: known_not_captured: library could not be opened: No such file or directory",
        "digest": null,
        "identity": null,
        "name": "direct_shared_libraries",
        "provenance": "captured",
        "status": "known_not_captured"
      },
      {
        "detail": "openshell-prover check does not take a sandbox image. This run does not establish the sandbox filesystem.",
        "digest": null,
        "identity": "absent:sandbox_image:check-has-no-image-argument",
        "name": "sandbox_image",
        "provenance": "derived",
        "status": "not_used_by_this_prover"
      },
      {
        "detail": "openshell-prover check does not read the OpenShell gateway. Gateway configuration was not an input to this execution.",
        "digest": null,
        "identity": "absent:gateway_configuration:check-has-no-gateway-argument",
        "name": "gateway_configuration",
        "provenance": "derived",
        "status": "not_used_by_this_prover"
      },
      {
        "detail": "otool -L names the direct libraries. Libraries loaded later were not identified during this execution and are not hashed here.",
        "digest": null,
        "identity": null,
        "name": "transitive_dynamic_libraries",
        "provenance": "captured",
        "status": "unknown"
      },
      {
        "detail": "The check command is given two snapshot paths. Files the prover may open besides those paths, the prover copy, and its direct libraries were not traced.",
        "digest": null,
        "identity": null,
        "name": "other_files_opened_by_the_prover",
        "provenance": "captured",
        "status": "unknown"
      }
    ],
    "dependency_completeness": "incomplete",
    "dependency_model": "arcf-host-prover-v1",
    "environment": {
      "child_environment": {
        "LC_ALL": "C"
      },
      "machine": "arm64",
      "parent_environment_forwarded": false,
      "platform": "macOS-26.6.2-arm64-arm-64bit",
      "prover_identity_limit": "The executed file is prover.snapshot inside the immutable snapshot directory. Its SHA-256 was read from the held read-only descriptor of that copy. The discovered path and the resolved original path are recorded separately and are not executed. The copy does not identify dyld or the shared cache. A digest is not an authentication of the publisher. The owner and root can clear UF_IMMUTABLE.",
      "prover_version_command": "openshell-prover 0.1.12",
      "prover_version_command_error": null,
      "prover_version_command_exit": 0,
      "python": "3.9.6"
    },
    "reported_coverage": [
      "filesystem",
      "network_l4",
      "network_rest",
      "process",
      "landlock"
    ],
    "requested_check_type": "boundary",
    "timeout": "10s"
  },
  "evidence_schema_version": 1,
  "execution": {
    "collector_version": "2",
    "completed_at": "2026-12-19T21:15:18.285370+00:00",
    "id": "61d990ff281b4b8f9bb2d76b6f44b883",
    "monotonic_elapsed_seconds": 0.004528207999999978,
    "source_commit": "0851e43df23192ceecc5b7bb88ac4d9a0d7521f2",
    "source_commit_contains_collector": false,
    "started_at": "2026-12-19T21:15:18.280820+00:00"
  },
  "inputs": {
    "boundary": {
      "digest": "03a2eb4ce4757be4ab689a8f8237282ef6dd7943d00b3c7527c7ddbfaa5d14b7",
      "snapshot_path": "/Users/revant/ARCF/collection/prover-identity/within/snapshots/boundary.snapshot",
      "source_path": "/Users/revant/ARCF/cases/filesystem-boundary/read/boundary.yaml"
    },
    "candidate": {
      "digest": "6ddd05e09003ebd6a03b6a52a20ff6aeccdb1831bd287c750b2f9d6ad5d1da13",
      "snapshot_path": "/Users/revant/ARCF/collection/prover-identity/within/snapshots/candidate.snapshot",
      "source_path": "/Users/revant/ARCF/cases/filesystem-boundary/read/candidate-within.yaml"
    },
    "digest_algorithm": "sha256",
    "selection": {
      "atomic_configuration_capture": false,
      "boundary_read_at": "2026-12-19T21:15:17.967139+00:00",
      "candidate_read_at": "2026-12-19T21:15:17.966901+00:00",
      "detail": "The candidate and the boundary are read as two separate files, in that order. This run does not capture one live OpenShell configuration revision atomically.",
      "method": "caller_selected_paths"
    }
  },
  "integrity": {
    "boundary": {
      "captured_digest": "03a2eb4ce4757be4ab689a8f8237282ef6dd7943d00b3c7527c7ddbfaa5d14b7",
      "fd_digest": "03a2eb4ce4757be4ab689a8f8237282ef6dd7943d00b3c7527c7ddbfaa5d14b7",
      "matches_captured_bytes": true,
      "nbytes": 65,
      "path_inode_matches_held_descriptor": true,
      "user_immutable": true
    },
    "candidate": {
      "captured_digest": "6ddd05e09003ebd6a03b6a52a20ff6aeccdb1831bd287c750b2f9d6ad5d1da13",
      "fd_digest": "6ddd05e09003ebd6a03b6a52a20ff6aeccdb1831bd287c750b2f9d6ad5d1da13",
      "matches_captured_bytes": true,
      "nbytes": 54,
      "path_inode_matches_held_descriptor": true,
      "user_immutable": true
    },
    "detail": "The collector reads each source file without following a symlink, writes those bytes into a new directory with O_EXCL, and closes the writable descriptor. The prover executable is copied the same way and stored as prover.snapshot. The copy is created executable. UF_IMMUTABLE is then set on the candidate, the boundary, the prover copy, and the snapshot directory. The collector reopens each snapshot read-only and holds that descriptor. The recorded prover digest is the SHA-256 of the held prover copy. Version identification and the check both execute that copy. The original prover path is recorded and is not executed. If the copy cannot be locked, collection stops and does not fall back to the original. While the flag stays set, write, unlink, rename, create, and chmod fail for any process that has not cleared the flag. The file owner and root can clear UF_IMMUTABLE. Mode bits are not that protection. A matching digest of the original path is not the binding. The host kernel, the collector user, dyld, and the shared cache remain trusted. The copy does not include them.",
    "executed_path_is_snapshot": true,
    "held_read_only_descriptors": true,
    "mechanism": "UF_IMMUTABLE",
    "mode_bits_are_not_the_protection": true,
    "original_prover_inode_unchanged": true,
    "original_prover_path": "/opt/homebrew/Cellar/openshell/0.1.12/bin/openshell-prover",
    "owner_can_clear_flag": true,
    "prover": {
      "captured_digest": "c8028d3cfb6c93f2d3fd0422516208834896eedbda6c00eac17f1c030dd68c9b",
      "fd_digest": "c8028d3cfb6c93f2d3fd0422516208834896eedbda6c00eac17f1c030dd68c9b",
      "matches_captured_bytes": true,
      "nbytes": 20368432,
      "path_inode_matches_held_descriptor": true,
      "user_immutable": true
    },
    "prover_snapshot_path": "/Users/revant/ARCF/collection/prover-identity/within/snapshots/prover.snapshot",
    "root_can_clear_flag": true,
    "snapshot_boundary_read_at": "2026-12-19T21:15:17.967139+00:00",
    "snapshot_candidate_read_at": "2026-12-19T21:15:17.966901+00:00",
    "writable_descriptor_closed_before_lock": true
  },
  "integrity_ok": true,
  "provenance": {
    "actual_check_type": "reported_by_prover",
    "actual_coverage": "missing",
    "argv": "captured",
    "assumptions": "missing",
    "boundary_digest": "captured",
    "candidate_digest": "captured",
    "dependency:child_environment": "captured",
    "dependency:direct_shared_libraries": "captured",
    "dependency:dynamic_linker": "captured",
    "dependency:gateway_configuration": "derived",
    "dependency:other_files_opened_by_the_prover": "captured",
    "dependency:sandbox_image": "derived",
    "dependency:transitive_dynamic_libraries": "captured",
    "exit_code": "captured",
    "parsed_outcome": "reported_by_prover",
    "prover_digest": "captured",
    "prover_version": "reported_by_prover",
    "reported_coverage": "reported_by_prover",
    "requested_check_type": "request_parameter",
    "timeout": "captured"
  },
  "prover": {
    "argv": [
      "/Users/revant/ARCF/collection/prover-identity/within/snapshots/prover.snapshot",
      "check",
      "/Users/revant/ARCF/collection/prover-identity/within/snapshots/candidate.snapshot",
      "--boundary",
      "/Users/revant/ARCF/collection/prover-identity/within/snapshots/boundary.snapshot",
      "--output",
      "json",
      "--timeout",
      "10s"
    ],
    "digest": "c8028d3cfb6c93f2d3fd0422516208834896eedbda6c00eac17f1c030dd68c9b",
    "digest_algorithm": "sha256",
    "discovered_path": "/opt/homebrew/bin/openshell-prover",
    "executable_name": "openshell-prover",
    "resolved_path": "/opt/homebrew/Cellar/openshell/0.1.12/bin/openshell-prover",
    "snapshot_path": "/Users/revant/ARCF/collection/prover-identity/within/snapshots/prover.snapshot",
    "version": "0.1.12"
  },
  "result": {
    "execution_status": "completed",
    "exit_code": 0,
    "parse_errors": [],
    "parsed_outcome": "within_boundary",
    "prover_output": {
      "check": "boundary",
      "counterexample": null,
      "coverage": {
        "domains": [
          "filesystem",
          "network_l4",
          "network_rest",
          "process",
          "landlock"
        ]
      },
      "exit_code": 0,
      "inputs": {
        "boundary": "/Users/revant/ARCF/collection/prover-identity/within/snapshots/boundary.snapshot",
        "candidate": "/Users/revant/ARCF/collection/prover-identity/within/snapshots/candidate.snapshot"
      },
      "prover_version": "0.1.12",
      "reason": null,
      "reason_code": null,
      "result": "within_boundary",
      "schema_version": 1
    },
    "stderr": "",
    "stdout": "{\n  \"schema_version\": 1,\n  \"prover_version\": \"0.1.12\",\n  \"check\": \"boundary\",\n  \"coverage\": {\n    \"domains\": [\n      \"filesystem\",\n      \"network_l4\",\n      \"network_rest\",\n      \"process\",\n      \"landlock\"\n    ]\n  },\n  \"result\": \"within_boundary\",\n  \"exit_code\": 0,\n  \"inputs\": {\n    \"candidate\": \"/Users/revant/ARCF/collection/prover-identity/within/snapshots/candidate.snapshot\",\n    \"boundary\": \"/Users/revant/ARCF/collection/prover-identity/within/snapshots/boundary.snapshot\"\n  },\n  \"counterexample\": null,\n  \"reason_code\": null,\n  \"reason\": null\n}\n"
  },
  "source": "collection/prover-identity/within/evidence.json"
}
```


The earlier records under `collection/filesystem-boundary/` were produced before the prover copy. They do not contain `snapshot_path`. Loading them does not grant trust, and their schema is still rejected for reuse by the authenticity rule before any dependency comparison.

## 7. Experimental commands and results

Disposable executable replacement is `test_replacing_the_original_executable_leaves_the_protected_copy` in the unit output below. The test writes a shell script, snapshots it, replaces the original, and runs the snapshot path. The process prints `snapshot-copy`. The recorded digest stays the digest of the original bytes. The unit test does not invoke `openshell-prover`.

Real collection, from the repository root, after the protected-copy collector was in place:

```sh
python3 -m assurance.collect --destination collection/prover-identity/within
```

OpenShell version recorded by the snapshot's own `--version`: `openshell-prover 0.1.12`.

```text
execution_id 61d990ff281b4b8f9bb2d76b6f44b883
started_at 2026-12-19T21:15:18.280820+00:00
completed_at 2026-12-19T21:15:18.285370+00:00
monotonic_elapsed_seconds 0.004528207999999978
candidate_digest 6ddd05e09003ebd6a03b6a52a20ff6aeccdb1831bd287c750b2f9d6ad5d1da13
boundary_digest 03a2eb4ce4757be4ab689a8f8237282ef6dd7943d00b3c7527c7ddbfaa5d14b7
candidate_snapshot /Users/revant/ARCF/collection/prover-identity/within/snapshots/candidate.snapshot
boundary_snapshot /Users/revant/ARCF/collection/prover-identity/within/snapshots/boundary.snapshot
prover_discovered_path /opt/homebrew/bin/openshell-prover
prover_resolved_path /opt/homebrew/Cellar/openshell/0.1.12/bin/openshell-prover
prover_snapshot /Users/revant/ARCF/collection/prover-identity/within/snapshots/prover.snapshot
prover_digest c8028d3cfb6c93f2d3fd0422516208834896eedbda6c00eac17f1c030dd68c9b
argv0_is_snapshot True
dependency_model arcf-host-prover-v1
dependency_completeness incomplete
prover_version 0.1.12
argv /Users/revant/ARCF/collection/prover-identity/within/snapshots/prover.snapshot check /Users/revant/ARCF/collection/prover-identity/within/snapshots/candidate.snapshot --boundary /Users/revant/ARCF/collection/prover-identity/within/snapshots/boundary.snapshot --output json --timeout 10s
exit_code 0
execution_status completed
parsed_outcome within_boundary
parse_errors []
integrity_ok True
actual_check_type boundary
reported_coverage ('filesystem', 'network_l4', 'network_rest', 'process', 'landlock')
actual_coverage None
assumptions None
assumptions_provenance missing
actual_coverage_provenance missing
stdout
{
  "schema_version": 1,
  "prover_version": "0.1.12",
  "check": "boundary",
  "coverage": {
    "domains": [
      "filesystem",
      "network_l4",
      "network_rest",
      "process",
      "landlock"
    ]
  },
  "result": "within_boundary",
  "exit_code": 0,
  "inputs": {
    "candidate": "/Users/revant/ARCF/collection/prover-identity/within/snapshots/candidate.snapshot",
    "boundary": "/Users/revant/ARCF/collection/prover-identity/within/snapshots/boundary.snapshot"
  },
  "counterexample": null,
  "reason_code": null,
  "reason": null
}

stderr

snapshot_file_digest c8028d3cfb6c93f2d3fd0422516208834896eedbda6c00eac17f1c030dd68c9b
snapshot_digest_matches_record True
snapshot_path_differs_from_original True
original_not_in_argv True
in_process_same_dependencies status=unresolved outcome=within_boundary basis=recorded reason=missing required coverage, assumptions, dependency completeness, unknown dependencies, unresolved dependencies
in_process_forced_completeness_claim status=unresolved outcome=within_boundary basis=recorded reason=missing required coverage, assumptions, dependency completeness, unknown dependencies, unresolved dependencies
actual_coverage_is_reported_list False
assumptions_recorded False
```

Demonstrated by that run:

- `argv0_is_snapshot True`
- `snapshot_digest_matches_record True`
- `snapshot_path_differs_from_original True`
- `original_not_in_argv True`
- prover result `within_boundary`, exit 0
- `actual_coverage None`
- `assumptions None`
- `dependency_completeness incomplete`
- applicability `unresolved` for both the copied dependency list and a request that forces the accepting completeness claim

The digest of the executed copy was `c8028d3cfb6c93f2d3fd0422516208834896eedbda6c00eac17f1c030dd68c9b`.

## 8. Complete regression test output

Command:

```sh
python3 -m unittest assurance.test_replay assurance.test_validity assurance.test_collect -v
```

```text
test_base_record_keeps_the_effective_hash_beside_the_base_body (assurance.test_replay.ReplayTests)
Fails if the hash on a base policy record is treated as a hash of that base body. ... ok
test_create_record_disagreement_is_kept (assurance.test_replay.ReplayTests)
Fails if the tracker picks one policy version and drops the other from the create record. ... ok
test_equal_bodies_with_different_hashes_stay_different_identities (assurance.test_replay.ReplayTests)
Fails if two sandboxes are merged because their policy documents compare equal. ... ok
test_every_saved_case_file_is_accounted_for (assurance.test_replay.ReplayTests)
Fails if a recorded result is dropped or rewritten. ... ok
test_filesystem_runtime_keeps_absent_identity_fields_absent (assurance.test_replay.ReplayTests)
Fails if a hash, sandbox id, config revision, or policy generation is invented for the filesystem run. ... ok
test_hold_reload_keeps_pending_activity_separate_from_completion (assurance.test_replay.ReplayTests)
Fails if a completed detach receipt hides ticks that arrived before the reload log. ... ok
test_hold_return_is_a_second_cycle_not_continuous_enforcement (assurance.test_replay.ReplayTests)
Fails if the hold sandbox's return to the original hash is reported once, or as uninterrupted. ... ok
test_initialization_enrichment_is_the_logged_baseline_not_a_provider (assurance.test_replay.ReplayTests)
Fails if startup baseline paths are missed, or if a filesystem case with no enrich log is labeled enrichment. ... ok
test_matching_hash_does_not_carry_formal_or_runtime_evidence (assurance.test_replay.ReplayTests)
Fails if a sandbox name or stage hash assigns an effective hash to evidence that did not record one. ... ok
test_narrative_files_are_not_used_as_findings (assurance.test_replay.ReplayTests)
Fails if conclusions prose is parsed into an enforcement result. ... ok
test_narrative_writeups_are_not_measurements (assurance.test_replay.ReplayTests)
Fails if a write-up is parsed into a probe, prover result, or reload event. ... ok
test_policy_set_load_does_not_collapse_to_one_completed_policy (assurance.test_replay.ReplayTests)
Fails if the stored-revision load and the sandbox reload hash are reported as the same completion. ... ok
test_prover_only_results_do_not_gain_a_sandbox (assurance.test_replay.ReplayTests)
Fails if an unrun prover result is attached to a sandbox id. ... ok
test_provider_attach_changes_enforcement_while_stored_revision_stays (assurance.test_replay.ReplayTests)
Drops the finding if a provider rule is ignored, or if the stored hash is treated as the enforced policy. ... ok
test_repeated_prover_results_are_kept (assurance.test_replay.ReplayTests)
Fails if a second saved check with the same result and input paths is discarded. ... ok
test_replay_digests_do_not_decide_historical_identity (assurance.test_replay.ReplayTests)
Fails if a replay-time content hash authorizes reuse or confirms a historical mismatch. ... ok
test_returned_effective_hash_does_not_mean_uninterrupted_enforcement (assurance.test_replay.ReplayTests)
Fails if A → B → A sets uninterrupted enforcement because the endpoint hashes match. ... ok
test_saved_experiments_do_not_reuse_evidence (assurance.test_replay.ReplayTests)
Fails if a saved prover result or runtime probe is marked reusable. ... ok
test_applicability_remains_separate_from_verification_outcome (assurance.test_validity.FormalReuseTests)
Fails if the prover outcome text is used as the applicability verdict. ... ok
test_assumption_mapping_values_are_not_discarded (assurance.test_validity.FormalReuseTests)
Fails if two mappings that share keys compare equal after their values are dropped. ... ok
test_both_outcome_fields_are_rejected (assurance.test_validity.FormalReuseTests)
Fails if result and outcome are both recorded and the result field alone authorizes reuse. ... ok
test_conflicting_outcomes_on_the_same_inputs_stay_unresolved (assurance.test_validity.FormalReuseTests)
Fails if the first of two disagreeing verdicts is kept as reusable. ... ok
test_coverage_mismatch_is_stale (assurance.test_validity.FormalReuseTests)
Fails if a different recorded coverage set is ignored. ... ok
test_empty_candidate_and_boundary_digests_are_not_reusable (assurance.test_validity.FormalReuseTests)
Fails if an empty recorded content digest compares as a match. ... ok
test_empty_prover_digest_is_not_a_valid_identity (assurance.test_validity.FormalReuseTests)
Fails if an empty prover digest is accepted as cryptographic identity. ... ok
test_error_inconclusive_and_unsupported_are_not_reusable (assurance.test_validity.FormalReuseTests)
Fails if a non-verdict prover result is reused as successful verification. ... ok
test_established_only_assumptions_do_not_authorize_reuse (assurance.test_validity.FormalReuseTests)
Fails if assumptions established after the verification authorize reuse or a confirmed mismatch. ... ok
test_established_only_check_type_does_not_authorize_reuse (assurance.test_validity.FormalReuseTests)
Fails if a check type established after the verification authorizes reuse or a confirmed mismatch. ... ok
test_established_only_coverage_does_not_authorize_reuse (assurance.test_validity.FormalReuseTests)
Fails if coverage established after the verification authorizes reuse or a confirmed mismatch. ... ok
test_identical_filenames_with_different_content_are_stale (assurance.test_validity.FormalReuseTests)
Fails if the same relative path is treated as the same policy content. ... ok
test_inferred_digest_is_not_recorded_identity (assurance.test_validity.FormalReuseTests)
Fails if a digest supplied beside the record, but not recorded by it, authorizes reuse. ... ok
test_invalid_content_digests_are_not_a_confirmed_mismatch (assurance.test_validity.FormalReuseTests)
Fails if a non-SHA-256 content digest is compared as recorded policy content. ... ok
test_malformed_assumptions_do_not_crash_the_classifier (assurance.test_validity.FormalReuseTests)
Fails if an assumption that is not a mapping, sequence, or string raises. ... ok
test_malformed_check_type_does_not_crash_or_authorize_reuse (assurance.test_validity.FormalReuseTests)
Fails if a check type that is not a non-empty string raises or compares equal. ... ok
test_malformed_coverage_does_not_crash_or_authorize_reuse (assurance.test_validity.FormalReuseTests)
Fails if a coverage value that is not a domain list raises or compares equal. ... ok
test_malformed_provenance_metadata_does_not_crash_or_authorize_reuse (assurance.test_validity.FormalReuseTests)
Fails if a bad recorded_fields or established_fields value raises or authorizes reuse. ... ok
test_matching_recorded_inputs_are_reusable_under_different_filenames (assurance.test_validity.FormalReuseTests)
Fails if a different candidate path blocks reuse when the content digests match. ... ok
test_missing_assumptions_are_unresolved_when_nothing_conflicts (assurance.test_validity.FormalReuseTests)
Fails if absent assumptions are invented, or if absence is called a mismatch. ... ok
test_missing_digest_is_unresolved_even_when_filenames_differ (assurance.test_validity.FormalReuseTests)
Fails if a filename change is used as a content mismatch when no digest was recorded. ... ok
test_name_and_version_without_a_prover_digest_are_not_reusable (assurance.test_validity.FormalReuseTests)
Fails if a recorded prover name and version authorize reuse without a prover digest. ... ok
test_non_cryptographic_prover_digest_is_not_a_valid_identity (assurance.test_validity.FormalReuseTests)
Fails if a prover digest that is not a SHA-256 digest authorizes reuse. ... ok
test_outcome_absent_from_recorded_fields_does_not_authorize_reuse (assurance.test_validity.FormalReuseTests)
Fails if an outcome that was not recorded on the evidence authorizes reuse. ... ok
test_outcome_comparison_uses_the_one_recorded_field (assurance.test_validity.FormalReuseTests)
Fails if a recorded outcome is ignored in favor of the other outcome field. ... ok
test_replay_digest_does_not_authorize_formal_reuse (assurance.test_validity.FormalReuseTests)
Fails if a digest computed at replay is treated as the digest bound to the verification. ... ok
test_replay_digest_mismatch_is_not_a_confirmed_historical_mismatch (assurance.test_validity.FormalReuseTests)
Fails if a replay-time byte difference is reported as a confirmed historical mismatch. ... ok
test_version_without_prover_digest_or_name_is_not_reusable (assurance.test_validity.FormalReuseTests)
Fails if a version string alone is accepted as prover identity. ... ok
test_connection_refusal_is_not_classified_as_policy_denial (assurance.test_validity.NetworkObservationTests)
Fails if a connection refusal is recorded as connect_denied. ... ok
test_dns_failure_is_not_classified_as_policy_denial (assurance.test_validity.NetworkObservationTests)
Fails if a DNS resolution failure is recorded as connect_denied. ... ok
test_policy_language_keeps_a_confirmed_connect_denial (assurance.test_validity.NetworkObservationTests)
Fails if one observation that states both the connect failure and the policy denial is downgraded. ... ok
test_separate_connect_failure_and_policy_text_are_not_a_confirmed_denial (assurance.test_validity.NetworkObservationTests)
Fails if a connect failure and a separate policy sentence are joined into connect_denied. ... ok
test_unconfirmed_connect_failure_is_not_policy_denial (assurance.test_validity.NetworkObservationTests)
Fails if curl's generic connect failure is treated as a confirmed policy denial. ... ok
test_correlation_id_associates_only_the_matching_overlapping_detach (assurance.test_validity.ReceiptWindowTests)
Fails if a correlation id is ignored, or if it also binds the detach that does not carry it. ... ok
test_correlation_id_is_compared_when_only_one_detach_claims_the_reload (assurance.test_validity.ReceiptWindowTests)
Fails if a lone detach is bound to a reload whose correlation id is different or absent. ... ok
test_detach_receipt_outside_the_command_window_is_not_attached_by_index (assurance.test_validity.ReceiptWindowTests)
Fails if receipts are zipped to detach commands by list position. ... ok
test_detach_receipt_recorded_inside_the_command_window_keeps_its_outcome (assurance.test_validity.ReceiptWindowTests)
Fails if a receipt timestamped inside the detach window is dropped. ... ok
test_overlapping_detaches_are_not_both_bound_to_the_same_reload (assurance.test_validity.ReceiptWindowTests)
Fails if two open detaches are both completed by the next reload when neither names it. ... ok
test_unrelated_generation_and_receipt_are_not_attached_to_the_reload (assurance.test_validity.ReceiptWindowTests)
Fails if a generation event or receipt with another correlation id is bound to this reload. ... ok
test_aba_generation_change_does_not_restore_runtime_evidence (assurance.test_validity.RuntimeReuseTests)
Fails if evidence from an earlier generation becomes applicable when the hash returns. ... ok
test_conflicting_runtime_outcomes_in_one_window_are_preserved (assurance.test_validity.RuntimeReuseTests)
Fails if two recorded outcomes for one sandbox id and generation collapse to the first. ... ok
test_established_only_runtime_identity_does_not_authorize_stale (assurance.test_validity.RuntimeReuseTests)
Fails if a sandbox id or generation established later confirms a mismatch. ... ok
test_hash_return_without_generation_is_unresolved (assurance.test_validity.RuntimeReuseTests)
Fails if a returned hash alone restores runtime evidence. ... ok
test_recreated_sandbox_with_the_same_name_and_hash_is_stale (assurance.test_validity.RuntimeReuseTests)
Fails if a new sandbox id inherits evidence because the name and hash match. ... ok
test_sandbox_name_alone_does_not_decide_applicability (assurance.test_validity.RuntimeReuseTests)
Fails if equal sandbox names, without sandbox ids, are treated as a mismatch or a reuse. ... ok
test_changed_candidate_boundary_prover_and_timeout_are_stale (assurance.test_collect.CollectedApplicabilityTests)
Fails if a changed captured dependency is not stale. ... ok
test_duplicate_and_conflicting_dependencies_are_unresolved (assurance.test_collect.CollectedApplicabilityTests)
Fails if a repeated or conflicting dependency record is treated as one identity. ... ok
test_empty_dependency_inventory_is_unresolved (assurance.test_collect.CollectedApplicabilityTests)
Fails if an empty inventory or a bare completeness flag authorizes reuse. ... ok
test_exit_zero_with_nonpassing_outcome_is_not_success (assurance.test_collect.CollectedApplicabilityTests)
Fails if exit 0 turns an error or exceeds_boundary result into within_boundary. ... ok
test_invalid_prover_output_is_not_success (assurance.test_collect.CollectedApplicabilityTests)
Fails if non-JSON prover output becomes a verification outcome. ... ok
test_malformed_evidence_does_not_crash_or_authorize_reuse (assurance.test_collect.CollectedApplicabilityTests)
Fails if a non-evidence object crashes classify_request or becomes reusable. ... ok
test_malformed_formal_document_does_not_crash_ingestion (assurance.test_collect.CollectedApplicabilityTests)
Fails if a formal document with a non-map inputs field raises during ingestion. ... ok
test_malformed_requests_and_dependencies_do_not_crash (assurance.test_collect.CollectedApplicabilityTests)
Fails if a bad request or dependency record raises or becomes reusable. ... ok
test_matching_complete_dependencies_are_reusable (assurance.test_collect.CollectedApplicabilityTests)
Fails if a complete in-process record cannot apply to a request with no outcome. ... ok
test_matching_dependencies_do_not_authorize_reuse_alone (assurance.test_collect.CollectedApplicabilityTests)
Fails if a matching dependency inventory hides a missing assumption. ... ok
test_missing_and_retrospective_provenance_are_unresolved (assurance.test_collect.CollectedApplicabilityTests)
Fails if a retrospective digest or a missing field authorizes reuse or staleness. ... ok
test_missing_assumptions_coverage_and_dependencies_are_unresolved (assurance.test_collect.CollectedApplicabilityTests)
Fails if a missing assumption, coverage, or dependency becomes reuse or a mismatch. ... ok
test_missing_required_dependency_is_unresolved (assurance.test_collect.CollectedApplicabilityTests)
Fails if a model role can be omitted and the rest still authorize reuse. ... ok
test_prover_execution_failure_is_not_success (assurance.test_collect.CollectedApplicabilityTests)
Fails if a prover that did not start becomes a passing verification. ... ok
test_same_status_with_different_identity_is_stale (assurance.test_collect.CollectedApplicabilityTests)
Fails if two captured dependencies match on the status word alone. ... ok
test_unknown_dependency_is_unresolved (assurance.test_collect.CollectedApplicabilityTests)
Fails if an unknown name or unknown status becomes a match. ... ok
test_untrusted_completeness_claim_is_unresolved (assurance.test_collect.CollectedApplicabilityTests)
Fails if a completeness string in an untrusted document or record authorizes reuse. ... ok
test_untrusted_document_with_sha256_strings_is_not_reusable (assurance.test_collect.CollectedApplicabilityTests)
Fails if a well-formed saved document is trusted because its digests look valid. ... ok
test_whitespace_only_check_and_coverage_are_unresolved (assurance.test_collect.CollectedApplicabilityTests)
Fails if a whitespace-only check type or coverage entry compares as present. ... ok
test_content_change_and_inode_replacement_fail_integrity (assurance.test_collect.SnapshotTests)
Fails if restored or replaced snapshot bytes still count as intact. ... ok
test_immutable_snapshot_rejects_write_replace_and_chmod (assurance.test_collect.SnapshotTests)
Fails if a process that does not clear UF_IMMUTABLE can change the snapshot. ... ok
test_missing_prover_snapshot_is_not_executed (assurance.test_collect.SnapshotTests)
Fails if collection runs the original executable when no protected copy exists. ... ok
test_mode_0400_without_the_flag_does_not_stop_the_owner (assurance.test_collect.SnapshotTests)
Fails if mode 0400 is treated as protection against the file owner. ... ok
test_original_mutation_after_snapshot_leaves_snapshot_bytes (assurance.test_collect.SnapshotTests)
Fails if a later write to the source file changes the snapshot. ... ok
test_replacing_the_original_executable_leaves_the_protected_copy (assurance.test_collect.SnapshotTests)
Fails if a later replacement of the source executable changes the executed bytes. ... ok
test_snapshot_digest_matches_the_captured_bytes (assurance.test_collect.SnapshotTests)
Fails if the recorded digest is not the SHA-256 of the captured bytes. ... ok
test_symlink_policy_is_refused (assurance.test_collect.SnapshotTests)
Fails if a symlink is followed and snapshotted as the policy. ... ok
test_symlink_prover_is_refused (assurance.test_collect.SnapshotTests)
Fails if a symlink is followed and snapshotted as the prover. ... ok

----------------------------------------------------------------------
Ran 91 tests in 0.196s

OK
```

Passed: 91. Failed: 0. Skipped: 0. Previous baseline: 80. Difference: 11 new tests in `assurance/test_collect.py`. The 80 earlier tests still pass. The historical tests do not invoke `openshell-prover`.

## 9. Historical replay comparison

Command:

```sh
python3 -m assurance.replay
```

```text
Assurance replay
provider_permission_change  arcf-net-hold  cases/network-boundary/results/hold-policy-attached-full.json
provider_permission_change  arcf-net-hold  cases/network-boundary/results/hold2-policy-attached-full.json
provider_permission_change  arcf-detach-dns  cases/provider-attachment/results/detach-policy-attached-full.json
provider_permission_change  arcf-provider-dns  cases/provider-attachment/results/dns-policy-after-full.json
provider_permission_change  arcf-provider-net  cases/provider-attachment/results/policy-after-full.json
effective_hash_on_different_bodies  arcf-net-hold  cases/network-boundary/results/hold-policy-attached-full.json
effective_hash_on_different_bodies  arcf-detach-dns  cases/provider-attachment/results/detach-policy-attached-full.json
effective_hash_on_different_bodies  arcf-provider-dns  cases/provider-attachment/results/dns-policy-after-full.json
effective_hash_on_different_bodies  arcf-provider-net  cases/provider-attachment/results/policy-after-full.json
effective_hash_on_different_bodies  arcf-provider-net  cases/provider-attachment/results/policy-etc-full.json
initialization_enrichment  arcf-net-exceeds  cases/network-boundary/results/exceeds-logs.txt
initialization_enrichment  arcf-net-within  cases/network-boundary/results/within-logs.txt
effective_hash_returned  arcf-net-hold  cases/network-boundary/results/hold-logs.txt
effective_hash_returned  arcf-net-hold  cases/network-boundary/results/hold2-logs.txt
effective_hash_returned  arcf-net-hold  cases/network-boundary/results/hold2-logs.txt
effective_hash_returned  arcf-detach-dns  cases/provider-attachment/results/detach-logs-detached.txt
reload_window  arcf-net-hold  cases/network-boundary/results/hold-logs.txt
reload_window  arcf-net-hold  cases/network-boundary/results/hold2-logs.txt
reload_window  arcf-provider-net  cases/provider-attachment/results/policy-etc-full.json
equal_body_different_effective_hash  arcf-detach-dns  cases/provider-attachment/results/detach-policy-attached-full.json
equal_body_different_effective_hash  arcf-detach-dns  cases/provider-attachment/results/detach-policy-attached-full.json
21 findings
modified case files: 0
```

Applicability from `load_report` on the repository root:

```text
TOTAL 385
STATUS {'unresolved': 385}
BASIS {'recorded': 361, 'missing': 24}
FINDINGS 21
  324 missing candidate content, boundary content, assumptions, prover identity
   37 missing candidate content, boundary content, coverage, assumptions, prover identity
   24 missing sandbox id, policy generation
modified case files: 0
```

Previous baseline: 385 unresolved, 0 reusable, 0 stale, 21 findings, 0 modified case files. Status count difference: 0. Reusable difference: 0. Stale difference: 0. `git diff -- cases/` produced no output.

The basis split was already 361 recorded and 24 missing before this milestone. It did not change.

## 10. Security guarantees and limitations

Demonstrated on this machine:

- A shell-script stand-in, replaced after the snapshot, executed the copy's bytes. The unit test observed `snapshot-copy` from the snapshot path.
- The OpenShell check process was started with `argv[0]` equal to `prover.snapshot`. The file's SHA-256 equalled the recorded digest.
- A pair with no prover snapshot raised `SnapshotError` before the supplied original script could create its marker file.
- A symlink prover path was refused before the snapshot directory was created.
- Empty inventories, `True`, and a mismatched completeness string stayed `unresolved`.
- A captured dependency whose digest differed, with the same status word `captured`, was `stale`.
- Matching synthetic identities did not produce `reusable` when assumptions were missing.
- A reloaded JSON document, including one that claims completeness, stayed untrusted and `unresolved`.
- Duplicate and conflicting dependency rows stayed `unresolved` and were not reported as a confirmed mismatch.
- Malformed evidence and requests did not raise `AttributeError`, `TypeError`, `ValueError`, or `KeyError` in the regression test.

Not demonstrated, and not claimed:

- Protection from the collector user or root. Both can clear `UF_IMMUTABLE`.
- Execution of the held descriptor. The kernel executes the snapshot path.
- Authenticity of `evidence.json` after the process exits. A digest in a file is not a signature.
- Identity of the dyld shared cache. The dyld file hash is a hash of `/usr/lib/dyld` only.
- Run-specific coverage or a prover-reported assumption list.
- A `reusable` verdict for the installed prover.
- That equal dependency status labels are the same dependency.
- Continuous runtime enforcement. That question belongs to the historical runtime records, which remain unresolved.

Trusted computing base for a collected check: the host kernel, the collector user, `/usr/lib/dyld`, the shared cache, and the copied prover bytes. OpenShell remains an external program. The snapshot flag is outside that base only for a principal who cannot clear it.

## 11. Documentation changes

`README.md` now describes collection, the protected prover snapshot, the dependency model, the commands, the macOS requirement, and the limits of the host trust model. It no longer says live collection is absent. It does not describe containers, attestation, or run-specific coverage as present.

`agent.md` now states that the protected copy is the executed prover and that the OpenShell run stayed unresolved. The next milestone named there is run-specific coverage, prover-reported assumptions, and the dyld shared cache. That milestone is not started.

`ARCF_Development_Checkpoint.md` records this milestone, the test count, the replay counts, and the protected run. The previous checkpoint text remains on `dev/evidence-validity`.

## 12. Remaining defects and research questions

- The owner and root can replace a snapshot after clearing `UF_IMMUTABLE`.
- There is still no `fexecve` binding on this Python.
- `/usr/lib/libc++.1.dylib`, `/usr/lib/libiconv.2.dylib`, and `/usr/lib/libSystem.B.dylib` do not open as regular files. Their effect on a check is not identified.
- `DYLD_PRINT_LIBRARIES` was not rerun. Transitive images stay unknown.
- No syscall trace shows which other files the prover opens.
- The prover does not report run-specific coverage or assumptions. Copying `coverage.domains` into `actual_coverage` would be an invented measurement, so it was not done.
- A recorded SHA-256 is not publisher authentication.
- Historical formal records still have no recorded digests or assumptions, so replay still has no reusable row.
- Saved runtime rows still have no recorded sandbox id or policy generation. Runtime evidence is not reused.
- Correlation ids are not loaded from the saved command files.
- A check type is any non-empty string.
- A mixed provenance sequence is still rejected as a whole.
- `Connection refused` on the same line as a policy phrase stays `connect_failed`.
- Snapshot locking is macOS-specific. Linux archives of OpenShell were not given a loader story.

No new OpenShell vulnerability is claimed. The path-replacement behavior was already shown with disposable files in the research note, and the unit test repeats that shape against the snapshot.

## 13. Recommended next milestone

Establish run-specific coverage and prover-reported assumptions, and identify the dyld shared cache, without treating the static `coverage.domains` list as the coverage of one run. Do not add a container for that step. A container digest would not create a coverage report the prover does not emit.

That milestone is not started.

## 14. GitHub delivery information

Repository URL: https://github.com/ChunkyMonkey11/ARCF

Development branch: `dev/prover-identity-and-dependencies`

Branch URL: https://github.com/ChunkyMonkey11/ARCF/tree/dev/prover-identity-and-dependencies

Implementation commit: `b31291a3f5b6b13e25e99d0067501eb3d5a431f9`

`main` is not modified by this branch. The branch is not merged.

The commit includes the earlier uncommitted collection work, the input-validation corrections in `assurance/replay.py` and `assurance/tracker.py`, the protected prover snapshot, dependency comparison and completeness, the regression tests, `collection/` evidence except the prover binary, this review, and the updated README, `agent.md`, and checkpoint.

Excluded from the commit:

- `collection/**/prover.snapshot`
- `ARCF_Correctness_Patch_Review.md`
- `ARCF_Final_Correctness_Review.md`
- `ARCF_Implementation_Review.md`
- `ARCF_Provenance_Correctness_Review.md`
- `.DS_Store`

Push confirmation: `git push -u origin dev/prover-identity-and-dependencies` completed. GitHub stored the new branch. The remote accepted `b31291a3f5b6b13e25e99d0067501eb3d5a431f9` and `cd22382d26fd542a99bb9c5d8513eb2e4cc4cf68`. `origin/main` stayed at `edc8790d4bbb5172e0246aeb8e37e2fb185e5aec`. This sentence is committed after that push. The branch was not merged.

