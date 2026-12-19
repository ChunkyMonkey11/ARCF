# ARCF classifier correctness hardening review

## 1. Executive summary

The public collected-evidence classifier authorized reuse in five cases where the record was missing, malformed, or contradictory. Those cases now return `unresolved` without raising. A completed `exceeds_boundary` result with exit code 1 can still be `reusable`, and that verdict remains evidence of a violation rather than authorization.

The patch is on `dev/classifier-correctness-hardening`, branched from the reviewed tip `0fdedec605cf6200ce281818e27370dec504a74c`. `main` was not merged and was not updated. The repository had not moved past that tip before this work. Untracked review notes already in the worktree were left untracked.

Historical replay is unchanged: 21 findings, 385 unresolved evaluations, 0 reusable, 0 stale, basis 361 recorded and 24 missing, and no change under `cases/`. The unit suite is 101 tests, all passing. The previous suite was 91 tests. The difference is 10 new regression tests.

## 2. Scope and implementation decisions

Changed behavior lives in `assurance/evidence.py` (`classify_request` and the dependency comparison it calls) and in `assurance/collect.py` (`interpret_prover_output`). Regression coverage is in `assurance/test_collect.py`. `README.md`, `agent.md`, and `ARCF_Development_Checkpoint.md` describe the corrected rules.

The exit-code table is taken from OpenShell Policy Prover 0.1.12, tag `v0.1.12`, file `crates/openshell-prover-cli/src/main.rs` (`result_envelope`) and the package README. It matches the saved filesystem results: `within_boundary` exits 0, `exceeds_boundary` exits 1, `error` exits 2, `unsupported` exits 3, and `inconclusive` exits 3. Cancellation is `inconclusive` with exit 130. The interpreter records an incompatibility. It does not replace the reported result with another outcome.

Dependency identities are comparable only when both records name `arcf-host-prover-v1`. That is the only model this checker can justify. A confirmed difference under that model can be `stale`. Any other model pairing cannot, by itself, be a confirmed mismatch. Malformed or incomplete dependency records stay `unresolved`. A candidate-digest mismatch is still `stale` when that comparison is defined on its own.

`_in_process_trust` must be the boolean `True`. The same rule applies to `integrity_ok`. The field is omitted from saved JSON. It does not confine other code running in the collector process.

No production policy activation, runtime reuse, distributed collection, remote attestation, container architecture, remediation, or generalized dependency graph was added.

## 3. Defects and corrections

### C1 — Missing outcome provenance

Before the patch, `classify_request` treated a plain-text `parsed_outcome` as enough. Provenance `missing` on an otherwise complete synthetic record returned `reusable`.

The classifier now requires execution-bound provenance for `parsed_outcome`: `captured`, `reported_by_prover`, or `derived`. A missing or non-bound label returns `missing outcome provenance`. A non-string label returns `malformed outcome provenance`. If `prover_document` is an object and its `result` differs from `parsed_outcome`, the reason is `contradictory outcome provenance`. None of these authorize reuse. A separate recorded mismatch, such as a different candidate digest, can still be `stale`.

### C2 — Outcome and exit code compatibility

Before the patch, `within_boundary` with exit 42 was `reusable`. Exit 0 with `exceeds_boundary` was also accepted as a completed violation.

The supported pairs are now:

| Outcome | Process exit |
|---|---|
| `within_boundary` | 0 |
| `exceeds_boundary` | 1 |
| `error` | 2 |
| `unsupported` | 3 |
| `inconclusive` | 3, or 130 when cancelled |

`interpret_prover_output` appends `outcome and process exit code are incompatible` and, when the JSON object contains `exit_code`, `outcome and prover JSON exit_code are incompatible`. `parsed_outcome` stays the reported result. `classify_request` returns `outcome and exit code are incompatible` for a completed verdict whose exit code is not in the table. Boolean values are not exit codes: Python treats `True == 1`, and that equality is rejected by requiring `type(exit_code) is int`.

`error`, `unsupported`, and `inconclusive` still do not authorize reuse. `exceeds_boundary` with exit 1 can be `reusable` and the reason still says it is not authorization.

### C3 — Malformed dependency digest

Before the patch, digest `123` was ignored because it was not a string. A matching `sha256:` identity then authorized reuse.

A digest that is present and is not a lowercase SHA-256 string is now `malformed`, including integers. A non-string identity is malformed. A SHA-256 digest and a different `sha256:` identity are malformed. Digest `None` with an absence token remains valid for `sandbox_image` and `gateway_configuration`.

### C4 — Malformed provenance

Before the patch, a list stored as `candidate_digest` provenance raised `TypeError: unhashable type: 'list'` during `value in EXECUTION_BOUND`. A dict did the same. A list stored as `parsed_outcome` provenance did not raise, and the record stayed `reusable`.

Provenance values are accepted only when they are strings. Anything else is malformed provenance. `classify_request` returns `unresolved`.

### C5 — Invalid trust flag

Before the patch, `trusted_local` used `bool(self._in_process_trust)`, so the string `"false"` was true. `if not evidence.integrity_ok` had the same hole for the string `"false"` and for `1`.

Both flags now require `is True`. `"false"`, `"true"`, and `1` stay `unresolved`. This does not create a security boundary. Code that can build the object can set the field. Saved JSON still cannot set it.

### Dependency model compatibility

Before the patch, `_compare_dependencies` compared identity tokens whenever the records were individually well formed. An unrecognized model still produced `stale` when those tokens differed, because a mismatch was returned before the completeness gap.

Comparison rules now:

1. Identities are comparable only when `dependency_model` on the evidence and on the request is `arcf-host-prover-v1`.
2. Under that model, digest roles compare `sha256:` tokens and absence roles compare the explicit absence token. A difference is a confirmed mismatch and may be `stale`.
3. A missing model, two different model ids, or any other model id is not comparable. An identity difference is then `unresolved` with reason text that includes `dependency model`. It is not `confirmed mismatch`.
4. Malformed digests, conflicting representations, unknown names, duplicates, and incomplete inventories do not authorize reuse.
5. A candidate, boundary, prover, check, timeout, coverage, or assumption mismatch can still be `stale` when that field's own comparison is defined. The dependency model does not erase that result.
6. The claim `complete-for-arcf-host-prover-v1` is not evidence that the host environment was fully observed.

## 4. Modified source

The files below are the sources on this branch at the time of the implementation commit. Tests and documentation follow in later sections. `assurance/collect.py` is included in full because the interpreter lives there. The historical modules `assurance/replay.py` and `assurance/tracker.py` were not modified.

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

# OpenShell Policy Prover 0.1.12 process exit codes.
# Source: openshell-prover-cli README and result_envelope in
# crates/openshell-prover-cli/src/main.rs at tag v0.1.12.
# within_boundary is 0. exceeds_boundary is 1. error is 2.
# unsupported is 3. inconclusive is 3, or 130 when the check is cancelled.
# A nonzero exit is not itself an invalid result.
OUTCOME_EXIT_CODES = {
    "within_boundary": (0,),
    "exceeds_boundary": (1,),
    "error": (2,),
    "unsupported": (3,),
    "inconclusive": (3, 130),
}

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
        """True only for the boolean True set by this process.

        The marker is omitted from saved JSON. Loading a file cannot set it.
        It is not a boundary against other code running in this process:
        anything that can construct this object can set the field.
        """

        return self._in_process_trust is True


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
    Outcome provenance must be execution-bound. The exit code must be the
    one OpenShell Policy Prover 0.1.12 assigns to that result.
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
    if evidence.integrity_ok is not True:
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
    outcome_problem = _outcome_provenance_problem(evidence)
    if outcome_problem:
        return _verdict(
            "unresolved",
            outcome,
            outcome_problem,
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
    if not outcome_exit_compatible(outcome, evidence.exit_code):
        return _verdict(
            "unresolved",
            outcome,
            "outcome and exit code are incompatible",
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
    """Compare dependency identities when the model semantics are the same.

    Identities are comparable only when both records use
    arcf-host-prover-v1. Under that model, a digest role compares a
    sha256 token and an absence role compares its explicit absence token.
    A difference between those tokens is a confirmed mismatch.

    A missing model, two different model ids, or any model this checker
    does not know are not comparable. An identity difference in that case
    is a gap, not a confirmed mismatch. Malformed digests, conflicting
    identity and digest fields, and incomplete inventories are also gaps.
    Another field with its own comparison, such as the candidate digest,
    can still be stale.

    A match is one compared identity. It does not decide reusable.
    The completeness claim is not proof that the host was fully observed.
    """

    compared = False
    comparable = _dependency_models_comparable(evidence, request)
    evidence_map, evidence_gaps, evidence_blocked = _inventory(getattr(evidence, "dependencies", None))
    request_map, request_gaps, request_blocked = _inventory(getattr(request, "dependencies", None))
    for gap in evidence_gaps + request_gaps:
        missing.append(gap)
    if not comparable:
        missing.append("dependency model")
    elif not _accepted_completeness(evidence) or not _accepted_completeness(request):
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
        if not comparable:
            continue
        compared = True
        if _dependency_identity(left) != _dependency_identity(right):
            mismatches.append("dependency " + name)
    return compared


def _dependency_models_comparable(evidence, request):
    """True when both sides name the one dependency model this checker knows."""

    return (
        getattr(evidence, "dependency_model", None) == VERIFICATION_DEPENDENCY_MODEL
        and getattr(request, "dependency_model", None) == VERIFICATION_DEPENDENCY_MODEL
    )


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
        identity = _dependency_identity(item)
        if identity == "malformed":
            return "malformed dependencies"
        if identity != ABSENCE_IDENTITIES.get(item.name):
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
    """Return the identity token, or malformed when the record disagrees with itself.

    A non-string digest is malformed even when identity is a SHA-256 token.
    Explicit absence keeps digest None and uses the absence token. An empty
    identity is not a second representation, so a valid digest can stand alone.
    """

    raw_digest = item.digest
    raw_identity = item.identity
    if raw_digest is not None and (not isinstance(raw_digest, str) or not _sha256(raw_digest)):
        return "malformed"
    if raw_identity is None or (isinstance(raw_identity, str) and raw_identity.strip() == ""):
        if raw_digest is not None:
            return "sha256:" + raw_digest
        return None
    if not isinstance(raw_identity, str):
        return "malformed"
    if raw_digest is not None and raw_identity != "sha256:" + raw_digest:
        return "malformed"
    return raw_identity


def _digest_identity(identity):
    return isinstance(identity, str) and identity.startswith("sha256:") and _sha256(identity[7:])


def _bound(evidence, field):
    return _recorded_provenance(evidence, field) == "recorded"


def _recorded_provenance(evidence, field):
    """Classify one provenance entry without hashing a non-string value."""

    provenance = getattr(evidence, "provenance", None)
    if not isinstance(provenance, dict):
        return "malformed"
    if field not in provenance:
        return "missing"
    value = provenance[field]
    if not isinstance(value, str):
        return "malformed"
    if value in EXECUTION_BOUND:
        return "recorded"
    return "unrecorded"


def _outcome_provenance_problem(evidence):
    """Return a reason when the original outcome is not available for reuse.

    The recorded label has to be execution-bound. A saved prover document
    that names a different result contradicts that record. Either one
    blocks reuse. It does not by itself prove a historical mismatch.
    """

    state = _recorded_provenance(evidence, "parsed_outcome")
    if state == "malformed":
        return "malformed outcome provenance"
    if state != "recorded":
        return "missing outcome provenance"
    document = getattr(evidence, "prover_document", None)
    if isinstance(document, dict) and "result" in document:
        if document.get("result") != evidence.parsed_outcome:
            return "contradictory outcome provenance"
    return None


def outcome_exit_compatible(outcome, exit_code):
    """True when OpenShell Policy Prover 0.1.12 documents this pair.

    Boolean values are rejected. In Python True == 1, and that is not
    the prover's exit code 1.
    """

    allowed = OUTCOME_EXIT_CODES.get(outcome)
    if allowed is None or type(exit_code) is not int:
        return False
    return exit_code in allowed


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
    OUTCOME_EXIT_CODES,
    VERIFICATION_DEPENDENCY_MODEL,
    outcome_exit_compatible,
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
        if outcome in OUTCOME_EXIT_CODES:
            if not outcome_exit_compatible(outcome, exit_code):
                errors.append("outcome and process exit code are incompatible")
            if "exit_code" in document and not outcome_exit_compatible(outcome, json_exit):
                errors.append("outcome and prover JSON exit_code are incompatible")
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
        self.assertEqual(error_output["parsed_outcome"], "error")
        self.assertIn("outcome and process exit code are incompatible", error_output["parse_errors"])
        self.assertNotIn("within_boundary", error_output["parse_errors"])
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
        self.assertIn("outcome and process exit code are incompatible", exceeds_output["parse_errors"])
        exceeds = classify_request(
            _evidence(parsed_outcome="exceeds_boundary", exit_code=0),
            _request(),
        )
        self.assertEqual(exceeds.outcome, "exceeds_boundary")
        self.assertNotEqual(exceeds.outcome, "within_boundary")
        self.assertEqual(exceeds.status, "unresolved")
        self.assertEqual(exceeds.reason, "outcome and exit code are incompatible")
        self.assertNotEqual(exceeds.status, "reusable")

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

    def test_missing_outcome_provenance_is_unresolved(self):
        """Fails if a within_boundary string is reusable when its provenance was not recorded."""
        missing = classify_request(
            _evidence(provenance={"parsed_outcome": "missing"}),
            _request(),
        )
        self.assertEqual(missing.status, "unresolved")
        self.assertEqual(missing.reason, "missing outcome provenance")
        self.assertNotEqual(missing.status, "reusable")
        absent = _evidence()
        absent.provenance = {
            key: value for key, value in absent.provenance.items() if key != "parsed_outcome"
        }
        absent_verdict = classify_request(absent, _request())
        self.assertEqual(absent_verdict.status, "unresolved")
        self.assertNotEqual(absent_verdict.status, "reusable")
        contradictory = classify_request(
            _evidence(prover_document={"result": "exceeds_boundary"}),
            _request(),
        )
        self.assertEqual(contradictory.status, "unresolved")
        self.assertEqual(contradictory.reason, "contradictory outcome provenance")
        self.assertEqual(contradictory.outcome, "within_boundary")
        self.assertNotEqual(contradictory.status, "reusable")

    def test_outcome_exit_code_mapping_gates_reuse(self):
        """Fails if within_boundary is accepted with an unsupported exit code."""
        invalid = interpret_prover_output(
            json.dumps(
                {
                    "result": "within_boundary",
                    "exit_code": 42,
                    "check": "boundary",
                    "coverage": None,
                }
            ).encode("utf-8"),
            b"",
            42,
        )
        self.assertEqual(invalid["parsed_outcome"], "within_boundary")
        self.assertIn("outcome and process exit code are incompatible", invalid["parse_errors"])
        self.assertIn("outcome and prover JSON exit_code are incompatible", invalid["parse_errors"])
        rejected = classify_request(_evidence(exit_code=42), _request())
        self.assertEqual(rejected.status, "unresolved")
        self.assertEqual(rejected.reason, "outcome and exit code are incompatible")
        self.assertEqual(rejected.outcome, "within_boundary")
        self.assertNotEqual(rejected.status, "reusable")
        exceeds_with_success_exit = classify_request(
            _evidence(parsed_outcome="exceeds_boundary", exit_code=0),
            _request(),
        )
        self.assertEqual(exceeds_with_success_exit.status, "unresolved")
        self.assertEqual(exceeds_with_success_exit.outcome, "exceeds_boundary")
        self.assertNotEqual(exceeds_with_success_exit.status, "reusable")

    def test_completed_boundary_violation_keeps_its_exit_code(self):
        """Fails if exceeds_boundary with exit 1 is rewritten or treated as authorization."""
        interpreted = interpret_prover_output(
            json.dumps(
                {
                    "result": "exceeds_boundary",
                    "exit_code": 1,
                    "check": "boundary",
                    "coverage": None,
                }
            ).encode("utf-8"),
            b"",
            1,
        )
        self.assertEqual(interpreted["parsed_outcome"], "exceeds_boundary")
        self.assertNotIn("outcome and process exit code are incompatible", interpreted["parse_errors"])
        self.assertNotIn("outcome and prover JSON exit_code are incompatible", interpreted["parse_errors"])
        verdict = classify_request(
            _evidence(parsed_outcome="exceeds_boundary", exit_code=1),
            _request(),
        )
        self.assertEqual(verdict.status, "reusable")
        self.assertEqual(verdict.outcome, "exceeds_boundary")
        self.assertIn("not authorization", verdict.reason)
        cancelled = interpret_prover_output(
            json.dumps(
                {
                    "result": "inconclusive",
                    "exit_code": 130,
                    "check": "boundary",
                    "coverage": None,
                }
            ).encode("utf-8"),
            b"",
            130,
        )
        self.assertEqual(cancelled["parsed_outcome"], "inconclusive")
        self.assertNotIn("outcome and process exit code are incompatible", cancelled["parse_errors"])

    def test_integer_dependency_digest_does_not_authorize_reuse(self):
        """Fails if a valid identity string hides an integer digest."""
        dependencies = []
        for item in _complete_dependencies():
            if item.name == "child_environment":
                dependencies.append(
                    Dependency(
                        item.name,
                        item.status,
                        item.detail,
                        123,
                        item.identity,
                        item.provenance,
                    )
                )
            else:
                dependencies.append(item)
        verdict = classify_request(
            _evidence(dependencies=tuple(dependencies)),
            _request(),
        )
        self.assertEqual(verdict.status, "unresolved")
        self.assertIn("malformed dependencies", verdict.reason)
        self.assertNotIn("confirmed mismatch", verdict.reason)
        self.assertNotEqual(verdict.status, "reusable")
        self.assertNotEqual(verdict.status, "stale")

    def test_conflicting_dependency_identity_and_digest_are_unresolved(self):
        """Fails if a valid identity is preferred over a different valid digest."""
        dependencies = []
        for item in _complete_dependencies():
            if item.name == "child_environment":
                dependencies.append(
                    Dependency(
                        item.name,
                        "captured",
                        "conflict",
                        CANDIDATE,
                        "sha256:" + OTHER,
                        PROVENANCE_CAPTURED,
                    )
                )
            else:
                dependencies.append(item)
        verdict = classify_request(
            _evidence(dependencies=tuple(dependencies)),
            _request(),
        )
        self.assertEqual(verdict.status, "unresolved")
        self.assertIn("malformed dependencies", verdict.reason)
        self.assertNotEqual(verdict.status, "reusable")
        self.assertNotEqual(verdict.status, "stale")

    def test_list_provenance_does_not_crash_the_classifier(self):
        """Fails if a list-valued provenance field raises or authorizes reuse."""
        cases = (
            {"candidate_digest": ["not-a-provenance-label"]},
            {"parsed_outcome": ["reported_by_prover"]},
            {"boundary_digest": {"label": "captured"}},
        )
        for provenance in cases:
            with self.subTest(provenance=provenance):
                try:
                    verdict = classify_request(_evidence(provenance=provenance), _request())
                except (AttributeError, TypeError, ValueError) as error:
                    self.fail(f"classify_request raised {error!r}")
                self.assertEqual(verdict.status, "unresolved")
                self.assertNotEqual(verdict.status, "reusable")

    def test_string_and_non_boolean_trust_flags_do_not_authorize_reuse(self):
        """Fails if a truthy non-boolean trust or integrity flag is accepted."""
        string_trust = classify_request(_evidence(_in_process_trust="false"), _request())
        self.assertEqual(string_trust.status, "unresolved")
        self.assertEqual(string_trust.reason, "evidence authenticity is not established")
        self.assertNotEqual(string_trust.status, "reusable")
        numeric_trust = classify_request(_evidence(_in_process_trust=1), _request())
        self.assertEqual(numeric_trust.status, "unresolved")
        self.assertEqual(numeric_trust.reason, "evidence authenticity is not established")
        string_integrity = classify_request(_evidence(integrity_ok="false"), _request())
        self.assertEqual(string_integrity.status, "unresolved")
        self.assertEqual(string_integrity.reason, "snapshot integrity failed")
        self.assertNotEqual(string_integrity.status, "reusable")
        numeric_integrity = classify_request(_evidence(integrity_ok=1), _request())
        self.assertEqual(numeric_integrity.status, "unresolved")
        self.assertEqual(numeric_integrity.reason, "snapshot integrity failed")
        true_string = classify_request(_evidence(_in_process_trust="true"), _request())
        self.assertEqual(true_string.status, "unresolved")
        self.assertNotEqual(true_string.status, "reusable")

    def test_unknown_dependency_model_mismatch_is_not_stale(self):
        """Fails if an unrecognized dependency model turns an identity difference into stale."""
        changed = _complete_dependencies(env=OTHER)
        unknown = classify_request(
            _evidence(dependency_model="custom-solver-v0"),
            _request(dependency_model="custom-solver-v0", dependencies=changed),
        )
        self.assertEqual(unknown.status, "unresolved")
        self.assertIn("dependency model", unknown.reason)
        self.assertNotIn("confirmed mismatch", unknown.reason)
        self.assertNotEqual(unknown.status, "stale")
        self.assertNotEqual(unknown.status, "reusable")
        incompatible = classify_request(
            _evidence(),
            _request(dependency_model="custom-solver-v0", dependencies=changed),
        )
        self.assertEqual(incompatible.status, "unresolved")
        self.assertNotIn("confirmed mismatch", incompatible.reason)
        self.assertNotEqual(incompatible.status, "stale")
        comparable = classify_request(_evidence(), _request(dependencies=changed))
        self.assertEqual(comparable.status, "stale")
        self.assertIn("dependency child_environment", comparable.reason)
        self.assertNotEqual(comparable.status, "reusable")

    def test_unknown_dependency_model_preserves_other_stale_comparisons(self):
        """Fails if an unknown dependency model hides a recorded candidate mismatch."""
        verdict = classify_request(
            _evidence(dependency_model="custom-solver-v0"),
            _request(dependency_model="custom-solver-v0", candidate_digest=OTHER),
        )
        self.assertEqual(verdict.status, "stale")
        self.assertIn("candidate content", verdict.reason)
        self.assertNotIn("dependency child_environment", verdict.reason)
        self.assertNotEqual(verdict.status, "reusable")

    def test_explicit_absence_identities_remain_reusable(self):
        """Fails if a supported absence identity is rejected as a malformed digest."""
        verdict = classify_request(_evidence(), _request())
        self.assertEqual(verdict.status, "reusable")
        self.assertEqual(verdict.outcome, "within_boundary")
        names = {item.name: item for item in _complete_dependencies()}
        self.assertIsNone(names["sandbox_image"].digest)
        self.assertEqual(names["sandbox_image"].identity, ABSENCE_IDENTITIES["sandbox_image"])
        self.assertIsNone(names["gateway_configuration"].digest)
        self.assertEqual(
            names["gateway_configuration"].identity,
            ABSENCE_IDENTITIES["gateway_configuration"],
        )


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

## 5. Regression tests and before/after results

The new tests were run against `0fdedec605cf6200ce281818e27370dec504a74c` before the classifier changed.

Command:

```sh
python3 -m unittest \
  assurance.test_collect.CollectedApplicabilityTests.test_missing_outcome_provenance_is_unresolved \
  assurance.test_collect.CollectedApplicabilityTests.test_outcome_exit_code_mapping_gates_reuse \
  assurance.test_collect.CollectedApplicabilityTests.test_completed_boundary_violation_keeps_its_exit_code \
  assurance.test_collect.CollectedApplicabilityTests.test_integer_dependency_digest_does_not_authorize_reuse \
  assurance.test_collect.CollectedApplicabilityTests.test_conflicting_dependency_identity_and_digest_are_unresolved \
  assurance.test_collect.CollectedApplicabilityTests.test_list_provenance_does_not_crash_the_classifier \
  assurance.test_collect.CollectedApplicabilityTests.test_string_and_non_boolean_trust_flags_do_not_authorize_reuse \
  assurance.test_collect.CollectedApplicabilityTests.test_unknown_dependency_model_mismatch_is_not_stale \
  assurance.test_collect.CollectedApplicabilityTests.test_unknown_dependency_model_preserves_other_stale_comparisons \
  assurance.test_collect.CollectedApplicabilityTests.test_explicit_absence_identities_remain_reusable -v
```

Before the correction: `Ran 10 tests`, `FAILED (failures=8)`.

| Case | Before | After |
|---|---|---|
| `parsed_outcome` provenance `missing` | `reusable` | `unresolved`, reason `missing outcome provenance` |
| Prover document `result` disagrees with `parsed_outcome` | `reusable` | `unresolved`, reason `contradictory outcome provenance` |
| `within_boundary` with exit 42 | interpreter `parse_errors` empty; classifier `reusable` | incompatibility errors recorded; classifier `unresolved` |
| `exceeds_boundary` with exit 0 | `reusable`, reason said not authorization | `unresolved`, outcome text kept |
| `exceeds_boundary` with exit 1 | `reusable`, not authorization | unchanged |
| `inconclusive` with exit 130 | no incompatibility error | unchanged |
| Digest integer `123` with a matching SHA-256 identity | `reusable` | `unresolved`, `malformed dependencies` |
| Digest and identity strings disagree | already `unresolved` | still `unresolved` |
| List `candidate_digest` provenance | `TypeError: unhashable type: 'list'` | `unresolved` |
| Dict `boundary_digest` provenance | `TypeError: unhashable type: 'dict'` | `unresolved` |
| List `parsed_outcome` provenance | `reusable` | `unresolved` |
| `_in_process_trust` `"false"`, `"true"`, and `1` | `reusable` for the truthy values | `unresolved`, authenticity not established |
| `integrity_ok` `"false"` and `1` | `reusable` | `unresolved`, snapshot integrity failed |
| Same unknown model, different dependency identity | `stale` | `unresolved`, not a confirmed mismatch |
| Known model against an unknown model, different identity | `stale` | `unresolved` |
| Known model, different `child_environment` identity | `stale` | still `stale` |
| Unknown model, different candidate digest, same dependencies | `stale` on candidate content | still `stale` on candidate content |
| Matching synthetic evidence, including absence identities | `reusable` | still `reusable` |

The pre-correction failure text for the five defects:

```text
FAIL: test_missing_outcome_provenance_is_unresolved
AssertionError: 'reusable' != 'unresolved'

FAIL: test_outcome_exit_code_mapping_gates_reuse
AssertionError: 'outcome and process exit code are incompatible' not found in ()

FAIL: test_integer_dependency_digest_does_not_authorize_reuse
AssertionError: 'reusable' != 'unresolved'

FAIL: test_list_provenance_does_not_crash_the_classifier (candidate_digest list)
AssertionError: classify_request raised TypeError("unhashable type: 'list'")

FAIL: test_list_provenance_does_not_crash_the_classifier (parsed_outcome list)
AssertionError: 'reusable' != 'unresolved'

FAIL: test_string_and_non_boolean_trust_flags_do_not_authorize_reuse
AssertionError: 'reusable' != 'unresolved'

FAIL: test_unknown_dependency_model_mismatch_is_not_stale
AssertionError: 'stale' != 'unresolved'
```

After the correction those 10 tests pass, as part of the suite in section 6.

`test_exit_zero_with_nonpassing_outcome_is_not_success` was updated because it previously required `exceeds_boundary` with exit 0 to take the reusable path. The outcome is still not rewritten to `within_boundary`. The verdict is now `unresolved`.

## 6. Full test suite output

Command:

```sh
python3 -m unittest assurance.test_replay assurance.test_validity assurance.test_collect -v
```

Operating system: macOS 26.6.2 (build 25G83), arm64, Darwin 25.6.0. Python 3.9.6. Failed: 0. Skipped: 0. The historical tests do not start `openshell-prover`. This patch did not re-execute the installed prover. The exit table was checked against the v0.1.12 CLI source and the saved case JSON, which already records those exit codes.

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
test_completed_boundary_violation_keeps_its_exit_code (assurance.test_collect.CollectedApplicabilityTests)
Fails if exceeds_boundary with exit 1 is rewritten or treated as authorization. ... ok
test_conflicting_dependency_identity_and_digest_are_unresolved (assurance.test_collect.CollectedApplicabilityTests)
Fails if a valid identity is preferred over a different valid digest. ... ok
test_duplicate_and_conflicting_dependencies_are_unresolved (assurance.test_collect.CollectedApplicabilityTests)
Fails if a repeated or conflicting dependency record is treated as one identity. ... ok
test_empty_dependency_inventory_is_unresolved (assurance.test_collect.CollectedApplicabilityTests)
Fails if an empty inventory or a bare completeness flag authorizes reuse. ... ok
test_exit_zero_with_nonpassing_outcome_is_not_success (assurance.test_collect.CollectedApplicabilityTests)
Fails if exit 0 turns an error or exceeds_boundary result into within_boundary. ... ok
test_explicit_absence_identities_remain_reusable (assurance.test_collect.CollectedApplicabilityTests)
Fails if a supported absence identity is rejected as a malformed digest. ... ok
test_integer_dependency_digest_does_not_authorize_reuse (assurance.test_collect.CollectedApplicabilityTests)
Fails if a valid identity string hides an integer digest. ... ok
test_invalid_prover_output_is_not_success (assurance.test_collect.CollectedApplicabilityTests)
Fails if non-JSON prover output becomes a verification outcome. ... ok
test_list_provenance_does_not_crash_the_classifier (assurance.test_collect.CollectedApplicabilityTests)
Fails if a list-valued provenance field raises or authorizes reuse. ... ok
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
test_missing_outcome_provenance_is_unresolved (assurance.test_collect.CollectedApplicabilityTests)
Fails if a within_boundary string is reusable when its provenance was not recorded. ... ok
test_missing_required_dependency_is_unresolved (assurance.test_collect.CollectedApplicabilityTests)
Fails if a model role can be omitted and the rest still authorize reuse. ... ok
test_outcome_exit_code_mapping_gates_reuse (assurance.test_collect.CollectedApplicabilityTests)
Fails if within_boundary is accepted with an unsupported exit code. ... ok
test_prover_execution_failure_is_not_success (assurance.test_collect.CollectedApplicabilityTests)
Fails if a prover that did not start becomes a passing verification. ... ok
test_same_status_with_different_identity_is_stale (assurance.test_collect.CollectedApplicabilityTests)
Fails if two captured dependencies match on the status word alone. ... ok
test_string_and_non_boolean_trust_flags_do_not_authorize_reuse (assurance.test_collect.CollectedApplicabilityTests)
Fails if a truthy non-boolean trust or integrity flag is accepted. ... ok
test_unknown_dependency_is_unresolved (assurance.test_collect.CollectedApplicabilityTests)
Fails if an unknown name or unknown status becomes a match. ... ok
test_unknown_dependency_model_mismatch_is_not_stale (assurance.test_collect.CollectedApplicabilityTests)
Fails if an unrecognized dependency model turns an identity difference into stale. ... ok
test_unknown_dependency_model_preserves_other_stale_comparisons (assurance.test_collect.CollectedApplicabilityTests)
Fails if an unknown dependency model hides a recorded candidate mismatch. ... ok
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
Ran 101 tests in 0.194s

OK
```

Passed: 101. Failed: 0. Skipped: 0. Previous baseline: 91. Difference: 10 new tests in `assurance/test_collect.py`. The 91 earlier tests still pass, including the updated exit-0 expectation described above.

## 7. Historical replay results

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
modified case files: ()
```

Previous baseline: 385 unresolved, 0 reusable, 0 stale, 21 findings, basis 361 recorded and 24 missing. Status count difference: 0. Reusable difference: 0. Stale difference: 0. Basis difference: 0. The historical classifier was not changed. These counts were not forced by editing tests or evidence.

## 8. Original experimental evidence

`git diff -- cases/` produced no output. `load_report` reported `modified case files: 0`. The files under `cases/` were not edited. Saved historical outcomes were not rewritten.

## 9. Security assumptions and unresolved limitations

These conditions hold after the patch:

- Missing outcome provenance, missing dependency identity, and missing coverage or assumptions do not authorize reuse.
- A digest or assumption supplied only in a later review is not written back as recorded provenance. This patch does not promote established values.
- `within_boundary` and `exceeds_boundary` are verification outcomes. `reusable` is applicability. Authorization is a further claim this classifier does not make. `exceeds_boundary` evidence stays evidence of a violation.
- `error`, `unsupported`, and `inconclusive` do not authorize policy activation.
- `complete-for-arcf-host-prover-v1` is a schema claim for one model. It is not proof that every file the prover can open was measured.
- The saved OpenShell 0.1.12 collection remains `unresolved` until run-specific coverage, assumptions, and the unfinished dependency identities are established.
- `load_evidence` sets `_in_process_trust` to false. A file on disk is not trusted because it parses.
- Runtime evidence remains non-reusable.
- Files in `cases/` are unchanged.

Not claimed:

- The private trust attribute stops arbitrary code in the collector process. It does not.
- The owner or root cannot clear `UF_IMMUTABLE`. They can.
- A SHA-256 string is a publisher signature. It is not.
- The exit-code table proves the executed binary is the v0.1.12 source that was read. It does not. This patch did not rebuild or re-run `openshell-prover`.
- Dyld's shared cache is identified. It is not.
- `coverage.domains` is the coverage of one run. It is the static model list.
- An unknown dependency model has been interpreted. It has been refused as a basis for `stale`.

## 10. Documentation changes

`README.md` now separates implemented formal collection from unimplemented live runtime collection. The sentence that said reliable live collection had not started is replaced. The dependency section states when identities are comparable. The evidence-validity section states the outcome-provenance rule, the 0.1.12 exit table, and the boolean trust rule. The next milestone is the version-specific verification contract.

`agent.md` records the same classifier rules and the same next milestone.

`ARCF_Development_Checkpoint.md` replaces the prover-identity checkpoint in this worktree. The previous checkpoint remains on `dev/prover-identity-and-dependencies`.

## 11. Proposed next research milestone

Do not build a new verifier yet. The next milestone is a written contract for one prover build, narrow enough that a collected record can be accepted or refused against it.

Questions to close, in order:

1. Build identity. Record the exact `openshell-prover` artifact: version string, git revision or bottle identity, target triple, and the SHA-256 of the bytes that were executed. Show that `prover_version: 0.1.12` alone does not select that artifact. Decide which of those fields must be `captured` on the evidence.
2. Supported semantics. Bind the contract to schema version 1 and the `check` command. State the result vocabulary and the exit table above as properties of that build. State that a pairing outside the table is not a result of that build.
3. Coverage and unsupported conditions. State that `coverage.domains` in 0.1.12 is the static model list, already observed to be the same list for within, exceeds, unsupported, and inconclusive. Run-specific coverage remains unestablished. List the reason codes already saved: `invalid_input`, `unresolved_filesystem_path`, `resource_limit`, and cancellation on exit 130. State which of those can never support policy activation.
4. Assumptions. The 0.1.12 JSON samples in `cases/` have no `assumptions` field. The contract should say which assumptions the containment check actually uses, and that a missing field stays missing. Do not invent the list from the domain names.
5. Execution dependencies. Keep the current host roles. For each role, say whether this build's result can change when that input changes. The open items are the dyld shared cache, direct libraries that do not open as files, and files the prover may open that are not in the model. Unknown roles stay outside the comparable set.
6. Association. Define the smallest set of evidence fields that must be execution-bound before a record is allowed to cite the contract: prover digest, schema version, check type, outcome, exit code, outcome provenance, and the comparable dependency identities. A record that does not carry that set stays `unresolved`. Matching the set still does not activate policy.

The deliverable is the contract text and a test that the saved 0.1.12 collection fails it for the specific missing fields, not a new collection architecture.

## 12. Git identity

Base: `0fdedec605cf6200ce281818e27370dec504a74c` on `dev/prover-identity-and-dependencies`. That commit was `HEAD` when this branch was created. No later commit existed on the branch.

Implementation commit: `00e658ee97d9a793bd25324d6d6af214e0c21c6e`. This review records that SHA in the following commit. The branch tip of that commit is the tip until the push confirmation commit.

Branch: `dev/classifier-correctness-hardening`.

`main` at the start of this work: `edc8790d4bbb5172e0246aeb8e37e2fb185e5aec`. This work does not merge into `main`.

Push confirmation: `git push -u origin dev/classifier-correctness-hardening` completed. GitHub stored the new branch. The remote accepted `00e658ee97d9a793bd25324d6d6af214e0c21c6e` and `c49bdafa9ab7b0233e5c99fb639e9573eecdc0d3`. `origin/main` stayed at `edc8790d4bbb5172e0246aeb8e37e2fb185e5aec`. This sentence is committed after that push. The branch was not merged.

Excluded from the commit:

- `ARCF_Correctness_Patch_Review.md`
- `ARCF_Final_Correctness_Review.md`
- `ARCF_Implementation_Review.md`
- `ARCF_Provenance_Correctness_Review.md`
