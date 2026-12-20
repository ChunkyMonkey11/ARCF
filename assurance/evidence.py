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

from assurance.contracts import (
    DEFAULT_CONTRACTS,
    REUSE_REQUIRES_DEPENDENCY_CLOSURE,
    ContractAcceptanceRequirements,
    verified_contract_for_digest,
)
from assurance.strictjson import (
    DuplicateJsonKey,
    NonstandardJsonConstant,
    contains_nonstandard_json,
    loads_strict,
    typed_equal,
)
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
    contract_acceptance: object = None
    source: str = ""


@dataclass(frozen=True)
class ContractAcceptance:
    """One explicit acceptance of one contract revision.

    fingerprint names the revision. claim_scope is one string. The two
    assumption tuples are the trusted-host and collector statements the
    requester accepts. None is not an acceptance. A sequence of these
    objects is ambiguous.
    """

    fingerprint: object
    claim_scope: object
    trusted_host: object
    collector: object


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
    """Load a saved record. The file cannot grant local trust.

    Duplicate object keys are rejected. The returned record stays unresolved
    under classify_request, including when a caller sets in-process trust.
    """

    text = path.read_text(encoding="utf-8")
    try:
        document = loads_strict(text)
    except DuplicateJsonKey:
        return _duplicate_key_evidence(path)
    if not isinstance(document, dict):
        raise ValueError("evidence document is not an object")
    evidence = evidence_from_document(document)
    evidence.source = str(path)
    evidence._in_process_trust = False
    return evidence


def _duplicate_key_evidence(path):
    """A loaded file that repeated an object key. It cannot be reused."""

    return VerificationEvidence(
        schema_version=EVIDENCE_SCHEMA_VERSION,
        execution_id="",
        collector_version="",
        source_commit="",
        source_commit_contains_collector=False,
        started_at="",
        completed_at="",
        monotonic_elapsed_seconds=None,
        digest_algorithm="",
        candidate_digest=None,
        boundary_digest=None,
        candidate_snapshot="",
        boundary_snapshot="",
        source_candidate_path="",
        source_boundary_path="",
        prover_name=None,
        prover_version=None,
        prover_discovered_path=None,
        prover_resolved_path=None,
        prover_snapshot="",
        prover_digest=None,
        argv=(),
        requested_check_type=None,
        actual_check_type=None,
        timeout=None,
        reported_coverage=None,
        actual_coverage=None,
        assumptions=None,
        dependencies=(),
        dependency_model="",
        dependency_completeness=None,
        stdout="",
        stderr="",
        exit_code=None,
        parsed_outcome=None,
        execution_status="completed",
        parse_errors=("duplicate JSON key",),
        prover_document=None,
        provenance={},
        integrity_ok=False,
        integrity={},
        environment={},
        input_selection={},
        source=str(path),
        _in_process_trust=False,
    )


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


def classify_request(evidence, request, contracts=None):
    """Decide whether collected evidence applies to a request.

    The request does not need an outcome. A saved JSON document is not
    trusted just because its digests are well formed. The executed prover
    digest selects a verification contract. The version string does not.
    A static-domain contract scopes the claim by that contract's modeled
    domains and documented assumptions. Those facts stay contract knowledge.
    error, unsupported, and inconclusive are not success.
    exceeds_boundary can match and is still not an authorization.
    Outcome provenance must be execution-bound. The exit code must be a
    reusable row of the selected contract. The original prover document
    must be the captured stdout under typed equality. schema_version must
    be an int. A complete five-role inventory is not dependency closure.
    Closure is a separate contract requirement. Reuse also requires one
    explicit acceptance of the selected fingerprint, claim scope, and
    trusted-host and collector assumptions. None in coverage or
    assumptions is not that acceptance. The registry checks are internal
    consistency checks. They do not authenticate a publisher.
    parse_errors must be a sequence of strings, and an empty sequence is
    the only sequence that can continue. These checks are structural.
    They do not establish authenticity or environmental completeness.
    A confirmed mismatch of another recorded field is still stale.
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
    if not _exact_int(evidence.schema_version) or evidence.schema_version != EVIDENCE_SCHEMA_VERSION:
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
    if _parse_errors_block_reuse(evidence.parse_errors):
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
    registry = DEFAULT_CONTRACTS if contracts is None else contracts
    selected, registry_problem = verified_contract_for_digest(evidence.prover_digest, registry)
    if registry_problem:
        return _verdict(
            "unresolved",
            outcome,
            registry_problem,
            evidence.source,
            request.source,
            basis,
        )
    if selected is None:
        return _verdict(
            "unresolved",
            outcome,
            "no recognized verification contract",
            evidence.source,
            request.source,
            basis,
        )
    if selected.coverage.kind == "run_specific":
        compared = _compare_coverage(evidence, request, mismatches, missing) or compared
        compared = _compare_assumptions(evidence, request, mismatches, missing) or compared
        basis = "recorded" if compared else "missing"
        if mismatches:
            return _contract_verdict(
                "stale",
                outcome,
                "confirmed mismatch: " + _join(mismatches),
                evidence,
                request,
                basis,
                selected,
            )
        if missing:
            return _contract_verdict(
                "unresolved",
                outcome,
                "missing " + _join(missing),
                evidence,
                request,
                basis,
                selected,
            )
    elif selected.coverage.kind != "static_modeled_domains":
        return _contract_verdict(
            "unresolved",
            outcome,
            "no recognized verification contract",
            evidence,
            request,
            basis,
            selected,
        )
    document_problem = _contract_document_problem(evidence, selected)
    if document_problem:
        return _contract_verdict(
            "unresolved",
            outcome,
            document_problem,
            evidence,
            request,
            basis,
            selected,
        )
    result_problem = _contract_result_problem(selected, outcome, evidence.exit_code)
    if result_problem:
        return _contract_verdict(
            "unresolved",
            outcome,
            result_problem,
            evidence,
            request,
            basis,
            selected,
        )
    if selected.coverage.kind == "static_modeled_domains":
        scope_problem = _static_request_scope(request)
        if scope_problem:
            return _contract_verdict(
                "unresolved",
                outcome,
                scope_problem,
                evidence,
                request,
                basis,
                selected,
            )
    closure_problem = _dependency_closure_problem(selected)
    if closure_problem:
        return _contract_verdict(
            "unresolved",
            outcome,
            closure_problem,
            evidence,
            request,
            basis,
            selected,
        )
    acceptance_problem = _contract_acceptance_problem(request, selected, registry)
    if acceptance_problem:
        return _contract_verdict(
            "unresolved",
            outcome,
            acceptance_problem,
            evidence,
            request,
            basis,
            selected,
        )
    reason = (
        "recorded formal inputs match; contract "
        + selected.contract_id
        + "; modeled domains and documented assumptions are contract knowledge"
    )
    if outcome == "exceeds_boundary":
        reason += "; exceeds_boundary is not authorization"
    return _contract_verdict("reusable", outcome, reason, evidence, request, basis, selected)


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
    """Return one dependency's provenance label.

    A provenance value stored on the dependency is not optional once it
    is present. A non-string or blank value is malformed even when the
    provenance map has a valid label for the same name. A missing
    dependency value may use that mapped label. The two strings have to
    agree when both are present.
    """

    provenance = evidence.provenance if isinstance(evidence.provenance, dict) else None
    if provenance is None:
        return "malformed"
    mapped = None
    key = "dependency:" + item.name
    if key in provenance:
        mapped = provenance[key]
        if not isinstance(mapped, str):
            return "malformed"
    raw = item.provenance
    if raw is not None:
        if not isinstance(raw, str) or raw.strip() == "":
            return "malformed"
        if mapped is not None and raw != mapped:
            return "malformed"
        return raw
    return mapped or "missing"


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


# Fields copied from the original prover document. When the document has
# the key, the extracted evidence field has to be the same typed value.
_PROVER_DOCUMENT_FACTS = (
    ("result", "parsed_outcome", "contradictory outcome provenance"),
    ("exit_code", "exit_code", "contradictory exit code"),
    ("check", "actual_check_type", "contradictory check type"),
)


def _contract_document_problem(evidence, contract):
    """Return a reason when the prover document does not satisfy the contract.

    A present result, exit code, or check that disagrees is reported before
    a missing required key. A missing document is not a disagreement.
    """

    fact = _recorded_fact_problem(evidence)
    if fact:
        return fact
    document = getattr(evidence, "prover_document", None)
    if document is None:
        return "prover document is missing"
    if not isinstance(document, dict):
        return "prover document is not an object"
    stdout_problem = _stdout_document_problem(evidence.stdout, document)
    if stdout_problem:
        return stdout_problem
    if any(key not in document for key in contract.document.required_keys):
        return "prover document is missing required fields"
    schema = document.get("schema_version")
    if not _exact_int(schema) or schema != contract.document.schema_version:
        return "prover document schema is not supported"
    version_problem = _contract_version_problem(evidence, document, contract)
    if version_problem:
        return version_problem
    if _plain_text(evidence.actual_check_type) not in contract.checks:
        return "check type is outside the recognized contract"
    if contract.coverage.kind == "static_modeled_domains":
        coverage_problem = _static_coverage_problem(evidence, document, contract)
        if coverage_problem:
            return coverage_problem
        assumption_problem = _static_assumption_problem(evidence, contract)
        if assumption_problem:
            return assumption_problem
    execution_problem = _snapshot_execution_problem(evidence, document, contract)
    if execution_problem:
        return execution_problem
    return None


def _stdout_document_problem(stdout, document):
    """Return a reason when captured stdout is not the original document.

    Parsing is strict. A repeated object key is unresolved even when the
    last value would equal the stored document.
    """

    if not isinstance(stdout, str):
        return "prover document is not the captured stdout"
    if contains_nonstandard_json(document):
        return "prover document contains a non-standard JSON constant"
    try:
        parsed = loads_strict(stdout)
    except DuplicateJsonKey:
        return "prover document contains duplicate keys"
    except NonstandardJsonConstant:
        return "prover document contains a non-standard JSON constant"
    except (ValueError, TypeError):
        return "prover document is not the captured stdout"
    if contains_nonstandard_json(parsed) or not typed_equal(parsed, document):
        return "prover document is not the captured stdout"
    return None


def _contract_version_problem(evidence, document, contract):
    evidence_version = evidence.prover_version
    document_version = document.get("prover_version")
    contract_version = contract.version_string
    if (
        not isinstance(evidence_version, str)
        or evidence_version.strip() == ""
        or not isinstance(document_version, str)
        or document_version.strip() == ""
        or not isinstance(contract_version, str)
        or contract_version.strip() == ""
        or evidence_version != document_version
        or evidence_version != contract_version
    ):
        return "contradictory prover version"
    provenance = evidence.provenance if isinstance(evidence.provenance, dict) else {}
    if provenance.get("prover_version") != PROVENANCE_REPORTED:
        return "missing prover version provenance"
    environment = evidence.environment if isinstance(evidence.environment, dict) else {}
    command = environment.get("prover_version_command")
    command_exit = environment.get("prover_version_command_exit")
    if not isinstance(command, str) or contract_version not in command.split():
        return "contradictory prover version"
    if not _exact_int(command_exit) or command_exit != 0:
        return "contradictory prover version"
    return None


def _result_rows(contract, outcome):
    return tuple(row for row in contract.results if row.result == outcome)


def _static_coverage_problem(evidence, document, contract):
    provenance = evidence.provenance if isinstance(evidence.provenance, dict) else {}
    if provenance.get("actual_coverage") != PROVENANCE_MISSING or evidence.actual_coverage is not None:
        return "reported coverage was recorded as run coverage"
    rows = _result_rows(contract, evidence.parsed_outcome)
    reusable = any(row.reusable and row.authorizes is False for row in rows)
    if not reusable:
        return None
    if provenance.get("reported_coverage") != PROVENANCE_REPORTED:
        return "reported coverage does not match the recognized contract"
    domains = _document_domains(document.get("coverage"))
    expected = tuple(contract.coverage.domains)
    reported = evidence.reported_coverage
    if isinstance(reported, list):
        reported = tuple(reported)
    if domains != expected or reported != expected:
        return "reported coverage does not match the recognized contract"
    return None


def _document_domains(coverage):
    if not isinstance(coverage, dict):
        return None
    domains = coverage.get("domains")
    if not isinstance(domains, (list, tuple)):
        return None
    if any(not isinstance(item, str) or item.strip() == "" for item in domains):
        return None
    return tuple(domains)


def _static_assumption_problem(evidence, contract):
    if contract.assumptions.recorded_by_prover:
        return None
    provenance = evidence.provenance if isinstance(evidence.provenance, dict) else {}
    if provenance.get("assumptions") != PROVENANCE_MISSING or evidence.assumptions is not None:
        return "assumptions were not emitted by this prover"
    return None


def _snapshot_execution_problem(evidence, document, contract):
    integrity = evidence.integrity if isinstance(evidence.integrity, dict) else {}
    if integrity.get("executed_path_is_snapshot") is not True:
        return "snapshot execution is not recorded"
    argv = evidence.argv
    if isinstance(argv, list):
        argv = tuple(argv)
    if not isinstance(argv, tuple) or not argv or any(not isinstance(item, str) for item in argv):
        return "snapshot execution is not recorded"
    if not isinstance(evidence.prover_snapshot, str) or evidence.prover_snapshot == "":
        return "snapshot execution is not recorded"
    invocation_problem = _invocation_problem(evidence, argv, contract)
    if invocation_problem:
        return invocation_problem
    inputs = document.get("inputs")
    if not isinstance(inputs, dict):
        return "prover document inputs do not match the snapshots"
    snapshot_for = {
        "candidate": evidence.candidate_snapshot,
        "boundary": evidence.boundary_snapshot,
    }
    for name in contract.document.input_paths:
        if name not in snapshot_for or inputs.get(name) != snapshot_for[name]:
            return "prover document inputs do not match the snapshots"
    return None


def _invocation_problem(evidence, argv, contract):
    """Return a reason when argv is not the contract's positional command.

    Membership is not enough. The executable, check, candidate, boundary
    flag, JSON output, and timeout each have one position. Any other
    argument is rejected.
    """

    template = contract.invocation
    if not isinstance(template, tuple) or not template or len(argv) != len(template):
        return "snapshot execution is not recorded"
    for token, spec in zip(argv, template):
        if not isinstance(spec, tuple) or not spec or not isinstance(spec[0], str):
            return "snapshot execution is not recorded"
        kind = spec[0]
        if kind == "prover_snapshot":
            expected = evidence.prover_snapshot
        elif kind == "candidate_snapshot":
            expected = evidence.candidate_snapshot
        elif kind == "boundary_snapshot":
            expected = evidence.boundary_snapshot
        elif kind == "recorded_timeout":
            expected = evidence.timeout
        elif kind == "literal" and len(spec) == 2 and isinstance(spec[1], str):
            expected = spec[1]
        else:
            return "snapshot execution is not recorded"
        if not isinstance(expected, str) or expected == "" or token != expected:
            return "snapshot execution is not recorded"
    return None


def _contract_result_problem(contract, outcome, exit_code):
    if not _plain_text(outcome):
        return "no outcome recorded"
    rows = _result_rows(contract, outcome)
    if not rows:
        return "outcome and exit code are incompatible"
    if all(not row.reusable for row in rows):
        return "this result is not a successful verification"
    if any(row.authorizes is not False for row in rows):
        return "verification contract does not authorize a policy"
    if not _exact_int(exit_code):
        return "outcome and exit code are incompatible"
    allowed = tuple(code for row in rows if row.reusable for code in row.exit_codes)
    if exit_code not in allowed:
        return "outcome and exit code are incompatible"
    return None


def _static_request_scope(request):
    """Missing coverage and assumptions are not observations.

    They are also not acceptance of the contract. Acceptance is a
    separate request field.
    """

    if request.required_coverage is not None:
        return "request coverage is outside the recognized contract"
    if request.assumptions is not None:
        return "request assumptions are outside the recognized contract"
    return None


def _dependency_closure_problem(contract):
    """Return a reason when the contract does not close its dependencies.

    The five-role inventory is schema completeness. It is checked earlier.
    This requirement is the contract's own reuse eligibility. An empty
    not_identified tuple satisfies dependency_closure. Any named material
    dependency that the contract leaves unidentified does not.
    """

    if contract.reuse_eligibility != REUSE_REQUIRES_DEPENDENCY_CLOSURE:
        return "contract reuse is not eligible"
    unidentified = contract.dependencies.not_identified
    if not isinstance(unidentified, tuple):
        return "unidentified material dependencies"
    if unidentified:
        return "unidentified material dependencies: " + ", ".join(unidentified)
    return None


def _contract_acceptance_problem(request, selected, registry):
    """Return a reason when the request does not accept this revision.

    None is missing. More than one acceptance, or a claim scope that is
    not one string, is ambiguous. A fingerprint or assumption tuple that
    is not this contract's published acceptance is incompatible.
    """

    acceptance = getattr(request, "contract_acceptance", None)
    if acceptance is None:
        return "contract acceptance is missing"
    if isinstance(acceptance, (tuple, list)):
        if len(acceptance) == 0:
            return "contract acceptance is missing"
        return "contract acceptance is ambiguous"
    if not isinstance(acceptance, ContractAcceptance):
        return "contract acceptance is incompatible"
    if isinstance(acceptance.fingerprint, (tuple, list)) or isinstance(acceptance.claim_scope, (tuple, list)):
        return "contract acceptance is ambiguous"
    if isinstance(acceptance.trusted_host, (tuple, list)) and not isinstance(acceptance.trusted_host, tuple):
        return "contract acceptance is ambiguous"
    if isinstance(acceptance.collector, (tuple, list)) and not isinstance(acceptance.collector, tuple):
        return "contract acceptance is ambiguous"
    if (
        not isinstance(acceptance.fingerprint, str)
        or not isinstance(acceptance.claim_scope, str)
        or acceptance.fingerprint == ""
        or acceptance.claim_scope == ""
        or not isinstance(acceptance.trusted_host, tuple)
        or not isinstance(acceptance.collector, tuple)
    ):
        return "contract acceptance is incompatible"
    requirements = selected.acceptance
    if not isinstance(requirements, ContractAcceptanceRequirements):
        return "contract acceptance is incompatible"
    matches = [
        contract
        for contract in registry
        if isinstance(contract.fingerprint, str) and contract.fingerprint == acceptance.fingerprint
    ]
    if len(matches) > 1:
        return "contract acceptance is ambiguous"
    if len(matches) != 1 or matches[0].fingerprint != selected.fingerprint:
        return "contract acceptance is incompatible"
    if (
        acceptance.claim_scope != requirements.claim_scope
        or acceptance.trusted_host != requirements.trusted_host
        or acceptance.collector != requirements.collector
    ):
        return "contract acceptance is incompatible"
    return None


def _recorded_fact_problem(evidence):
    """Return a reason when a fact used for reuse is not a coherent record.

    Outcome and exit-code provenance must be execution-bound. The original
    prover document, when it contains result, exit_code, or check, must
    agree with the extracted fields. Agreement is structural. It does not
    authenticate the document or show that the environment was complete.
    """

    outcome = _provenance_requirement(
        evidence,
        "parsed_outcome",
        "malformed outcome provenance",
        "missing outcome provenance",
    )
    if outcome:
        return outcome
    for doc_key, field, reason in _PROVER_DOCUMENT_FACTS:
        if doc_key == "exit_code":
            exit_provenance = _provenance_requirement(
                evidence,
                "exit_code",
                "malformed exit code provenance",
                "missing exit code provenance",
            )
            if exit_provenance:
                return exit_provenance
        disagreed = _document_disagreement(evidence, doc_key, field, reason)
        if disagreed:
            return disagreed
    return None


def _provenance_requirement(evidence, field, malformed_reason, missing_reason):
    state = _recorded_provenance(evidence, field)
    if state == "malformed":
        return malformed_reason
    if state != "recorded":
        return missing_reason
    return None


def _document_disagreement(evidence, doc_key, field, reason):
    document = getattr(evidence, "prover_document", None)
    if not isinstance(document, dict) or doc_key not in document:
        return None
    if not _same_typed_value(document[doc_key], getattr(evidence, field)):
        return reason
    return None


def _same_typed_value(left, right):
    """Equal only when the Python types match.

    True == 1 in Python. A boolean is not the same recorded fact as an int
    or as the string form of that int.
    """

    if type(left) is not type(right):
        return False
    return left == right


def _parse_errors_block_reuse(parse_errors):
    """True unless parse_errors is a sequence of strings and is empty.

    None is not an empty sequence. A non-string item is not a parsed
    error list. An empty tuple or list means the interpreter recorded
    no parse error.
    """

    if type(parse_errors) not in (tuple, list):
        return True
    if any(not isinstance(item, str) for item in parse_errors):
        return True
    return len(parse_errors) > 0


def _exact_int(value):
    """True for int and false for bool. bool is a subclass of int."""

    return type(value) is int


def outcome_exit_compatible(outcome, exit_code):
    """True when OpenShell Policy Prover 0.1.12 documents this pair.

    Boolean values are rejected. In Python True == 1, and that is not
    the prover's exit code 1.
    """

    allowed = OUTCOME_EXIT_CODES.get(outcome)
    if allowed is None or not _exact_int(exit_code):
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


def _contract_verdict(status, outcome, reason, evidence, request, basis, contract):
    digest = evidence.prover_digest if isinstance(evidence.prover_digest, str) else ""
    return _verdict(
        status,
        outcome,
        reason,
        evidence.source,
        request.source,
        basis,
        contract_id=contract.contract_id,
        contract_revision=contract.revision,
        contract_content_digest=contract.content_digest,
        contract_fingerprint=contract.fingerprint,
        prover_build_digest=digest,
    )


def _verdict(
    status,
    outcome,
    reason,
    evidence_source,
    subject_source,
    basis,
    contract_id="",
    contract_revision=None,
    contract_content_digest="",
    contract_fingerprint="",
    prover_build_digest="",
):
    return Applicability(
        status=status,
        outcome=outcome if isinstance(outcome, str) else "",
        reason=reason,
        basis=basis,
        evidence_source=evidence_source,
        subject_source=subject_source,
        contract_id=contract_id,
        contract_revision=contract_revision,
        contract_content_digest=contract_content_digest,
        contract_fingerprint=contract_fingerprint,
        prover_build_digest=prover_build_digest,
    )
