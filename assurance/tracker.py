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
    contract_id: str = ""
    contract_revision: object = None
    contract_content_digest: str = ""
    contract_fingerprint: str = ""
    prover_build_digest: str = ""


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
