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
