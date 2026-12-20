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

from assurance.strictjson import DuplicateJsonKey, NonstandardJsonConstant, loads_strict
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
            document = loads_strict(stdout_text)
        except DuplicateJsonKey:
            errors.append("duplicate JSON key")
        except NonstandardJsonConstant:
            errors.append("stdout contains a non-standard JSON constant")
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
