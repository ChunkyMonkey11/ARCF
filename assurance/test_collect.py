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
from dataclasses import replace
from pathlib import Path

from assurance.contracts import (
    COLLECTOR_ACCEPTANCE,
    DEFAULT_CONTRACTS,
    RELEASE_PROVER_DIGEST,
    RELEASE_TRUSTED_HOST,
    REUSE_REQUIRES_DEPENDENCY_CLOSURE,
    SYNTHETIC_TRUSTED_HOST,
    contract_for_digest,
    openshell_static_contract,
    static_acceptance_requirements,
)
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
    ContractAcceptance,
    Dependency,
    VerificationEvidence,
    VerificationRequest,
    classify_request,
    evidence_document,
    evidence_from_document,
    load_evidence,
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
        verdict = classify_request(_contract_evidence(), _contract_request(), _test_contracts())
        self.assertEqual(verdict.status, "reusable")
        self.assertEqual(verdict.outcome, "within_boundary")
        self.assertEqual(verdict.basis, "recorded")
        self.assertIn("recorded formal inputs match", verdict.reason)
        self.assertIn("test-openshell-policy-prover", verdict.reason)
        self.assertIn("contract knowledge", verdict.reason)
        reusable_evidence = _contract_evidence()
        self.assertIsNone(reusable_evidence.actual_coverage)
        self.assertIsNone(reusable_evidence.assumptions)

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
            _contract_evidence(),
            _contract_request(assumptions=("recorded-assumption",)),
            _test_contracts(),
        )
        self.assertEqual(missing_assumptions.status, "unresolved")
        self.assertIn("assumptions", missing_assumptions.reason)
        self.assertIn("outside the recognized contract", missing_assumptions.reason)
        self.assertNotIn("confirmed mismatch", missing_assumptions.reason)
        missing_coverage = classify_request(
            _contract_evidence(),
            _contract_request(required_coverage=("filesystem",)),
            _test_contracts(),
        )
        self.assertEqual(missing_coverage.status, "unresolved")
        self.assertIn("coverage", missing_coverage.reason)
        self.assertIn("outside the recognized contract", missing_coverage.reason)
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
            _contract_evidence(
                actual_coverage=("filesystem", "  "),
                provenance={"actual_coverage": "reported_by_prover"},
            ),
            _contract_request(),
            _test_contracts(),
        )
        self.assertEqual(coverage.status, "unresolved")
        self.assertIn("reported coverage was recorded as run coverage", coverage.reason)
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
            _contract_evidence(parsed_outcome="error", exit_code=0),
            _contract_request(),
            _test_contracts(),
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
            _contract_evidence(parsed_outcome="exceeds_boundary", exit_code=0),
            _contract_request(),
            _test_contracts(),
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
            _contract_evidence(
                assumptions=("recorded-assumption",),
                provenance={"assumptions": "reported_by_prover"},
            ),
            _contract_request(),
            _test_contracts(),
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
            _test_contracts(),
        )
        self.assertEqual(missing.status, "unresolved")
        self.assertEqual(missing.reason, "missing outcome provenance")
        self.assertNotEqual(missing.status, "reusable")
        absent = _evidence()
        absent.provenance = {
            key: value for key, value in absent.provenance.items() if key != "parsed_outcome"
        }
        absent_verdict = classify_request(absent, _request(), _test_contracts())
        self.assertEqual(absent_verdict.status, "unresolved")
        self.assertNotEqual(absent_verdict.status, "reusable")
        contradictory = classify_request(
            _evidence(prover_document={"result": "exceeds_boundary"}),
            _request(),
            _test_contracts(),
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
        rejected = classify_request(
            _contract_evidence(exit_code=42),
            _contract_request(),
            _test_contracts(),
        )
        self.assertEqual(rejected.status, "unresolved")
        self.assertEqual(rejected.reason, "outcome and exit code are incompatible")
        self.assertEqual(rejected.outcome, "within_boundary")
        self.assertNotEqual(rejected.status, "reusable")
        exceeds_with_success_exit = classify_request(
            _contract_evidence(parsed_outcome="exceeds_boundary", exit_code=0),
            _contract_request(),
            _test_contracts(),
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
            _contract_evidence(parsed_outcome="exceeds_boundary", exit_code=1),
            _contract_request(),
            _test_contracts(),
        )
        self.assertEqual(verdict.status, "reusable")
        self.assertEqual(verdict.outcome, "exceeds_boundary")
        self.assertIn("not authorization", verdict.reason)
        self.assertIn("contract knowledge", verdict.reason)
        self.assertIsNone(_contract_evidence(parsed_outcome="exceeds_boundary", exit_code=1).actual_coverage)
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
        verdict = classify_request(_contract_evidence(), _contract_request(), _test_contracts())
        self.assertEqual(verdict.status, "reusable")
        self.assertEqual(verdict.outcome, "within_boundary")
        self.assertIn("contract knowledge", verdict.reason)
        names = {item.name: item for item in _complete_dependencies()}
        self.assertIsNone(names["sandbox_image"].digest)
        self.assertEqual(names["sandbox_image"].identity, ABSENCE_IDENTITIES["sandbox_image"])
        self.assertIsNone(names["gateway_configuration"].digest)
        self.assertEqual(
            names["gateway_configuration"].identity,
            ABSENCE_IDENTITIES["gateway_configuration"],
        )

    def test_agreeing_prover_document_stays_reusable(self):
        """Fails if a prover document that repeats the recorded facts blocks reuse."""
        verdict = classify_request(_contract_evidence(), _contract_request(), _test_contracts())
        self.assertEqual(verdict.status, "reusable")
        self.assertIn("recorded formal inputs match", verdict.reason)
        self.assertIn("test-openshell-policy-prover", verdict.reason)
        self.assertIn("contract knowledge", verdict.reason)
        violation = classify_request(
            _contract_evidence(parsed_outcome="exceeds_boundary", exit_code=1),
            _contract_request(),
            _test_contracts(),
        )
        self.assertEqual(violation.status, "reusable")
        self.assertEqual(violation.outcome, "exceeds_boundary")
        self.assertIn("not authorization", violation.reason)

    def test_contradictory_prover_document_facts_are_unresolved(self):
        """Fails if the original prover document can disagree and still authorize reuse."""
        exit_code = classify_request(
            _evidence(prover_document={"result": "within_boundary", "exit_code": 1, "check": "boundary"}),
            _request(),
            _test_contracts(),
        )
        self.assertEqual(exit_code.status, "unresolved")
        self.assertEqual(exit_code.reason, "contradictory exit code")
        self.assertEqual(exit_code.outcome, "within_boundary")
        self.assertNotEqual(exit_code.status, "reusable")
        self.assertNotEqual(exit_code.status, "stale")
        check_type = classify_request(
            _evidence(prover_document={"result": "within_boundary", "exit_code": 0, "check": "equivalence"}),
            _request(),
            _test_contracts(),
        )
        self.assertEqual(check_type.status, "unresolved")
        self.assertEqual(check_type.reason, "contradictory check type")
        self.assertNotEqual(check_type.status, "reusable")
        self.assertNotEqual(check_type.status, "stale")

    def test_missing_exit_code_provenance_is_unresolved(self):
        """Fails if a compatible exit code is reusable when its provenance says missing."""
        verdict = classify_request(
            _evidence(provenance={"exit_code": "missing"}),
            _request(),
            _test_contracts(),
        )
        self.assertEqual(verdict.status, "unresolved")
        self.assertEqual(verdict.reason, "missing exit code provenance")
        self.assertEqual(verdict.outcome, "within_boundary")
        self.assertNotEqual(verdict.status, "reusable")
        self.assertNotEqual(verdict.status, "stale")

    def test_malformed_dependency_provenance_is_not_replaced_by_the_map(self):
        """Fails if a non-string dependency provenance is ignored when the map is valid."""
        dependencies = []
        for item in _complete_dependencies():
            if item.name == "child_environment":
                dependencies.append(
                    Dependency(
                        item.name,
                        item.status,
                        item.detail,
                        item.digest,
                        item.identity,
                        ["captured"],
                    )
                )
            else:
                dependencies.append(item)
        verdict = classify_request(
            _evidence(
                dependencies=tuple(dependencies),
                provenance={"dependency:child_environment": PROVENANCE_CAPTURED},
            ),
            _request(),
        )
        self.assertEqual(verdict.status, "unresolved")
        self.assertIn("malformed dependencies", verdict.reason)
        self.assertNotIn("confirmed mismatch", verdict.reason)
        self.assertNotEqual(verdict.status, "reusable")
        self.assertNotEqual(verdict.status, "stale")

    def test_absent_parse_errors_and_boolean_schema_are_unresolved(self):
        """Fails if a missing parse-error sequence or boolean schema version authorizes reuse."""
        absent_errors = classify_request(_evidence(parse_errors=None), _request())
        self.assertEqual(absent_errors.status, "unresolved")
        self.assertEqual(absent_errors.reason, "prover output could not be parsed")
        self.assertNotEqual(absent_errors.status, "reusable")
        boolean_schema = classify_request(_evidence(schema_version=True), _request())
        self.assertEqual(boolean_schema.status, "unresolved")
        self.assertIn("schema", boolean_schema.reason)
        self.assertNotEqual(boolean_schema.status, "reusable")
        self.assertNotEqual(boolean_schema.status, "stale")

    def test_recorded_mismatches_stay_stale_beside_new_record_defects(self):
        """Fails if a new record defect hides a candidate mismatch or invents one."""
        contradictory_exit = classify_request(
            _evidence(prover_document={"exit_code": 7}),
            _request(candidate_digest=OTHER),
        )
        self.assertEqual(contradictory_exit.status, "stale")
        self.assertIn("candidate content", contradictory_exit.reason)
        self.assertNotEqual(contradictory_exit.status, "reusable")
        missing_exit = classify_request(
            _evidence(provenance={"exit_code": "missing"}),
            _request(candidate_digest=OTHER),
        )
        self.assertEqual(missing_exit.status, "stale")
        self.assertIn("candidate content", missing_exit.reason)
        dependencies = []
        for item in _complete_dependencies():
            if item.name == "child_environment":
                dependencies.append(
                    Dependency(item.name, item.status, item.detail, item.digest, item.identity, {"label": "captured"})
                )
            else:
                dependencies.append(item)
        malformed_dependency = classify_request(
            _evidence(
                dependencies=tuple(dependencies),
                provenance={"dependency:child_environment": PROVENANCE_CAPTURED},
            ),
            _request(candidate_digest=OTHER),
        )
        self.assertEqual(malformed_dependency.status, "stale")
        self.assertIn("candidate content", malformed_dependency.reason)
        self.assertNotIn("dependency child_environment", malformed_dependency.reason)
        missing_document = classify_request(
            _evidence(prover_document=None),
            _request(candidate_digest=OTHER),
        )
        self.assertEqual(missing_document.status, "stale")
        self.assertIn("candidate content", missing_document.reason)
        self.assertNotIn("prover document", missing_document.reason)
        self.assertNotEqual(missing_document.status, "reusable")


class ContractRegistryTests(unittest.TestCase):
    def test_release_digest_selects_the_openshell_contract(self):
        """Fails if the measured prover digest is not the default contract."""
        selected = contract_for_digest(RELEASE_PROVER_DIGEST, DEFAULT_CONTRACTS)
        self.assertIsNotNone(selected)
        self.assertEqual(selected.contract_id, "openshell-policy-prover-0.1.12-aarch64-apple-darwin")
        self.assertTrue(all(row.authorizes is False for row in selected.results))
        self.assertEqual(selected.coverage.kind, "static_modeled_domains")
        self.assertFalse(selected.assumptions.recorded_by_prover)

    def test_synthetic_digest_is_not_in_the_default_registry(self):
        """Fails if a unit-test digest is treated as the published prover."""
        self.assertIsNone(contract_for_digest(PROVER, DEFAULT_CONTRACTS))
        self.assertEqual(
            {contract.builds[0].digest for contract in DEFAULT_CONTRACTS},
            {RELEASE_PROVER_DIGEST},
        )
        self.assertNotIn(PROVER, {contract.builds[0].digest for contract in DEFAULT_CONTRACTS})

    def test_version_string_does_not_select_a_contract(self):
        """Fails if 0.1.12 is used as a lookup key."""
        self.assertIsNone(contract_for_digest("0.1.12", DEFAULT_CONTRACTS))


class ContractValidationTests(unittest.TestCase):
    def test_incomplete_prover_documents_are_unresolved(self):
        """Fails if a missing, empty, or non-object prover document is reusable."""
        missing = classify_request(
            _contract_evidence(prover_document=None, stdout=""),
            _contract_request(),
            _test_contracts(),
        )
        self.assertEqual(missing.status, "unresolved")
        self.assertEqual(missing.reason, "prover document is missing")
        self.assertNotEqual(missing.status, "reusable")
        empty = classify_request(
            _contract_evidence(prover_document={}, stdout="{}"),
            _contract_request(),
            _test_contracts(),
        )
        self.assertEqual(empty.status, "unresolved")
        self.assertNotEqual(empty.status, "reusable")
        for value in ("document", ["document"], 1):
            with self.subTest(value=type(value).__name__):
                verdict = classify_request(
                    _contract_evidence(prover_document=value, stdout=""),
                    _contract_request(),
                    _test_contracts(),
                )
                self.assertEqual(verdict.status, "unresolved")
                self.assertEqual(verdict.reason, "prover document is not an object")
                self.assertNotEqual(verdict.status, "reusable")

    def test_bad_document_schema_and_version_are_unresolved(self):
        """Fails if a non-integer schema or a contradictory version is reusable."""
        for schema in (2, True, "1"):
            with self.subTest(schema=schema):
                evidence = _contract_evidence()
                document = dict(evidence.prover_document)
                document["schema_version"] = schema
                evidence.prover_document = document
                evidence.stdout = json.dumps(document)
                verdict = classify_request(evidence, _contract_request(), _test_contracts())
                self.assertEqual(verdict.status, "unresolved")
                self.assertEqual(verdict.reason, "prover document schema is not supported")
                self.assertNotEqual(verdict.status, "reusable")
        evidence = _contract_evidence()
        document = dict(evidence.prover_document)
        document["prover_version"] = "9.9.9"
        evidence.prover_document = document
        evidence.stdout = json.dumps(document)
        contradicted = classify_request(evidence, _contract_request(), _test_contracts())
        self.assertEqual(contradicted.status, "unresolved")
        self.assertEqual(contradicted.reason, "contradictory prover version")
        self.assertNotEqual(contradicted.status, "reusable")

    def test_version_string_without_the_release_digest_is_unrecognized(self):
        """Fails if version 0.1.12 selects the release contract for a different digest."""
        digest = "ab" * 32
        verdict = classify_request(
            _contract_evidence(prover_digest=digest, prover_version="0.1.12"),
            _contract_request(prover_digest=digest),
        )
        self.assertEqual(verdict.status, "unresolved")
        self.assertEqual(verdict.reason, "no recognized verification contract")
        self.assertNotEqual(verdict.status, "reusable")

    def test_candidate_mismatch_stays_stale_when_the_document_is_bad(self):
        """Fails if a bad document hides a candidate mismatch or the reverse."""
        missing = classify_request(
            _contract_evidence(prover_document=None, stdout=""),
            _contract_request(candidate_digest=OTHER),
            _test_contracts(),
        )
        self.assertEqual(missing.status, "stale")
        self.assertIn("candidate content", missing.reason)
        self.assertNotIn("prover document", missing.reason)
        evidence = _contract_evidence()
        document = dict(evidence.prover_document)
        document["prover_version"] = "9.9.9"
        evidence.prover_document = document
        evidence.stdout = json.dumps(document)
        version = classify_request(
            evidence,
            _contract_request(candidate_digest=OTHER),
            _test_contracts(),
        )
        self.assertEqual(version.status, "stale")
        self.assertIn("candidate content", version.reason)
        self.assertNotEqual(version.status, "reusable")

    def test_static_contract_scopes_a_coherent_record(self):
        """Fails if a coherent static-domain record omits the contract from the reason."""
        verdict = classify_request(_contract_evidence(), _contract_request(), _test_contracts())
        self.assertEqual(verdict.status, "reusable")
        self.assertIn("test-openshell-policy-prover", verdict.reason)
        self.assertIn("contract knowledge", verdict.reason)
        self.assertIn("recorded formal inputs match", verdict.reason)
        self.assertIsNone(_contract_evidence().actual_coverage)
        self.assertIsNone(_contract_evidence().assumptions)
        violation = classify_request(
            _contract_evidence(parsed_outcome="exceeds_boundary", exit_code=1),
            _contract_request(),
            _test_contracts(),
        )
        self.assertEqual(violation.status, "reusable")
        self.assertIn("not authorization", violation.reason)
        self.assertIn("contract knowledge", violation.reason)

    def test_release_digest_uses_the_default_contract(self):
        """Fails if the measured digest is reusable while the shared cache is unidentified.

        The dependency digests in this record are fixtures. They satisfy the
        five-role inventory. That schema completeness is not dependency
        closure. The active release contract still names dyld_shared_cache
        in not_identified.

        Changed expectation: this record was reusable under revision 2
        before closure was enforced. It is unresolved, and the verdict
        names revision 3.
        """
        verdict = classify_request(
            _contract_evidence(prover_digest=RELEASE_PROVER_DIGEST),
            _contract_request(prover_digest=RELEASE_PROVER_DIGEST),
        )
        self.assertEqual(verdict.status, "unresolved")
        self.assertNotEqual(verdict.status, "reusable")
        self.assertEqual(
            verdict.reason,
            "unidentified material dependencies: dyld_shared_cache",
        )
        self.assertNotIn("dependency completeness", verdict.reason)
        self.assertEqual(verdict.contract_revision, 3)
        self.assertEqual(
            verdict.contract_id,
            "openshell-policy-prover-0.1.12-aarch64-apple-darwin",
        )

    def test_invented_coverage_and_assumptions_are_unresolved(self):
        """Fails if static domains or documented assumptions are stored as observations."""
        domains = ("filesystem", "network_l4", "network_rest", "process", "landlock")
        copied_coverage = classify_request(
            _contract_evidence(
                actual_coverage=domains,
                provenance={"actual_coverage": "reported_by_prover"},
            ),
            _contract_request(),
            _test_contracts(),
        )
        self.assertEqual(copied_coverage.status, "unresolved")
        self.assertEqual(copied_coverage.reason, "reported coverage was recorded as run coverage")
        self.assertNotEqual(copied_coverage.status, "reusable")
        copied_assumptions = classify_request(
            _contract_evidence(
                assumptions=("The two files are the policies under comparison.",),
                provenance={"assumptions": "reported_by_prover"},
            ),
            _contract_request(),
            _test_contracts(),
        )
        self.assertEqual(copied_assumptions.status, "unresolved")
        self.assertEqual(copied_assumptions.reason, "assumptions were not emitted by this prover")
        self.assertNotEqual(copied_assumptions.status, "reusable")
        requested = classify_request(
            _contract_evidence(),
            _contract_request(required_coverage=("filesystem",)),
            _test_contracts(),
        )
        self.assertEqual(requested.status, "unresolved")
        self.assertEqual(requested.reason, "request coverage is outside the recognized contract")
        self.assertNotEqual(requested.status, "stale")

    def test_saved_openshell_run_stays_unresolved(self):
        """Fails if loading the saved collection, or trusting it in process, makes it reusable."""
        loaded = load_evidence(Path("collection/prover-identity/within/evidence.json"))
        self.assertFalse(loaded.trusted_local)
        loaded_verdict = classify_request(loaded, _request())
        self.assertEqual(loaded_verdict.status, "unresolved")
        self.assertEqual(loaded_verdict.reason, "evidence authenticity is not established")
        self.assertNotEqual(loaded_verdict.status, "reusable")
        trusted = replace(loaded, _in_process_trust=True)
        self.assertTrue(trusted.trusted_local)
        self.assertEqual(trusted.actual_coverage, None)
        self.assertEqual(trusted.assumptions, None)
        libraries = {item.name: item for item in trusted.dependencies}
        self.assertEqual(libraries["direct_shared_libraries"].status, "known_not_captured")
        projected = classify_request(
            trusted,
            _request(
                candidate_digest=trusted.candidate_digest,
                boundary_digest=trusted.boundary_digest,
                prover_digest=trusted.prover_digest,
                check_type=trusted.actual_check_type,
                timeout=trusted.timeout,
                required_coverage=None,
                assumptions=None,
                dependencies=trusted.dependencies,
                dependency_model=trusted.dependency_model,
                dependency_completeness=trusted.dependency_completeness,
            ),
        )
        self.assertEqual(projected.status, "unresolved")
        self.assertNotEqual(projected.status, "reusable")
        self.assertTrue(
            "unresolved dependencies" in projected.reason
            or "dependency completeness" in projected.reason
            or "unknown dependencies" in projected.reason
        )


class StrictJsonTests(unittest.TestCase):
    def test_duplicate_keys_in_stdout_are_unresolved(self):
        """Fails if a last-key-wins parse of contradictory keys authorizes reuse."""
        evidence = _contract_evidence(argv=_openshell_argv(_contract_evidence()))
        original = evidence.stdout
        top = '{"schema_version": 99, ' + original[1:]
        self.assertEqual(json.loads(top), json.loads(original))
        evidence.stdout = top
        verdict = classify_request(evidence, _contract_request(), _test_contracts())
        self.assertEqual(verdict.status, "unresolved")
        self.assertNotEqual(verdict.status, "reusable")
        nested = original.replace(
            '"coverage": {"domains": ',
            '"coverage": {"domains": ["nope"], "domains": ',
            1,
        )
        self.assertNotEqual(nested, original)
        self.assertEqual(json.loads(nested), json.loads(original))
        nested_evidence = _contract_evidence(argv=_openshell_argv(_contract_evidence()))
        nested_evidence.stdout = nested
        nested_verdict = classify_request(nested_evidence, _contract_request(), _test_contracts())
        self.assertEqual(nested_verdict.status, "unresolved")
        self.assertNotEqual(nested_verdict.status, "reusable")

    def test_duplicate_keys_in_loaded_evidence_are_unresolved(self):
        """Fails if a saved document with duplicate keys is trusted after load."""
        evidence = _contract_evidence(argv=_openshell_argv(_contract_evidence()))
        text = json.dumps(evidence_document(evidence))
        top = '{"evidence_schema_version": 0, ' + text[1:]
        self.assertEqual(json.loads(top)["evidence_schema_version"], 1)
        nested = text.replace(
            '"prover_output": {"schema_version": ',
            '"prover_output": {"schema_version": 9, "schema_version": ',
            1,
        )
        self.assertNotEqual(nested, text)
        self.assertEqual(json.loads(nested)["result"]["prover_output"]["schema_version"], 1)
        for label, body in (("top", top), ("nested", nested)):
            with self.subTest(label=label):
                directory = tempfile.mkdtemp()
                try:
                    path = Path(directory) / "evidence.json"
                    path.write_text(body, encoding="utf-8")
                    loaded = load_evidence(path)
                    self.assertIn("duplicate JSON key", loaded.parse_errors)
                    self.assertFalse(loaded.trusted_local)
                    denied = classify_request(loaded, _contract_request(), _test_contracts())
                    self.assertEqual(denied.status, "unresolved")
                    trusted = classify_request(
                        replace(loaded, _in_process_trust=True),
                        _contract_request(),
                        _test_contracts(),
                    )
                    self.assertEqual(trusted.status, "unresolved")
                    self.assertNotEqual(trusted.status, "reusable")
                finally:
                    shutil.rmtree(directory)

    def test_collector_rejects_duplicate_keys_in_captured_stdout(self):
        """Fails if the collector keeps a document parsed from contradictory keys."""
        raw = _contract_evidence().stdout
        captured = '{"result": "exceeds_boundary", ' + raw[1:]
        self.assertEqual(json.loads(captured)["result"], "within_boundary")
        interpreted = interpret_prover_output(captured.encode("utf-8"), b"", 0)
        self.assertIsNone(interpreted["document"])
        self.assertIn("duplicate JSON key", interpreted["parse_errors"])


class InvocationIntegrityTests(unittest.TestCase):
    def test_invalid_invocations_are_unresolved(self):
        """Fails if argument membership accepts a command the contract does not define."""
        evidence = _contract_evidence()
        valid = _openshell_argv(evidence)
        evidence.argv = valid
        accepted = classify_request(evidence, _contract_request(), _test_contracts())
        self.assertEqual(accepted.status, "reusable")
        swapped = list(valid)
        swapped[2], swapped[4] = swapped[4], swapped[2]
        misplaced = (
            valid[0],
            "check",
            evidence.candidate_snapshot,
            "--timeout",
            evidence.timeout,
            "--boundary",
            evidence.boundary_snapshot,
            "--output",
            "json",
        )
        wrong_timeout = valid[:-1] + ("9s", evidence.timeout)
        unexpected = valid + ("--extra",)
        for label, argv in (
            ("swapped", tuple(swapped)),
            ("misplaced", misplaced),
            ("timeout", wrong_timeout),
            ("unexpected", unexpected),
        ):
            with self.subTest(label=label):
                record = _contract_evidence(argv=argv)
                verdict = classify_request(record, _contract_request(), _test_contracts())
                self.assertEqual(verdict.status, "unresolved")
                self.assertEqual(verdict.reason, "snapshot execution is not recorded")
                self.assertNotEqual(verdict.status, "reusable")


class ContractIdentityTests(unittest.TestCase):
    def test_release_registry_keeps_every_revision_and_selects_the_latest(self):
        """Fails if a later revision replaces the historical registry entry."""
        import assurance.contracts as contracts

        revisions = [contract.revision for contract in DEFAULT_CONTRACTS]
        self.assertEqual(revisions, [1, 2, 3])
        self.assertEqual(
            {contract.builds[0].digest for contract in DEFAULT_CONTRACTS},
            {RELEASE_PROVER_DIGEST},
        )
        self.assertIsNone(contract_for_digest(PROVER, DEFAULT_CONTRACTS))
        selected = contract_for_digest(RELEASE_PROVER_DIGEST, DEFAULT_CONTRACTS)
        self.assertEqual(selected.revision, 3)
        historical = contracts.resolve_contract_revision(
            "openshell-policy-prover-0.1.12-aarch64-apple-darwin",
            1,
            DEFAULT_CONTRACTS,
        )
        self.assertIsNotNone(historical)
        self.assertEqual(historical.revision, 1)
        self.assertEqual(
            historical.content_digest,
            "bc06f9c27ce69bb78fcfd5c783550694a59d8d6259d723647a1c73737991b308",
        )
        self.assertEqual(
            historical.fingerprint,
            "2bfd7654c675b6156bca6bc250b70bce7ab04455406594bec313846072ffc32d",
        )
        positional = contracts.resolve_contract_revision(
            "openshell-policy-prover-0.1.12-aarch64-apple-darwin",
            2,
            DEFAULT_CONTRACTS,
        )
        self.assertEqual(
            positional.content_digest,
            "eae42c108c96e2ea3678d894402d09a47ec5bb7949dcf3386fdbe8ace267c066",
        )
        self.assertEqual(
            positional.fingerprint,
            "55ee7f117e377f8a5d7badebefe11f4370a6dff98c492f26bc300d838c4efcab",
        )
        self.assertEqual(
            selected.content_digest,
            "a428739a55a8523921414b95cf1c04d5b3b21fb310d75e1172faccbc6cdc5fc6",
        )
        self.assertEqual(
            selected.fingerprint,
            "0ca28994bef3a7505ef9d943ff91621c2f6b8310fa39777593f49a2c4ca87266",
        )
        self.assertNotEqual(historical.fingerprint, selected.fingerprint)
        self.assertNotEqual(historical.content_digest, selected.content_digest)
        self.assertNotEqual(positional.fingerprint, selected.fingerprint)
        self.assertEqual(historical.invocation, ())
        self.assertEqual(positional.invocation[1], ("literal", "check"))
        self.assertEqual(selected.invocation[1], ("literal", "check"))
        self.assertEqual(selected.dependencies.not_identified, ("dyld_shared_cache",))
        self.assertEqual(selected.reuse_eligibility, REUSE_REQUIRES_DEPENDENCY_CLOSURE)
        self.assertEqual(contracts.contract_content_digest(selected), selected.content_digest)
        again = contracts.contract_fingerprint(
            selected.contract_id,
            selected.revision,
            selected.content_digest,
        )
        self.assertEqual(again, selected.fingerprint)
        preimage = contracts.contract_fingerprint_preimage(
            selected.contract_id,
            selected.revision,
            selected.content_digest,
        )
        self.assertTrue(preimage.startswith(b"arcf-contract-fingerprint-v1\x00"))
        ambiguous = (
            selected.contract_id + str(selected.revision) + selected.content_digest
        ).encode("utf-8")
        self.assertNotEqual(hashlib.sha256(ambiguous).hexdigest(), selected.fingerprint)
        self.assertNotEqual(preimage, b"arcf-contract-fingerprint-v1\x00" + ambiguous)

    def test_reusable_verdict_resolves_to_the_selected_revision(self):
        """Fails if a reusable verdict can be traced only by its reason string."""
        import assurance.contracts as contracts

        evidence = _contract_evidence(argv=_openshell_argv(_contract_evidence()))
        verdict = classify_request(evidence, _contract_request(), _test_contracts())
        self.assertEqual(verdict.status, "reusable")
        self.assertTrue(verdict.contract_id)
        self.assertIsInstance(verdict.contract_revision, int)
        self.assertEqual(len(verdict.contract_content_digest), 64)
        self.assertEqual(len(verdict.contract_fingerprint), 64)
        self.assertEqual(verdict.prover_build_digest, evidence.prover_digest)
        resolved = contracts.resolve_contract_revision(
            verdict.contract_id,
            verdict.contract_revision,
            _test_contracts(),
        )
        self.assertIsNotNone(resolved)
        self.assertEqual(resolved.fingerprint, verdict.contract_fingerprint)
        self.assertEqual(resolved.content_digest, verdict.contract_content_digest)
        release = classify_request(
            _contract_evidence(
                prover_digest=RELEASE_PROVER_DIGEST,
                argv=_openshell_argv(_contract_evidence()),
            ),
            _contract_request(prover_digest=RELEASE_PROVER_DIGEST),
        )
        self.assertEqual(release.status, "unresolved")
        self.assertNotEqual(release.status, "reusable")
        self.assertEqual(release.reason, "unidentified material dependencies: dyld_shared_cache")
        self.assertEqual(release.contract_revision, 3)
        self.assertEqual(release.prover_build_digest, RELEASE_PROVER_DIGEST)
        historical = contracts.resolve_contract_revision(
            release.contract_id,
            1,
            DEFAULT_CONTRACTS,
        )
        self.assertNotEqual(historical.fingerprint, release.contract_fingerprint)
        self.assertEqual(
            contracts.resolve_contract_revision(
                release.contract_id,
                release.contract_revision,
                DEFAULT_CONTRACTS,
            ).fingerprint,
            release.contract_fingerprint,
        )


class DependencyClosureTests(unittest.TestCase):
    def test_release_contract_is_not_reusable_while_a_material_dependency_is_unidentified(self):
        """Fails if schema completeness authorizes reuse for the release contract."""
        evidence = _contract_evidence(prover_digest=RELEASE_PROVER_DIGEST)
        self.assertEqual(evidence.dependency_completeness, DEPENDENCY_COMPLETENESS_CLAIM)
        self.assertEqual(
            tuple(item.name for item in evidence.dependencies),
            (
                "child_environment",
                "dynamic_linker",
                "direct_shared_libraries",
                "sandbox_image",
                "gateway_configuration",
            ),
        )
        selected = contract_for_digest(RELEASE_PROVER_DIGEST, DEFAULT_CONTRACTS)
        acceptance = ContractAcceptance(
            fingerprint=selected.fingerprint,
            claim_scope=selected.acceptance.claim_scope,
            trusted_host=selected.acceptance.trusted_host,
            collector=selected.acceptance.collector,
        )
        self.assertEqual(acceptance.trusted_host, RELEASE_TRUSTED_HOST)
        self.assertEqual(acceptance.collector, COLLECTOR_ACCEPTANCE)
        verdict = classify_request(
            evidence,
            _contract_request(prover_digest=RELEASE_PROVER_DIGEST, contract_acceptance=acceptance),
        )
        self.assertEqual(verdict.status, "unresolved")
        self.assertEqual(verdict.reason, "unidentified material dependencies: dyld_shared_cache")
        self.assertNotEqual(verdict.status, "reusable")
        self.assertNotIn("dependency completeness", verdict.reason)

    def test_closed_schema_without_reuse_eligibility_is_unresolved(self):
        """Fails if an empty not_identified tuple is treated as eligibility."""
        ineligible = openshell_static_contract(
            PROVER,
            "test-openshell-policy-prover",
            not_identified=(),
        )
        self.assertEqual(ineligible.dependencies.not_identified, ())
        self.assertIsNone(ineligible.reuse_eligibility)
        verdict = classify_request(
            _contract_evidence(),
            _contract_request(),
            (ineligible,),
        )
        self.assertEqual(verdict.status, "unresolved")
        self.assertEqual(verdict.reason, "contract reuse is not eligible")
        self.assertNotEqual(verdict.status, "reusable")

    def test_synthetic_contract_with_an_unidentified_dependency_is_unresolved(self):
        """Fails if a caller-supplied contract can skip its own closure requirement."""
        open_contract = openshell_static_contract(
            PROVER,
            "test-openshell-policy-prover",
            not_identified=("dyld_shared_cache",),
            contract_schema_version=2,
            reuse_eligibility=REUSE_REQUIRES_DEPENDENCY_CLOSURE,
            acceptance=static_acceptance_requirements(SYNTHETIC_TRUSTED_HOST),
        )
        verdict = classify_request(
            _contract_evidence(),
            _contract_request(contract_acceptance=_acceptance_for(open_contract)),
            (open_contract,),
        )
        self.assertEqual(verdict.status, "unresolved")
        self.assertEqual(verdict.reason, "unidentified material dependencies: dyld_shared_cache")
        self.assertNotEqual(verdict.status, "reusable")


class ContractAcceptanceTests(unittest.TestCase):
    def test_missing_acceptance_is_unresolved_when_coverage_and_assumptions_are_none(self):
        """Fails if a null coverage or assumption field counts as accepting the contract."""
        request = _contract_request(contract_acceptance=None)
        self.assertIsNone(request.required_coverage)
        self.assertIsNone(request.assumptions)
        self.assertIsNone(request.contract_acceptance)
        verdict = classify_request(_contract_evidence(), request, _test_contracts())
        self.assertEqual(verdict.status, "unresolved")
        self.assertEqual(verdict.reason, "contract acceptance is missing")
        self.assertNotEqual(verdict.status, "reusable")

    def test_incompatible_and_ambiguous_acceptance_stay_unresolved(self):
        """Fails if a wrong fingerprint, a partial assumption, or two acceptances authorize reuse."""
        contract = _synthetic_contract()
        accepted = _acceptance_for(contract)
        wrong_fingerprint = ContractAcceptance(
            "ab" * 32,
            accepted.claim_scope,
            accepted.trusted_host,
            accepted.collector,
        )
        partial_host = ContractAcceptance(
            accepted.fingerprint,
            accepted.claim_scope,
            accepted.trusted_host[:-1],
            accepted.collector,
        )
        no_scope = ContractAcceptance(
            accepted.fingerprint,
            None,
            accepted.trusted_host,
            accepted.collector,
        )
        two_scopes = ContractAcceptance(
            accepted.fingerprint,
            (accepted.claim_scope, "run_specific"),
            accepted.trusted_host,
            accepted.collector,
        )
        listed_host = ContractAcceptance(
            accepted.fingerprint,
            accepted.claim_scope,
            list(accepted.trusted_host),
            accepted.collector,
        )
        cases = (
            ("fingerprint", wrong_fingerprint, "contract acceptance is incompatible"),
            ("partial", partial_host, "contract acceptance is incompatible"),
            ("none-scope", no_scope, "contract acceptance is incompatible"),
            ("two-scopes", two_scopes, "contract acceptance is ambiguous"),
            ("listed-host", listed_host, "contract acceptance is ambiguous"),
            ("two-acceptances", (accepted, accepted), "contract acceptance is ambiguous"),
        )
        for label, acceptance, reason in cases:
            with self.subTest(label=label):
                verdict = classify_request(
                    _contract_evidence(),
                    _contract_request(contract_acceptance=acceptance),
                    (contract,),
                )
                self.assertEqual(verdict.status, "unresolved")
                self.assertEqual(verdict.reason, reason)
                self.assertNotEqual(verdict.status, "reusable")

    def test_explicit_acceptance_of_the_synthetic_contract_is_reusable(self):
        """Fails if a fully specified synthetic contract rejects its own acceptance."""
        contract = _synthetic_contract()
        verdict = classify_request(
            _contract_evidence(),
            _contract_request(contract_acceptance=_acceptance_for(contract)),
            (contract,),
        )
        self.assertEqual(verdict.status, "reusable")
        self.assertEqual(verdict.contract_fingerprint, contract.fingerprint)
        self.assertIn("contract knowledge", verdict.reason)


class TypedDocumentTests(unittest.TestCase):
    def test_boolean_and_integer_contradictions_are_unresolved(self):
        """Fails if Python equality treats a JSON boolean as the stored integer."""
        exit_code = _contract_evidence()
        exit_stdout = exit_code.stdout.replace('"exit_code": 0', '"exit_code": false')
        self.assertEqual(json.loads(exit_stdout), exit_code.prover_document)
        exit_code.stdout = exit_stdout
        exit_verdict = classify_request(exit_code, _contract_request(), _test_contracts())
        self.assertEqual(exit_verdict.status, "unresolved")
        self.assertEqual(exit_verdict.reason, "prover document is not the captured stdout")
        self.assertNotEqual(exit_verdict.status, "reusable")

        schema = _contract_evidence()
        schema_stdout = schema.stdout.replace('"schema_version": 1', '"schema_version": true')
        self.assertEqual(json.loads(schema_stdout), schema.prover_document)
        schema.stdout = schema_stdout
        schema_verdict = classify_request(schema, _contract_request(), _test_contracts())
        self.assertEqual(schema_verdict.status, "unresolved")
        self.assertEqual(schema_verdict.reason, "prover document is not the captured stdout")
        self.assertNotEqual(schema_verdict.status, "reusable")

        nested = _contract_evidence()
        document = dict(nested.prover_document)
        coverage = dict(document["coverage"])
        coverage["closed"] = 1
        document["coverage"] = coverage
        nested.prover_document = document
        nested.stdout = json.dumps(document).replace('"closed": 1', '"closed": true')
        self.assertEqual(json.loads(nested.stdout), document)
        nested_verdict = classify_request(nested, _contract_request(), _test_contracts())
        self.assertEqual(nested_verdict.status, "unresolved")
        self.assertEqual(nested_verdict.reason, "prover document is not the captured stdout")
        self.assertNotEqual(nested_verdict.status, "reusable")

    def test_nonstandard_json_constants_are_rejected_without_crashing(self):
        """Fails if NaN or an infinity is accepted, or if malformed JSON raises."""
        for label, token in (("nan", "NaN"), ("infinity", "Infinity"), ("negative", "-Infinity")):
            with self.subTest(label=label):
                evidence = _contract_evidence()
                evidence.stdout = evidence.stdout.replace('"exit_code": 0', '"exit_code": ' + token)
                verdict = classify_request(evidence, _contract_request(), _test_contracts())
                self.assertEqual(verdict.status, "unresolved")
                self.assertEqual(
                    verdict.reason,
                    "prover document contains a non-standard JSON constant",
                )
                self.assertNotEqual(verdict.status, "reusable")
        for label, value in (
            ("infinity-field", float("inf")),
            ("negative-field", float("-inf")),
            ("nan-field", float("nan")),
        ):
            with self.subTest(label=label):
                evidence = _contract_evidence()
                document = dict(evidence.prover_document)
                coverage = dict(document["coverage"])
                coverage["closed"] = value
                document["coverage"] = coverage
                evidence.prover_document = document
                evidence.stdout = json.dumps(document)
                verdict = classify_request(evidence, _contract_request(), _test_contracts())
                self.assertEqual(verdict.status, "unresolved")
                self.assertEqual(
                    verdict.reason,
                    "prover document contains a non-standard JSON constant",
                )
        malformed = _contract_evidence()
        malformed.stdout = "{"
        verdict = classify_request(malformed, _contract_request(), _test_contracts())
        self.assertEqual(verdict.status, "unresolved")
        self.assertEqual(verdict.reason, "prover document is not the captured stdout")
        captured = '{"exit_code": Infinity}'
        interpreted = interpret_prover_output(captured.encode("utf-8"), b"", 0)
        self.assertIsNone(interpreted["document"])
        self.assertIn("stdout contains a non-standard JSON constant", interpreted["parse_errors"])


class RegistryIntegrityTests(unittest.TestCase):
    def test_inconsistent_identity_is_unresolved(self):
        """Fails if a contract is used when its stored digest or fingerprint was replaced."""
        contract = _synthetic_contract()
        for label, field in (("digest", "content_digest"), ("fingerprint", "fingerprint")):
            with self.subTest(label=label):
                damaged = replace(contract, **{field: "ab" * 32})
                verdict = classify_request(_contract_evidence(), _contract_request(), (damaged,))
                self.assertEqual(verdict.status, "unresolved")
                self.assertEqual(verdict.reason, "verification contract identity is inconsistent")
                self.assertEqual(verdict.contract_fingerprint, "")
                self.assertNotEqual(verdict.status, "reusable")
        boolean_revision = replace(contract, revision=True)
        verdict = classify_request(_contract_evidence(), _contract_request(), (boolean_revision,))
        self.assertEqual(verdict.status, "unresolved")
        self.assertEqual(verdict.reason, "verification contract schema is not valid")
        self.assertNotEqual(verdict.status, "reusable")
        verdict = classify_request(_contract_evidence(), _contract_request(), ("not-a-contract",))
        self.assertEqual(verdict.status, "unresolved")
        self.assertEqual(verdict.reason, "verification contract schema is not valid")

    def test_ambiguous_selection_and_conflicting_revisions_are_unresolved(self):
        """Fails if two contracts can be selected for one digest or one id and revision."""
        left = _synthetic_contract()
        right = openshell_static_contract(
            PROVER,
            "other-test-contract",
            not_identified=(),
            contract_schema_version=2,
            reuse_eligibility=REUSE_REQUIRES_DEPENDENCY_CLOSURE,
            acceptance=static_acceptance_requirements(SYNTHETIC_TRUSTED_HOST),
        )
        ambiguous = classify_request(
            _contract_evidence(),
            _contract_request(),
            (left, right),
        )
        self.assertEqual(ambiguous.status, "unresolved")
        self.assertEqual(ambiguous.reason, "verification contract selection is ambiguous")
        self.assertEqual(ambiguous.contract_id, "")
        self.assertNotEqual(ambiguous.status, "reusable")
        first = openshell_static_contract(
            PROVER,
            "test-openshell-policy-prover",
            revision=4,
            not_identified=(),
            contract_schema_version=2,
            reuse_eligibility=REUSE_REQUIRES_DEPENDENCY_CLOSURE,
            acceptance=static_acceptance_requirements(SYNTHETIC_TRUSTED_HOST),
        )
        second = openshell_static_contract(
            PROVER,
            "test-openshell-policy-prover",
            revision=4,
            not_identified=("dyld_shared_cache",),
            contract_schema_version=2,
            reuse_eligibility=REUSE_REQUIRES_DEPENDENCY_CLOSURE,
            acceptance=static_acceptance_requirements(RELEASE_TRUSTED_HOST),
        )
        self.assertEqual(first.revision, second.revision)
        self.assertEqual(first.contract_id, second.contract_id)
        self.assertNotEqual(first.fingerprint, second.fingerprint)
        conflict = classify_request(
            _contract_evidence(),
            _contract_request(contract_acceptance=_acceptance_for(first)),
            (first, second),
        )
        self.assertEqual(conflict.status, "unresolved")
        self.assertEqual(conflict.reason, "verification contract registry has conflicting revisions")
        self.assertNotEqual(conflict.status, "reusable")

    def test_selected_verdict_resolves_to_exactly_one_registry_entry(self):
        """Fails if a reusable verdict's revision is missing or duplicated."""
        import assurance.contracts as contracts

        contract = _synthetic_contract()
        verdict = classify_request(_contract_evidence(), _contract_request(), (contract,))
        self.assertEqual(verdict.status, "reusable")
        matches = [
            entry
            for entry in (contract,)
            if entry.contract_id == verdict.contract_id and entry.revision == verdict.contract_revision
        ]
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0].fingerprint, verdict.contract_fingerprint)
        resolved = contracts.resolve_contract_revision(
            verdict.contract_id,
            verdict.contract_revision,
            (contract,),
        )
        self.assertEqual(resolved.fingerprint, verdict.contract_fingerprint)


def _openshell_argv(evidence):
    return (
        evidence.prover_snapshot,
        "check",
        evidence.candidate_snapshot,
        "--boundary",
        evidence.boundary_snapshot,
        "--output",
        "json",
        "--timeout",
        evidence.timeout,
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
        "contract_acceptance": None,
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
        "exit_code": "captured",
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


def _synthetic_contract():
    """Fully specified fixture. It is not the release contract.

    not_identified is empty, reuse names dependency closure, and the
    acceptance statements are explicit. The digests are still fixtures.
    """

    return openshell_static_contract(
        PROVER,
        "test-openshell-policy-prover",
        not_identified=(),
        contract_schema_version=2,
        reuse_eligibility=REUSE_REQUIRES_DEPENDENCY_CLOSURE,
        acceptance=static_acceptance_requirements(SYNTHETIC_TRUSTED_HOST),
    )


def _test_contracts():
    return (_synthetic_contract(),)


def _acceptance_for(contract):
    requirements = contract.acceptance
    return ContractAcceptance(
        fingerprint=contract.fingerprint,
        claim_scope=requirements.claim_scope,
        trusted_host=requirements.trusted_host,
        collector=requirements.collector,
    )


def _contract_request(**overrides):
    values = {
        "required_coverage": None,
        "assumptions": None,
        "contract_acceptance": _acceptance_for(_synthetic_contract()),
    }
    values.update(overrides)
    return _request(**values)


def _contract_evidence(**overrides):
    """In-process record shaped for a static-domain contract.

    actual_coverage and assumptions stay missing unless a test overrides
    them. The dependency digests are fixtures.
    """

    document_supplied = "prover_document" in overrides
    stdout_supplied = "stdout" in overrides
    supplied_document = overrides.pop("prover_document", None)
    supplied_stdout = overrides.pop("stdout", None)
    provenance = {
        "actual_coverage": PROVENANCE_MISSING,
        "assumptions": PROVENANCE_MISSING,
        "prover_version": "reported_by_prover",
        "reported_coverage": "reported_by_prover",
    }
    provenance.update(overrides.pop("provenance", {}))
    if "environment" in overrides:
        environment = overrides.pop("environment")
    else:
        environment = {
            "prover_version_command": "openshell-prover 0.1.12",
            "prover_version_command_exit": 0,
        }
    if "integrity" in overrides:
        integrity = overrides.pop("integrity")
    else:
        integrity = {"executed_path_is_snapshot": True}
    argv_supplied = "argv" in overrides
    evidence = _evidence(
        reported_coverage=overrides.pop("reported_coverage", ("filesystem", "network_l4", "network_rest", "process", "landlock")),
        actual_coverage=overrides.pop("actual_coverage", None),
        assumptions=overrides.pop("assumptions", None),
        environment=environment,
        integrity=integrity,
        provenance=provenance,
        **overrides,
    )
    if not argv_supplied:
        evidence.argv = _openshell_argv(evidence)
    if document_supplied:
        document = supplied_document
    else:
        reported = evidence.reported_coverage
        domains = list(reported) if isinstance(reported, (tuple, list)) else [
            "filesystem",
            "network_l4",
            "network_rest",
            "process",
            "landlock",
        ]
        document = {
            "schema_version": 1,
            "prover_version": evidence.prover_version,
            "check": evidence.actual_check_type,
            "result": evidence.parsed_outcome,
            "exit_code": evidence.exit_code,
            "coverage": {"domains": domains},
            "inputs": {
                "candidate": evidence.candidate_snapshot,
                "boundary": evidence.boundary_snapshot,
            },
        }
    if stdout_supplied:
        stdout = supplied_stdout
    else:
        stdout = json.dumps(document) if isinstance(document, dict) else ""
    evidence.prover_document = document
    evidence.stdout = stdout
    return evidence
