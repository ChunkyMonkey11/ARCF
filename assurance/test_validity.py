"""Synthetic evidence validity checks.

These tests fail if formal reuse follows filenames, if missing metadata is
treated as a mismatch or as a match, or if a returned hash restores runtime
evidence.
"""

import unittest

from assurance.tracker import (
    CommandMark,
    FormalCheck,
    LogEvent,
    Missing,
    Receipt,
    classify_formal,
    classify_runtime,
    reload_windows,
    retain_formal_checks,
)

CANDIDATE = "candidate-digest"
BOUNDARY = "boundary-digest"
PROVER = "prover-digest"
COVERAGE = ("filesystem", "network_l4", "network_rest", "process", "landlock")
ASSUMPTIONS = ("path-resolution-matches",)


def _formal(source, **overrides):
    recorded = {
        "candidate_digest",
        "boundary_digest",
        "prover_digest",
        "check_type",
        "coverage",
        "assumptions",
    }
    values = {
        "result": "within_boundary",
        "candidate": "candidate.yaml",
        "boundary": "boundary.yaml",
        "candidate_digest": CANDIDATE,
        "boundary_digest": BOUNDARY,
        "prover_digest": PROVER,
        "prover_name": "openshell-prover",
        "prover_version": "0.1.12",
        "check_type": "boundary",
        "coverage": COVERAGE,
        "assumptions": ASSUMPTIONS,
    }
    values.update(overrides)
    if "recorded_fields" in values:
        recorded = values.pop("recorded_fields")
    return FormalCheck(
        sandbox=Missing("synthetic formal evidence names no sandbox"),
        stage="synthetic",
        source=source,
        when=None,
        recorded_fields=frozenset(recorded),
        **values,
    )


def _runtime(source, outcome, **overrides):
    recorded = {"sandbox_id", "policy_generation", "effective_hash"}
    values = {
        "sandbox_id": "sandbox-1",
        "sandbox_name": "same-name",
        "policy_generation": "2",
        "effective_hash": "hash-a",
    }
    values.update(overrides)
    if "recorded_fields" in values:
        recorded = values.pop("recorded_fields")
    return {
        "source": source,
        "outcome": outcome,
        "sandbox_id": values["sandbox_id"],
        "sandbox_name": values["sandbox_name"],
        "policy_generation": values["policy_generation"],
        "effective_hash": values["effective_hash"],
        "hash_returned": values.get("hash_returned", False),
        "recorded_fields": frozenset(recorded),
    }


class FormalReuseTests(unittest.TestCase):
    def test_matching_recorded_inputs_are_reusable_under_different_filenames(self):
        """Fails if a different candidate path blocks reuse when the content digests match."""
        evidence = _formal("first.json", candidate="left.yaml", boundary="old-boundary.yaml")
        question = _formal("second.json", candidate="right.yaml", boundary="new-boundary.yaml")
        verdict = classify_formal(evidence, question)
        self.assertEqual(verdict.outcome, "within_boundary")
        self.assertEqual(verdict.status, "reusable")
        self.assertEqual(verdict.basis, "recorded")

    def test_identical_filenames_with_different_content_are_stale(self):
        """Fails if the same relative path is treated as the same policy content."""
        evidence = _formal("first.json", candidate="policy.yaml", candidate_digest="digest-a")
        question = _formal("second.json", candidate="policy.yaml", candidate_digest="digest-b")
        verdict = classify_formal(evidence, question)
        self.assertEqual(verdict.outcome, "within_boundary")
        self.assertEqual(verdict.status, "stale")
        self.assertIn("candidate content", verdict.reason)

    def test_missing_assumptions_are_unresolved_when_nothing_conflicts(self):
        """Fails if absent assumptions are invented, or if absence is called a mismatch."""
        evidence = _formal(
            "evidence.json",
            assumptions=Missing("no assumptions in this prover result"),
            recorded_fields=frozenset(
                {
                    "candidate_digest",
                    "boundary_digest",
                    "prover_digest",
                    "check_type",
                    "coverage",
                }
            ),
        )
        question = _formal("question.json")
        verdict = classify_formal(evidence, question)
        self.assertEqual(verdict.status, "unresolved")
        self.assertIn("assumptions", verdict.reason)
        self.assertNotIn("differs", verdict.reason)

    def test_missing_digest_is_unresolved_even_when_filenames_differ(self):
        """Fails if a filename change is used as a content mismatch when no digest was recorded."""
        evidence = _formal(
            "evidence.json",
            candidate="one.yaml",
            candidate_digest=Missing("no candidate content digest recorded"),
            recorded_fields=frozenset(
                {"boundary_digest", "prover_digest", "check_type", "coverage", "assumptions"}
            ),
        )
        question = _formal("question.json", candidate="other.yaml")
        verdict = classify_formal(evidence, question)
        self.assertEqual(verdict.status, "unresolved")
        self.assertIn("candidate content", verdict.reason)

    def test_version_without_prover_digest_or_name_is_not_reusable(self):
        """Fails if a version string alone is accepted as prover identity."""
        evidence = _formal(
            "evidence.json",
            prover_digest=Missing("no prover digest recorded"),
            prover_name=Missing("no prover name recorded"),
            recorded_fields=frozenset(
                {
                    "candidate_digest",
                    "boundary_digest",
                    "prover_version",
                    "check_type",
                    "coverage",
                    "assumptions",
                }
            ),
        )
        question = _formal("question.json")
        verdict = classify_formal(evidence, question)
        self.assertEqual(verdict.status, "unresolved")
        self.assertIn("prover", verdict.reason)

    def test_name_and_version_can_identify_the_prover_when_no_digest_was_recorded(self):
        """Fails if a recorded prover name and version are rejected in the absence of a digest."""
        recorded = frozenset(
            {
                "candidate_digest",
                "boundary_digest",
                "prover_name",
                "prover_version",
                "check_type",
                "coverage",
                "assumptions",
            }
        )
        evidence = _formal("evidence.json", recorded_fields=recorded)
        question = _formal("question.json", recorded_fields=recorded)
        verdict = classify_formal(evidence, question)
        self.assertEqual(verdict.status, "reusable")

    def test_coverage_mismatch_is_stale(self):
        """Fails if a different recorded coverage set is ignored."""
        evidence = _formal("evidence.json", coverage=("filesystem",))
        question = _formal("question.json", coverage=COVERAGE)
        verdict = classify_formal(evidence, question)
        self.assertEqual(verdict.status, "stale")
        self.assertIn("coverage", verdict.reason)

    def test_error_inconclusive_and_unsupported_are_not_reusable(self):
        """Fails if a non-verdict prover result is reused as successful verification."""
        question = _formal("question.json")
        for outcome in ("error", "inconclusive", "unsupported"):
            evidence = _formal("evidence.json", result=outcome)
            verdict = classify_formal(evidence, question)
            self.assertEqual(verdict.outcome, outcome)
            self.assertEqual(verdict.status, "unresolved")

    def test_conflicting_outcomes_on_the_same_inputs_stay_unresolved(self):
        """Fails if the first of two disagreeing verdicts is kept as reusable."""
        evidence = _formal("first.json", result="within_boundary")
        question = _formal(
            "second.json",
            result="exceeds_boundary",
            recorded_fields=frozenset(
                {
                    "result",
                    "candidate_digest",
                    "boundary_digest",
                    "prover_digest",
                    "check_type",
                    "coverage",
                    "assumptions",
                }
            ),
        )
        verdict = classify_formal(evidence, question)
        self.assertEqual(verdict.outcome, "within_boundary")
        self.assertEqual(verdict.status, "unresolved")
        self.assertIn("conflict", verdict.reason)
        kept = retain_formal_checks((evidence, question))
        self.assertEqual([item.result for item in kept], ["within_boundary", "exceeds_boundary"])

    def test_inferred_digest_is_not_recorded_identity(self):
        """Fails if a digest supplied beside the record, but not recorded by it, authorizes reuse."""
        evidence = _formal(
            "evidence.json",
            candidate_digest="fabricated",
            recorded_fields=frozenset(
                {"boundary_digest", "prover_digest", "check_type", "coverage", "assumptions"}
            ),
        )
        question = _formal("question.json", candidate_digest="fabricated")
        verdict = classify_formal(evidence, question)
        self.assertEqual(verdict.status, "unresolved")
        self.assertEqual(verdict.basis, "recorded")


class RuntimeReuseTests(unittest.TestCase):
    def test_recreated_sandbox_with_the_same_name_and_hash_is_stale(self):
        """Fails if a new sandbox id inherits evidence because the name and hash match."""
        evidence = _runtime("before.txt", "http_200", sandbox_id="id-old")
        subject = _runtime("after.txt", "http_200", sandbox_id="id-new")
        verdict = classify_runtime(evidence, subject)
        self.assertEqual(verdict.outcome, "http_200")
        self.assertEqual(verdict.status, "stale")
        self.assertIn("sandbox id", verdict.reason)

    def test_aba_generation_change_does_not_restore_runtime_evidence(self):
        """Fails if evidence from an earlier generation becomes applicable when the hash returns."""
        evidence = _runtime("attached.txt", "http_200", policy_generation="2", effective_hash="hash-a")
        subject = _runtime(
            "detached.txt",
            "connect_denied",
            policy_generation="5",
            effective_hash="hash-a",
            hash_returned=True,
        )
        verdict = classify_runtime(evidence, subject)
        self.assertEqual(verdict.outcome, "http_200")
        self.assertEqual(verdict.status, "stale")
        self.assertIn("returned", verdict.reason)

    def test_hash_return_without_generation_is_unresolved(self):
        """Fails if a returned hash alone restores runtime evidence."""
        evidence = _runtime(
            "attached.txt",
            "http_200",
            recorded_fields=frozenset({"sandbox_id", "effective_hash"}),
        )
        subject = _runtime(
            "detached.txt",
            "connect_denied",
            recorded_fields=frozenset({"sandbox_id", "effective_hash"}),
            hash_returned=True,
        )
        verdict = classify_runtime(evidence, subject)
        self.assertEqual(verdict.status, "unresolved")
        self.assertIn("returned", verdict.reason)

    def test_sandbox_name_alone_does_not_decide_applicability(self):
        """Fails if equal sandbox names, without sandbox ids, are treated as a mismatch or a reuse."""
        evidence = _runtime(
            "one.txt",
            "connect_denied",
            sandbox_name="arcf-example",
            recorded_fields=frozenset({"sandbox_name"}),
        )
        subject = _runtime(
            "two.txt",
            "http_200",
            sandbox_name="arcf-example",
            recorded_fields=frozenset({"sandbox_name"}),
        )
        verdict = classify_runtime(evidence, subject)
        self.assertEqual(verdict.status, "unresolved")
        self.assertNotEqual(verdict.status, "reusable")

    def test_conflicting_runtime_outcomes_in_one_window_are_preserved(self):
        """Fails if two recorded outcomes for one sandbox id and generation collapse to the first."""
        allowed = _runtime("allow.txt", "http_200")
        denied = _runtime("deny.txt", "connect_denied")
        verdict = classify_runtime(allowed, denied)
        self.assertEqual(verdict.status, "unresolved")
        self.assertIn("conflict", verdict.reason)
        self.assertEqual(
            retain_formal_checks((allowed["outcome"], denied["outcome"])),
            ("http_200", "connect_denied"),
        )


class ReceiptWindowTests(unittest.TestCase):
    def test_detach_receipt_outside_the_command_window_is_not_attached_by_index(self):
        """Fails if receipts are zipped to detach commands by list position."""
        commands = [
            CommandMark("sandbox", "first", 10.0, "detach_begin", "begin-first"),
            CommandMark("sandbox", "second", 30.0, "detach_begin", "begin-second"),
        ]
        events = [
            LogEvent("sandbox", 20.0, "reload", "log", policy_hash="hash-a"),
            LogEvent("sandbox", 21.0, "stale_generation", "log", captured_generation="1", current_generation="2"),
            LogEvent("sandbox", 40.0, "reload", "log", policy_hash="hash-a"),
            LogEvent("sandbox", 41.0, "stale_generation", "log", captured_generation="3", current_generation="4"),
        ]
        receipts = [
            Receipt("sandbox", "late-a", 50.0, "detach", "hash-a", "complete", "receipt-a", "id-1"),
            Receipt("sandbox", "late-b", 70.0, "detach", "hash-a", "complete", "receipt-b", "id-1"),
        ]
        findings = reload_windows(commands, events, [], receipts)
        self.assertEqual(len(findings), 2)
        for finding in findings:
            self.assertIsInstance(finding.control_plane_outcome, Missing)

    def test_detach_receipt_recorded_inside_the_command_window_keeps_its_outcome(self):
        """Fails if a receipt timestamped inside the detach window is dropped."""
        commands = [CommandMark("sandbox", "only", 10.0, "detach_begin", "begin")]
        events = [
            LogEvent("sandbox", 20.0, "reload", "log", policy_hash="hash-a"),
            LogEvent("sandbox", 21.0, "stale_generation", "log", captured_generation="1", current_generation="2"),
        ]
        receipts = [
            Receipt("sandbox", "only", 15.0, "detach", "hash-a", "complete", "receipt", "id-1"),
        ]
        findings = reload_windows(commands, events, [], receipts)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].control_plane_outcome, "complete")


if __name__ == "__main__":
    unittest.main()
