"""Synthetic evidence validity checks.

These tests fail if formal reuse follows filenames, if missing metadata is
treated as a mismatch or as a match, or if a returned hash restores runtime
evidence.
"""

import unittest

from assurance.replay import _runtime_probes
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

CANDIDATE = "11" * 32
BOUNDARY = "22" * 32
PROVER = "a" * 64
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
        "result",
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
        "established_fields": frozenset(values.get("established_fields", ())),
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
        evidence = _formal("first.json", candidate="policy.yaml", candidate_digest="33" * 32)
        question = _formal("second.json", candidate="policy.yaml", candidate_digest="44" * 32)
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

    def test_name_and_version_without_a_prover_digest_are_not_reusable(self):
        """Fails if a recorded prover name and version authorize reuse without a prover digest."""
        recorded = frozenset(
            {
                "candidate_digest",
                "boundary_digest",
                "prover_name",
                "prover_version",
                "check_type",
                "coverage",
                "assumptions",
                "result",
            }
        )
        evidence = _formal("evidence.json", recorded_fields=recorded)
        question = _formal("question.json", recorded_fields=recorded)
        verdict = classify_formal(evidence, question)
        self.assertEqual(verdict.status, "unresolved")
        self.assertNotEqual(verdict.status, "reusable")
        self.assertIn("prover", verdict.reason)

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

    def test_assumption_mapping_values_are_not_discarded(self):
        """Fails if two mappings that share keys compare equal after their values are dropped."""
        evidence = _formal("evidence.json", assumptions={"network_mode": "enforce"})
        question = _formal("question.json", assumptions={"network_mode": "audit"})
        verdict = classify_formal(evidence, question)
        self.assertEqual(verdict.status, "stale")
        self.assertIn("assumptions", verdict.reason)

    def test_replay_digest_does_not_authorize_formal_reuse(self):
        """Fails if a digest computed at replay is treated as the digest bound to the verification."""
        recorded = frozenset(
            {
                "result",
                "prover_digest",
                "check_type",
                "coverage",
                "assumptions",
            }
        )
        digest = "ab" * 32
        evidence = _formal(
            "evidence.json",
            candidate_digest=digest,
            boundary_digest=digest,
            prover_digest=digest,
            recorded_fields=recorded,
            established_fields=frozenset({"candidate_digest", "boundary_digest"}),
        )
        question = _formal(
            "question.json",
            candidate_digest=digest,
            boundary_digest=digest,
            prover_digest=digest,
            recorded_fields=recorded,
            established_fields=frozenset({"candidate_digest", "boundary_digest"}),
        )
        verdict = classify_formal(evidence, question)
        self.assertEqual(verdict.status, "unresolved")
        self.assertNotEqual(verdict.status, "reusable")
        self.assertNotIn("confirmed mismatch", verdict.reason)

    def test_replay_digest_mismatch_is_not_a_confirmed_historical_mismatch(self):
        """Fails if a replay-time byte difference is reported as a confirmed historical mismatch."""
        recorded = frozenset(
            {
                "result",
                "prover_digest",
                "check_type",
                "coverage",
                "assumptions",
            }
        )
        evidence = _formal(
            "evidence.json",
            candidate_digest="aa" * 32,
            boundary_digest="bb" * 32,
            prover_digest="ee" * 32,
            recorded_fields=recorded,
            established_fields=frozenset({"candidate_digest", "boundary_digest"}),
        )
        question = _formal(
            "question.json",
            candidate_digest="cc" * 32,
            boundary_digest="dd" * 32,
            prover_digest="ee" * 32,
            recorded_fields=recorded,
            established_fields=frozenset({"candidate_digest", "boundary_digest"}),
        )
        verdict = classify_formal(evidence, question)
        self.assertEqual(verdict.status, "unresolved")
        self.assertNotEqual(verdict.status, "stale")
        self.assertNotIn("confirmed mismatch", verdict.reason)

    def test_outcome_absent_from_recorded_fields_does_not_authorize_reuse(self):
        """Fails if an outcome that was not recorded on the evidence authorizes reuse."""
        recorded = frozenset(
            {
                "candidate_digest",
                "boundary_digest",
                "prover_digest",
                "check_type",
                "coverage",
                "assumptions",
            }
        )
        evidence = _formal("evidence.json", recorded_fields=recorded)
        question = _formal("question.json", recorded_fields=recorded)
        self.assertNotIn("result", evidence.recorded_fields)
        verdict = classify_formal(evidence, question)
        self.assertEqual(verdict.status, "unresolved")
        self.assertIn("outcome", verdict.reason)

    def test_empty_prover_digest_is_not_a_valid_identity(self):
        """Fails if an empty prover digest is accepted as cryptographic identity."""
        recorded = frozenset(
            {
                "result",
                "candidate_digest",
                "boundary_digest",
                "prover_digest",
                "check_type",
                "coverage",
                "assumptions",
            }
        )
        evidence = _formal("evidence.json", prover_digest="", recorded_fields=recorded)
        question = _formal("question.json", prover_digest="", recorded_fields=recorded)
        verdict = classify_formal(evidence, question)
        self.assertEqual(verdict.status, "unresolved")
        self.assertNotEqual(verdict.status, "reusable")
        self.assertIn("prover", verdict.reason)

    def test_non_cryptographic_prover_digest_is_not_a_valid_identity(self):
        """Fails if a prover digest that is not a SHA-256 digest authorizes reuse."""
        recorded = frozenset(
            {
                "result",
                "candidate_digest",
                "boundary_digest",
                "prover_digest",
                "check_type",
                "coverage",
                "assumptions",
            }
        )
        evidence = _formal(
            "evidence.json", prover_digest="prover-digest", recorded_fields=recorded
        )
        question = _formal(
            "question.json", prover_digest="prover-digest", recorded_fields=recorded
        )
        verdict = classify_formal(evidence, question)
        self.assertEqual(verdict.status, "unresolved")
        self.assertNotEqual(verdict.status, "reusable")

    def test_empty_candidate_and_boundary_digests_are_not_reusable(self):
        """Fails if an empty recorded content digest compares as a match."""
        evidence = _formal("evidence.json", candidate_digest="", boundary_digest="")
        question = _formal("question.json", candidate_digest="", boundary_digest="")
        verdict = classify_formal(evidence, question)
        self.assertEqual(verdict.status, "unresolved")
        self.assertNotEqual(verdict.status, "reusable")
        self.assertIn("candidate content", verdict.reason)
        self.assertIn("boundary content", verdict.reason)
        self.assertNotIn("confirmed mismatch", verdict.reason)

    def test_invalid_content_digests_are_not_a_confirmed_mismatch(self):
        """Fails if a non-SHA-256 content digest is compared as recorded policy content."""
        evidence = _formal(
            "evidence.json",
            candidate_digest="digest-a",
            boundary_digest="AB" * 32,
        )
        question = _formal(
            "question.json",
            candidate_digest="digest-b",
            boundary_digest="cd" * 31,
        )
        try:
            verdict = classify_formal(evidence, question)
        except (TypeError, ValueError) as error:
            self.fail(f"classifier raised {error!r}")
        self.assertEqual(verdict.status, "unresolved")
        self.assertNotEqual(verdict.status, "stale")
        self.assertNotEqual(verdict.status, "reusable")
        self.assertNotIn("confirmed mismatch", verdict.reason)

    def test_malformed_coverage_does_not_crash_or_authorize_reuse(self):
        """Fails if a coverage value that is not a domain list raises or compares equal."""
        evidence = _formal("evidence.json", coverage={"filesystem": True})
        question = _formal("question.json", coverage=1)
        try:
            verdict = classify_formal(evidence, question)
        except (TypeError, ValueError) as error:
            self.fail(f"classifier raised {error!r}")
        self.assertEqual(verdict.status, "unresolved")
        self.assertNotEqual(verdict.status, "reusable")
        self.assertIn("coverage", verdict.reason)
        self.assertNotIn("confirmed mismatch", verdict.reason)

    def test_malformed_check_type_does_not_crash_or_authorize_reuse(self):
        """Fails if a check type that is not a non-empty string raises or compares equal."""
        evidence = _formal("evidence.json", check_type=["boundary"])
        question = _formal("question.json", check_type="")
        try:
            verdict = classify_formal(evidence, question)
        except (TypeError, ValueError) as error:
            self.fail(f"classifier raised {error!r}")
        self.assertEqual(verdict.status, "unresolved")
        self.assertNotEqual(verdict.status, "reusable")
        self.assertIn("check type", verdict.reason)
        self.assertNotIn("confirmed mismatch", verdict.reason)

    def test_both_outcome_fields_are_rejected(self):
        """Fails if result and outcome are both recorded and the result field alone authorizes reuse."""
        recorded = frozenset(
            {
                "result",
                "outcome",
                "candidate_digest",
                "boundary_digest",
                "prover_digest",
                "check_type",
                "coverage",
                "assumptions",
            }
        )
        evidence = _formal("evidence.json", result="within_boundary", recorded_fields=recorded)
        evidence.outcome = "within_boundary"
        question = _formal("question.json", result="within_boundary", recorded_fields=recorded)
        question.outcome = "exceeds_boundary"
        verdict = classify_formal(evidence, question)
        self.assertEqual(verdict.status, "unresolved")
        self.assertNotEqual(verdict.status, "reusable")
        self.assertIn("outcome", verdict.reason)

    def test_outcome_comparison_uses_the_one_recorded_field(self):
        """Fails if a recorded outcome is ignored in favor of the other outcome field."""
        recorded = frozenset(
            {
                "outcome",
                "candidate_digest",
                "boundary_digest",
                "prover_digest",
                "check_type",
                "coverage",
                "assumptions",
            }
        )
        evidence = _formal("evidence.json", result="within_boundary", recorded_fields=recorded)
        evidence.outcome = "within_boundary"
        question = _formal("question.json", result="within_boundary", recorded_fields=recorded)
        question.outcome = "exceeds_boundary"
        verdict = classify_formal(evidence, question)
        self.assertEqual(verdict.status, "unresolved")
        self.assertNotEqual(verdict.status, "reusable")
        self.assertIn("outcome", verdict.reason)

    def test_malformed_assumptions_do_not_crash_the_classifier(self):
        """Fails if an assumption that is not a mapping, sequence, or string raises."""
        evidence = _formal("evidence.json", assumptions=1)
        question = _formal("question.json", assumptions=None)
        try:
            verdict = classify_formal(evidence, question)
        except (TypeError, ValueError) as error:
            self.fail(f"classifier raised {error!r}")
        self.assertEqual(verdict.status, "unresolved")
        self.assertIn("assumptions", verdict.reason)

    def test_established_only_coverage_does_not_authorize_reuse(self):
        """Fails if coverage established after the verification authorizes reuse or a confirmed mismatch."""
        self._assert_recorded_provenance("coverage", ("filesystem",))

    def test_established_only_check_type_does_not_authorize_reuse(self):
        """Fails if a check type established after the verification authorizes reuse or a confirmed mismatch."""
        self._assert_recorded_provenance("check_type", "equivalence")

    def test_established_only_assumptions_do_not_authorize_reuse(self):
        """Fails if assumptions established after the verification authorize reuse or a confirmed mismatch."""
        self._assert_recorded_provenance("assumptions", ("other-assumption",))

    def test_malformed_provenance_metadata_does_not_crash_or_authorize_reuse(self):
        """Fails if a bad recorded_fields or established_fields value raises or authorizes reuse."""
        required = (
            "candidate_digest",
            "boundary_digest",
            "prover_digest",
            "check_type",
            "coverage",
            "assumptions",
            "result",
        )
        name_text = " ".join(required)
        malformed = (
            1,
            name_text,
            {name: True for name in required},
            required + (1,),
            b"coverage",
        )
        for bad in malformed:
            for differ in (False, True):
                with self.subTest(recorded_fields=type(bad).__name__, differ=differ):
                    evidence = _formal("evidence.json")
                    question = _formal("question.json")
                    if differ:
                        question.candidate_digest = "33" * 32
                    evidence.recorded_fields = bad
                    evidence.established_fields = bad
                    question.recorded_fields = bad
                    question.established_fields = bad
                    try:
                        verdict = classify_formal(evidence, question)
                    except (TypeError, ValueError, AttributeError) as error:
                        self.fail(f"classifier raised {error!r}")
                    self.assertEqual(verdict.status, "unresolved")
                    self.assertNotEqual(verdict.status, "reusable")
                    self.assertNotEqual(verdict.status, "stale")
                    self.assertNotIn("confirmed mismatch", verdict.reason)
        evidence = _formal("evidence.json")
        question = _formal("question.json")
        evidence.recorded_fields = list(required)
        question.recorded_fields = tuple(required)
        evidence.established_fields = 1
        question.established_fields = "coverage"
        verdict = classify_formal(evidence, question)
        self.assertEqual(verdict.status, "reusable")
        self.assertEqual(verdict.basis, "recorded")
        self.assertEqual(verdict.outcome, "within_boundary")

    def test_applicability_remains_separate_from_verification_outcome(self):
        """Fails if the prover outcome text is used as the applicability verdict."""
        evidence = _with_provenance("evidence.json", "coverage", "established")
        question = _with_provenance("question.json", "coverage", "established")
        verdict = classify_formal(evidence, question)
        self.assertEqual(verdict.outcome, "within_boundary")
        self.assertEqual(verdict.status, "unresolved")
        self.assertNotEqual(verdict.status, verdict.outcome)
        for outcome in ("error", "unsupported", "inconclusive"):
            failed = classify_formal(
                _formal("evidence.json", result=outcome),
                _formal("question.json", result=outcome),
            )
            self.assertEqual(failed.outcome, outcome)
            self.assertEqual(failed.status, "unresolved")
            self.assertNotEqual(failed.status, "reusable")
        exceeded = classify_formal(
            _formal("evidence.json", result="exceeds_boundary"),
            _formal("question.json", result="exceeds_boundary"),
        )
        self.assertEqual(exceeded.outcome, "exceeds_boundary")
        self.assertEqual(exceeded.status, "reusable")
        self.assertNotEqual(exceeded.status, exceeded.outcome)
        runtime = classify_runtime(
            _runtime("before.txt", "http_200"),
            _runtime("after.txt", "http_200"),
        )
        self.assertEqual(runtime.outcome, "http_200")
        self.assertNotEqual(runtime.status, "reusable")
        self.assertEqual(runtime.reason, "runtime evidence is not reused")

    def _assert_recorded_provenance(self, field, other_value):
        label = {
            "coverage": "coverage",
            "check_type": "check type",
            "assumptions": "assumptions",
        }[field]
        cases = (
            ("evidence established only, values match", "established", "recorded", {}, "unresolved"),
            ("subject established only, values match", "recorded", "established", {}, "unresolved"),
            ("both established, values match", "established", "established", {}, "unresolved"),
            ("both absent, values match", "absent", "absent", {}, "unresolved"),
            (
                "both established, values differ",
                "established",
                "established",
                {"question": {field: other_value}},
                "unresolved",
            ),
            (
                "both absent, values differ",
                "absent",
                "absent",
                {"question": {field: other_value}},
                "unresolved",
            ),
            (
                "evidence established only, values differ",
                "established",
                "recorded",
                {"evidence": {field: other_value}},
                "unresolved",
            ),
            (
                "subject established only, values differ",
                "recorded",
                "established",
                {"question": {field: other_value}},
                "unresolved",
            ),
            ("recorded values match", "recorded", "recorded", {}, "reusable"),
            (
                "recorded values differ",
                "recorded",
                "recorded",
                {"question": {field: other_value}},
                "stale",
            ),
            (
                "established difference with a recorded digest mismatch",
                "established",
                "established",
                {
                    "evidence": {field: other_value, "candidate_digest": "33" * 32},
                    "question": {"candidate_digest": "44" * 32},
                },
                "stale",
            ),
        )
        for name, evidence_provenance, question_provenance, sides, expected in cases:
            with self.subTest(condition=name):
                evidence = _with_provenance(
                    "evidence.json",
                    field,
                    evidence_provenance,
                    **sides.get("evidence", {}),
                )
                question = _with_provenance(
                    "question.json",
                    field,
                    question_provenance,
                    **sides.get("question", {}),
                )
                try:
                    verdict = classify_formal(evidence, question)
                except (TypeError, ValueError) as error:
                    self.fail(f"classifier raised {error!r}")
                self.assertEqual(verdict.outcome, "within_boundary")
                self.assertEqual(verdict.status, expected)
                self.assertNotEqual(verdict.basis, "established")
                if expected == "reusable":
                    self.assertEqual(verdict.basis, "recorded")
                    self.assertEqual(verdict.reason, "recorded formal inputs match")
                elif expected == "stale":
                    self.assertEqual(verdict.basis, "recorded")
                    self.assertIn("confirmed mismatch", verdict.reason)
                    if name.startswith("established difference"):
                        self.assertIn("candidate content", verdict.reason)
                        self.assertNotIn(label, verdict.reason)
                    else:
                        self.assertIn(label, verdict.reason)
                else:
                    self.assertIn(label, verdict.reason)
                    self.assertNotIn("confirmed mismatch", verdict.reason)
                    self.assertNotEqual(verdict.status, "reusable")
                    self.assertNotEqual(verdict.status, "stale")


def _runtime_provenance(source, outcome, field, provenance, isolate=False, **overrides):
    recorded = {"sandbox_id", "policy_generation"}
    established = set()
    if isolate:
        recorded = {field}
    if provenance == "established":
        recorded.discard(field)
        established.add(field)
    elif provenance == "absent":
        recorded.discard(field)
    elif provenance != "recorded":
        raise AssertionError(provenance)
    return _runtime(
        source,
        outcome,
        recorded_fields=frozenset(recorded),
        established_fields=frozenset(established),
        **overrides,
    )


def _with_provenance(source, field, provenance, **overrides):
    recorded = {
        "candidate_digest",
        "boundary_digest",
        "prover_digest",
        "check_type",
        "coverage",
        "assumptions",
        "result",
    }
    established = set()
    if provenance == "established":
        recorded.remove(field)
        established.add(field)
    elif provenance == "absent":
        recorded.remove(field)
    elif provenance != "recorded":
        raise AssertionError(provenance)
    return _formal(
        source,
        recorded_fields=frozenset(recorded),
        established_fields=frozenset(established),
        **overrides,
    )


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

    def test_established_only_runtime_identity_does_not_authorize_stale(self):
        """Fails if a sandbox id or generation established later confirms a mismatch."""
        for field, other in (("sandbox_id", "id-new"), ("policy_generation", "9")):
            for evidence_where, subject_where in (
                ("established", "established"),
                ("established", "recorded"),
                ("recorded", "established"),
                ("absent", "absent"),
            ):
                with self.subTest(field=field, evidence=evidence_where, subject=subject_where, values="differ"):
                    evidence = _runtime_provenance(
                        "before.txt", "http_200", field, evidence_where, isolate=True
                    )
                    subject = _runtime_provenance(
                        "after.txt",
                        "http_200",
                        field,
                        subject_where,
                        isolate=True,
                        **{field: other},
                    )
                    verdict = classify_runtime(evidence, subject)
                    self.assertEqual(verdict.outcome, "http_200")
                    self.assertEqual(verdict.status, "unresolved")
                    self.assertNotEqual(verdict.status, "stale")
                    self.assertNotEqual(verdict.status, "reusable")
                    self.assertNotIn("confirmed mismatch", verdict.reason)
                    self.assertEqual(verdict.basis, "missing")
        for field in ("sandbox_id", "policy_generation"):
            with self.subTest(field=field, values="match"):
                evidence = _runtime_provenance(
                    "before.txt", "http_200", field, "established", isolate=True
                )
                subject = _runtime_provenance(
                    "after.txt", "http_200", field, "established", isolate=True
                )
                verdict = classify_runtime(evidence, subject)
                self.assertEqual(verdict.status, "unresolved")
                self.assertEqual(verdict.basis, "missing")
                self.assertNotEqual(verdict.reason, "runtime evidence is not reused")
                self.assertNotEqual(verdict.status, "reusable")
        evidence = _runtime_provenance(
            "before.txt", "http_200", "sandbox_id", "established", policy_generation="2"
        )
        subject = _runtime_provenance(
            "after.txt",
            "http_200",
            "sandbox_id",
            "established",
            sandbox_id="id-new",
            policy_generation="9",
        )
        recorded_generation = classify_runtime(evidence, subject)
        self.assertEqual(recorded_generation.status, "stale")
        self.assertEqual(recorded_generation.basis, "recorded")
        self.assertIn("policy generation", recorded_generation.reason)
        self.assertNotIn("sandbox id", recorded_generation.reason)
        recorded_mismatch = classify_runtime(
            _runtime("before.txt", "http_200", sandbox_id="id-old"),
            _runtime("after.txt", "http_200", sandbox_id="id-new"),
        )
        self.assertEqual(recorded_mismatch.status, "stale")
        self.assertEqual(recorded_mismatch.basis, "recorded")
        self.assertIn("sandbox id", recorded_mismatch.reason)
        matched = classify_runtime(
            _runtime("before.txt", "http_200"),
            _runtime("after.txt", "http_200"),
        )
        self.assertEqual(matched.status, "unresolved")
        self.assertEqual(matched.basis, "recorded")
        self.assertEqual(matched.reason, "runtime evidence is not reused")
        self.assertNotEqual(matched.status, "reusable")
        broken = _runtime("before.txt", "http_200")
        broken["recorded_fields"] = 1
        broken["established_fields"] = 1
        other = _runtime("after.txt", "http_200", sandbox_id="id-new", policy_generation="9")
        other["recorded_fields"] = {"sandbox_id": "id-new", "policy_generation": "9"}
        other["established_fields"] = b"sandbox_id"
        try:
            malformed = classify_runtime(broken, other)
        except (TypeError, ValueError) as error:
            self.fail(f"classifier raised {error!r}")
        self.assertEqual(malformed.status, "unresolved")
        self.assertEqual(malformed.basis, "missing")
        self.assertNotIn("confirmed mismatch", malformed.reason)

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

    def test_overlapping_detaches_are_not_both_bound_to_the_same_reload(self):
        """Fails if two open detaches are both completed by the next reload when neither names it."""
        commands = [
            CommandMark("sandbox", "first", 10.0, "detach_begin", "begin-first"),
            CommandMark("sandbox", "second", 15.0, "detach_begin", "begin-second"),
        ]
        events = [
            LogEvent("sandbox", 20.0, "reload", "log", policy_hash="hash-a"),
            LogEvent("sandbox", 21.0, "stale_generation", "log", captured_generation="1", current_generation="2"),
        ]
        findings = reload_windows(commands, events, [], [])
        self.assertEqual(len(findings), 2)
        for finding in findings:
            self.assertEqual(finding.status, "unresolved")
            self.assertIsInstance(finding.completed_effective_hash, Missing)

    def test_correlation_id_associates_only_the_matching_overlapping_detach(self):
        """Fails if a correlation id is ignored, or if it also binds the detach that does not carry it."""
        first = CommandMark("sandbox", "first", 10.0, "detach_begin", "begin-first", correlation_id="detach-1")
        second = CommandMark("sandbox", "second", 15.0, "detach_begin", "begin-second")
        events = [
            LogEvent("sandbox", 20.0, "reload", "log", policy_hash="hash-a", correlation_id="detach-1"),
            LogEvent(
                "sandbox",
                21.0,
                "stale_generation",
                "log",
                captured_generation="1",
                current_generation="2",
                correlation_id="detach-1",
            ),
        ]
        findings = reload_windows([first, second], events, [], [])
        self.assertEqual(len(findings), 2)
        by_start = {finding.pending_started_at: finding for finding in findings}
        self.assertEqual(by_start[10.0].status, "completed_pending_unobserved")
        self.assertEqual(by_start[10.0].completed_effective_hash, "hash-a")
        self.assertEqual(by_start[15.0].status, "unresolved")
        self.assertIsInstance(by_start[15.0].completed_effective_hash, Missing)

    def test_correlation_id_is_compared_when_only_one_detach_claims_the_reload(self):
        """Fails if a lone detach is bound to a reload whose correlation id is different or absent."""
        begin = CommandMark("sandbox", "only", 10.0, "detach_begin", "begin", correlation_id="detach-1")
        events = [
            LogEvent("sandbox", 20.0, "reload", "log", policy_hash="hash-a", correlation_id="detach-2"),
            LogEvent(
                "sandbox",
                21.0,
                "stale_generation",
                "log",
                captured_generation="4",
                current_generation="5",
                correlation_id="detach-2",
            ),
        ]
        findings = reload_windows([begin], events, [], [])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].status, "unresolved")
        self.assertIsInstance(findings[0].completed_effective_hash, Missing)
        self.assertNotEqual(getattr(findings[0], "captured_generation", None), "4")

        absent = CommandMark("sandbox", "only", 10.0, "detach_begin", "begin", correlation_id="detach-1")
        unlabeled = [
            LogEvent("sandbox", 20.0, "reload", "log", policy_hash="hash-b"),
            LogEvent(
                "sandbox",
                21.0,
                "stale_generation",
                "log",
                captured_generation="6",
                current_generation="7",
            ),
        ]
        unlabeled_findings = reload_windows([absent], unlabeled, [], [])
        self.assertEqual(len(unlabeled_findings), 1)
        self.assertEqual(unlabeled_findings[0].status, "unresolved")
        self.assertIsInstance(unlabeled_findings[0].completed_effective_hash, Missing)
        self.assertNotEqual(getattr(unlabeled_findings[0], "captured_generation", None), "6")

    def test_unrelated_generation_and_receipt_are_not_attached_to_the_reload(self):
        """Fails if a generation event or receipt with another correlation id is bound to this reload."""
        begin = CommandMark("sandbox", "only", 10.0, "detach_begin", "begin", correlation_id="detach-1")
        events = [
            LogEvent("sandbox", 20.0, "reload", "log", policy_hash="hash-a", correlation_id="detach-1"),
            LogEvent(
                "sandbox",
                21.0,
                "stale_generation",
                "other-log",
                captured_generation="9",
                current_generation="10",
                correlation_id="detach-9",
            ),
            LogEvent(
                "sandbox",
                22.0,
                "stale_generation",
                "log",
                captured_generation="1",
                current_generation="2",
                correlation_id="detach-1",
            ),
        ]
        receipts = [
            Receipt(
                "sandbox",
                "only",
                15.0,
                "detach",
                "hash-a",
                "complete",
                "receipt",
                "id-1",
                correlation_id="detach-9",
            )
        ]
        findings = reload_windows([begin], events, [], receipts)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].captured_generation, "1")
        self.assertNotEqual(findings[0].captured_generation, "9")
        self.assertNotEqual(findings[0].current_generation, "10")
        self.assertIsInstance(findings[0].control_plane_outcome, Missing)
        self.assertNotEqual(findings[0].control_plane_outcome, "complete")


class NetworkObservationTests(unittest.TestCase):
    def test_dns_failure_is_not_classified_as_policy_denial(self):
        """Fails if a DNS resolution failure is recorded as connect_denied."""
        text = "curl: (6) Could not resolve host: example.com\n"
        probes = _runtime_probes("runtime.txt", "sandbox", "before", text)
        self.assertEqual(len(probes), 1)
        self.assertEqual(probes[0].result, "dns_failure")
        self.assertNotEqual(probes[0].result, "connect_denied")
        self.assertIn("Could not resolve host: example.com", probes[0].observation)

    def test_connection_refusal_is_not_classified_as_policy_denial(self):
        """Fails if a connection refusal is recorded as connect_denied."""
        text = "curl: (7) Failed to connect to 127.0.0.1 port 9 after 0 ms: Connection refused\n"
        probes = _runtime_probes("runtime.txt", "sandbox", "before", text)
        self.assertEqual(len(probes), 1)
        self.assertEqual(probes[0].result, "connect_failed")
        self.assertNotEqual(probes[0].result, "connect_denied")
        self.assertIn("Connection refused", probes[0].observation)

    def test_unconfirmed_connect_failure_is_not_policy_denial(self):
        """Fails if curl's generic connect failure is treated as a confirmed policy denial."""
        text = "curl: (7) Failed to connect to example.com port 443 after 3 ms: Couldn't connect to server\n"
        probes = _runtime_probes("runtime.txt", "sandbox", "before", text)
        self.assertEqual(len(probes), 1)
        self.assertEqual(probes[0].result, "connect_failed")
        self.assertIn("Couldn't connect to server", probes[0].observation)

    def test_policy_language_keeps_a_confirmed_connect_denial(self):
        """Fails if one observation that states both the connect failure and the policy denial is downgraded."""
        text = (
            "curl: (7) Failed to connect to example.com port 443 after 3 ms: "
            "Couldn't connect to server: network connections not allowed by policy\n"
        )
        probes = _runtime_probes("runtime.txt", "sandbox", "detached", text)
        self.assertEqual([probe.result for probe in probes], ["connect_denied"])
        self.assertIn("Couldn't connect to server", probes[0].observation)
        self.assertIn("not allowed by policy", probes[0].observation)

    def test_separate_connect_failure_and_policy_text_are_not_a_confirmed_denial(self):
        """Fails if a connect failure and a separate policy sentence are joined into connect_denied."""
        text = "\n".join(
            (
                "curl: (7) Failed to connect to example.com port 443 after 3 ms: Couldn't connect to server",
                "Denied staged transparent connection destination=198.18.0.2:443 reason=network connections not allowed by policy",
                "curl: (7) Failed to connect to 127.0.0.1 port 9 after 0 ms: Connection refused",
            )
        )
        probes = _runtime_probes("runtime.txt", "sandbox", "detached", text)
        self.assertNotIn("connect_denied", [probe.result for probe in probes])
        self.assertIn("connect_failed", [probe.result for probe in probes])


if __name__ == "__main__":
    unittest.main()
