"""Replay saved ARCF cases through the assurance tracker.

These tests fail if the tracker invents identity fields, treats a repeated
effective hash as continuous enforcement, or misses a change the recorded
files already show.
"""

import unittest
from pathlib import Path

from assurance.replay import load_report
from assurance.tracker import Missing, classify_formal

ROOT = Path(__file__).resolve().parents[1]
CASES = ROOT / "cases"

STORED_PROVIDER_NET = "f95713bdc9d67305a83da30b13e35ceb6c5354d52112c4b36737046ed20a4ce2"
EFFECTIVE_PROVIDER_ATTACHED = "c4ba734468f11d4627cc36fc4748bd0a0c7882c80f09b674bf88e54ab63c0d1f"
STORED_ETC = "948486e12e34bca3b01f27d7debe3213581f6f2258045150788d9c1c949cd2ca"
EFFECTIVE_DNS_ATTACHED = "429e399765a580055646fce6aea8062005c05b1d3464e584c1fc82372c663977"
EFFECTIVE_DETACH_ATTACHED = "d80fb307608ce0fa7bcffc1005a0d5d3e56d3e84bd55c9d484942c058298a930"
EFFECTIVE_HOLD_ATTACHED = "edf4a2aad9f32113e753712e732f98492f29c18b887bd2b7ba8ef44ca8d663ab"
LOADED_WITHIN = "91acadc7d56c13cd097146726848ac63508d6424b87f6e3a3c3b77b748c443fe"


def _narrative_writeup(source):
    name = source.rsplit("/", 1)[-1]
    return (
        name == "observations.txt"
        or name.endswith("-observations.txt")
        or name == "conclusions.txt"
        or name.endswith("-conclusions.txt")
    )


class ReplayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = load_report(ROOT)

    def test_provider_attach_changes_enforcement_while_stored_revision_stays(self):
        """Drops the finding if a provider rule is ignored, or if the stored hash is treated as the enforced policy."""
        changes = [
            finding
            for finding in self.report.findings
            if finding.kind == "provider_permission_change"
            and finding.sandbox == "arcf-provider-net"
        ]
        self.assertEqual(len(changes), 1)
        change = changes[0]
        self.assertEqual(change.stored_revision_hash, STORED_PROVIDER_NET)
        self.assertEqual(change.effective_policy_hash_before, STORED_PROVIDER_NET)
        self.assertEqual(change.effective_policy_hash_after, EFFECTIVE_PROVIDER_ATTACHED)
        self.assertEqual(change.added_network_policies, ("_provider_arcf_mock_net",))
        self.assertFalse(change.stored_revision_changed)
        self.assertIsInstance(change.policy_generation, Missing)
        self.assertIsInstance(change.sandbox_id_on_policy_record, Missing)

    def test_base_record_keeps_the_effective_hash_beside_the_base_body(self):
        """Fails if the hash on a base policy record is treated as a hash of that base body."""
        splits = [
            finding
            for finding in self.report.findings
            if finding.kind == "effective_hash_on_different_bodies"
            and finding.sandbox == "arcf-provider-net"
            and finding.effective_policy_hash == EFFECTIVE_PROVIDER_ATTACHED
        ]
        self.assertEqual(len(splits), 1)
        self.assertIn("_provider_arcf_mock_net", splits[0].full_network_policies)
        self.assertNotIn("_provider_arcf_mock_net", splits[0].base_network_policies)

    def test_initialization_enrichment_is_the_logged_baseline_not_a_provider(self):
        """Fails if startup baseline paths are missed, or if a filesystem case with no enrich log is labeled enrichment."""
        enrichments = [
            finding
            for finding in self.report.findings
            if finding.kind == "initialization_enrichment"
        ]
        sandboxes = {finding.sandbox for finding in enrichments}
        self.assertEqual(sandboxes, {"arcf-net-within", "arcf-net-exceeds"})
        within = next(finding for finding in enrichments if finding.sandbox == "arcf-net-within")
        self.assertIn("/tmp", within.added_write_paths)
        self.assertEqual(within.loaded_effective_hash, LOADED_WITHIN)
        self.assertEqual(within.file_prover_result, "within_boundary")
        self.assertEqual(within.effective_prover_result, "exceeds_boundary")
        self.assertEqual(within.file_result_describes_effective_policy, False)
        self.assertIsInstance(within.policy_generation, Missing)

    def test_returned_effective_hash_does_not_mean_uninterrupted_enforcement(self):
        """Fails if A → B → A sets uninterrupted enforcement because the endpoint hashes match."""
        returns = [
            finding
            for finding in self.report.findings
            if finding.kind == "effective_hash_returned"
            and finding.sandbox == "arcf-detach-dns"
        ]
        self.assertEqual(len(returns), 1)
        returned = returns[0]
        self.assertEqual(
            returned.effective_hashes,
            (STORED_ETC, EFFECTIVE_DETACH_ATTACHED, STORED_ETC),
        )
        self.assertIsInstance(returned.uninterrupted_enforcement, Missing)
        self.assertIn("uninterrupted", returned.uninterrupted_enforcement.reason)
        transition = self.report.transition("arcf-detach-dns", "attached", "detached")
        self.assertFalse(transition.observed)
        self.assertIsInstance(transition.uninterrupted_enforcement, Missing)

    def test_hold_reload_keeps_pending_activity_separate_from_completion(self):
        """Fails if a completed detach receipt hides ticks that arrived before the reload log."""
        windows = [
            finding
            for finding in self.report.findings
            if finding.kind == "reload_window" and finding.sandbox == "arcf-net-hold"
        ]
        by_generation = {finding.current_generation: finding for finding in windows}
        self.assertEqual(set(by_generation), {"3", "5"})

        first = by_generation["3"]
        self.assertEqual(first.captured_generation, "2")
        self.assertEqual(first.completed_effective_hash, STORED_ETC)
        self.assertEqual(first.pending_tick_count, 0)
        self.assertIsInstance(first.pending_runtime_activity, Missing)
        self.assertEqual(first.control_plane_outcome, "complete")

        second = by_generation["5"]
        self.assertEqual(second.captured_generation, "4")
        self.assertEqual(second.completed_effective_hash, STORED_ETC)
        self.assertGreater(second.pending_tick_count, 0)
        self.assertEqual(second.status, "pending_then_completed")
        self.assertLess(second.pending_started_at, second.earliest_pending_tick_at)
        self.assertLess(second.latest_pending_tick_at, second.sandbox_reload_at)
        self.assertEqual(second.control_plane_outcome, "complete")
        self.assertIsInstance(second.uninterrupted_enforcement, Missing)

    def test_policy_set_load_does_not_collapse_to_one_completed_policy(self):
        """Fails if the stored-revision load and the sandbox reload hash are reported as the same completion."""
        splits = [
            finding
            for finding in self.report.findings
            if finding.kind == "reload_window"
            and finding.sandbox == "arcf-provider-net"
            and finding.status == "split_completion"
        ]
        self.assertEqual(len(splits), 1)
        split = splits[0]
        self.assertEqual(split.stored_revision_hash, STORED_ETC)
        self.assertEqual(split.stored_revision_version, 2)
        self.assertEqual(split.sandbox_reload_hash, EFFECTIVE_DNS_ATTACHED)
        self.assertTrue(split.effective_body_allows_read("/etc"))
        self.assertIn("/etc/resolv.conf", split.runtime_denied_paths)
        self.assertIsInstance(split.runtime_probe_observed_at, Missing)
        self.assertIsInstance(split.policy_generation, Missing)

    def test_matching_hash_does_not_carry_formal_or_runtime_evidence(self):
        """Fails if a sandbox name or stage hash assigns an effective hash to evidence that did not record one."""
        checks = (
            ("detached", "detach-prover-before.txt", "within_boundary"),
            ("attached", "detach-prover-before.txt", "within_boundary"),
            ("detached", "detach-runtime-attached.txt", "http_200"),
            ("detached", "detach-runtime-detached.txt", "connect_failed"),
        )
        for stage, source, result in checks:
            verdict = self.report.judgment(
                "arcf-detach-dns",
                stage,
                source_contains=source,
                result=result,
            )
            self.assertEqual(verdict.status, "unresolved")
            self.assertEqual(verdict.basis, "inferred")
            self.assertIsInstance(verdict.effective_policy_hash, Missing)
            self.assertIsInstance(verdict.later_effective_policy_hash, Missing)
            self.assertNotIn(verdict.status, {"current", "not_carried", "reusable"})

    def test_saved_experiments_do_not_reuse_evidence(self):
        """Fails if a saved prover result or runtime probe is marked reusable."""
        self.assertTrue(self.report.applicabilities)
        reusable = [item for item in self.report.applicabilities if item.status == "reusable"]
        self.assertEqual(reusable, [])
        restored = [
            item
            for item in self.report.applicabilities
            if item.outcome == "http_200" and item.evidence_source.endswith("detach-runtime-attached.txt")
        ]
        self.assertTrue(restored)
        for item in restored:
            self.assertEqual(item.status, "unresolved")

    def test_replay_digests_do_not_decide_historical_identity(self):
        """Fails if a replay-time content hash authorizes reuse or confirms a historical mismatch."""
        within = self._formal_record(
            "cases/network-boundary/results/within.json", "candidate-within.yaml"
        )
        repeated = self._formal_record(
            "cases/network-boundary/results/prover-control.txt", "candidate-within.yaml"
        )
        same_bytes = classify_formal(within, repeated)
        self.assertEqual(same_bytes.status, "unresolved")
        self.assertNotEqual(same_bytes.status, "reusable")
        self.assertNotEqual(same_bytes.basis, "established")
        self.assertNotIsInstance(within.candidate_digest, Missing)
        self.assertEqual(within.candidate_digest, repeated.candidate_digest)

        original = self._formal_record(
            "cases/provider-attachment/results/prover-before.txt", "candidate.yaml"
        )
        other = self._formal_record(
            "cases/provider-attachment/results/prover-before.txt", "candidate-with-example.yaml"
        )
        different_bytes = classify_formal(original, other)
        self.assertEqual(different_bytes.outcome, "within_boundary")
        self.assertEqual(different_bytes.status, "unresolved")
        self.assertNotEqual(different_bytes.status, "stale")
        self.assertNotIn("confirmed mismatch", different_bytes.reason)

    def _formal_record(self, source, candidate):
        matches = [
            item
            for item in self.report.formal_records
            if item.source == source and item.candidate == candidate
        ]
        self.assertEqual(len(matches), 1, [item.source for item in matches])
        return matches[0]

    def test_repeated_prover_results_are_kept(self):
        """Fails if a second saved check with the same result and input paths is discarded."""
        matches = [
            item
            for item in self.report.formal_records
            if item.result == "within_boundary"
            and item.candidate == "candidate-within.yaml"
            and item.boundary == "boundary.yaml"
        ]
        sources = {item.source for item in matches}
        self.assertIn("cases/network-boundary/results/within.json", sources)
        self.assertIn("cases/network-boundary/results/prover-control.txt", sources)

    def test_equal_bodies_with_different_hashes_stay_different_identities(self):
        """Fails if two sandboxes are merged because their policy documents compare equal."""
        pairs = [
            finding
            for finding in self.report.findings
            if finding.kind == "equal_body_different_effective_hash"
        ]
        self.assertTrue(
            any(
                {finding.left_sandbox, finding.right_sandbox}
                == {"arcf-provider-dns", "arcf-detach-dns"}
                and {finding.left_hash, finding.right_hash}
                == {EFFECTIVE_DNS_ATTACHED, EFFECTIVE_DETACH_ATTACHED}
                for finding in pairs
            )
        )

    def test_filesystem_runtime_keeps_absent_identity_fields_absent(self):
        """Fails if a hash, sandbox id, config revision, or policy generation is invented for the filesystem run."""
        identity = self.report.observation("arcf-fs-within", "runtime-environment.txt").identity
        self.assertEqual(identity.sandbox_name, "arcf-fs-within")
        self.assertIsInstance(identity.sandbox_id, Missing)
        self.assertIsInstance(identity.effective_policy_hash, Missing)
        self.assertIsInstance(identity.config_revision, Missing)
        self.assertIsInstance(identity.policy_generation, Missing)
        self.assertIsInstance(identity.boundary_policy, Missing)
        self.assertEqual(identity.observed_at, "2026-12-16T19:50:26Z")

    def test_prover_only_results_do_not_gain_a_sandbox(self):
        """Fails if an unrun prover result is attached to a sandbox id."""
        for name in ("unsupported.json", "error.json", "inconclusive.json"):
            observation = self.report.observation_by_source(name)
            self.assertIsInstance(observation.identity.sandbox_name, Missing)
            self.assertIsInstance(observation.identity.sandbox_id, Missing)
            self.assertIsInstance(observation.identity.effective_policy_hash, Missing)

    def test_create_record_disagreement_is_kept(self):
        """Fails if the tracker picks one policy version and drops the other from the create record."""
        create = self.report.observation("arcf-net-within", "within-sandbox-create.json")
        self.assertEqual(create.identity.sandbox_id, "209d8a6a-31e3-4cc4-ae98-4456c3afcc14")
        self.assertEqual(create.details["admission_policy_version"], 2)
        self.assertEqual(create.details["current_policy_version"], 0)
        self.assertEqual(create.details["policy_versions_agree"], False)
        self.assertIsInstance(create.identity.policy_generation, Missing)
        self.assertNotEqual(create.identity.policy_generation, create.details["runtime_generation"])

    def test_hold_return_is_a_second_cycle_not_continuous_enforcement(self):
        """Fails if the hold sandbox's return to the original hash is reported once, or as uninterrupted."""
        returns = [
            finding
            for finding in self.report.findings
            if finding.kind == "effective_hash_returned" and finding.sandbox == "arcf-net-hold"
        ]
        self.assertEqual(
            [finding.effective_hashes for finding in returns],
            [
                (STORED_ETC, EFFECTIVE_HOLD_ATTACHED, STORED_ETC),
                (EFFECTIVE_HOLD_ATTACHED, STORED_ETC, EFFECTIVE_HOLD_ATTACHED),
                (STORED_ETC, EFFECTIVE_HOLD_ATTACHED, STORED_ETC),
            ],
        )
        for finding in returns:
            self.assertIsInstance(finding.uninterrupted_enforcement, Missing)

    def test_every_saved_case_file_is_accounted_for(self):
        """Fails if a recorded result is dropped or rewritten."""
        saved = {
            path.relative_to(ROOT).as_posix()
            for path in CASES.rglob("*")
            if path.is_file() and path.name != ".DS_Store"
        }
        self.assertEqual(saved - self.report.source_paths, set())
        self.assertEqual(self.report.modified_case_files, ())

    def test_narrative_files_are_not_used_as_findings(self):
        """Fails if conclusions prose is parsed into an enforcement result."""
        sources = {finding.source for finding in self.report.findings}
        self.assertFalse(any(source.endswith("conclusions.txt") for source in sources))
        self.assertFalse(any(source.endswith("observations.txt") for source in sources))

    def test_narrative_writeups_are_not_measurements(self):
        """Fails if a write-up is parsed into a probe, prover result, or reload event."""
        measured = {finding.source for finding in self.report.findings}
        measured.update(item.evidence_source for item in self.report.applicabilities)
        measured.update(item.subject_source for item in self.report.applicabilities)
        measured.update(item.source for item in self.report.formal_records)
        narrative = [source for source in measured if _narrative_writeup(source)]
        self.assertEqual(narrative, [])
        self.assertEqual(self.report.modified_case_files, ())


if __name__ == "__main__":
    unittest.main()
