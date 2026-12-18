# ARCF development checkpoint

This checkpoint closes the evidence-validity milestone. Live evidence collection is not started.

The development branch is `dev/evidence-validity`. It was not merged into `main`.

Implementation commit: `a531651e60ae3e6ac88f82028a83877dcd34697d`

That commit contains the implementation, the tests, the documentation, and the first copy of this checkpoint. This file records that SHA. The branch tip is the commit that adds this recorded SHA. `main` does not contain these commits.

## Implementation changes

`assurance/tracker.py` classifies formal evidence and runtime evidence separately.

Formal reuse requires recorded values on both records for the candidate digest, the boundary digest, the prover digest, the check type, the coverage, the assumptions, and one outcome field. Established values do not authorize `reusable`. Established values do not by themselves authorize `stale`.

Runtime classification now uses the same provenance rule for sandbox id and policy generation. An established-only sandbox id or policy generation does not authorize `stale`. A recorded mismatch still returns `stale`. Matching recorded runtime identity still returns `unresolved` with the reason `runtime evidence is not reused`. Runtime evidence does not return `reusable`.

The applicability basis is `recorded` when the decision compared a recorded dependency. The basis is `missing` when no recorded dependency was compared. The classifier does not label an established-only decision as `recorded`.

`assurance/replay.py` still loads `cases/` and does not rewrite those files. Narrative write-ups are not parsed as measurements. Replay-time file hashes stay in `established_fields`.

`assurance/test_validity.py` adds the formal provenance tests and `test_established_only_runtime_identity_does_not_authorize_stale`.

## Updated repository file tree

```
.
├── README.md
├── agent.md
├── ARCF_Development_Checkpoint.md
├── assurance/
│   ├── __init__.py
│   ├── replay.py
│   ├── tracker.py
│   ├── test_replay.py
│   └── test_validity.py
└── cases/
    ├── filesystem-boundary/
    │   ├── prover-version.txt
    │   ├── run.sh
    │   ├── error/
    │   ├── nested-write/
    │   ├── read/
    │   └── rule-limit/
    ├── network-boundary/
    │   ├── boundary.yaml
    │   ├── candidate-within.yaml
    │   ├── candidate-exceeds.yaml
    │   ├── hold-base.yaml
    │   ├── hold-profile.yaml
    │   └── results/
    └── provider-attachment/
        ├── boundary.yaml
        ├── candidate.yaml
        ├── candidate-etc.yaml
        ├── candidate-with-example.yaml
        ├── mock-profile.yaml
        └── results/
```

Each `results/` directory holds the saved prover output, policy dumps, logs, and write-ups from the OpenShell 0.1.12 runs. Those files are unchanged in this checkpoint.

Local files that are not part of this commit:

- `.DS_Store`
- `ARCF_Correctness_Patch_Review.md`
- `ARCF_Final_Correctness_Review.md`
- `ARCF_Implementation_Review.md`
- `ARCF_Provenance_Correctness_Review.md`

Those review drafts duplicate earlier source snapshots. They were left untracked so the branch does not publish a stale full-source copy.

## Documentation changes

`README.md` now states the purpose, the current architecture, the repository layout, the formal and runtime validity rules, the recorded versus established distinction, the run commands, the current limitations, and the next milestone.

`agent.md` now states the same validity rules in the working note. It states that ARCF does not guarantee continuous runtime enforcement. It names reliable live evidence collection as the next milestone and says that milestone is not started.

Implemented capabilities are the replay and the applicability rules. Proposed capabilities are live collection, attestation, digest authentication, and immutable policy snapshots. The documents do not describe those proposed capabilities as present.

## Raw test results

Command:

```sh
python3 -m unittest assurance.test_replay assurance.test_validity -v
```

```text
test_base_record_keeps_the_effective_hash_beside_the_base_body (assurance.test_replay.ReplayTests) ... ok
test_create_record_disagreement_is_kept (assurance.test_replay.ReplayTests) ... ok
test_equal_bodies_with_different_hashes_stay_different_identities (assurance.test_replay.ReplayTests) ... ok
test_every_saved_case_file_is_accounted_for (assurance.test_replay.ReplayTests) ... ok
test_filesystem_runtime_keeps_absent_identity_fields_absent (assurance.test_replay.ReplayTests) ... ok
test_hold_reload_keeps_pending_activity_separate_from_completion (assurance.test_replay.ReplayTests) ... ok
test_hold_return_is_a_second_cycle_not_continuous_enforcement (assurance.test_replay.ReplayTests) ... ok
test_initialization_enrichment_is_the_logged_baseline_not_a_provider (assurance.test_replay.ReplayTests) ... ok
test_matching_hash_does_not_carry_formal_or_runtime_evidence (assurance.test_replay.ReplayTests) ... ok
test_narrative_files_are_not_used_as_findings (assurance.test_replay.ReplayTests) ... ok
test_narrative_writeups_are_not_measurements (assurance.test_replay.ReplayTests) ... ok
test_policy_set_load_does_not_collapse_to_one_completed_policy (assurance.test_replay.ReplayTests) ... ok
test_prover_only_results_do_not_gain_a_sandbox (assurance.test_replay.ReplayTests) ... ok
test_provider_attach_changes_enforcement_while_stored_revision_stays (assurance.test_replay.ReplayTests) ... ok
test_repeated_prover_results_are_kept (assurance.test_replay.ReplayTests) ... ok
test_replay_digests_do_not_decide_historical_identity (assurance.test_replay.ReplayTests) ... ok
test_returned_effective_hash_does_not_mean_uninterrupted_enforcement (assurance.test_replay.ReplayTests) ... ok
test_saved_experiments_do_not_reuse_evidence (assurance.test_replay.ReplayTests) ... ok
test_applicability_remains_separate_from_verification_outcome (assurance.test_validity.FormalReuseTests) ... ok
test_assumption_mapping_values_are_not_discarded (assurance.test_validity.FormalReuseTests) ... ok
test_both_outcome_fields_are_rejected (assurance.test_validity.FormalReuseTests) ... ok
test_conflicting_outcomes_on_the_same_inputs_stay_unresolved (assurance.test_validity.FormalReuseTests) ... ok
test_coverage_mismatch_is_stale (assurance.test_validity.FormalReuseTests) ... ok
test_empty_candidate_and_boundary_digests_are_not_reusable (assurance.test_validity.FormalReuseTests) ... ok
test_empty_prover_digest_is_not_a_valid_identity (assurance.test_validity.FormalReuseTests) ... ok
test_error_inconclusive_and_unsupported_are_not_reusable (assurance.test_validity.FormalReuseTests) ... ok
test_established_only_assumptions_do_not_authorize_reuse (assurance.test_validity.FormalReuseTests) ... ok
test_established_only_check_type_does_not_authorize_reuse (assurance.test_validity.FormalReuseTests) ... ok
test_established_only_coverage_does_not_authorize_reuse (assurance.test_validity.FormalReuseTests) ... ok
test_identical_filenames_with_different_content_are_stale (assurance.test_validity.FormalReuseTests) ... ok
test_inferred_digest_is_not_recorded_identity (assurance.test_validity.FormalReuseTests) ... ok
test_invalid_content_digests_are_not_a_confirmed_mismatch (assurance.test_validity.FormalReuseTests) ... ok
test_malformed_assumptions_do_not_crash_the_classifier (assurance.test_validity.FormalReuseTests) ... ok
test_malformed_check_type_does_not_crash_or_authorize_reuse (assurance.test_validity.FormalReuseTests) ... ok
test_malformed_coverage_does_not_crash_or_authorize_reuse (assurance.test_validity.FormalReuseTests) ... ok
test_malformed_provenance_metadata_does_not_crash_or_authorize_reuse (assurance.test_validity.FormalReuseTests) ... ok
test_matching_recorded_inputs_are_reusable_under_different_filenames (assurance.test_validity.FormalReuseTests) ... ok
test_missing_assumptions_are_unresolved_when_nothing_conflicts (assurance.test_validity.FormalReuseTests) ... ok
test_missing_digest_is_unresolved_even_when_filenames_differ (assurance.test_validity.FormalReuseTests) ... ok
test_name_and_version_without_a_prover_digest_are_not_reusable (assurance.test_validity.FormalReuseTests) ... ok
test_non_cryptographic_prover_digest_is_not_a_valid_identity (assurance.test_validity.FormalReuseTests) ... ok
test_outcome_absent_from_recorded_fields_does_not_authorize_reuse (assurance.test_validity.FormalReuseTests) ... ok
test_outcome_comparison_uses_the_one_recorded_field (assurance.test_validity.FormalReuseTests) ... ok
test_replay_digest_does_not_authorize_formal_reuse (assurance.test_validity.FormalReuseTests) ... ok
test_replay_digest_mismatch_is_not_a_confirmed_historical_mismatch (assurance.test_validity.FormalReuseTests) ... ok
test_version_without_prover_digest_or_name_is_not_reusable (assurance.test_validity.FormalReuseTests) ... ok
test_connection_refusal_is_not_classified_as_policy_denial (assurance.test_validity.NetworkObservationTests) ... ok
test_dns_failure_is_not_classified_as_policy_denial (assurance.test_validity.NetworkObservationTests) ... ok
test_policy_language_keeps_a_confirmed_connect_denial (assurance.test_validity.NetworkObservationTests) ... ok
test_separate_connect_failure_and_policy_text_are_not_a_confirmed_denial (assurance.test_validity.NetworkObservationTests) ... ok
test_unconfirmed_connect_failure_is_not_policy_denial (assurance.test_validity.NetworkObservationTests) ... ok
test_correlation_id_associates_only_the_matching_overlapping_detach (assurance.test_validity.ReceiptWindowTests) ... ok
test_correlation_id_is_compared_when_only_one_detach_claims_the_reload (assurance.test_validity.ReceiptWindowTests) ... ok
test_detach_receipt_outside_the_command_window_is_not_attached_by_index (assurance.test_validity.ReceiptWindowTests) ... ok
test_detach_receipt_recorded_inside_the_command_window_keeps_its_outcome (assurance.test_validity.ReceiptWindowTests) ... ok
test_overlapping_detaches_are_not_both_bound_to_the_same_reload (assurance.test_validity.ReceiptWindowTests) ... ok
test_unrelated_generation_and_receipt_are_not_attached_to_the_reload (assurance.test_validity.ReceiptWindowTests) ... ok
test_aba_generation_change_does_not_restore_runtime_evidence (assurance.test_validity.RuntimeReuseTests) ... ok
test_conflicting_runtime_outcomes_in_one_window_are_preserved (assurance.test_validity.RuntimeReuseTests) ... ok
test_established_only_runtime_identity_does_not_authorize_stale (assurance.test_validity.RuntimeReuseTests) ... ok
test_hash_return_without_generation_is_unresolved (assurance.test_validity.RuntimeReuseTests) ... ok
test_recreated_sandbox_with_the_same_name_and_hash_is_stale (assurance.test_validity.RuntimeReuseTests) ... ok
test_sandbox_name_alone_does_not_decide_applicability (assurance.test_validity.RuntimeReuseTests) ... ok

Ran 63 tests in 0.028s

OK
```

The lines above keep each test name and the `ok` result. The unittest docstring that followed each name in the terminal is not repeated here. The summary line is the measured summary.

Previous baseline: 62 passing tests. Difference: 1. The added test is `test_established_only_runtime_identity_does_not_authorize_stale`. Failing tests: 0. Skipped tests: 0.

## Historical replay results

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

Applicability count from `load_report` on the repository root:

```text
TOTAL 385
STATUS {'unresolved': 385}
BASIS {'recorded': 361, 'missing': 24}
FORMAL_ROWS 361
RUNTIME_ROWS 24
REUSABLE 0
STALE 0
UNRESOLVED 385
REASONS
   324 missing candidate content, boundary content, assumptions, prover identity
    37 missing candidate content, boundary content, coverage, assumptions, prover identity
    24 missing sandbox id, policy generation
```

Previous baseline: 385 unresolved assessments. Status count difference: 0. Reusable difference: 0. Stale difference: 0.

The basis split changed. The previous replay reported basis `recorded` for all 385 rows. This replay reports basis `recorded` for 361 formal rows and basis `missing` for 24 runtime rows. The saved runtime probes have an empty `recorded_fields` set. No recorded sandbox id or policy generation was compared. The status and the reason text are unchanged. `git diff -- cases/` produced no output. The original experiments are unchanged.

## Remaining defects and limitations

- A recorded digest is a 64-character hexadecimal string. It is not authenticated.
- The saved formal records have no recorded candidate digest, boundary digest, prover digest, or assumptions. They cannot be `reusable`.
- The saved runtime rows have no recorded sandbox id or policy generation.
- A repeated effective hash does not show continuous enforcement.
- Correlation ids are not loaded from the saved files.
- A mixed provenance sequence is rejected as a whole, so a recorded name beside one bad item is not compared.
- A check type is any non-empty string.
- `Connection refused` on the same line as a policy phrase stays `connect_failed`.

No new OpenShell vulnerability is claimed.

## GitHub

Repository URL: https://github.com/ChunkyMonkey11/ARCF

Development branch: `dev/evidence-validity`

Push confirmation: `git push -u origin dev/evidence-validity` completed. GitHub stored the new branch `origin/dev/evidence-validity`. The remote accepted `a531651e60ae3e6ac88f82028a83877dcd34697d` and `6c282b21eddfa76eda4e7ef70a2410651adaa23b`. `main` stayed at `edc8790d4bbb5172e0246aeb8e37e2fb185e5aec`. This confirmation is committed after that push and pushed in a follow-up. The branch was not merged.
