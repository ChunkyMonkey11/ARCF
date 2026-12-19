# ARCF development checkpoint

This checkpoint records the prover-identity and dependency milestone on `dev/prover-identity-and-dependencies`. The branch was not merged into `main`.

The previous checkpoint on `dev/evidence-validity` closed the historical evidence-validity rules. This file replaces that checkpoint in the working tree. The previous text remains on that branch.

## What this milestone implements

`assurance/collect.py` copies the resolved prover into the snapshot directory, sets `UF_IMMUTABLE` on that copy, hashes the copy, and uses the copy for `--version` and for `check`. The discovered path and the original resolved path are stored separately. They are not executed. If the snapshot cannot be locked, collection raises `SnapshotError` and does not start the original executable.

`assurance/evidence.py` compares dependency identities for the model `arcf-host-prover-v1`. The accepting completeness claim is the string `complete-for-arcf-host-prover-v1`. An empty inventory, a missing inventory, and a boolean completeness flag do not authorize reuse. A matching identity does not authorize reuse while another required field is missing. Confirmed identity differences are `stale`. Unknown, missing, malformed, duplicate, conflicting, and untrusted dependency records are `unresolved`.

The real OpenShell 0.1.12 run stays `unresolved`. `reported_coverage` is the static domain list. `actual_coverage` is missing. Assumptions are missing. Direct shared libraries are `known_not_captured`. Transitive libraries and other files the prover may open are `unknown`. The completeness claim on that record is `incomplete`.

## Module responsibilities

- `assurance/replay.py` loads `cases/` and does not rewrite those files.
- `assurance/tracker.py` classifies historical formal and runtime records.
- `assurance/evidence.py` holds `VerificationRequest`, `VerificationEvidence`, and `classify_request`.
- `assurance/collect.py` captures protected snapshots and runs one prover execution.
- `assurance/test_replay.py` checks the saved cases.
- `assurance/test_validity.py` checks synthetic historical evidence.
- `assurance/test_collect.py` checks snapshots, dependency comparison, and malformed inputs.

## Commands

Tests:

```sh
python3 -m unittest assurance.test_replay assurance.test_validity assurance.test_collect -v
```

Result: `Ran 91 tests in 0.179s` and `OK`. Failed: 0. Skipped: 0.

The previous baseline was 80 passing tests. The difference is 11 tests: protected executable replacement, symlink prover refusal, no fallback to the original executable, empty inventories, a missing model role, a changed dependency identity, matching dependencies that still lack assumptions, duplicate and conflicting records, malformed requests and dependencies, an untrusted completeness claim, and an unknown dependency.

Replay:

```sh
python3 -m assurance.replay
```

21 findings. `modified case files: 0`. Applicability from `load_report`: 385 unresolved, 0 reusable, 0 stale. Basis `recorded` 361 and `missing` 24. These counts match the previous baseline. `git diff -- cases/` produced no output.

Protected OpenShell run:

```sh
python3 -m assurance.collect --destination collection/prover-identity/within
```

OpenShell 0.1.12. `argv[0]` was `prover.snapshot`. The recorded digest matched the SHA-256 of that file and was `c8028d3cfb6c93f2d3fd0422516208834896eedbda6c00eac17f1c030dd68c9b`. The original Cellar path was not in `argv`. The prover returned `within_boundary`, exit 0. Applicability was `unresolved`. `actual_coverage` stayed null. Assumptions stayed null.

## Demonstrated limits

The owner and root can clear `UF_IMMUTABLE`. The executed path is the snapshot path, not a held file descriptor. The dyld file digest does not identify the shared cache. A matching hash is not publisher authentication. Reloading `evidence.json` clears in-process trust. The static coverage list is not run-specific coverage.

## GitHub

Repository: https://github.com/ChunkyMonkey11/ARCF

Development branch: `dev/prover-identity-and-dependencies`

`main` is not updated by this milestone. Implementation commit: `b31291a3f5b6b13e25e99d0067501eb3d5a431f9`. This checkpoint records that SHA. The branch tip is the commit that adds this recorded SHA.
