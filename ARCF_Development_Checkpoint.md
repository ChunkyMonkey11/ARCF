# ARCF development checkpoint

This checkpoint records the verification-contract milestone on `dev/verification-contract`. The branch was not merged into `main`.

The previous checkpoint on `dev/classifier-correctness-hardening` closed the five classifier defects and the incompatible dependency-model rule. This file replaces that checkpoint in the working tree. The previous text remains on that branch.

## What this milestone implements

`classify_request` now uses one structural check for the facts it can reuse.

`schema_version` must be an `int` equal to 1. Boolean `True` is not version 1. `parse_errors` must be a tuple or list of strings, and only an empty sequence can continue. `None` is not that sequence.

`parsed_outcome` and `exit_code` both need execution-bound provenance: `captured`, `reported_by_prover`, or `derived`. An explicit `missing` label on the exit code stays `unresolved`.

One table, `_PROVER_DOCUMENT_FACTS`, compares a saved prover document with the extracted record. `result` must match `parsed_outcome`. `exit_code` must match the process exit code. `check` must match `actual_check_type`. Comparison requires the same Python type, so `True` is not exit code `1`. A document that agrees with those fields can still be `reusable`. `exceeds_boundary` with exit 1 remains `reusable` evidence of a violation. It is not authorization.

A dependency provenance value that is present and is not a non-empty string is malformed even when the provenance map carries a valid label for the same name. A missing dependency provenance may still use the mapped label.

These checks do not establish authenticity. They do not establish that the host environment was complete. A confirmed mismatch of another recorded field, such as the candidate digest, stays `stale`.

The OpenShell 0.1.12 verification contract is written in `README.md` and `ARCF_Verification_Contract_Review.md`. No container, runtime-evidence reuse, or production authorization was added. The classifier does not require the release prover digest.

## Commands

Tests:

```sh
python3 -m unittest assurance.test_replay assurance.test_validity assurance.test_collect -v
```

Result on this machine: `Ran 107 tests in 0.407s` and `OK`. Failed: 0. Skipped: 0. Python 3.9.6, macOS 26.6.2, arm64.

The previous baseline was 101 passing tests. The difference is 6 regression tests in `assurance/test_collect.py`.

Replay:

```sh
python3 -m assurance.replay
```

21 findings. `modified case files: 0`. Applicability from `load_report`: 385 unresolved, 0 reusable, 0 stale. Basis `recorded` 361 and `missing` 24. These counts match the previous baseline. `git diff -- cases/` produced no output.

## Demonstrated limits

Structural agreement does not prove the prover binary is the v0.1.12 release artifact. The exit-code table does not prove it either. The saved OpenShell record stays `unresolved` because run-specific coverage, assumptions, and several host dependencies are not established. Runtime evidence is not reused. Original files in `cases/` were not edited.

## GitHub

Repository: https://github.com/ChunkyMonkey11/ARCF

Development branch: `dev/verification-contract`

`main` is not updated by this milestone. Base commit: `0eb9e2605f31bdfca42898b0e592bd0d3c4421f0`. Implementation commit: `594257e2e41fa57fa35d9c1fede9ad692b703c26`. This checkpoint records that SHA. The branch tip is the commit that adds this recorded SHA.
