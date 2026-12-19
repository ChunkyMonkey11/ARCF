# ARCF development checkpoint

This checkpoint records the formal-evidence-contract design on `dev/formal-evidence-contract`. The branch was not merged into `main`. No classifier change is included.

The previous checkpoint on `dev/verification-contract` recorded the structural document checks and the OpenShell 0.1.12 reading. This file replaces that checkpoint in the working tree. The previous text remains on that branch.

## What this milestone establishes

`ARCF_Formal_Evidence_Contract_Design.md` is the design. It is not implemented.

At base commit `1dcab77132f2636a48d7e57dfca7fc6e2ea58d24`, an otherwise complete in-process synthetic record is still `reusable` when the prover document is missing, empty, or not an object, when the document schema version is `2`, `True`, `"1"`, or absent, or when the prover version disagrees with the document. A prover digest that is not the release digest is still `reusable` when the request names the same digest. A candidate mismatch beside those defects stays `stale`.

`load_evidence` of `collection/prover-identity/within/evidence.json` is `unresolved` because a saved file does not establish authenticity. That run's document schema is integer `1` and its version strings agree. `actual_coverage` and `assumptions` are null. `direct_shared_libraries` is `known_not_captured`. `dependency_completeness` is `incomplete`.

The design proposes a contract registry selected by executed digest, a required prover document that must be the captured stdout, and a claim scoped by the contract's static domains and documented assumptions. Those semantics stay contract knowledge. They are not written into `actual_coverage` or `assumptions`. The saved run is not made reusable. Runtime evidence is not reused. `cases/` is not a part of this change.

## Commands

No production module was edited. The existing suite was run to confirm this milestone does not change behavior:

```sh
python3 -m unittest assurance.test_replay assurance.test_validity assurance.test_collect -v
```

Result on this machine: `Ran 107 tests in 0.429s` and `OK`. Failed: 0. Skipped: 0. Python 3.9.6, macOS 26.6.2, arm64. This matches the previous baseline of 107 tests.

Replay was not re-counted for this design commit. The previous baseline remains 21 findings, 385 unresolved, 0 reusable, 0 stale, and `modified case files: 0`.

## GitHub

Repository: https://github.com/ChunkyMonkey11/ARCF

Development branch: `dev/formal-evidence-contract`

`main` is not updated by this milestone. Base commit: `1dcab77132f2636a48d7e57dfca7fc6e2ea58d24`.
