# ARCF development checkpoint

This checkpoint records the contract-validation implementation on `dev/contract-validation`. The branch was not merged into `main`.

The previous checkpoint on `dev/formal-evidence-contract` recorded the design and did not change the classifier. This file replaces that checkpoint in the working tree. The previous text remains on that branch.

## What this milestone establishes

`classify_request` selects a verification contract by the executed prover digest. The version string is not a lookup key. `assurance/contracts.py` holds one default entry, `openshell-policy-prover-0.1.12-aarch64-apple-darwin`, for SHA-256 `c8028d3cfb6c93f2d3fd0422516208834896eedbda6c00eac17f1c030dd68c9b`.

A reusable claim for that contract requires the captured stdout to parse to the prover document, agreement with the contract's document schema and version string, and a result row the contract marks reusable. `actual_coverage` and `assumptions` stay missing. The reason names the contract id and says the modeled domains and documented assumptions are contract knowledge. `exceeds_boundary` with exit 1 can be reusable and says it is not authorization.

A missing, empty, or non-object document stays `unresolved`. A document schema of `2`, `True`, or `"1"` stays `unresolved`. A digest that is not the release digest stays `unresolved` on the default registry when the version string is `0.1.12`. A candidate mismatch stays `stale` when the document is also bad. The saved OpenShell run stays `unresolved`. Runtime evidence is not reused. `cases/` is not part of this change.

The design's open questions stay open. This milestone does not identify the dyld shared cache.

## Commands

```sh
python3 -m unittest assurance.test_replay assurance.test_validity assurance.test_collect -v
```

Result on this machine: `Ran 118 tests in 0.295s` and `OK`. Failed: 0. Skipped: 0. Python 3.9.6, macOS 26.6.2, arm64. The previous baseline on the design branch was 107 tests.

```sh
python3 -m assurance.replay
```

21 findings. `modified case files: 0`.

Applicability from `load_report`: 385 unresolved, 0 reusable, 0 stale. Basis 361 recorded and 24 missing.

```sh
git diff -- cases/
```

No output.

## GitHub

Repository: https://github.com/ChunkyMonkey11/ARCF

Development branch: `dev/contract-validation`

`main` is not updated by this milestone. Implementation commit: `e3990905cb9e03b07adec64ace899f698b48242e`. Parent: `d8d316a` (`Record the formal evidence contract before changing the validity engine.`).
