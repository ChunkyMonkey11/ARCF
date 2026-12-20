# ARCF development checkpoint

This checkpoint records the contract-validation corrective review on `dev/contract-validation`. The branch was not merged into `main`.

The previous checkpoint on this branch recorded implementation commit `e3990905cb9e03b07adec64ace899f698b48242e`. That commit selected a verification contract by the executed prover digest. This checkpoint records the corrective commit that follows it. The implementation SHA is filled in by the commit that records this checkpoint.

## What this milestone establishes

`classify_request` still selects a contract by the executed prover digest. The version string is not a lookup key. The default registry now keeps two immutable revisions of `openshell-policy-prover-0.1.12-aarch64-apple-darwin` for SHA-256 `c8028d3cfb6c93f2d3fd0422516208834896eedbda6c00eac17f1c030dd68c9b`. Revision 2 is the active entry. Revision 1 remains in the registry.

A repeated JSON object key is `unresolved` in captured stdout, in the original prover document, and in a loaded evidence file. The active OpenShell command is positional: prover snapshot, `check`, candidate snapshot, `--boundary`, boundary snapshot, `--output`, `json`, `--timeout`, and the recorded timeout. A swapped path, a moved flag, a different timeout, or an extra argument is `unresolved`.

A verdict that selected a contract carries the contract id, revision, content digest, composite fingerprint, and executed prover digest. Those fields resolve to one registry revision. The reason string is not that lookup.

The saved OpenShell run stays `unresolved`. Runtime evidence is not reused. `cases/` is not part of this change. The dyld shared cache is still not identified. A synthetic contract is not in the default registry. `reusable` is not authorization.

## Commands

```sh
python3 -m unittest assurance.test_replay assurance.test_validity assurance.test_collect -v
```

Result on this machine after the corrective tests: `Ran 124 tests in 0.379s` and `OK`. Failed: 0. Skipped: 0. Python 3.9.6, macOS 26.6.2, arm64. The previous baseline on this branch was 118 tests. The six new tests failed on the previous implementation before the fix: 8 assertion failures and 2 errors.

```sh
python3 -m assurance.replay
```

21 findings. `modified case files: 0`.

Applicability from `load_report`: 385 unresolved, 0 reusable, 0 stale. Basis 361 recorded and 24 missing.

```sh
git diff --exit-code -- cases/
```

Exit 0. No case-file diff.

## GitHub

Repository: https://github.com/ChunkyMonkey11/ARCF

Development branch: `dev/contract-validation`

`main` is not updated by this milestone. The previous implementation commit is `e3990905cb9e03b07adec64ace899f698b48242e`. The corrective implementation commit is recorded with this checkpoint.
