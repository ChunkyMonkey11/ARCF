# ARCF development checkpoint

This checkpoint records dependency closure, explicit contract acceptance, typed prover-document equality, and registry integrity on `dev/contract-validation`. The branch was not merged into `main`.

The previous checkpoint recorded corrective commit `237e8d3ff514a7f6fbd15e8ddede3a746c26fbe4`. This work starts from `e4fb308bcbcfcce6b12ea0630d89a15be974f980`. The commit that contains this file is the implementation commit. Its hash is the branch tip reported with the archive, and it is not copied back into the tree after the archive is built.

## What this milestone establishes

`classify_request` still selects a contract by the executed prover digest. The version string is not a lookup key. The default registry keeps three immutable revisions of `openshell-policy-prover-0.1.12-aarch64-apple-darwin` for SHA-256 `c8028d3cfb6c93f2d3fd0422516208834896eedbda6c00eac17f1c030dd68c9b`. Revision 3 is the active entry. Revisions 1 and 2 remain, with the content digests and fingerprints published for them.

Schema completeness of `arcf-host-prover-v1` does not close `dependencies.not_identified`. Revision 3 requires `dependency_closure` and still names `dyld_shared_cache`, so the default contract is not reusable. A reusable synthetic record uses a separate contract whose unidentified set is empty, plus one acceptance of that contract's fingerprint, claim scope, trusted-host assumptions, and collector assumptions. `None` for coverage or assumptions is not acceptance.

Captured stdout matches the stored prover document only under recursive typed equality. `false` is not `0`. `true` is not `1`. `NaN`, `Infinity`, and `-Infinity` are rejected. Before use, the registry entry's schema, content digest, and fingerprint are recalculated. Duplicate ids and revisions, and more than one contract id for one digest, stay unresolved. Those checks are not publisher authentication.

The saved OpenShell run stays `unresolved`. Runtime evidence is not reused. `cases/` is not part of this change. The dyld shared cache is still not identified. A synthetic contract is not in the default registry. `reusable` is not authorization. This milestone does not add runtime authorization, attestation, or a new execution system.

## Commands

```sh
python3 -m unittest assurance.test_replay assurance.test_validity assurance.test_collect -v
```

Result on this machine: `Ran 135 tests in 0.436s` and `OK`. Failed: 0. Skipped: 0. Python 3.9.6, macOS 26.6.2, arm64. The previous baseline on this branch was 124 tests. Eleven regression tests were added. Three existing expectations changed, and those changes are listed in `ARCF_Contract_Validation_Corrective_Review.md` and in section 17 of `ARCF_Formal_Evidence_Contract_Design.md`.

```sh
python3 -m assurance.replay
```

21 findings. `modified case files: 0`.

Applicability from `load_report`: 385 unresolved, 0 reusable, 0 stale. Basis 361 recorded and 24 missing.

```sh
git diff --exit-code -- cases/
```

Exit 0. No case-file diff. The saved evidence file under `collection/prover-identity/within/` was not edited.

Unit tests do not invoke `openshell-prover`. No new prover process was executed. Collection still requires macOS `chflags` and `UF_IMMUTABLE`.

## GitHub

Repository: https://github.com/ChunkyMonkey11/ARCF

Development branch: `dev/contract-validation`

`main` is not updated by this milestone. The previous corrective commit is `237e8d3ff514a7f6fbd15e8ddede3a746c26fbe4`. The base of this change is `e4fb308bcbcfcce6b12ea0630d89a15be974f980`.
