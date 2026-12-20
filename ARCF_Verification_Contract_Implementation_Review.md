# ARCF verification contract implementation review

This review describes the collected-evidence contract on `dev/contract-validation`. The spec is `ARCF_Formal_Evidence_Contract_Design.md`. The parent commit is `d8d316a` (`Record the formal evidence contract before changing the validity engine.`).

## 1. Implementation decisions

`classify_request(evidence, request, contracts=None)` uses `DEFAULT_CONTRACTS` when `contracts` is omitted. The registry is data in `assurance/contracts.py`. The lookup function is `contract_for_digest`. It accepts a 64-character lowercase SHA-256 string and returns the entry whose build digest matches. `contract_for_digest("0.1.12", DEFAULT_CONTRACTS)` is `None`.

The default registry has one entry. The contract id is `openshell-policy-prover-0.1.12-aarch64-apple-darwin`. The lookup digest is `c8028d3cfb6c93f2d3fd0422516208834896eedbda6c00eac17f1c030dd68c9b`. The archive digest and tag commit `2b9b535669d7348d109ca3193a8114eb30d53435` are stored on the build and are not lookup keys. Every result row has `authorizes` false. A row whose `authorizes` value is not false does not become a reusable verdict.

The order inside `classify_request` is the design's order, with two rulings:

- Comparable digests, check type, timeout, and `arcf-host-prover-v1` dependency identities are still compared first. A mismatch returns `stale` before the document and the contract are judged. Coverage and assumptions are not in that early comparison.
- The contract is selected next. An unknown digest returns `unresolved` with reason `no recognized verification contract`. The 0.1.12 exit table is not used for that digest.
- For `coverage.kind == "run_specific"`, the previous coverage and assumption comparison runs after selection and before the document rule. A difference there is still `stale`. The OpenShell entry is `static_modeled_domains`, not `run_specific`.
- The document rule then runs. A present `result`, `exit_code`, or `check` that disagrees in Python type or value is reported before stdout equality and before missing required keys. That keeps the existing contradiction reasons (`contradictory exit code`, `contradictory check type`, `contradictory outcome provenance`) for a partial document. A missing document is `prover document is missing`. A non-dict is `prover document is not an object`. Stdout must parse to the same JSON object as the document. Required keys, the integer document schema, the three version strings, `prover_version` provenance `reported_by_prover`, and the `--version` command text and exit 0 follow. Boolean `True` is not schema version 1.
- On a static-domain contract, `actual_coverage` must be `None` with provenance `missing`, and `assumptions` must be `None` with provenance `missing`. Filling either one is unresolved. The static domain list is compared with `coverage.domains` and with `reported_coverage` only for a result the contract marks reusable. Those domains are not written into `actual_coverage`.
- `argv[0]` must be the prover snapshot, the candidate and boundary snapshot paths must appear in `argv`, and the timeout text must appear as an argv element. A failure of that argv check uses the design's reason `snapshot execution is not recorded`. Document `inputs.candidate` and `inputs.boundary` must equal the snapshot paths.
- The contract's result rows decide the outcome. `error`, `unsupported`, and `inconclusive` return `this result is not a successful verification`. A reusable outcome whose exit code is not one of that row's exit codes returns `outcome and exit code are incompatible`. `collect.py` still calls `outcome_exit_compatible` with the existing table. That call is the collector's parse check, not the registry.
- After the result table, a static-domain request with `required_coverage` other than `None`, or `assumptions` other than `None`, returns `unresolved` with `outside the recognized contract`. It is not `stale`. `None` accepts the contract's modeled domains and documented assumptions.
- The reusable reason is `recorded formal inputs match; contract <id>; modeled domains and documented assumptions are contract knowledge`. For `exceeds_boundary` it also says `exceeds_boundary is not authorization`.

Tests that need a reusable synthetic record pass `openshell_static_contract` for the synthetic digest `aa` * 32 and the id `test-openshell-policy-prover`. That object is not inserted into `DEFAULT_CONTRACTS`. One test uses the release digest with the default registry. The dependency digests in that test are fixtures. They are not a measurement of the dyld shared cache.

`classify_formal`, `classify_runtime`, and `cases/` are unchanged. `_in_process_trust` is still not restored from JSON. The saved file `collection/prover-identity/within/evidence.json` stays `unresolved` because authenticity is not established. An in-process copy with trust set true, and with `direct_shared_libraries` left `known_not_captured`, stays `unresolved` because the dependency inventory is incomplete.

## 2. Complete test results

Command:

```sh
python3 -m unittest assurance.test_replay assurance.test_validity assurance.test_collect -v
```

`Ran 118 tests in 0.295s` and `OK`. Failed: 0. Skipped: 0. The design-branch suite was 107 tests. Python 3.9.6, macOS 26.6.2, arm64.

The 11 new tests are `ContractRegistryTests` (3) and `ContractValidationTests` (8). They cover the release-digest lookup, the absence of the synthetic digest, the version string as a non-key, missing and non-object documents, schema `2` / `True` / `"1"`, a contradictory `9.9.9` version, an unrecognized digest `ab` * 32 with version `0.1.12`, stale preservation beside a bad document, static-contract reuse including `exceeds_boundary`, invented coverage and assumptions, a request coverage of `("filesystem",)`, and the saved OpenShell file both loaded and projected in process.

Historical replay:

```sh
python3 -m assurance.replay
```

21 findings. `modified case files: 0`.

```sh
python3 -c 'from pathlib import Path; from collections import Counter; from assurance.replay import load_report; r=load_report(Path("."))'
```

385 applicabilities: 385 unresolved, 0 reusable, 0 stale. Basis 361 recorded and 24 missing.

```sh
git diff -- cases/
```

No output. `cases/` was not edited.

## 3. Source changes

Changed against `d8d316a`:

```
 README.md                 |  25 +--
 agent.md                  |   4 +-
 assurance/contracts.py    | new
 assurance/evidence.py     | 277 ++++++++++++++++++++++++++---
 assurance/test_collect.py | 431 ++++++++++++++++++++++++++++++++++++++++------
```

`assurance/contracts.py` defines `VerificationContract` and the nested build, document, result, coverage, assumption, and dependency records. `DEFAULT_CONTRACTS` is the one release entry. `openshell_static_contract` builds another entry with the same 0.1.12 rows for a caller-supplied digest. It does not register that digest.

`classify_request` is `assurance/evidence.py` line 375. The document rule is `_contract_document_problem` at line 915. `assurance/collect.py`, `assurance/tracker.py`, and `assurance/replay.py` are not in the diff.

`README.md` and `agent.md` describe the implemented rule. The design file is unchanged and remains the spec. The saved collection is still unresolved. Runtime evidence is still not reused. The registry is not a production authorization gate.

## 4. Git history

```
e399090 Select collected formal evidence by the executed prover digest.
d8d316a Record the formal evidence contract before changing the validity engine.
1dcab77 Record the push of the verification-contract branch.
69a3533 Record the verification-contract implementation commit in the checkpoint and review.
594257e Reject incoherent collected records at the classifier boundary.
```

Branch `dev/contract-validation` was created from `d8d316a`. The implementation commit is `e3990905cb9e03b07adec64ace899f698b48242e`. `main` is `edc8790` and was not updated. Untracked files from earlier milestones (`ARCF-verification-contract.zip`, the older review markdown files, and `explorer/`) are not part of this commit. `ARCF-contract-validation.zip` is a `git archive` of this branch and is not stored in git.
