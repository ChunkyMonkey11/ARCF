# ARCF verification contract review

## 1. Executive summary

Six collected-evidence records were still classified `reusable` after the classifier-correctness patch. The shared cause is that `classify_request` trusted extracted fields without a single structural rule for type, provenance, and agreement with the original prover document. Those six records now stay `unresolved`. A matching synthetic record stays `reusable`. `exceeds_boundary` with exit code 1 stays `reusable` and is still not authorization. A candidate-digest mismatch stays `stale` when it is recorded on its own.

The same branch records the OpenShell 0.1.12 verification contract from the tagged source, the published macOS archive, and the installed binary. The contract is not implemented as a container, as runtime-evidence reuse, or as a production authorization gate. Structural validation does not establish evidence authenticity or environmental completeness.

## 2. The six records

Each line is what `classify_request` returned before this change, on an otherwise complete in-process synthetic record.

| Record | Before | After |
|---|---|---|
| Prover document `exit_code` differs from the process exit code | `reusable` | `unresolved`, reason `contradictory exit code` |
| Prover document `check` differs from `actual_check_type` | `reusable` | `unresolved`, reason `contradictory check type` |
| `provenance["exit_code"]` is `missing` | `reusable` | `unresolved`, reason `missing exit code provenance` |
| A dependency's own provenance is a non-string while `provenance["dependency:<name>"]` is `captured` | `reusable` | `unresolved`, reason includes `malformed dependencies` |
| `parse_errors` is `None` | `reusable` | `unresolved`, reason `prover output could not be parsed` |
| `schema_version` is boolean `True` | `reusable` | `unresolved`, reason `evidence schema is not supported` |

The six failures were reproduced by the new tests before the production change. They failed because the status was `reusable`.

Preserved results:

- A prover document whose `result`, `exit_code`, and `check` repeat the extracted fields stays `reusable`.
- `exceeds_boundary` with exit code 1 and an agreeing document stays `reusable`, with the reason that it is not authorization.
- A different candidate digest stays `stale` when the document exit code disagrees, when exit-code provenance is `missing`, or when a dependency provenance value is a non-string. The reason names `candidate content` and does not name that dependency as a confirmed mismatch.

## 3. The shared rule

The public boundary is `classify_request`. It does not grow six independent predicates.

- `_exact_int` accepts an `int` and rejects `bool`. The schema check uses it. `outcome_exit_compatible` uses it. In Python `True == 1`, and that equality is not a schema version or an exit code.
- `_parse_errors_block_reuse` accepts only a tuple or list of strings, and only when that sequence is empty. `None`, a string, and a non-string item all block reuse with the existing parse-failure reason. This check stays before field comparison, with the other shape checks.
- `_PROVER_DOCUMENT_FACTS` is the table `result` / `parsed_outcome`, `exit_code` / `exit_code`, and `check` / `actual_check_type`. `_recorded_fact_problem` walks that table. Outcome provenance is required first. Exit-code provenance is required before the exit-code and check comparisons. `_same_typed_value` requires `type(left) is type(right)` and then equality. A key absent from the document is not a contradiction. This check runs after a confirmed mismatch, so the mismatch stays `stale`.
- `_dependency_provenance` no longer drops a present non-string or blank dependency provenance in favor of the map. A missing dependency provenance may still use a mapped string. The two strings must agree when both exist. The inventory comparison already turns that malformed label into `unresolved`, and it already lets an independent field mismatch stay `stale`.

`load_evidence` is unchanged. A saved document is still untrusted because `_in_process_trust` is not restored from JSON.

## 4. Relevant source

The change is in `assurance/evidence.py`. Tests are in `assurance/test_collect.py`. Historical replay modules were not modified.

The complete changed rule is `assurance/evidence.py`. The schema gate is lines 412–420. `parse_errors` is rejected through `_parse_errors_block_reuse` before field comparison. Document agreement is `_recorded_fact_problem`, lines 868–907, using `_PROVER_DOCUMENT_FACTS`. Dependency provenance is `_dependency_provenance`, lines 792–820. Typed integer checks are `_exact_int` and `_same_typed_value`, lines 928–958. `outcome_exit_compatible` calls `_exact_int` at line 969. The regression tests are the six methods added to `CollectedApplicabilityTests` in `assurance/test_collect.py`. The valid synthetic provenance in `_evidence` includes `exit_code: captured`, which is the label `assurance/collect.py` already writes.

The regression tests are `test_agreeing_prover_document_stays_reusable`, `test_contradictory_prover_document_facts_are_unresolved`, `test_missing_exit_code_provenance_is_unresolved`, `test_malformed_dependency_provenance_is_not_replaced_by_the_map`, `test_absent_parse_errors_and_boolean_schema_are_unresolved`, and `test_recorded_mismatches_stay_stale_beside_new_record_defects`. The valid synthetic provenance now includes `exit_code: captured`, which is the label `assurance/collect.py` already writes.

## 5. Regression results

Command:

```sh
python3 -m unittest assurance.test_replay assurance.test_validity assurance.test_collect -v
```

`Ran 107 tests` and `OK`. Failed: 0. Skipped: 0. The previous suite was 101 tests. Python 3.9.6, macOS 26.6.2, arm64.

The new tests were run once before the production change. Four failed with `AssertionError: 'reusable' != 'unresolved'`. `test_agreeing_prover_document_stays_reusable` and `test_recorded_mismatches_stay_stale_beside_new_record_defects` passed on the old code. The second one passed because a candidate mismatch was already returned before the new defects were considered. It still passes after the change, which is the preservation check.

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

## 6. OpenShell 0.1.12 contract

### Build identity

Tag `v0.1.12` is commit `2b9b535669d7348d109ca3193a8114eb30d53435`, committed 2026-12-08T06:37:04Z. The GitHub release `OpenShell v0.1.12` was published 2026-12-08T21:06:04Z. The release API reports `target_commitish` as the branch name `main`, not a second commit SHA. The tag ref itself is the commit above.

The macOS prover archive is `openshell-prover-aarch64-apple-darwin.tar.gz`. Its SHA-256 is `3803eab0272f3613de84fd1b74b66fd3aa894cc07a05269ea7938318a7f2f50a`. That value is in `openshell-prover-checksums-sha256.txt` on the release, in the Homebrew formula resource `openshell-prover`, and in a copy of the archive downloaded for this review. The only member is `openshell-prover`, 20,368,432 bytes, SHA-256 `c8028d3cfb6c93f2d3fd0422516208834896eedbda6c00eac17f1c030dd68c9b`.

The same digest is the installed file `/opt/homebrew/Cellar/openshell/0.1.12/bin/openshell-prover` and `prover.digest` in `collection/prover-identity/within/evidence.json`. `openshell-prover --version` prints `openshell-prover 0.1.12`. `lipo` reports a thin arm64 Mach-O. `codesign` reports an ad-hoc linker signature and no Team ID. The code directory hash is `87508776bc1ffd07c51a19b67a7c61617d9974ac`. That signature hash is not the file digest.

At the tagged commit, `Cargo.toml` has `version = "0.0.0"`. `.github/actions/build-rust-binary/action.yml` rewrites that line to the release cargo version, then runs `cargo auditable build --release`. `prover_version` in the JSON envelope is `env!("CARGO_PKG_VERSION")`. The string `0.1.12` is that stamp. It does not identify the bytes. This review did not rebuild commit `2b9b535`. Byte equality is with the published archive and with the installed file, not a local compiler reproduction.

### Supported verification semantics

`crates/openshell-prover-cli/src/main.rs` at the tag has one subcommand, `check`. It reads two local policy files. It does not discover a gateway or apply a policy. JSON `schema_version` is the integer 1. `check` is the string `boundary`. `prover_version` is the stamped package version.

`result_envelope` pairs:

| Result | Exit | When |
|---|---|---|
| `within_boundary` | 0 | `CheckResult::Within` |
| `exceeds_boundary` | 1 | `CheckResult::Exceeds` |
| `unsupported` | 3 | `CheckResult::Unsupported` |
| `inconclusive` | 130 | reason code `cancelled` |
| `inconclusive` | 3 | any other inconclusive result |
| `error` | 2 | input failure, or a process error that does not build this envelope |

`render_input_error` sets `reason_code` to `invalid_input` and `coverage` to null. The saved file `cases/filesystem-boundary/error/results/error.json` has that shape: result `error`, exit 2, reason `invalid_input`, coverage null. The CLI README and `docs/how-it-works/policies/prover.mdx` document the same exit table. Upstream text says only `within_boundary` means the check passed. ARCF still keeps a completed `exceeds_boundary` result as evidence of a violation. That is an applicability result, not an authorization, and this milestone does not change it.

### Coverage and unsupported conditions

`CheckCoverage` in `crates/openshell-prover/src/containment.rs` is a static slice:

`filesystem`, `network_l4`, `network_rest`, `process`, `landlock`.

`WithinEvidence`, `ExceedsEvidence`, and `ReasonEvidence` all return that same slice. The list does not vary with the candidate. Ten of the eleven saved prover JSON results in `cases/` carry that list, across `within_boundary`, `exceeds_boundary`, `unsupported`, and `inconclusive`. The eleventh is the input error above, whose coverage is null. The list is not run-specific coverage. `actual_coverage` on the collected record remains missing.

The policy-prover page says a passing result means the candidate allows nothing beyond the boundary in the modeled parts. It does not mean the policy is safe for a task, and it does not mean a running sandbox enforces it.

`ReasonCode::as_str` names:

- `unsupported_policy_shape`
- `unresolved_workdir`
- `unresolved_binary_path`
- `unresolved_filesystem_path`
- `solver_timeout`
- `solver_unknown`
- `resource_limit`
- `invalid_witness`
- `cancelled`

The first four are the model's way of refusing a question it will not guess. The page gives the cases: different filesystem paths even when one is nested, a working-directory-dependent result, a UID or GID change other than non-root to root, Landlock compared as a setting rather than as kernel enforcement, exact binary paths covered only by a glob, overlapping hosts with disagreeing `allowed_ips`, omitted hosts, IPv6 hosts, non-ASCII selectors, REST audit mode, mixed REST and non-REST endpoints, query-parameter REST rules, and GraphQL, MCP, WebSocket, or JSON-RPC. Saved samples already include `unresolved_filesystem_path`, `resource_limit`, and `invalid_input`.

`inconclusive` with `resource_limit` is the aggregate bound. The source constants are 1,024 rules, 4,096 endpoints, 4,096 binaries, 65,536 port entries, 16,384 L7 rules, 4,096 IP ranges, 4 KiB for one pattern, and 1 MiB of pattern bytes. The CLI also rejects a policy file above 4 MiB before parsing. A zero timeout is `solver_timeout`. `unsupported` and `inconclusive` cannot support policy activation. `error` cannot either.

### Assumptions

The JSON envelope has no `assumptions` field. None of the eleven saved case results has the key. `collection/prover-identity/within/evidence.json` records assumptions provenance as `missing` and the value as null. The CLI README says a passing check compares configuration under the documented assumptions. Those assumptions are the written model limits, not a field the prover emitted. This milestone does not copy the domain names or the page text into recorded assumptions.

The limits that a reader has to keep in view are: the two files are the policies being compared; the prover does not fetch gateway state; hostnames are not resolved; network containment is solved with binary-identity enforcement both off and on; Landlock is a setting comparison; image-dependent symlink, account, and working-directory questions are `unsupported` rather than assumed safe.

### Execution dependencies

`check_within_boundary_cancellable` takes the boundary policy, the candidate policy, `CheckOptions` holding the timeout, and a cancellation flag. Those are the proof inputs.

`otool -L` on the installed binary lists only:

- `/usr/lib/libc++.1.dylib`
- `/usr/lib/libiconv.2.dylib`
- `/usr/lib/libSystem.B.dylib`

There is no `libz3` load command. The solver is inside the archive member. `cargo auditable` metadata is embedded by the release build. This review did not decode that blob, so it does not list the crate graph.

The three system libraries are supplied by the dyld shared cache on this OS. The collected record marks `direct_shared_libraries` as `known_not_captured`. A digest of `prover.snapshot` does not identify the cache. The check command has no image argument and no gateway argument, so the absence identities for `sandbox_image` and `gateway_configuration` still match this command. They do not describe a sandbox that is actually running.

### Associating a collected record with the contract

A later check can cite this contract for a collected record only when all of the following hold. This milestone states that list. It does not turn the digest comparison into a reuse rule.

1. The executed prover digest is `c8028d3cfb6c93f2d3fd0422516208834896eedbda6c00eac17f1c030dd68c9b`, the provenance of that digest is execution-bound, and the executed path is the captured copy.
2. The evidence `schema_version` is the integer 1.
3. The check is `boundary`, and a prover document that contains `check` agrees.
4. The outcome and the process exit code are one row of the table above, and a document that contains `result` or `exit_code` agrees.
5. Provenance for `parsed_outcome` and `exit_code` is execution-bound.
6. `parse_errors` is an empty sequence of strings.
7. `coverage.domains`, when present, is the static five-name list, and it is not copied into `actual_coverage`.
8. Assumptions stay missing unless the execution recorded them. This build's JSON does not record them.
9. The dependency model is `arcf-host-prover-v1` and the inventory meets that model. `known_not_captured` and unknown roles do not.

The saved collection meets the byte digest and the outcome pair `within_boundary` / exit 0. It does not meet items 7 through 9: `actual_coverage` is null, assumptions are null, `direct_shared_libraries` is `known_not_captured`, and `dependency_completeness` is `incomplete`. It stays `unresolved`. Matching the list would still not authorize a policy.

### Controlled execution environment

A container or other sealed execution environment is not required to run the 0.1.12 boundary check. The CLI reads two regular files on the local machine. The Homebrew formula installs the binary. The check does not contact the gateway. The model already returns `unsupported` when the answer would depend on the sandbox image, so a container image would not complete those proofs.

A controlled environment is necessary for a different claim: that a live sandbox enforced the candidate file. The prover page says a passing check does not mean that. This milestone does not add a container, and it does not reuse runtime evidence.

## 7. Research sources

Read at tag `v0.1.12` / commit `2b9b535669d7348d109ca3193a8114eb30d53435`:

- `crates/openshell-prover-cli/README.md`
- `crates/openshell-prover-cli/src/main.rs` (`result_envelope`, `render_input_error`, `Check` command)
- `crates/openshell-prover-cli/Cargo.toml` (`version.workspace = true`)
- `Cargo.toml` (`version = "0.0.0"`)
- `crates/openshell-prover/README.md` (containment is not the proposal-risk API; `coverage.domains` is modeled authority)
- `crates/openshell-prover/src/containment.rs` (`ReasonCode`, `CheckDomain`, `CheckCoverage`, `DOMAINS`, resource-limit constants, `check_within_boundary_cancellable`)
- `crates/openshell-prover/Cargo.toml` (optional `vendored-z3` and `prebuilt-z3` features; the macOS release action does not pass either flag)
- `docs/how-it-works/policies/prover.mdx`
- `.github/workflows/build-binaries-macos.yml`
- `.github/workflows/release-build.yml`
- `.github/actions/build-rust-binary/action.yml` (the `sed` that replaces `version = "0.0.0"`)
- `tasks/scripts/release.py` (`get-version --cargo`)
- Release asset `openshell-prover-checksums-sha256.txt`
- Homebrew formula `/opt/homebrew/Library/Taps/nvidia/homebrew-openshell/Formula/openshell.rb`

Local measurements:

- Downloaded archive SHA-256 matched the checksum file and the formula.
- Extracted member SHA-256 matched `shasum -a 256` of the Cellar binary and the collected `prover.digest`.
- `otool -L`, `lipo -info`, and `codesign -dvvv` on the Cellar binary.
- `openshell-prover --version`.
- `collection/prover-identity/within/evidence.json`.
- The eleven prover JSON results under `cases/`.

## 8. Limitations

- Structural validation does not authenticate a document and does not show that the environment was fully observed.
- The classifier does not require the release digest. A different binary that prints `0.1.12` can still reach the existing reuse checks if every other synthetic field matches.
- This review did not rebuild `2b9b535` and did not decode `cargo auditable` metadata.
- The dyld shared cache and direct shared libraries remain unidentified. The saved collection stays `incomplete`.
- `coverage.domains` remains a static list. Assumptions were not invented.
- `exceeds_boundary` can be `reusable` as evidence. It is not permission to activate a policy.
- Runtime evidence is not reused. No container was added.
- Files in `cases/` were not edited.

## 9. Git identity

Base: `0eb9e2605f31bdfca42898b0e592bd0d3c4421f0` on `dev/classifier-correctness-hardening`. That commit was `HEAD` when `dev/verification-contract` was created.

`main`: `edc8790d4bbb5172e0246aeb8e37e2fb185e5aec`. This work does not merge into `main`.

Implementation commit: `594257e2e41fa57fa35d9c1fede9ad692b703c26`. The commit that records this SHA is `69a353336a6c7ff87fb32c1134520ad448901721`.

Push confirmation: `git push -u origin dev/verification-contract` completed. GitHub stored the new branch. The remote accepted `594257e2e41fa57fa35d9c1fede9ad692b703c26` and `69a353336a6c7ff87fb32c1134520ad448901721`. `origin/main` stayed at `edc8790d4bbb5172e0246aeb8e37e2fb185e5aec`. This sentence is committed after that push. The branch was not merged.

Excluded from the commit:

- `ARCF_Correctness_Patch_Review.md`
- `ARCF_Final_Correctness_Review.md`
- `ARCF_Implementation_Review.md`
- `ARCF_Provenance_Correctness_Review.md`
