# ARCF formal evidence contract

This document is the design for the contract-validation branch. The classifier changes are in that branch. Section 16 revises the JSON, invocation, and identity rules after two defects were reproduced against the first implementation. The design does not authorize a policy, reuse runtime evidence, or add a container. `cases/` stays as it is.

Three labels are used throughout:

- **Established finding.** Observed in this repository at base commit `1dcab77132f2636a48d7e57dfca7fc6e2ea58d24`, or already recorded in `ARCF_Verification_Contract_Review.md`.
- **Proposed decision.** A choice made in this design so a later implementation has one rule. It is not implemented.
- **Unresolved question.** A fact this repository does not establish. The design does not fill it in.

## 1. Purpose

The validity engine needs one definition of acceptable formal evidence before it grows another special case.

The previous six classifier defects are fixed on this base. A saved prover document that disagrees on `result`, `exit_code`, or `check` stays `unresolved`. A missing exit-code provenance, a non-string dependency provenance, `parse_errors` of `None`, and an evidence-envelope `schema_version` of boolean `True` stay `unresolved`. That is the rule in `classify_request` today.

That rule still treats the original prover document as optional. The checks below were run in this working tree against that commit, using the synthetic helper `_evidence` / `_request` in `assurance/test_collect.py`. Each record was otherwise the helper's complete in-process record. Each verdict was `reusable` with reason `recorded formal inputs match`.

| Record | `classify_request` status |
|---|---|
| `prover_document` is `None` | `reusable` |
| `prover_document` is `{}` | `reusable` |
| `prover_document` is a string, a list, or an int | `reusable` |
| Document `schema_version` is `2`, `True`, `"1"`, or absent | `reusable` |
| Document `prover_version` is `9.9.9` while `evidence.prover_version` is `0.1.12` | `reusable` |
| `evidence.prover_version` is `9.9.9` while the document says `0.1.12` | `reusable` |
| Both version strings are `9.9.9` | `reusable` |
| Prover digest is 64 hex characters of `ab`, the request names the same digest, and no contract is consulted | `reusable` |

A candidate-digest mismatch beside a missing document, or beside a bad schema and a contradictory version, stayed `stale` with reason `confirmed mismatch: candidate content`.

`load_evidence("collection/prover-identity/within/evidence.json")` returned `unresolved`, reason `evidence authenticity is not established`. The loaded object has `_in_process_trust` false. Its prover document is an object, `schema_version` integer `1`, `prover_version` `0.1.12` on both the prover section and the document, `actual_coverage` null, `assumptions` null, and `dependency_completeness` `incomplete`. `direct_shared_libraries` is `known_not_captured`.

The reusable synthetic path and the saved OpenShell run are different facts. The design keeps them different.

## 2. What the code already decides

**Established finding.** Two classifiers exist.

- `classify_formal` in `assurance/tracker.py` compares two historical records. Reuse needs recorded candidate, boundary, and prover digests, a check type, coverage, assumptions, and one outcome field. A prover name and version are not an identity. The saved replay has no reusable formal verdict.
- `classify_request` in `assurance/evidence.py` compares one collected execution with a request that has no outcome. The exit-code table `OUTCOME_EXIT_CODES` is the OpenShell Policy Prover 0.1.12 table for every record that reaches it. The table is not selected by digest.

**Established finding.** Execution-bound provenance is `captured`, `reported_by_prover`, or `derived`. `request_parameter`, `retrospective`, and `missing` are not execution-bound. `_in_process_trust` is true only when this process set the boolean `True`. `evidence_document` omits it. `load_evidence` sets it false. `integrity_ok` authorizes nothing unless it is boolean `True`.

**Established finding.** The host dependency model `arcf-host-prover-v1` has five roles: `child_environment`, `dynamic_linker`, and `direct_shared_libraries` as digests; `sandbox_image` and `gateway_configuration` as absence tokens. An unknown name, `known_not_captured`, or a completeness claim other than `complete-for-arcf-host-prover-v1` stays unresolved. A confirmed mismatch of a comparable field stays `stale` when the record is also structurally bad. `exceeds_boundary` with exit 1 can be `reusable` and is not authorization. Runtime evidence stays `unresolved` with reason `runtime evidence is not reused`.

**Established finding.** The OpenShell 0.1.12 reading in `README.md` and `ARCF_Verification_Contract_Review.md` is research. The recognized macOS prover file is SHA-256 `c8028d3cfb6c93f2d3fd0422516208834896eedbda6c00eac17f1c030dd68c9b`. The archive is SHA-256 `3803eab0272f3613de84fd1b74b66fd3aa894cc07a05269ea7938318a7f2f50a`. Tag `v0.1.12` is commit `2b9b535669d7348d109ca3193a8114eb30d53435`. The string `0.1.12` is the cargo version stamped at release. At the tagged commit `Cargo.toml` says `0.0.0`. The version string does not select the binary. `coverage.domains` is the static list `filesystem`, `network_l4`, `network_rest`, `process`, `landlock`. The result JSON has no assumptions field. The check command takes the two policy files, a timeout, and a cancellation flag. It has no image argument and no gateway argument. The installed binary's load commands are `/usr/lib/libc++.1.dylib`, `/usr/lib/libiconv.2.dylib`, and `/usr/lib/libSystem.B.dylib`, supplied by the dyld shared cache. A digest of `/usr/lib/dyld` does not identify that cache. `cargo auditable` metadata was not decoded.

## 3. Goals and limits

**Proposed decision.** The later implementation has these goals:

- One validation rule for collected formal evidence, keyed by a verification contract, not by six new predicates and not by the string `0.1.12`.
- A reusable claim that says which facts were observed in the run and which facts are the contract's documented semantics.
- The same stale-before-incoherence order the classifier already uses.
- An implementation small enough that `classify_formal`, `classify_runtime`, and `cases/` keep their current results.

These are outside the goal:

- Runtime attestation, a signed publisher statement, or a container.
- Production authorization. `reusable` remains an applicability word. `exceeds_boundary` remains evidence of a violation.
- Copying the policy-prover page, the static domain list, or the exit table into `assumptions` or `actual_coverage`.
- Making `collection/prover-identity/within/evidence.json` reusable.
- A second operating system, a second prover build, or a decoded crate graph.

A failure mode to avoid: a record becomes `reusable` because a required observation was dropped or invented.

## 4. Three kinds of fact

**Proposed decision.** Every fact the validator uses belongs to one of these classes. A fact does not change class because it is useful.

| Class | Meaning | Examples already in the tree |
|---|---|---|
| Execution observation | This collector run measured it, or the prover process printed it and the collector stored that print. | Snapshot digests, process exit code, stdout bytes, `--version` text, `otool` lines, the parsed prover object. Provenance `captured` or `reported_by_prover`. |
| Derived observation | Computed from execution observations by a rule the collector states. | Child-environment digest. Absence tokens when argv has no image argument and no gateway argument. Provenance `derived`. |
| Contract knowledge | Established by reading a named source, then stored in the ARCF contract registry. It is not a field of the run. | Exit table, static domain list, the statement that this JSON has no assumptions field, the release digest, the documented model limits. |

`request_parameter` stays a property of the request. It becomes relevant only when an execution observation is compared with it.

Contract knowledge may justify the wording of a claim. It may not be written back into `actual_coverage`, `assumptions`, a dependency digest, or `parsed_outcome`.

## 5. Evidence schema and validation

Two schemas are already distinct in the saved file. The design keeps them distinct.

| Schema | Where it lives | What it versions |
|---|---|---|
| Evidence envelope | `evidence_schema_version` | ARCF's collected-record layout. The current value is integer `1`. |
| Prover document | `result.prover_output.schema_version` | The prover's result object. For the recognized 0.1.12 build it is integer `1`. |
| Verification contract | A registry entry, not a field of the evidence file | How ARCF interprets a recognized build. Proposed `contract_schema_version` integer `1`. |

**Established finding.** `classify_request` checks the envelope. Boolean `True` is not envelope version 1. It does not read `prover_output.schema_version`. `_document_disagreement` returns no defect when `prover_document` is not a dict or when the key is absent.

**Proposed decision.** The evidence file stays envelope version 1. The contract id is not stored on the evidence. The validator selects the contract at decision time from the executed prover digest. The verdict reason names the contract id. A later correction of the registry changes a later verdict. The registry is part of the ARCF source the operator runs. It is not an output of the prover.

### 5.1 Validation order

**Proposed decision.** `classify_request(evidence, request, contracts=None)` uses `DEFAULT_CONTRACTS` when `contracts` is omitted. The order is:

1. The evidence object is a `VerificationEvidence`. The request object is a `VerificationRequest`. Otherwise `unresolved`.
2. Envelope `schema_version` is an `int` and equals `1`. A `bool` fails. Otherwise `unresolved`, reason `evidence schema is not supported`.
3. `_in_process_trust` is boolean `True`. Otherwise `unresolved`, reason `evidence authenticity is not established`.
4. `execution_status` is `completed`. Otherwise `unresolved`, reason `prover execution failed`.
5. `parse_errors` is an empty tuple or list of strings. Otherwise `unresolved`, reason `prover output could not be parsed`.
6. `integrity_ok` is boolean `True`. Otherwise `unresolved`, reason `snapshot integrity failed`.
7. Compare execution-bound candidate digest, boundary digest, prover digest, check type, and timeout with the request. Under `arcf-host-prover-v1` on both sides, compare dependency identities. A difference is a mismatch. Any mismatch returns `stale` before document and contract checks. This preserves the current order.
8. Missing execution-bound identity for those comparable fields, a malformed digest, an incomparable or incomplete dependency inventory, or an unknown dependency name returns `unresolved`. Coverage and assumptions are not in this step. Section 8 says where they go.
9. Select the contract whose build digest equals the execution-bound prover digest. No entry returns `unresolved`, reason `no recognized verification contract`. The version string is not a lookup key.
10. Apply the document rule in section 5.2. A failure returns `unresolved` with the reason named there.
11. Apply the contract's result table. `error`, `unsupported`, and `inconclusive` return `unresolved`, reason `this result is not a successful verification`. A pair that is not in the table returns `unresolved`, reason `outcome and exit code are incompatible`.
12. `within_boundary` or `exceeds_boundary`, with the document, versions, reported coverage, and claim scope agreeing with that same contract, returns `reusable`. The reason names the contract id, says the modeled domains and documented assumptions are contract knowledge, and, for `exceeds_boundary`, says this is not authorization.

`collect.py` may keep its current 0.1.12 parse errors. Those errors are not the contract. A synthetic record with an empty `parse_errors` tuple and a bad document is rejected in step 10. **Proposed decision.** The collector stays the OpenShell collector. Extensibility belongs to the registry and to `classify_request`. Generalizing `collect.py` for another prover is unresolved and is not part of the implementation plan below.

### 5.2 Prover document rule

The original document is the JSON object parsed from captured stdout. It is required.

| Condition | Reason |
|---|---|
| `prover_document` is `None`, or the envelope omits `prover_output` | `prover document is missing` |
| The value is not a dict | `prover document is not an object` |
| `stdout` is not a string, or its strict JSON parse is not equal to that dict | `prover document is not the captured stdout` |
| The stdout object, or a nested object, repeats a key | `prover document contains duplicate keys` |
| A required key is absent | `prover document is missing required fields` |
| `schema_version` is not an `int`, or it is not the contract's document schema version. Boolean `True` fails | `prover document schema is not supported` |
| `prover_version` in the document, `evidence.prover_version`, and the contract's version string are not the same non-empty string | `contradictory prover version` |
| Provenance of `prover_version` is not `reported_by_prover` | `missing prover version provenance` |
| `environment["prover_version_command"]` is not a string whose whitespace-separated words include that version, or `prover_version_command_exit` is not integer `0` | `contradictory prover version` |
| A present `result`, `exit_code`, or `check` differs in Python type or value from the extracted field | the existing reasons `contradictory outcome provenance`, `contradictory exit code`, `contradictory check type` |
| `result`, `exit_code`, `check`, or `prover_version` is absent after the required-key check | already covered by missing required fields |
| Document `inputs.candidate` or `inputs.boundary`, when the contract requires them, differs from the recorded snapshot path | `prover document inputs do not match the snapshots` |
| `reported_coverage` is not `reported_by_prover`, or it differs from the contract's static domain list, on a result the contract reuses | `reported coverage does not match the recognized contract` |
| `actual_coverage` provenance is anything other than `missing`, or the value is not `None`, on a static-domain contract | `reported coverage was recorded as run coverage` |
| `assumptions` provenance is anything other than `missing`, or the value is not `None`, when the contract says the prover does not record assumptions | `assumptions were not emitted by this prover` |
| `integrity["executed_path_is_snapshot"]` is not boolean `True`, or `argv` is not the contract's positional command | `snapshot execution is not recorded` |

Equality of stdout and the document is strict parsed JSON equality. Key order and insignificant whitespace may differ. A repeated object key fails before that comparison. A bool and an int are not equal. Extra keys in one side fail equality.

Required keys for the 0.1.12 entry are `schema_version`, `prover_version`, `check`, `result`, `exit_code`, `coverage`, and `inputs`. `inputs` must contain `candidate` and `boundary` strings.

## 6. Field requirements

Provenance in this table is the class required before a record can be `reusable` under a static-domain contract. "Compare" means a difference from the request is `stale` when both sides are execution-bound and well formed. "Contract" means the fact is checked against the registry and is not taken from the request.

| Field | Type | Class | Reuse rule |
|---|---|---|---|
| `evidence_schema_version` | `int`, not `bool` | envelope | Must be `1`. |
| `execution.id`, timestamps, `source_commit`, `collector_version` | strings as stored today | traceability | Not a reuse key. A missing commit does not change the claim. |
| `candidate_digest`, `boundary_digest`, `prover_digest` | 64 lowercase hex chars | `captured` | Compare. Algorithm on both sides is `sha256`. |
| `candidate` and `boundary` snapshot paths | non-empty strings | `captured` | Occupy the contract's candidate and boundary positions, and, when required, match document `inputs`. |
| `prover.snapshot_path` | non-empty string | `captured` | Occupies the executable position. `executed_path_is_snapshot` is `True`. |
| `prover.executable_name`, discovered path, resolved path | strings | traceability | Not a reuse key. The resolved path is not the executed file. |
| `prover.version` | non-empty string | `reported_by_prover` | Equals the document and the contract. It does not select the contract. |
| `--version` stdout and its exit | string and `int` | `captured` | Exit `0`. The version token is a whitespace-separated word. |
| `argv` | sequence of strings | `captured` | Equals the contract invocation. For revision 2 that is the executable, `check`, the candidate, `--boundary`, the boundary, `--output`, `json`, `--timeout`, and the timeout. |
| `requested_check_type` | string | `request_parameter` | Not execution evidence. |
| `actual_check_type` | non-empty string | `reported_by_prover` | Compare with the request. Must be a check the contract names. |
| `timeout` | non-empty string | `captured` | Compare. The contract does not fix the duration. |
| `stdout` | string | `captured` | Strict-parses to `prover_document`. Duplicate keys do not. |
| `stderr` | string | `captured` | Retained. Not a reuse key. |
| `exit_code` | `int`, not `bool` | `captured` | Provenance execution-bound. Must be a contract row for `parsed_outcome`. |
| `parsed_outcome` | non-empty string | `reported_by_prover` | Equals document `result`. Only `within_boundary` and `exceeds_boundary` can be reused. |
| `prover_output` | object | `reported_by_prover` | Section 5.2. |
| `prover_output.schema_version` | `int`, not `bool` | `reported_by_prover` | Equals the contract's document schema version. |
| `prover_output.coverage.domains` | list of non-empty strings | `reported_by_prover` | Equals the contract's static list for a reusable result. Stored as `reported_coverage` only. |
| `actual_coverage` | `None` | missing | Must stay missing for a static-domain contract. |
| `assumptions` | `None` | missing | Must stay missing when the contract says the prover does not emit the field. |
| `parse_errors` | empty tuple or list of strings | collector | Any other shape blocks reuse. |
| `execution_status` | string | collector | `completed`. |
| `dependency_model` | string | collector | Comparable only when both sides say `arcf-host-prover-v1`. |
| `dependency_completeness` | string | collector | The claim `complete-for-arcf-host-prover-v1` is required and is not proof of a complete host. |
| Five model roles | digest or absence token | `captured` or `derived` | Section 9. Unknown names stay unresolved. |
| `integrity_ok` | `bool` | collector | `True`. |
| `integrity.executed_path_is_snapshot` | `bool` | collector | `True`. |
| `_in_process_trust` | `bool`, not saved | process-local | `True`. A loaded file cannot set it. |
| Contract id, revision, content digest, fingerprint, exit table, static domains, documented assumptions | registry | contract knowledge | The verdict fields identify the revision. The reason may name the id. None of these are written into the evidence fields above. |

Historical `classify_formal` fields are unchanged. Recorded coverage and recorded assumptions remain required on that path because those records are not collected executions and have no contract document.

## 7. Verification contract schema

**Proposed decision.** A contract is data. `classify_request` does not branch on `0.1.12`. The first registry has one entry. A later prover is another entry with its own digest, document requirements, result rows, coverage kind, assumption source, and dependency profile.

Proposed representation, `contract_schema_version` 1:

| Member | Type | Role |
|---|---|---|
| `contract_id` | string | Stable name. Proposed id: `openshell-policy-prover-0.1.12-aarch64-apple-darwin`. |
| `contract_schema_version` | `int` | `1`. |
| `prover_name` | string | `openshell-prover`. Informational. |
| `version_string` | string | Expected stamp `0.1.12`. Not the lookup key. |
| `builds` | sequence | One or more recognized artifacts. |
| `builds[].digest_algorithm` | string | `sha256`. |
| `builds[].digest` | 64 hex chars | Lookup key. |
| `builds[].platform` | string | `aarch64-apple-darwin` for this entry. |
| `builds[].archive_digest` | 64 hex chars or null | Recorded when the review measured an archive. Not a second lookup key. |
| `builds[].source_revision` | string | The tag commit the reading used. |
| `builds[].sources` | sequence of strings | Paths and documents the reading used. |
| `document.schema_version` | `int` | Required prover-document schema. `1` for this entry. |
| `document.required_keys` | sequence of strings | Section 5.2. |
| `document.input_paths` | sequence of strings | `candidate`, `boundary`. |
| `checks` | sequence of strings | `boundary`. |
| `results` | sequence of rows | `result`, `exit_codes` as ints, `reusable` as bool, `authorizes` as bool. |
| `coverage.kind` | string | `static_modeled_domains` or `run_specific`. |
| `coverage.domains` | sequence of strings | The static list, when that is the kind. |
| `assumptions.recorded_by_prover` | bool | `false` for this entry. |
| `assumptions.documented` | sequence of `{id, text}` | Research text. Empty when the prover records its own assumptions. |
| `dependencies.model` | string | `arcf-host-prover-v1`. |
| `dependencies.material` | the five roles | Digest or absence, as the model already defines. |
| `dependencies.not_identified` | sequence of strings | Includes `dyld_shared_cache`. Naming it here does not mark it captured. |

The 0.1.12 result rows are the established exit table:

| Result | Exit codes | Reusable as evidence | Authorizes |
|---|---|---|---|
| `within_boundary` | `0` | yes | no |
| `exceeds_boundary` | `1` | yes | no |
| `error` | `2` | no | no |
| `unsupported` | `3` | no | no |
| `inconclusive` | `3`, `130` | no | no |

`authorizes` is `no` on every row. The registry has no row that authorizes a policy.

Documented assumptions for this entry are the limits already written in `ARCF_Verification_Contract_Review.md`: the two files are the policies under comparison; the prover does not fetch gateway state; hostnames are not resolved; network containment is solved with binary-identity enforcement both off and on; Landlock is compared as a setting; image-dependent questions are `unsupported` rather than assumed safe. The implementation copies those statements. It does not add a new limit.

**Proposed decision.** Tests that need a reusable synthetic record pass an explicit contract whose digest is the synthetic digest. That object is not inserted into `DEFAULT_CONTRACTS`. The default registry contains only the measured release digest. An unknown digest on the default registry is `unresolved`.

## 8. Claim scope, coverage, and assumptions

**Established finding.** OpenShell 0.1.12 does not emit run-specific coverage or an assumptions field. The current reusable synthetic helper invents both: `actual_coverage` is `("filesystem",)` with provenance `reported_by_prover`, and `assumptions` is `("recorded-assumption",)`. The saved run has neither. Requiring those invented fields means the genuine tool can never satisfy the checker. Copying the static list or the page text into those fields would present research as an observation.

**Proposed decision.** Run-specific coverage is not required for a contract whose `coverage.kind` is `static_modeled_domains`. The claim scope is that contract's domain list and its documented assumptions. The observation required from the run is that `coverage.domains` was printed and equals that list. The claim says the candidate is within or beyond the boundary in the modeled domains, under the documented assumptions. It does not say the run exercised a subset of those domains.

A contract whose kind is `run_specific` keeps today's rule. `actual_coverage` must be execution-bound and must match `request.required_coverage`. The 0.1.12 entry is not that kind.

Request handling for a static-domain contract:

- `required_coverage` of `None` accepts the contract's modeled domains.
- Any other coverage value returns `unresolved`, reason `request coverage is outside the recognized contract`. It is not `stale`. No run-specific coverage was observed, so there is no confirmed coverage mismatch.
- `assumptions` of `None` accepts the documented assumptions.
- Any other request assumptions value returns `unresolved`, reason `request assumptions are outside the recognized contract`.

The reusable reason includes the contract id and the sentence that modeled domains and documented assumptions are contract knowledge.

## 9. Execution dependencies

**Established finding.** The containment function's inputs are the two policy strings, the timeout, and a cancellation flag. On this build the solver is inside the prover file. The three linked libraries are in the shared cache and were not hashed. The command does not take an image or a gateway configuration. Cancellation is visible on this contract as `inconclusive` with exit 130, which is not a reusable result. The collector does not record a separate cancellation observation.

**Proposed decision.** For this contract, a reusable record still needs the five-role inventory the model already requires.

| Dependency | Why it is in the set | Reuse condition |
|---|---|---|
| Candidate bytes | Proof input | Captured SHA-256, compared with the request |
| Boundary bytes | Proof input | Captured SHA-256, compared with the request |
| Timeout | Proof input | Captured text, compared with the request |
| Prover file that was executed | Determines the semantics | Captured SHA-256 selects the contract. `argv[0]` is the snapshot |
| Child environment | The process environment | Captured digest under the existing model |
| `/usr/lib/dyld` | The dynamic linker that was hashed | Captured digest. This digest is not the shared cache |
| Direct shared libraries | The load commands that satisfy libc++, libiconv, and libSystem | Captured digest. `known_not_captured` blocks reuse |
| Sandbox image | Not an input of this command | Derived absence token |
| Gateway configuration | Not an input of this command | Derived absence token |

`transitive_dynamic_libraries` and `other_files_opened_by_the_prover` stay outside the model. Recording them as `unknown` still makes the inventory unresolved. A reusable synthetic record uses the five roles only, as the current complete helper does.

**Unresolved question.** This design does not define a measurement that identifies the dyld shared cache. Until that measurement exists and is reviewed, the saved collection's `known_not_captured` libraries remain a reason the genuine run is unresolved. A synthetic digest in a unit test is a structural fixture. It is not that measurement.

## 10. Trust boundary

**Established finding.** The collector and the user who can clear `UF_IMMUTABLE` are inside the trusted computing base. Root can clear the flag. Python on this machine has no `fexecve`, so the kernel executes a path. The directory flag is what stops a different principal, who cannot clear the flag, from replacing that path after the hash. The collector computes the digest. The digest is not a publisher signature. The in-process flag is not a boundary against other code in the same process. A saved JSON file cannot set the flag.

**Proposed decision.** The trust statement that accompanies any reusable verdict is:

- The host that ran the collector may be compromised. A compromised collector can emit a coherent document, a matching digest, and `trusted_local` true. Reuse is applicability of a record under that trust. It is not a claim that the host was honest.
- Loading `evidence.json` does not establish authenticity. The genuine file stays `unresolved` for that reason alone.
- Contract knowledge is as trustworthy as the ARCF source and the review it cites. It is not strengthened by appearing next to a digest.
- The shared cache, transitive libraries, and other files the prover may open were not identified. Completeness under `arcf-host-prover-v1` does not close those gaps.
- No part of this contract is a statement that a sandbox enforced the candidate.

What this design refuses to add: a remote attestation protocol, a signed evidence format, or a rule that a well-formed file is trusted because its digests have the right shape.

## 11. Reuse decision table

| Situation | Verdict | Reason shape |
|---|---|---|
| Loaded from JSON, trust flag false | `unresolved` | `evidence authenticity is not established` |
| Envelope schema not integer `1` | `unresolved` | `evidence schema is not supported` |
| `parse_errors` not an empty sequence of strings | `unresolved` | `prover output could not be parsed` |
| Execution-bound candidate, boundary, prover, check, timeout, or comparable dependency identity differs | `stale` | `confirmed mismatch: ...` |
| Same, and the document is also missing or contradictory | `stale` | the mismatch, not the document defect |
| Prover digest matches the request and is not in the registry | `unresolved` | `no recognized verification contract` |
| Version string is `0.1.12` and the digest is not the release digest | `unresolved` | `no recognized verification contract` |
| Document missing, empty, or not an object | `unresolved` | section 5.2 |
| Document schema not the contract integer, including `True` | `unresolved` | `prover document schema is not supported` |
| Version strings disagree with each other or with the contract | `unresolved` | `contradictory prover version` |
| Document `result`, `exit_code`, or `check` disagrees in type or value | `unresolved` | existing contradiction reasons |
| Static domains copied into `actual_coverage`, or assumptions filled in for this prover | `unresolved` | section 5.2 |
| Request asks for a coverage set or assumptions this contract does not document | `unresolved` | `outside the recognized contract` |
| `direct_shared_libraries` is `known_not_captured`, or the completeness claim is `incomplete`, or an unknown dependency name is present | `unresolved` | the existing dependency gap |
| Outcome is `error`, `unsupported`, or `inconclusive` | `unresolved` | `this result is not a successful verification` |
| Outcome and exit are not a row of the selected contract | `unresolved` | `outcome and exit code are incompatible` |
| Runtime sandbox id and policy generation match | `unresolved` | `runtime evidence is not reused` |
| In-process record, recognized contract, coherent document, static claim, complete five-role inventory, `within_boundary` / exit 0 | `reusable` | contract id, contract-knowledge sentence, `recorded formal inputs match` |
| The same with `exceeds_boundary` / exit 1 | `reusable` | the same, plus `exceeds_boundary is not authorization` |

A genuine collected file becomes `reusable` only when every reusable row above holds, including in-process trust and a captured direct-library identity. The saved OpenShell run meets the document shape and the release digest. It does not meet trust-on-load, library identity, or dependency completeness. It stays `unresolved`.

A record becomes `stale` only from a compared execution-bound difference. Internal incoherence stays `unresolved`. An unrecognized contract stays `unresolved`. A request that asks for a claim the contract does not make stays `unresolved`.

## 12. Proposed experiment

This experiment is specified here and is not run by this change. It uses the saved collection and in-process objects. It does not edit `cases/`, does not rewrite `evidence.json`, and does not call a new prover.

1. **Invalidation.** Build the current complete synthetic record five more times, with a missing document, an empty document, a non-object document, a document schema of `2` and of `True`, and a document `prover_version` of `9.9.9`. Each status is `unresolved`. None is `reusable`. A sixth record uses digest `ab` * 32 on both sides, version `0.1.12`, and the default registry. Status is `unresolved`, reason `no recognized verification contract`.
2. **Stale preserved.** Repeat the missing document and the bad version with a different candidate digest. Status is `stale`. The reason names `candidate content`.
3. **Synthetic contract-scoped reuse.** Pass a test contract with the synthetic prover digest, the 0.1.12 rows, static domains, and `recorded_by_prover` false. The evidence stdout parses to the document. Versions agree. `actual_coverage` and `assumptions` are `None` with provenance `missing`. The five dependency roles are complete, including a synthetic library digest labeled as a fixture. Trust is boolean `True`. The request leaves coverage and assumptions empty. Status is `reusable`. The reason names the test contract id and states that the domains and assumptions are contract knowledge. The same shape with `exceeds_boundary` and exit 1 is `reusable` and the reason says it is not authorization.
4. **Invented observations rejected.** The same record with `actual_coverage` set to the five domain names, or with `assumptions` set to the documented sentences, is `unresolved`.
5. **Genuine file.** `load_evidence` on `collection/prover-identity/within/evidence.json` is `unresolved` because authenticity is not established. A second object copies that file's fields into an in-process evidence value and sets trust true, without inventing a library digest or filling coverage or assumptions. Status is `unresolved` because the dependency inventory is incomplete. Status is not `reusable`.
6. **Replay unchanged.** `python3 -m assurance.replay` still prints 21 findings and `modified case files: 0`. Applicability from `load_report` stays 385 unresolved, 0 reusable, 0 stale. `git diff -- cases/` is empty.

The synthetic reusable result is a fixture. It is not the saved OpenShell run, and it is not a measurement of the shared cache.

## 13. Implementation plan

The plan starts when this design is accepted. It is not executed on this branch.

**Goal.** Make `classify_request` apply the contract in this document.

**Architecture.** Add a contract registry. Select an entry by prover digest inside `classify_request`. Keep historical replay and runtime classification on their current paths.

**Tech stack.** Python 3, the existing `assurance` package, `unittest`.

**Spec.** This file.

### Global constraints

- Do not edit `cases/`.
- Do not make runtime evidence `reusable`.
- Do not set `_in_process_trust` from JSON.
- Do not copy contract text into `assumptions` or `actual_coverage`.
- Do not add the synthetic test digest to `DEFAULT_CONTRACTS`.
- Do not treat `exceeds_boundary` as authorization.
- Do not require a container.
- A confirmed comparable mismatch stays `stale` when the document is also bad.
- `authorizes` is false on every contract row.

### Review focus

These are the input classes most likely to be misclassified if a task forgets them. Each has a test in the task that owns it.

- A missing prover document on an otherwise complete in-process record becomes `reusable`.
- Document `schema_version` boolean `True` becomes `reusable`.
- Version string `0.1.12` selects the release contract when the digest does not match.
- Copying `coverage.domains` into `actual_coverage` becomes `reusable`.
- `load_evidence` of the saved OpenShell run becomes `reusable`.

### Task 1: Contract registry

**Files.** Create `assurance/contracts.py`. Test `assurance/test_collect.py`.

**Produces.** `VerificationContract` and `contract_for_digest(digest, contracts) -> VerificationContract | None`. `DEFAULT_CONTRACTS` holds one entry for digest `c8028d3cfb6c93f2d3fd0422516208834896eedbda6c00eac17f1c030dd68c9b`.

- Write a test that looks up that digest and gets `openshell-policy-prover-0.1.12-aarch64-apple-darwin`.
- Write a test that looks up the synthetic digest and gets `None` from the default registry.
- Write a test that looks up by version string `0.1.12` and does not return the entry. The lookup function takes a digest, so this test calls `contract_for_digest("0.1.12", DEFAULT_CONTRACTS)` and expects `None`.
- Run `python3 -m unittest assurance.test_collect.ContractRegistryTests -v`.
- Do not change `classify_request` in this task.

### Task 2: Document coherence and digest selection

**Files.** Modify `assurance/evidence.py`. Test `assurance/test_collect.py`.

**Consumes.** `contract_for_digest`.

**Produces.** `classify_request(evidence, request, contracts=None)`.

This task turns the document rule and the digest lookup on together. A reusable fixture from this task onward passes an explicit test contract and a stdout string that parses to its prover document. It may still carry the helper's invented `actual_coverage` and `assumptions` until Task 3 removes them. The suite stays green at the end of the task.

- Add the five invalidation tests from section 12. Each expects `unresolved` and not `reusable`.
- Add the unrecognized-digest test against `DEFAULT_CONTRACTS`. Reason is `no recognized verification contract`.
- Add the stale-preservation test. Reason contains `candidate content`.
- Keep `test_contradictory_prover_document_facts_are_unresolved` and `test_recorded_mismatches_stay_stale_beside_new_record_defects` green. Extend them so a missing document does not hide a candidate mismatch.
- Update the reusable call sites in `test_agreeing_prover_document_stays_reusable`, `test_explicit_absence_identities_remain_reusable`, `test_matching_complete_dependencies_are_reusable`, and `test_completed_boundary_violation_keeps_its_exit_code` so each passes a test contract and a coherent document. Do not add that synthetic digest to `DEFAULT_CONTRACTS`.
- Run `python3 -m unittest assurance.test_replay assurance.test_validity assurance.test_collect -v`. Expected: OK.

The document checks run after mismatch detection, in the place `_recorded_fact_problem` already occupies, extended as section 5.2. `outcome_exit_compatible` reads the selected contract's rows. An unrecognized digest does not use the 0.1.12 table.

### Task 3: Static claim scope

**Files.** Modify `assurance/evidence.py` and the reusable fixtures in `assurance/test_collect.py`.

- Add `_contract_evidence` that sets stdout equal to the document, agreeing versions, version-command text `openshell-prover 0.1.12` with exit 0, provenance `prover_version` and `reported_coverage` of `reported_by_prover`, `actual_coverage` and `assumptions` of `None` with provenance `missing`, `executed_path_is_snapshot` true, and argv whose first item is the prover snapshot.
- The reusable tests pass an explicit test contract and a request with `required_coverage=None` and `assumptions=None`.
- Assert `reusable`, and assert the reason contains the contract id and `contract knowledge`.
- Assert the exceeds case contains `not authorization`.
- Assert a filled `actual_coverage` and a filled `assumptions` are `unresolved`.
- Assert a request coverage of `("filesystem",)` is `unresolved` with `outside the recognized contract`.
- Run `python3 -m unittest assurance.test_replay assurance.test_validity assurance.test_collect -v`. Expected: OK. `assurance/test_validity.py` reusable historical cases still pass without a contract argument.

### Task 4: Genuine record and replay

**Files.** Test `assurance/test_collect.py` only.

- `load_evidence` of `collection/prover-identity/within/evidence.json` is `unresolved`, reason `evidence authenticity is not established`.
- An in-process projection of that file, trust set true, library digest left `known_not_captured`, coverage and assumptions left null, is `unresolved` and not `reusable`. The reason names the dependency gap (`unresolved dependencies`, `dependency completeness`, or `unknown dependencies`).
- Run `python3 -m assurance.replay`. Expected: 21 findings, `modified case files: 0`.
- Count `load_report` applicabilities. Expected: 385 unresolved, 0 reusable, 0 stale.
- Run `git diff -- cases/`. Expected: empty.

### Task 5: Say what the code does

**Files.** `README.md`, `agent.md`, `ARCF_Development_Checkpoint.md`.

Update the reusable definition so it matches the implemented rule. State that the saved OpenShell run remains unresolved, that runtime evidence is not reused, and that the registry is not a production authorization gate. Do this in the implementation branch after the tests pass, not in this design commit beyond the milestone note already added here.

### Acceptance criteria

- The five document defects in section 1 are `unresolved` on otherwise complete in-process records.
- A version string does not select a contract.
- A static-domain reusable verdict leaves `actual_coverage` and `assumptions` null and says the scope is contract knowledge.
- `exceeds_boundary` with exit 1 can be `reusable` and says it is not authorization.
- A comparable field mismatch stays `stale`.
- The saved evidence file and the historical replay stay unresolved, with the counts in Task 4.
- `cases/` has no diff.
- No runtime verdict is `reusable`.

## 14. Unresolved questions

- What measurement identifies the dyld shared cache? This design does not choose one.
- Should a later envelope version store the contract id that was consulted, with a provenance class that cannot satisfy an execution-bound check? The evidence envelope stays version 1. The verdict fields in section 16 identify the revision. The evidence file still does not store them.
- Should `exceeds_boundary` require the counterexample object? This design retains the object and does not use it as a reuse key.
- Should `source_commit` become a reuse key? This design leaves it as traceability.
- How should `collect.py` behave for a prover that is not OpenShell 0.1.12? The collector stays OpenShell-specific in the plan above.
- Is a fourth applicability basis, distinct from `recorded`, worth adding for contract knowledge? This design keeps the existing basis vocabulary.

## 15. Calls made in this design

These are the choices a reviewer should check first:

- The original prover document is mandatory, and it must be the parse of captured stdout.
- The contract is selected by the executed prover digest. The version string is a consistency check.
- For this prover, the reusable claim is scoped by the contract's static domains and documented assumptions. Those values are not written into the evidence.
- The saved run is not made reusable. In-process trust and a captured direct-library identity remain required.
- `classify_formal` and `classify_runtime` are unchanged.
- The contract id, revision, content digest, and composite fingerprint live on the verdict. The reason also names the id. The evidence envelope stays version 1.
- Test contracts are explicit arguments. The default registry has the one measured release digest, kept as every published revision of that contract.

## 16. Corrective revision

Two defects were reproduced against implementation commit `e3990905cb9e03b07adec64ace899f698b48242e`. This section is the rule the corrective commit implements. It does not rewrite the registry architecture and it does not edit `cases/`.

**Strict JSON.** `json.loads` keeps the last value of a repeated object key. ARCF does not. `assurance/strictjson.py` rejects a repeated key at every object, including nested objects. The collector uses it on captured stdout. `classify_request` uses it when it compares stdout with the original prover document. `load_evidence` uses it on the saved evidence document. A repeated key is `unresolved` and is not reusable. A loaded file cannot grant trust, and setting trust afterward still does not make that file reusable. Key order and insignificant whitespace may still differ. Historical case files continue to use the replay parser. This section does not change `classify_formal`.

**Positional invocation.** Argument membership is not acceptance. Revision 2 of the OpenShell contract defines this command and no other arguments:

1. The executed executable, which is the recorded prover snapshot.
2. `check`.
3. The candidate snapshot.
4. `--boundary`.
5. The boundary snapshot.
6. `--output`.
7. `json`.
8. `--timeout`.
9. The recorded timeout text, exactly.

A swapped candidate and boundary, a flag in another position, a different timeout, or an unexpected argument returns `unresolved` with reason `snapshot execution is not recorded`. The same paths appearing somewhere in `argv` do not satisfy the rule.

**Composite identity.** Each registry revision stores `contract_id`, an integer `revision`, `content_digest`, and `fingerprint`. `contract_for_digest` returns the highest revision for a build digest. `resolve_contract_revision` returns the one entry with a given id and revision. Revision 1 is the reading published before a positional command was part of the contract. Its invocation is empty, so selecting it directly does not authorize a command. Revision 2 adds that command. Section 17 adds revision 3, which is the active release entry. A later change adds a new revision. It does not replace an earlier one.

The content digest is SHA-256 of the `arcf-contract-content-v1` bytes documented in `assurance/contracts.py`. Those bytes omit the revision, the content digest, and the fingerprint. The fingerprint is SHA-256 of the `arcf-contract-fingerprint-v1` bytes: the domain and a NUL, the contract id as a length-prefixed UTF-8 string, the revision as a big-endian uint64, and the content digest as 32 raw bytes. The id, the revision, and the digest are not concatenated as text. The two hashes are not added.

Release revision 1 content digest: `bc06f9c27ce69bb78fcfd5c783550694a59d8d6259d723647a1c73737991b308`. Fingerprint: `2bfd7654c675b6156bca6bc250b70bce7ab04455406594bec313846072ffc32d`.

Release revision 2 content digest: `eae42c108c96e2ea3678d894402d09a47ec5bb7949dcf3386fdbe8ace267c066`. Fingerprint: `55ee7f117e377f8a5d7badebefe11f4370a6dff98c492f26bc300d838c4efcab`.

**Verdict fields.** After a contract is selected, the applicability verdict carries `contract_id`, `contract_revision`, `contract_content_digest`, `contract_fingerprint`, and `prover_build_digest`. A historical formal verdict from `classify_formal` leaves those fields empty because that path does not consult this registry. A collected verdict that names a revision resolves to that registry entry even when a higher revision is now the active one. The reason string is not the lookup.

**Unchanged limits.** Loaded JSON is untrusted. A synthetic contract is not inserted into `DEFAULT_CONTRACTS`. The saved OpenShell evidence stays `unresolved`. An unknown dependency stays unresolved. `reusable` is not policy authorization. `cases/` is not modified.

## 17. Closure, acceptance, typed documents, and registry integrity

This section is the rule after commit `e4fb308bcbcfcce6b12ea0630d89a15be974f980`. It keeps revisions 1 and 2 byte-for-byte. Revision 3 is a new entry. It does not start runtime authorization, attestation, or a new execution system.

**Dependency closure is not schema completeness.** The five-role inventory and the claim `complete-for-arcf-host-prover-v1` are schema completeness. They can hold while `dependencies.not_identified` still names `dyld_shared_cache`. Reuse is a separate contract field, `reuse_eligibility`. The only value that can continue is `dependency_closure`, and only when `not_identified` is empty. The active release contract names `dependency_closure` and still lists `dyld_shared_cache`, so a fixture inventory that satisfies the five roles stays `unresolved` with reason `unidentified material dependencies: dyld_shared_cache`. A schema 1 contract, including release revisions 1 and 2, has no eligibility field. Selecting one of those directly stays `unresolved` with reason `contract reuse is not eligible`. A positive synthetic test passes an explicit contract whose `not_identified` tuple is empty, whose schema version is 2, and whose eligibility is `dependency_closure`. That fixture is not in `DEFAULT_CONTRACTS`, and it is not a measurement of the shared cache.

**Acceptance is not a null coverage or assumption field.** For this static-domain contract, `required_coverage is None` and `assumptions is None` still mean those facts were not observed. They do not accept the contract. The request carries one `ContractAcceptance`: the selected fingerprint, the claim scope `static_modeled_domains`, the trusted-host tuple, and the collector tuple. The release trusted-host statements are `host_kernel`, `collector_user`, `dyld`, and `shared_cache`. The synthetic fixture states `host_kernel` and `collector_user`. Both use the collector statements `owner_or_root_can_clear_uf_immutable`, `in_process_trust_is_not_a_process_boundary`, and `snapshot_does_not_include_dyld_or_shared_cache`. Missing acceptance stays `unresolved` with reason `contract acceptance is missing`. A fingerprint or assumption tuple that is not the selected contract's published acceptance is `contract acceptance is incompatible`. Two acceptances, a claim scope that is more than one string, or an assumption list instead of the published tuple is `contract acceptance is ambiguous`. Accepting revision 3 does not identify the shared cache and does not make that contract reusable.

**Typed document equality.** Captured stdout and the stored prover document are compared with recursive typed equality. `false` is not `0`. `true` is not `1`. The same contradiction inside a nested object is rejected. Key order may differ. `NaN`, `Infinity`, and `-Infinity` are `unresolved` with reason `prover document contains a non-standard JSON constant`. Malformed JSON stays `prover document is not the captured stdout` and does not raise out of `classify_request`. The collector records `stdout contains a non-standard JSON constant` and does not keep the document.

**Registry integrity before use.** `classify_request` validates every entry it might use. The schema and canonical field types have to match. The content digest and the composite fingerprint are recalculated. A stored value that differs is `verification contract identity is inconsistent`, and the verdict's contract fields stay empty. Two entries with the same id and revision are `verification contract registry has conflicting revisions`. Two contract ids for one executed digest, or two fingerprints that collide, are `verification contract selection is ambiguous`. A selected verdict's id and revision resolve to exactly one registry entry. These checks do not authenticate a publisher and do not confine other code in the trusted Python process.

Schema version 1 encoding is unchanged, so revision 1 and revision 2 keep the digests in section 16. Schema version 2 appends the reuse eligibility string, the claim scope, the trusted-host assumptions, and the collector assumptions.

Release revision 3 content digest: `a428739a55a8523921414b95cf1c04d5b3b21fb310d75e1172faccbc6cdc5fc6`. Fingerprint: `0ca28994bef3a7505ef9d943ff91621c2f6b8310fa39777593f49a2c4ca87266`.

**Changed expectations.** Three existing tests contradicted this rule and were updated:

- `test_release_digest_uses_the_default_contract` expected `reusable` for the release digest with fixture dependencies. It now expects `unresolved` and the unidentified-dependency reason, on revision 3.
- `test_reusable_verdict_resolves_to_the_selected_revision` expected that same release record to be `reusable` at revision 2. The release half is now `unresolved` at revision 3. The synthetic half stays `reusable` under the explicit fixture contract and an explicit acceptance.
- `test_release_registry_keeps_every_revision_and_selects_the_latest` expected revisions `[1, 2]` and selected revision 2. It now expects `[1, 2, 3]` and selects revision 3. The locked revision 1 and revision 2 digests are unchanged.

The 124-test baseline remains, plus 11 regression tests for these defects. `classify_formal` is unchanged. Replay stays 385 unresolved. `cases/` is not modified.
