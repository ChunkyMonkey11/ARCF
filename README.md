# ARCF

Agent Runtime Conformance Framework. It compares a declared sandbox policy with the evidence saved from a run.

OpenShell's policy prover checks a policy file. ARCF reads the saved prover result and the saved sandbox observations. A prover pass does not mean the sandbox enforces that file. ARCF does not currently guarantee continuous runtime enforcement. A repeated effective hash is two samples. The time between those samples was not observed.

## What is implemented

ARCF replays the files in `cases/`. It does not start a sandbox. Replay does not attest a prover binary.

`assurance/collect.py` can run the installed `openshell-prover` on a new request. It copies the candidate, the boundary, and the prover executable into a new directory, sets the macOS user-immutable flag on those files and on the directory, hashes the protected prover copy, and executes that copy for `--version` and for `check`. The original prover path is recorded and is not executed. If the copy cannot be locked, collection stops.

The applicability verdict is separate from the prover outcome:

- `reusable` means the required recorded values match, including a complete dependency inventory for the host model, and the executed prover digest selects one verified revision of a verification contract. For a synthetic contract that explicitly closes its material dependencies, the prover document must be the captured stdout under typed equality, the document schema version must be the integer `1`, and the version strings must agree with that contract. The version string does not select the contract. The request must accept that revision's fingerprint, claim scope, trusted-host assumptions, and collector assumptions. `None` for coverage or assumptions is not acceptance. `within_boundary` with exit 0 and `exceeds_boundary` with exit 1 can be `reusable` under that explicit contract. The modeled domains and the documented assumptions are contract knowledge. They are not copied into `actual_coverage` or `assumptions`. `exceeds_boundary` remains evidence of a violation. It is not authorization. The default OpenShell contract is not reusable: it still lists `dyld_shared_cache` as unidentified.
- `stale` means a recorded value on both sides does not match. A dependency identity counts only when both records use `arcf-host-prover-v1`. A confirmed mismatch stays `stale` when the record also has a contradictory prover document, missing exit-code provenance, or a malformed dependency provenance.
- `unresolved` means a required value is missing, unknown, malformed, or not execution-bound, the outcome and exit code disagree, the record is structurally incoherent, or the outcome cannot be reused.

Runtime evidence does not receive `reusable`. A returned effective hash does not restore runtime evidence. A saved JSON file does not become trusted because its digests are well formed. The real OpenShell collection remains `unresolved`: loading it does not set in-process trust, `direct_shared_libraries` is `known_not_captured`, and the dependency inventory is incomplete. `actual_coverage` and assumptions stay missing because this prover does not emit them.

## What is not implemented

These items are not present.

- Runtime attestation, remote attestation, or a signed statement from the prover publisher.
- Treating a SHA-256 digest as authentication. The collector computes the digest. It does not prove who published the bytes.
- Run-specific coverage. The prover's `coverage.domains` list is the static model list. It is stored as `reported_coverage` and is not copied into `actual_coverage`.
- Invented verification assumptions. The result JSON has no assumptions field, so the evidence leaves assumptions missing.
- Positive reuse of runtime evidence.
- A container, a sealed image, or a distributed service.
- A database or a dashboard.
- Identity of the dyld shared cache. The dyld file digest is not that identity.

## Architecture

`cases/` holds the saved experiments. Each case keeps its policy files next to the results those files produced. `assurance/replay.py` reads those files and does not rewrite them. `assurance/tracker.py` compares the loaded historical records. `assurance/evidence.py` describes one new verification request and one collected execution, and decides whether that execution applies to the request. `assurance/contracts.py` holds the verification contract selected by the executed prover digest. `assurance/collect.py` builds the execution record. `assurance/test_replay.py` checks the saved cases. `assurance/test_validity.py` checks synthetic historical evidence. `assurance/test_collect.py` checks snapshots and collected-evidence rules. The unit tests do not invoke `openshell-prover`.

A value is `recorded` when the original verification or observation stored it. A value is `established` when replay or a later investigation supplies it. Established provenance is kept on the record. It is not relabeled as recorded provenance. Established provenance does not authorize formal reuse. Established provenance does not by itself confirm a historical mismatch.

The applicability basis names the provenance the classifier compared. `recorded` means at least one recorded dependency was compared. `missing` means no recorded dependency was compared. `inferred` is used by the older sandbox-name join. That join does not assign an effective hash to evidence that did not record one.

## Protected snapshots

Collection is macOS-specific. It needs `chflags` and `UF_IMMUTABLE`. The collector reads a regular file without following a final symlink, writes a new file with `O_EXCL`, closes the writable descriptor, and sets the user-immutable flag. The prover copy is mode `0555` before the flag is set, so the kernel can execute it. The recorded prover digest is the SHA-256 of that copy. `argv[0]` is the copy.

The file owner and root can clear the flag. Mode bits are not the protection. Python on this machine has no `fexecve`, so the kernel still executes a path. The directory flag is what stops another principal, who cannot clear the flag, from replacing that path after the hash. The collector user remains inside the trusted computing base. The copy does not include `/usr/lib/dyld` or the shared cache.

`collection/filesystem-boundary/` is the earlier collection, made before the prover copy. `collection/prover-identity/within/` is the OpenShell 0.1.12 run that executed the protected copy. The prover binary itself is not stored in git. `evidence.json` stores its digest and paths.

## Dependency comparison

The host model id is `arcf-host-prover-v1`. A complete inventory contains each of these names once:

| Name | Identity that can match |
|---|---|
| `child_environment` | `sha256:` plus the digest of the canonical child environment |
| `dynamic_linker` | `sha256:` plus the digest of `/usr/lib/dyld` |
| `direct_shared_libraries` | `sha256:` plus the digest of the sorted direct-library lines |
| `sandbox_image` | `absent:sandbox_image:check-has-no-image-argument` |
| `gateway_configuration` | `absent:gateway_configuration:check-has-no-gateway-argument` |

The classifier compares those identity strings only when both the evidence and the request name `arcf-host-prover-v1`. Equal status labels are not a match. Under that model, a different identity on both sides is `stale`. A missing model, a different model, or an unrecognized model is not comparable: an identity difference there is `unresolved`, not `stale`. A missing name, an unknown status, a `known_not_captured` status, a duplicate, a conflict, or a malformed record is `unresolved`. A digest that is not a SHA-256 string is malformed even when `identity` contains a well-formed `sha256:` token. Two different representations of the same dependency do not match. Digest `None` with an absence token in the table remains a valid absence. Provenance outside `captured`, `reported_by_prover`, and `derived` is untrusted and is not a confirmed mismatch.

A candidate, boundary, or prover mismatch can still be `stale` when the dependency model is unknown. That staleness comes from the field that was compared, not from the dependency inventory.

Completeness requires the model id and the exact claim `complete-for-arcf-host-prover-v1` on the evidence and on the request, plus an inventory that satisfies the table. An empty inventory, a missing inventory, `true`, or any other claim does not authorize reuse. The claim is not proof that the host environment was fully observed. That schema check is not dependency closure. Closure is a field on the contract. Reuse requires `reuse_eligibility` to be `dependency_closure` and `dependencies.not_identified` to be empty. The release contract names `dyld_shared_cache` there, so a complete five-role fixture is still `unresolved`. A matching inventory does not authorize reuse while coverage, assumptions, outcome provenance, acceptance, or another required field is missing.

Names outside the table, including `transitive_dynamic_libraries` and `other_files_opened_by_the_prover`, stay unknown. The installed prover's direct libraries are shared-cache paths that do not open, so the real record is `incomplete`.

## Repository structure

```
cases/filesystem-boundary/    path rules, prover output, and sandbox logs
cases/provider-attachment/    provider attach and detach
cases/network-boundary/       network rules and an open connection at detach
collection/                   local prover runs and their evidence records
assurance/replay.py           load cases/ into records
assurance/tracker.py          compare historical records and classify applicability
assurance/evidence.py         request, evidence, and collected-evidence applicability
assurance/contracts.py        verification contract selected by prover digest
assurance/collect.py          protected snapshots and one prover execution
assurance/test_replay.py      checks against the saved cases
assurance/test_validity.py    synthetic historical checks
assurance/test_collect.py     snapshot and dependency checks
agent.md                      working rules for the next change
ARCF_Formal_Evidence_Contract_Design.md
                              design for the formal evidence contract implemented here
```

## Evidence validity

Formal evidence and runtime evidence stay separate.

Formal reuse requires all of these on the evidence record and on the subject record, in `recorded_fields`:

1. Candidate policy digest, as 64 lowercase hexadecimal characters.
2. Boundary policy digest, in the same form.
3. Prover binary digest, in the same form.
4. Check type, as a non-empty string.
5. Coverage, as a non-empty list of non-empty strings.
6. Assumptions, as a string, mapping, or sequence.
7. One outcome field, either `result` or `outcome`.

A prover name and version are not a prover identity. A recorded digest string is not authenticated. The check accepts the character form. It does not hash a known file or a known binary. The SHA-256 of a saved file computed during replay is established provenance. It is not the digest bound to the historical verification. `error`, `unsupported`, and `inconclusive` are not successful verification.

Collected evidence has a separate check in `classify_request`. The executed prover digest selects the highest revision of a contract from `assurance/contracts.py` only after the registry is checked. `DEFAULT_CONTRACTS` has three revisions of one release entry, for SHA-256 `c8028d3cfb6c93f2d3fd0422516208834896eedbda6c00eac17f1c030dd68c9b`. Revision 3 is the active entry. Revisions 1 and 2 stay in the registry with their published digests. Before a contract is used, its schema and canonical field types are validated, and its content digest and composite fingerprint are recalculated. A mismatched identity, two entries with the same id and revision, or more than one contract id for the executed digest is `unresolved`. Those checks are not publisher authentication, and they do not confine other code in this process. A caller can pass another registry. A synthetic digest is not part of the default registry. A digest that is not in the registry is `unresolved`, including when `prover_version` is `0.1.12`. Reuse requires execution-bound provenance for `parsed_outcome` and for `exit_code` (`captured`, `reported_by_prover`, or `derived`). The original prover document is required and must be the strict JSON parse of captured stdout, compared by recursive typed equality. `false` is not `0`, and `true` is not `1`, including inside a nested object. `NaN`, `Infinity`, and `-Infinity` are rejected. Malformed JSON does not raise out of the classifier. A repeated object key, at the top level or inside a nested object, is `unresolved`. A present `result`, `exit_code`, or `check` that is not the same typed value as the extracted field is contradictory. The selected contract's result rows supply the exit codes. For that OpenShell entry the process exit code must be 0 for `within_boundary`, 1 for `exceeds_boundary`, 2 for `error`, 3 for `unsupported`, and 3 or 130 for `inconclusive`. Exit 130 is cancellation. `error`, `unsupported`, and `inconclusive` are not successful verification. Any other pairing is `unresolved`. The outcome text is not rewritten to match the exit code. `exceeds_boundary` with exit 1 can be `reusable` on a fully specified synthetic contract and is still not authorization. The default release contract is not reusable while `dyld_shared_cache` remains unidentified. A complete five-role inventory does not close that gap. Reuse also requires one explicit acceptance of the selected fingerprint, the claim scope, and the trusted-host and collector assumptions. `None` for coverage or assumptions is not acceptance. A reusable reason names the contract id and says the modeled domains and documented assumptions are contract knowledge. The verdict also carries the contract id, revision, content digest, composite fingerprint, and executed prover digest as fields. Those fields resolve to one registry revision. The reason text is not that lookup. A verdict whose registry failed validation leaves those fields empty.

`schema_version` must be an `int`. Boolean `True` is not schema version 1, even though Python treats `True == 1`. `parse_errors` must be a tuple or list of strings. `None` is not an empty sequence. Only an empty sequence continues. A dependency provenance value that is present and is not a non-empty string is malformed even when the provenance map has a valid label for that dependency. These are structural checks. They do not establish that the evidence is authentic, and they do not establish that the environment was complete.

`_in_process_trust` and `integrity_ok` authorize nothing unless the value is the boolean `True`. The strings `"false"` and `"true"` do not. The trust field is not saved, and loading JSON does not set it. It is not a boundary against other code in the same process. A non-string provenance value, including a list, is malformed and does not raise out of `classify_request`.

Runtime applicability requires a recorded sandbox id and a recorded policy generation on both records. A sandbox name is not that identity. An established sandbox id or policy generation does not confirm a mismatch. When both recorded values match, the verdict stays `unresolved` with the reason `runtime evidence is not reused`.

Malformed `recorded_fields` or `established_fields` metadata does not authorize reuse and does not confirm a mismatch. A string, a mapping, a number, or a mixed sequence is empty provenance.

## How to run

Python 3 is enough for replay and the unit tests. Collection also needs macOS, `openshell-prover` on `PATH`, and `/usr/bin/otool`. This tree was exercised with Python 3.9.6 and OpenShell 0.1.12 on arm64.

Replay the saved cases:

```sh
python3 -m assurance.replay
```

Run the tests:

```sh
python3 -m unittest assurance.test_replay assurance.test_validity assurance.test_collect -v
```

Collect one new check of `read/candidate-within.yaml` against `read/boundary.yaml`. The destination must not already exist. The command writes `evidence.json` and a protected `prover.snapshot`. The snapshot is gitignored.

```sh
python3 -m assurance.collect --destination collection/prover-identity/within
```

Re-run the saved filesystem prover checks. This needs `openshell-prover` on the path. It does not start a sandbox and it does not use the protected snapshot.

```sh
cases/filesystem-boundary/run.sh
```

The provider and network experiments were run on OpenShell 0.1.12. This repository does not include a script that repeats those sandbox runs. The saved files are the experiment.

## Current limitations

- The saved formal records do not contain recorded candidate digests, boundary digests, prover digests, or assumptions. The saved replay therefore has no `reusable` formal verdict.
- Saved runtime probes do not record a sandbox id or a policy generation. Those rows are `unresolved`. Their basis is `missing`.
- A matching pair of effective hashes does not show that enforcement continued between the samples.
- Correlation ids are not loaded from the saved command files. The field exists on the record and defaults to empty.
- A check type is any non-empty string. The classifier does not look up a fixed set of check names.
- One bad item in a provenance sequence drops the whole sequence. A recorded mismatch inside that mixed sequence is not reported as `stale`.
- A same-line `Connection refused` together with a policy phrase is classified as `connect_failed`.
- The collector user and root can clear `UF_IMMUTABLE`. The protected copy does not bind dyld or the shared cache.
- A prover digest is the hash of the executed copy. It is not a publisher signature.
- The real OpenShell record does not justify dependency completeness. `direct_shared_libraries` is `known_not_captured`. `actual_coverage` and assumptions stay missing, and a static-domain contract does not treat that absence as an observation that was dropped. The saved file is not `reusable`.
- Snapshot protection is the macOS user-immutable flag. This collector does not implement another operating system.
- The in-process trust flag does not confine code that can construct a `VerificationEvidence` object. Registry digest checks do not do that either, and they do not authenticate a publisher.
- The default OpenShell contract does not become reusable when the five-role inventory is filled with fixture digests. `dyld_shared_cache` is still unidentified. Accepting the contract fingerprint does not identify it.
- The exit-code table is the documented 0.1.12 contract selected by the executed digest. A matching version string does not prove that the executed binary is that build. The registry is only as trustworthy as this source tree and the review it cites.
- An unrecognized dependency model does not confirm a dependency mismatch, and it does not authorize reuse.
- `coverage.domains` on a 0.1.12 result is the static modeled-domain list. It is not the coverage of that run.
- The 0.1.12 JSON result has no assumptions field. A missing assumptions field stays missing.

## OpenShell 0.1.12 verification contract

This is a reading of tag `v0.1.12`, commit `2b9b535669d7348d109ca3193a8114eb30d53435`, the published macOS prover archive, and the binary this machine has installed. It is not a new verifier. It does not authorize a policy, reuse runtime evidence, or add a container.

The bytes that identify the prover are SHA-256 `c8028d3cfb6c93f2d3fd0422516208834896eedbda6c00eac17f1c030dd68c9b`. That is the file inside `openshell-prover-aarch64-apple-darwin.tar.gz`, the Homebrew file `/opt/homebrew/Cellar/openshell/0.1.12/bin/openshell-prover`, and the digest recorded in `collection/prover-identity/within/evidence.json`. The archive itself is SHA-256 `3803eab0272f3613de84fd1b74b66fd3aa894cc07a05269ea7938318a7f2f50a`. The string `prover_version: 0.1.12` is the workspace version stamped onto `Cargo.toml` before `cargo auditable build --release`. At the tagged commit the workspace version is `0.0.0`. The version string does not select the binary.

The supported check is `openshell-prover check`. JSON `schema_version` is 1 and `check` is `boundary`. `within_boundary` exits 0, `exceeds_boundary` exits 1, `error` exits 2, `unsupported` exits 3, and `inconclusive` exits 3, or 130 when the reason is `cancelled`. An input error uses `reason_code` `invalid_input` and sets `coverage` to null. The other completed results carry `coverage.domains` equal to `filesystem`, `network_l4`, `network_rest`, `process`, and `landlock`. That list is one static value in `CheckCoverage`. It does not say which domains a particular run exercised.

A `within_boundary` result means the candidate allows nothing beyond the boundary in those modeled parts. It does not mean the policy is safe for a task, and it does not mean a running sandbox enforces it. The model returns `unsupported` for image-dependent questions, including unresolved filesystem paths, unresolved binary symlinks, and an unresolved working directory, and for policy shapes it does not model. It returns `inconclusive` for solver timeout, an unknown solver result, a resource limit, an invalid witness, or cancellation. The source limits include 1,024 rules and 4,096 endpoints across the two files. The CLI also refuses a policy file larger than 4 MiB.

The result JSON has no assumptions field. The written assumptions are the model limits in the policy-prover page: the two files are the policies under comparison, hostnames are not resolved, Landlock is compared as a setting rather than as kernel enforcement, and image facts are not guessed. ARCF does not invent that list as recorded assumptions.

The containment function takes the two policy strings, the timeout, and a cancellation flag. On this Mac the binary's load commands are `/usr/lib/libc++.1.dylib`, `/usr/lib/libiconv.2.dylib`, and `/usr/lib/libSystem.B.dylib`. There is no separate `libz3` load command. Those three libraries live in the dyld shared cache. A digest of the prover file does not identify that cache. The command does not take a sandbox image or a gateway configuration.

`classify_request` selects revision 3 of this contract when the executed digest is the digest above. Revision 3 keeps the positional command and still lists `dyld_shared_cache` in `dependencies.not_identified`. A record that meets the five-role inventory, the integer schema, the typed stdout comparison, the positional command, and an explicit acceptance of revision 3 stays `unresolved` because that dependency is unidentified. The command is the prover snapshot, then `check`, the candidate snapshot, `--boundary`, the boundary snapshot, `--output`, `json`, `--timeout`, and the recorded timeout. Any other argument, order, or timeout text is `unresolved`. The saved OpenShell run is not complete: `direct_shared_libraries` is `known_not_captured`, and the completeness claim is `incomplete`. A saved file also leaves `_in_process_trust` false. The classifier does not treat a matching digest as authorization. A reusable result for this shape of document requires a different contract that states dependency closure with an empty `not_identified` tuple and a request that accepts that contract. The synthetic tests use that fixture. It is not this release entry.

A controlled container is not required to run this check. The CLI reads two local files and does not contact a gateway. A container would not answer the image questions the model already refuses. A controlled environment would be required for a claim this contract does not make: that a live sandbox enforced the candidate.

## Formal evidence contract

`ARCF_Formal_Evidence_Contract_Design.md` is the design this branch implements, including the corrective identity rules in section 16 and the closure, acceptance, typed-document, and registry rules in section 17. `assurance/contracts.py` is the registry. `classify_request` selects the highest verified revision for the executed prover digest. A missing, empty, or non-object prover document stays `unresolved`. A document schema version other than the contract integer, including boolean `True`, stays `unresolved`. Boolean and integer values that Python treats as equal stay `unresolved` when one is captured and the other is stored. Duplicate JSON object keys stay `unresolved`. `NaN`, `Infinity`, and `-Infinity` stay `unresolved`. A version string does not select the release contract. Copying the static domains into `actual_coverage`, or filling `assumptions` for this prover, stays `unresolved`. The saved OpenShell collection stays `unresolved`. The contract does not authorize runtime reuse or a production gate.

The active release revision is 3. Its content digest is `a428739a55a8523921414b95cf1c04d5b3b21fb310d75e1172faccbc6cdc5fc6`. Its composite fingerprint is `0ca28994bef3a7505ef9d943ff91621c2f6b8310fa39777593f49a2c4ca87266`. It requires dependency closure and still names `dyld_shared_cache`, so it is not a reusable contract. Revision 2 remains addressable. Its content digest is `eae42c108c96e2ea3678d894402d09a47ec5bb7949dcf3386fdbe8ace267c066` and its fingerprint is `55ee7f117e377f8a5d7badebefe11f4370a6dff98c492f26bc300d838c4efcab`. Revision 1 remains addressable. Its content digest is `bc06f9c27ce69bb78fcfd5c783550694a59d8d6259d723647a1c73737991b308` and its fingerprint is `2bfd7654c675b6156bca6bc250b70bce7ab04455406594bec313846072ffc32d`. Revision 1 does not define a positional command. Neither revision 1 nor revision 2 states reuse eligibility.

The fingerprint is SHA-256 over a domain-separated encoding named `arcf-contract-fingerprint-v1`. The bytes are that name, a NUL, the contract id as a big-endian length and UTF-8 text, the revision as a big-endian uint64, and the content digest as 32 raw bytes. The content digest is SHA-256 of `arcf-contract-content-v1`, defined in `assurance/contracts.py`. The encoding does not add the hashes and does not concatenate the id, the revision, and the digest as bare strings.

The OpenShell 0.1.12 reading above is the research stored in that registry. It is not a field the prover emitted.

## What remains a choice

The design's open questions stay open. This branch does not identify the dyld shared cache, store the contract id on the evidence, require the counterexample object, or generalize `collect.py` beyond OpenShell.

## What is here

Three cases, all on OpenShell 0.1.12. `cases/filesystem-boundary/` checks path rules. `cases/provider-attachment/` checks a provider that adds a network allow after the prover has accepted the file, then the detach that removes it. `cases/network-boundary/` checks network rules with no provider, and an already-open connection when that permission is removed.

### Filesystem boundary

The boundary allows reading `/usr` and `/etc`. Two candidates are checked against it, then each candidate was run in a Docker sandbox. A third pair uses a separate boundary that allows writing `/tmp`.

| File | What it grants | Prover | Sandbox |
|---|---|---|---|
| `read/candidate-within.yaml` | read `/usr` | `within_boundary`, exit 0 | `ls /usr` worked. Writing `/tmp/arcf-probe` was denied, exit 2. |
| `read/candidate-exceeds.yaml` | read `/usr`, write `/tmp` | `exceeds_boundary`, exit 1. Counterexample: `filesystem write /tmp`. | `ls /usr` worked. The `/tmp` write worked, and reading the file back returned `arcf`. |
| `nested-write/candidate.yaml` | write `/tmp/cache` | `unsupported`, exit 3. Reason code `unresolved_filesystem_path`. Compared with `nested-write/boundary.yaml`, which allows writing `/tmp`. | Not run. |
| `error/candidate.yaml` | a policy that does not parse | `error`, exit 2. Reason code `invalid_input`. Compared with `read/boundary.yaml`. | Not run. |
| `rule-limit/candidate.yaml` | 1025 network rules | `inconclusive`, exit 3. Reason code `resource_limit`. Compared with `read/boundary.yaml`, which has no network rules. The two files together contain 1025 rules, and the prover stops above 1024. | Not run. |

Both times the sandbox's effective policy matched the file it was given. No provider was attached.

### Provider attachment

`boundary.yaml` allows reading `/usr` and `/etc` and names no network destination. The mock profile allows `/usr/bin/curl` to reach `example.com:443`. The credential was synthetic. Both sandboxes were deleted after the outputs were saved. The write-up is `cases/provider-attachment/results/observations.txt`.

| File | What it grants | Prover | Sandbox |
|---|---|---|---|
| `candidate.yaml` | read `/usr` | `within_boundary`, exit 0 | Created as `arcf-provider-net`. `ls /usr` worked. Writing `/tmp/arcf-probe` was denied, exit 2. `example.com` could not be resolved because `/etc/resolv.conf` is not readable. A pinned connect to `104.20.23.154:443` was denied, exit 7. |
| `candidate-etc.yaml` | read `/usr` and `/etc` | `within_boundary`, exit 0 | Created as `arcf-provider-dns`. Before attach, `curl https://example.com/` and `curl https://example.org/` were denied, exit 7. |
| `candidate-with-example.yaml` | read `/usr`, plus `example.com:443` for `/usr/bin/curl` | `exceeds_boundary`, exit 1. Counterexample: `network host=example.com:443`. The witness address is `8.8.8.8`. | Not run. This is the shape of the extra permission, checked before any provider. |

Attaching `arcf-mock-net` left the stored revision at version 1 and left its hash unchanged. `policy get` reported a new hash, and the full policy contained `_provider_arcf_mock_net`. The prover returned `exceeds_boundary` for that effective policy. Checking the original file again still returned `within_boundary`.

On `arcf-provider-dns`, after attach, `curl https://example.com/` received HTTP 200. curl then exited 23 because the policy gives the process nowhere to write the body. The log says `ALLOWED /usr/bin/curl -> example.com:443 [policy:_provider_arcf_mock_net]`. `curl https://example.org/` stayed denied, exit 7.

`policy get --base` returned the unchanged base body together with the new effective hash. A stored revision hash is the base policy. It is not a hash of the policy the sandbox is enforcing after a provider is attached.

A later `policy set` on the already running `arcf-provider-net` stored version 2 and added `/etc` to the base body. `cat /etc/resolv.conf` was still denied. Filesystem rules are applied at sandbox start.

### Provider detachment

The DNS-capable configuration was run again on a new sandbox, `arcf-detach-dns`, created from `candidate-etc.yaml`. The same mock provider was attached, then detached. The sandbox was deleted after the outputs were saved. Measurements are in `cases/provider-attachment/results/detach-observations.txt`. The judgment about reusing earlier assurance is in `detach-conclusions.txt`.

The stored revision stayed version 1, hash `948486e12e34bca3b01f27d7debe3213581f6f2258045150788d9c1c949cd2ca`, through attach and detach. `loaded_at_ms` changed when the policy reloaded. After detach, the effective hash and `config_revision` returned to those pre-attach values, the provider network rule was gone, and the prover returned `within_boundary` for the effective policy. New requests to `https://example.com/` were denied, exit 7, with the pre-attach reason, "network connections not allowed by policy".

While attached, the full policy body matched the body saved from `arcf-provider-dns`, and the effective hash was `d80fb307608ce0fa7bcffc1005a0d5d3e56d3e84bd55c9d484942c058298a930`. The earlier sandbox's effective hash for that body was `429e3997...`. `curl https://example.com/` received HTTP 200 during that window. `candidate-etc.yaml` still checked as `within_boundary`.

The restored hash agreed with the restored body in this sandbox. The conclusion file records why the requests after detach are still required before treating example.com as denied again.

### Network boundary, no provider

`cases/network-boundary/` is the control that does not use a provider. `boundary.yaml` allows `/usr/bin/curl` to `host.docker.internal` ports 18081 and 18082. `candidate-within.yaml` allows only 18081. `candidate-exceeds.yaml` allows 18081 and 18083. The endpoint was a local Python HTTP server. Measurements are in `cases/network-boundary/results/observations.txt`. The judgment is in `cases/network-boundary/results/conclusions.txt`.

The prover returned `within_boundary` for the within file and `exceeds_boundary` for the exceeds file, counterexample `host.docker.internal:18083`. Fresh curls followed the candidate: the within sandbox allowed 18081 and denied 18082 and 18083; the exceeds sandbox allowed 18081 and 18083 and denied 18082. OpenShell stored a second revision that adds baseline filesystem paths, including write `/tmp`. The prover reports `exceeds_boundary` for both loaded bodies against `boundary.yaml`, counterexample `filesystem write /tmp`, and both sandboxes completed that write.

### Open connection at detach

On `arcf-net-hold`, the base policy names no network destination. Provider `arcf-hold-net` allowed curl to `host.docker.internal:18081`. A long-lived `GET /hold` kept receiving ticks after the detach command started. At the reload back to hash `948486e12e34bca3b01f27d7debe3213581f6f2258045150788d9c1c949cd2ca`, the log says the L7 tunnel closed because the policy generation was stale. That curl exited 18. A new curl then failed with `Could not resolve host`, exit 6. The stored revision stayed version 1 throughout.

## Where the results live

Each comparison keeps its own results. `cases/filesystem-boundary/prover-version.txt` says `openshell-prover 0.1.12`. The provider run records the same version in `cases/provider-attachment/results/environment.txt`. The network run records it in `cases/network-boundary/results/environment.txt`.

- `read/results/within.txt` and `read/results/exceeds.txt` are the prover's text results for the two path candidates that share `read/boundary.yaml`. The `.json` files are the same results in a stable form. The sandbox logs for both candidates are in that same folder: `runtime-read.txt`, `runtime-write.txt`, `runtime-environment.txt`, `runtime-logs.txt`, and `effective-policy.yaml` for the tighter policy, and `runtime-exceeds-read.txt`, `runtime-exceeds-write.txt`, `runtime-exceeds-check.txt`, `runtime-exceeds-environment.txt`, `runtime-exceeds-logs.txt`, and `effective-policy-exceeds.yaml` for the wider one.
- `nested-write/results/unsupported.txt` is the other path comparison. `error/results/error.txt` and `rule-limit/results/inconclusive.txt` are not path comparisons. Both of those checks use `read/boundary.yaml`. The error text is the prover's diagnostic, because that result has no `result:` line. Each of these has a `.json` file beside it.
- `provider-attachment/results/observations.txt` is the provider write-up. `prover-before.txt` and `prover-after.txt` are the prover output. `policy-before-full.json`, `policy-after-full.json`, and `policy-after-list.json` are the revision and hash comparison for `arcf-provider-net`. `dns-policy-before-full.json`, `dns-policy-after-full.json`, `dns-policy-after-list.json`, `dns-runtime-before.txt`, `dns-runtime-after.txt`, and `dns-logs-allow.txt` are the same comparison for the sandbox that could read `/etc`. `environment.txt` records OpenShell 0.1.12.
- `provider-attachment/results/detach-observations.txt` is the detachment run on `arcf-detach-dns`. `detach-conclusions.txt` is the separate judgment. The stage files beside them hold the policies, hashes, prover output, runtime output, and logs. `detach-environment.txt` records OpenShell 0.1.12 for that run.
- `network-boundary/results/observations.txt` is the no-provider network control and the open-connection detach. `conclusions.txt` is the separate judgment. `within.txt`, `exceeds.txt`, the policy JSON, the runtime files, and the logs sit beside them. `environment.txt` records OpenShell 0.1.12.

## Assurance replay

`assurance/` reads the saved case files and compares them. It does not start a sandbox, and it does not change the files in `cases/`. `observations.txt` and `conclusions.txt` stay write-ups. The replay does not turn that prose into findings or measurements.

```sh
python3 -m assurance.replay
python3 -m unittest assurance.test_replay assurance.test_validity assurance.test_collect -v
```

A sample keeps the sandbox name, sandbox id, boundary policy, effective policy hash, stored revision, config revision, policy generation, and observation time when that file has them. A field the file does not contain stays missing. Policy generation is the generation in the hold logs. The `runtime-generation` annotation on a create record is a different identifier. A policy-get file has the sandbox name and not the sandbox id. A prover result names its boundary input and not the sandbox's effective hash. The recorded prover outcome stays that outcome. Applicability is a separate verdict: reusable, stale, or unresolved.

From these records the replay reports:

- Provider attaches on `arcf-provider-net`, `arcf-provider-dns`, `arcf-detach-dns`, and both attaches on `arcf-net-hold`. The stored revision hash stays, the effective hash changes, and a `_provider_` network rule appears. On `arcf-provider-net` the base record at that stage carries the new effective hash beside the base body, which has no provider rule.
- Startup enrichment on `arcf-net-within` and `arcf-net-exceeds`. The log says the policy was enriched with baseline filesystem paths, and the loaded body adds write `/tmp`. The within file is `within_boundary`. The loaded body against the same boundary is `exceeds_boundary`.
- Effective-hash returns. `arcf-detach-dns` goes from `948486e1...` to `d80fb307...` and back. `arcf-net-hold` returns to `948486e1...` twice, and the reattach is a return to `edf4a2aa...` between those two. A repeated hash is two samples. The interval between them was not observed, so the replay does not treat the return as uninterrupted enforcement.
- Reload windows on `arcf-net-hold`. The first detach receipt is complete and the log reaches generation 3, with no tick between the detach command and the reload. The second detach still receives ticks after the command starts and before the reload into generation 5. On `arcf-provider-net`, policy list says stored revision 2, hash `948486e1...`, is loaded, while the sandbox log reloads `429e3997...`. That effective body includes read `/etc`, and `runtime-etc.txt` still records `Permission denied` for `/etc/resolv.conf`. That probe has no timestamp.
- Evidence applicability is separate from the recorded outcome. The rules are in "Evidence validity" above. None of the saved prover results record assumptions or a prover digest, so this dataset has no reusable verdict. The replay-time file hash is established provenance.
- A sandbox name or a stage hash is not provenance. Those legacy joins are unresolved, and the stage hash is not written onto the prover result or the runtime probe. Runtime evidence is not restored when an effective hash returns. The saved probes do not record a sandbox id or a policy generation, so those rows stay unresolved with basis `missing`. They are not marked current again. Two prover results with the same inputs are both kept. A detach receipt counts only when its timestamp falls between that detach command and the next one.
- The attached policy body on `arcf-detach-dns` matches the attached bodies saved for `arcf-provider-dns` and for `arcf-provider-net` after the `/etc` revision, under hashes `d80fb307...` and `429e3997...`. Equal bodies are not an enforcement identity.

The filesystem runtime record for `arcf-fs-within` has the sandbox name and `2026-12-16T19:50:26Z`. Its hash, sandbox id, config revision, policy generation, and boundary are missing. `nested-write`, `error`, and `rule-limit` are prover results with no sandbox. The `arcf-net-within` create record keeps both versions it contains: admission policy version 2 and `current_policy_version` 0.

Re-run the prover checks with:

```sh
cases/filesystem-boundary/run.sh
```

That script needs `openshell-prover` on the path. It does not start a sandbox.

## This machine

OpenShell 0.1.12 is installed with Homebrew. The local gateway uses the Docker driver in bridge mode, set in `~/.config/openshell/gateway.toml`. Version 0.1.13 does not ship the Docker driver.

## Recorded

The filesystem case is grouped by comparison, as agreed in `agent.md`. The provider case, including detach on `arcf-detach-dns`, is in `cases/provider-attachment/`. The network control and the open-connection detach are in `cases/network-boundary/`. The five filesystem prover results are saved. `inconclusive` here is the rule limit, not a solver timeout. `assurance/` replays those saved files. The evidence-validity rules above are implemented.

Formal evidence collection is implemented. `assurance/collect.py` snapshots the policies and the prover, runs that protected copy, and writes `evidence.json`. The saved OpenShell 0.1.12 run of that collector is `unresolved` because a loaded file is not trusted and the host dependency inventory is incomplete. Live runtime evidence collection is not implemented. The sandbox observations in `cases/` are historical files. Replay reads them. It does not start a sandbox, and runtime evidence is not reused.
