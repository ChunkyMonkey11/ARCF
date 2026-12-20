# ARCF contract-validation corrective review

This review records the corrective commits on `dev/contract-validation`. It starts from implementation commit `e3990905cb9e03b07adec64ace899f698b48242e` and the checkpoint commit `c0b07a4a64fcda38b9928fb3e67835097b3ab082`. The branch is not merged into `main`.

The reusable release example later in this file describes the tree at corrective commit `237e8d3ff514a7f6fbd15e8ddede3a746c26fbe4`. Section "Closure and acceptance" supersedes it. The default OpenShell contract is not reusable while `dyld_shared_cache` is unidentified.

Corrective implementation commit: `237e8d3ff514a7f6fbd15e8ddede3a746c26fbe4`. The archive SHA is the SHA-256 of `git archive` of the branch tip after this checkpoint commit. It is reported with the delivery. Writing that archive hash back into the tree would change the archive.

## What changed

`assurance/strictjson.py` parses JSON objects and rejects a repeated key at every nesting level. `json.loads` keeps the last value. That parse authorized a document whose earlier key contradicted the later one.

The collector uses the strict parser on captured stdout. A repeated key becomes the parse error `duplicate JSON key` and the document is not kept. `classify_request` uses the same parser when captured stdout is compared with the original prover document. The reason is `prover document contains duplicate keys`. `load_evidence` uses it on the saved evidence document. A repeated key returns a record whose `parse_errors` contain `duplicate JSON key`. That record stays `unresolved` with trust unset, and it stays `unresolved` if a caller then sets in-process trust. The file is not partially accepted.

`assurance/evidence.py` no longer accepts an argument because the candidate path, the boundary path, or the timeout text occurs somewhere in `argv`. Revision 2 of the OpenShell contract defines the command. The executable must be the prover snapshot. The next argument must be `check`. The candidate snapshot occupies the candidate position. `--boundary` occupies the next position and the boundary snapshot follows it. `--output` and `json` follow. `--timeout` and the exact recorded timeout follow. The argument list must be that length. A swapped candidate and boundary, a flag in another position, a timeout of `9s` beside a later copy of the recorded timeout, and an extra argument each return `unresolved` with reason `snapshot execution is not recorded`.

`assurance/contracts.py` gives every contract a revision, a content digest, and a composite fingerprint. `DEFAULT_CONTRACTS` contains revision 1 and revision 2 of the release contract. `contract_for_digest` returns the highest revision. `resolve_contract_revision` returns the one entry for an id and a revision. A synthetic digest is still absent from the default registry. `openshell_static_contract` remains the way a test builds a fixture, and that fixture is not inserted into `DEFAULT_CONTRACTS`.

`Applicability` carries `contract_id`, `contract_revision`, `contract_content_digest`, `contract_fingerprint`, and `prover_build_digest` when a contract was selected. `classify_formal` leaves them empty. Historical replay does not consult the registry.

The test helper's default argv is the positional command, including `--output json`. That matches the collector in `assurance/collect.py`. `cases/` was not edited.

## Before and after

The committed baseline at `e399090` was `Ran 118 tests` and `OK` on Python 3.9.6, macOS 26.6.2, arm64. This session did not re-run those 118 tests on the unmodified tree. The checkpoint on `c0b07a4` is that record.

Before the fix, the new tests were run with `python3 -m unittest assurance.test_collect.StrictJsonTests assurance.test_collect.InvocationIntegrityTests assurance.test_collect.ContractIdentityTests -v`. Result: `Ran 6 tests`, `FAILED (failures=8, errors=2)`. Top-level duplicate stdout keys were `reusable`. The collector kept the last-key-wins document. Loaded duplicate keys were not recorded. Swapped paths, misplaced flags, a wrong timeout that still left `10s` in `argv`, and an extra argument were `reusable`. The identity fields did not exist.

After the fix, the same three modules pass. The full command was:

```sh
python3 -m unittest assurance.test_replay assurance.test_validity assurance.test_collect -v
```

Result: `Ran 124 tests in 0.379s`, `OK`. Failed: 0. Skipped: 0. Python 3.9.6. macOS 26.6.2. arm64. The count is 118 previous tests plus 6 new test methods. The invocation method checks four invalid commands. The loaded-evidence method checks a top-level key and a nested key.

```sh
python3 -m assurance.replay
```

21 findings. `modified case files: 0`.

`load_report` applicability: 385 unresolved, 0 reusable, 0 stale. Basis: 361 recorded, 24 missing.

```sh
git diff --exit-code -- cases/
```

Exit 0.

Unit tests do not invoke `openshell-prover`. Collection still needs macOS `chflags` and `UF_IMMUTABLE`. This run did not execute a new prover process. The saved collection was classified and stayed `unresolved`.

## Contract fingerprint

The encoding is versioned and documented in `assurance/contracts.py`.

Content encoding `arcf-contract-content-v1`: the domain and a NUL, then length-prefixed fields. A string is a big-endian uint64 length and UTF-8 bytes. An integer is a big-endian uint64. A bool is one byte. A sequence is a count and then its items. An optional string is a tag byte. The revision, the content digest, and the fingerprint are not fields of this encoding. The content digest is the SHA-256 hex of those bytes.

Fingerprint encoding `arcf-contract-fingerprint-v1`: the domain and a NUL, the contract id as a length-prefixed string, the revision as a big-endian uint64, and the 32 raw content-digest bytes. The fingerprint is the SHA-256 hex of those bytes. The id, the decimal revision, and the hex digest are not concatenated. The content digest and the fingerprint are not added.

Release revision 1, the reading before a positional command was part of the contract:

- Content digest: `bc06f9c27ce69bb78fcfd5c783550694a59d8d6259d723647a1c73737991b308`
- Fingerprint: `2bfd7654c675b6156bca6bc250b70bce7ab04455406594bec313846072ffc32d`

Release revision 2, the active entry:

- Content digest: `eae42c108c96e2ea3678d894402d09a47ec5bb7949dcf3386fdbe8ace267c066`
- Fingerprint: `55ee7f117e377f8a5d7badebefe11f4370a6dff98c492f26bc300d838c4efcab`

## Revision immutability

`DEFAULT_CONTRACTS` is `(revision 1, revision 2)`. Both use the release prover digest. `contract_for_digest` returns revision 2 even if the tuple order changes, because it selects the highest revision. `resolve_contract_revision` with revision 1 returns revision 1. The test locks both content digests and both fingerprints. A later edit of either body has to add another revision. Replacing revision 1 or revision 2 changes a locked digest and fails that test.

Revision 1's invocation is empty. It stays resolvable. It is not the entry used for a new decision. Passing it alone does not accept a command, because an empty invocation is `unresolved`. That is fail-closed. It does not keep the old membership check.

## Structured verdict

This example is a synthetic in-process record whose prover digest is the release digest. The dependency digests are fixtures. It is not the saved OpenShell run.

```text
status: reusable
outcome: within_boundary
reason: recorded formal inputs match; contract openshell-policy-prover-0.1.12-aarch64-apple-darwin; modeled domains and documented assumptions are contract knowledge
basis: recorded
contract_id: openshell-policy-prover-0.1.12-aarch64-apple-darwin
contract_revision: 2
contract_content_digest: eae42c108c96e2ea3678d894402d09a47ec5bb7949dcf3386fdbe8ace267c066
contract_fingerprint: 55ee7f117e377f8a5d7badebefe11f4370a6dff98c492f26bc300d838c4efcab
prover_build_digest: c8028d3cfb6c93f2d3fd0422516208834896eedbda6c00eac17f1c030dd68c9b
```

`resolve_contract_revision` on that id and revision 2 returns the entry whose fingerprint is the verdict fingerprint. The same lookup with revision 1 returns the other fingerprint. A historical `classify_formal` verdict has empty contract fields. Replay remains 385 unresolved.

## Trust and dependency limits

These limits are unchanged.

- Loaded JSON does not set `_in_process_trust`. A coherent file is not authentic because its digests have the right shape.
- The saved file `collection/prover-identity/within/evidence.json` stays `unresolved` because authenticity is not established. An in-process copy with trust set and `direct_shared_libraries` left `known_not_captured` stays `unresolved` because the inventory is incomplete.
- Unknown dependency names and `known_not_captured` stay unresolved. An unrecognized dependency model does not become a confirmed mismatch and does not authorize reuse.
- `reusable` means the collected record applies to the request under the contract. It does not authorize a policy. `exceeds_boundary` can be reusable and says it is not authorization.
- The digest of the prover file does not identify the dyld shared cache. Completeness under `arcf-host-prover-v1` does not close that gap.
- The collector user and root can clear `UF_IMMUTABLE`. The in-process trust flag does not confine other code in the same process.
- No new prover execution was collected for this review. The corrective tests do not turn the saved OpenShell run into reusable evidence.

## Closure and acceptance

This section starts from `e4fb308bcbcfcce6b12ea0630d89a15be974f980`. The independent review of the composite fingerprints, positional invocation checks, duplicate-key rejection, and the six regression tests stands. The defects below were reproduced on that commit before the fix.

Reproduced on that commit, with a complete five-role fixture and the default registry:

- The release contract returned `reusable` while `dependencies.not_identified` was `("dyld_shared_cache",)`.
- Captured `exit_code` `false` compared equal to stored `exit_code` `0`, and the verdict was `reusable`.
- Captured `schema_version` `true` compared equal to stored `schema_version` `1`, and the verdict was `reusable`.
- A nested `true` against a stored `1` was `reusable`.
- A stored `Infinity` or `-Infinity` that was also in captured stdout was `reusable`.
- `None` for coverage and assumptions was the only scope check. There was no acceptance object.
- A contract whose stored content digest had been replaced was still usable. `classify_request` did not recalculate it.

After the fix, schema completeness stays the five-role inventory and the claim `complete-for-arcf-host-prover-v1`. Dependency closure is separate. Revision 3 of the release contract sets `reuse_eligibility` to `dependency_closure` and still names `dyld_shared_cache`. That record is `unresolved` with reason `unidentified material dependencies: dyld_shared_cache`, including when the request accepts revision 3's fingerprint and states the trusted-host assumptions `host_kernel`, `collector_user`, `dyld`, and `shared_cache`, and the collector assumptions `owner_or_root_can_clear_uf_immutable`, `in_process_trust_is_not_a_process_boundary`, and `snapshot_does_not_include_dyld_or_shared_cache`.

A synthetic contract is reusable only when it is fully specified and the request accepts it. Fully specified means schema version 2, `not_identified` empty, `reuse_eligibility` equal to `dependency_closure`, and acceptance requirements present. The synthetic trusted-host statements are `host_kernel` and `collector_user`. The collector statements are the same three strings. The request's `ContractAcceptance` carries that contract's fingerprint, the claim scope `static_modeled_domains`, and those two tuples. `required_coverage is None` and `assumptions is None` do not accept it. A missing acceptance is `contract acceptance is missing`. A wrong fingerprint or a shortened assumption tuple is `contract acceptance is incompatible`. Two acceptances, two claim scopes, or a list where the contract published a tuple is `contract acceptance is ambiguous`.

Captured stdout is compared with the stored document by `typed_equal`. The false/0, true/1, and nested cases are `prover document is not the captured stdout`. `NaN`, `Infinity`, and `-Infinity` are `prover document contains a non-standard JSON constant`. The collector records `stdout contains a non-standard JSON constant` and drops the document. Malformed `{` stays unresolved and does not raise.

`verified_contract_for_digest` runs before a contract is used. It rejects a bad schema, a recalculated digest or fingerprint that does not match, two entries with the same id and revision, and two contract ids for one executed digest. A reusable verdict's id and revision resolve to one entry. A rejected registry leaves the verdict's contract fields empty. This is not publisher authentication and does not confine other Python code in the process.

Revisions 1 and 2 are unchanged:

- Revision 1 content digest `bc06f9c27ce69bb78fcfd5c783550694a59d8d6259d723647a1c73737991b308`, fingerprint `2bfd7654c675b6156bca6bc250b70bce7ab04455406594bec313846072ffc32d`.
- Revision 2 content digest `eae42c108c96e2ea3678d894402d09a47ec5bb7949dcf3386fdbe8ace267c066`, fingerprint `55ee7f117e377f8a5d7badebefe11f4370a6dff98c492f26bc300d838c4efcab`.

Revision 3 is the active entry. Content digest `a428739a55a8523921414b95cf1c04d5b3b21fb310d75e1172faccbc6cdc5fc6`. Fingerprint `0ca28994bef3a7505ef9d943ff91621c2f6b8310fa39777593f49a2c4ca87266`. Schema version 1 encoding does not include the new fields, which is why revisions 1 and 2 keep those digests. Schema version 2 appends the eligibility string, the claim scope, and the two assumption tuples.

### Changed expectations

The 124-test baseline is still present. Three expectations contradicted this rule:

| Test | Previous expectation | Current expectation |
|---|---|---|
| `test_release_digest_uses_the_default_contract` | `reusable` for the release digest with fixture dependencies | `unresolved`, reason `unidentified material dependencies: dyld_shared_cache`, revision 3 |
| `test_reusable_verdict_resolves_to_the_selected_revision` | release half `reusable` at revision 2 | release half `unresolved` at revision 3 with that same reason. The synthetic half stays `reusable` under the explicit fixture and an explicit acceptance |
| `test_release_registry_keeps_every_revision_and_selects_the_latest` | revisions `[1, 2]`, selected revision 2 | revisions `[1, 2, 3]`, selected revision 3. Revision 1 and 2 digests are the locked values above |

The positive synthetic tests keep status `reusable` because `_test_contracts()` now builds that fully specified fixture and `_contract_request()` supplies its acceptance. Their status did not change. The fixture did.

Eleven regression tests were added: three closure tests, three acceptance tests, two typed-document tests, and three registry tests. The suite is 135 tests.

```sh
python3 -m unittest assurance.test_replay assurance.test_validity assurance.test_collect -v
```

Result: `Ran 135 tests in 0.436s`, `OK`. Failed: 0. Skipped: 0. Python 3.9.6. macOS 26.6.2. arm64.

```sh
python3 -m assurance.replay
```

21 findings. `modified case files: 0`.

`load_report` applicability: 385 unresolved, 0 reusable, 0 stale. Basis: 361 recorded, 24 missing.

```sh
git diff --exit-code -- cases/
```

Exit 0. `collection/prover-identity/within/evidence.json` was not edited.

Unit tests do not invoke `openshell-prover`. This run did not execute a new prover process. Collection still needs macOS `chflags` and `UF_IMMUTABLE`, which this Python process does not have on another operating system. The saved collection stayed `unresolved`. Runtime evidence is not reused. No attestation and no new execution infrastructure were added.

The archive SHA is the SHA-256 of `git archive` of the branch tip. It is reported with the delivery. Writing that hash back into the tree would change the archive.
