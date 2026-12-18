# ARCF

Agent Runtime Conformance Framework. It compares a declared sandbox policy with the evidence saved from a run.

OpenShell's policy prover checks a policy file. ARCF reads the saved prover result and the saved sandbox observations. A prover pass does not mean the sandbox enforces that file. ARCF does not currently guarantee continuous runtime enforcement. A repeated effective hash is two samples. The time between those samples was not observed.

## What is implemented

ARCF replays the files in `cases/`. It does not start a sandbox. It does not collect new evidence. It does not attest a prover binary. It does not store an immutable policy snapshot.

The current result is an applicability verdict for saved evidence:

- `reusable` means the formal dependencies were recorded on both records, the recorded values match, and the outcome is `within_boundary` or `exceeds_boundary`.
- `stale` means a recorded dependency on both records does not match.
- `unresolved` means a required recorded dependency is missing, or the outcome cannot be reused.

Runtime evidence does not receive `reusable`. A returned effective hash does not restore runtime evidence.

## What is not implemented

These items are the next milestone. They are not present in this repository.

- Reliable live evidence collection.
- Binding a digest to the original verification by hashing a known file or prover binary.
- Runtime attestation.
- Immutable policy snapshots.
- A database, a dashboard, or a distributed service.

## Architecture

`cases/` holds the experiments. Each case keeps its policy files next to the results those files produced. `assurance/replay.py` reads those files and does not rewrite them. `assurance/tracker.py` compares the loaded records and decides whether a saved result still applies. `assurance/test_replay.py` checks the saved cases. `assurance/test_validity.py` checks synthetic evidence. The tests do not require a running gateway.

A value is `recorded` when the original verification or observation stored it. A value is `established` when replay or a later investigation supplies it. Established provenance is kept on the record. It is not relabeled as recorded provenance. Established provenance does not authorize formal reuse. Established provenance does not by itself confirm a historical mismatch.

The applicability basis names the provenance the classifier compared. `recorded` means at least one recorded dependency was compared. `missing` means no recorded dependency was compared. `inferred` is used by the older sandbox-name join. That join does not assign an effective hash to evidence that did not record one.

## Repository structure

```
cases/filesystem-boundary/    path rules, prover output, and sandbox logs
cases/provider-attachment/    provider attach and detach
cases/network-boundary/       network rules and an open connection at detach
assurance/replay.py           load cases/ into records
assurance/tracker.py          compare records and classify applicability
assurance/test_replay.py      checks against the saved cases
assurance/test_validity.py    synthetic validity checks
agent.md                      working rules for the next change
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

Runtime applicability requires a recorded sandbox id and a recorded policy generation on both records. A sandbox name is not that identity. An established sandbox id or policy generation does not confirm a mismatch. When both recorded values match, the verdict stays `unresolved` with the reason `runtime evidence is not reused`.

Malformed `recorded_fields` or `established_fields` metadata does not authorize reuse and does not confirm a mismatch. A string, a mapping, a number, or a mixed sequence is empty provenance.

## How to run

Replay the saved cases:

```sh
python3 -m assurance.replay
```

Run the tests:

```sh
python3 -m unittest assurance.test_replay assurance.test_validity
```

Re-run the saved filesystem prover checks. This needs `openshell-prover` on the path. It does not start a sandbox.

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

## Next milestone

The next milestone is reliable live evidence collection. It is not started. Collection has to record the formal dependencies and the runtime identity at execution time. A digest recorded there still needs a defined authentication rule before it can be treated as proof that a known file or binary was measured.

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
python3 -m unittest assurance.test_replay assurance.test_validity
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

The filesystem case is grouped by comparison, as agreed in `agent.md`. The provider case, including detach on `arcf-detach-dns`, is in `cases/provider-attachment/`. The network control and the open-connection detach are in `cases/network-boundary/`. The five filesystem prover results are saved. `inconclusive` here is the rule limit, not a solver timeout. `assurance/` replays those saved files. The evidence-validity rules above are implemented. Reliable live evidence collection is the next milestone. It is not started.
