# ARCF

Agent Runtime Conformance Framework. It checks whether a running agent sandbox enforces the policy that was declared for it.

OpenShell's policy prover checks the policy file. ARCF checks the running sandbox. A prover pass does not mean the sandbox enforces the file.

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

`assurance/` reads the saved case files and compares them. It does not start a sandbox, and it does not change the files in `cases/`. `observations.txt` and `conclusions.txt` stay write-ups. The replay does not turn that prose into findings.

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
- Evidence applicability is separate from the recorded outcome. Formal reuse needs the candidate and boundary content digests, a sufficient prover identity, the check type, coverage, and the recorded assumptions. A digest is the SHA-256 of the one saved file that path resolves to. The filename is not the content. A missing digest, assumption, or prover identity is unresolved. A confirmed mismatch is stale. `unsupported`, `error`, and `inconclusive` are not successful verification. None of the saved prover results record assumptions or a prover digest, so this dataset has no reusable verdict.
- A sandbox name or a stage hash is not provenance. Those legacy joins are unresolved, and the stage hash is not written onto the prover result or the runtime probe. Runtime evidence is not restored when an effective hash returns. The saved probes do not record a sandbox id or a policy generation, so the detach and hold returns stay unresolved rather than being marked current again. Two prover results with the same inputs are both kept. A detach receipt counts only when its timestamp falls between that detach command and the next one.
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

The filesystem case is grouped by comparison, as agreed in `agent.md`. The provider case, including detach on `arcf-detach-dns`, is in `cases/provider-attachment/`. The network control and the open-connection detach are in `cases/network-boundary/`. The five filesystem prover results are saved. `inconclusive` here is the rule limit, not a solver timeout. `assurance/` replays those saved files. No next experiment is chosen.
