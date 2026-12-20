# Working on ARCF

The person who owns this project decides what happens next. An agent does the next agreed step, then explains the result so they can choose the one after that.

## How to move the work

- Do one step. Stop when that step's result is saved and explained.
- Say what a new file is for before adding it, in one sentence. If that sentence is hard to write, do not add the file.
- Keep this workspace navigable. A case lives in its own folder. The policy files and the results they produced stay together. Do not invent a framework or a generator. The filesystem case was restructured once. Do not invent a further layout.
- Prefer a small change to a file the owner already knows over a new file.
- Show the actual command output. A summary comes after the result, not instead of it.
- Record the OpenShell version next to any new result. A result from a different version is a different result.

## How to explain a result

Say what was compared, what came back, and what that makes safe to build on. Name the file the owner can open. Leave the next step as a choice.

Use plain language. "The sandbox blocked the write" is the result. The exit code and the path are the evidence.

## Teach new material as it appears

When a step depends on an idea, command, or result the owner has not encountered, teach that piece in place before moving past it. A few sentences, tied to the file or command in front of them, then one question if the next choice depends on it. Wait for the answer.

Do not open a separate course, and do not quiz them on results already in this repo that they have already worked through. The work continues. The new piece gets explained on the way.

If an answer is wrong, ask a narrower question. Give the explanation after two or three failed tries, then check the same idea from another angle. A level of understanding is earned by them stating it, not by the agent filling it in.

## Current layout

`cases/filesystem-boundary/` is grouped so each comparison sits with the results it produced. This layout is applied.

```
cases/filesystem-boundary/
  run.sh
  prover-version.txt
  read/
    boundary.yaml                 # read /usr and /etc
    candidate-within.yaml         # read /usr
    candidate-exceeds.yaml        # read /usr, write /tmp
    results/
      within.txt  within.json
      exceeds.txt  exceeds.json
      runtime-read.txt  runtime-write.txt
      runtime-environment.txt  runtime-logs.txt
      effective-policy.yaml
      runtime-exceeds-read.txt  runtime-exceeds-write.txt
      runtime-exceeds-check.txt
      runtime-exceeds-environment.txt  runtime-exceeds-logs.txt
      effective-policy-exceeds.yaml
  nested-write/
    boundary.yaml                 # write /tmp
    candidate.yaml                # write /tmp/cache
    results/
      unsupported.txt  unsupported.json
  error/
    candidate.yaml
    results/
      error.txt  error.json
  rule-limit/
    candidate.yaml                # 1025 network rules
    results/
      inconclusive.txt  inconclusive.json
```

`read/` holds the two path candidates that share the read boundary, including the sandbox runs. `nested-write/` holds the other path comparison. `error/` and `rule-limit/` are not path comparisons. Both still use `read/boundary.yaml`.

```
cases/provider-attachment/
  boundary.yaml                   # read /usr and /etc, no network destination
  candidate.yaml                  # read /usr
  candidate-etc.yaml              # read /usr and /etc
  candidate-with-example.yaml     # read /usr, plus example.com:443 for curl
  mock-profile.yaml               # synthetic provider: curl to example.com:443
  results/
    observations.txt
    prover-before.txt  prover-after.txt
    policy-before-full.json  policy-after-full.json  policy-after-list.json
    dns-policy-before-full.json  dns-policy-after-full.json  dns-policy-after-list.json
    dns-runtime-before.txt  dns-runtime-after.txt  dns-logs-allow.txt
    environment.txt
    detach-observations.txt
    detach-conclusions.txt
```

`results/observations.txt` is the attachment write-up. `results/detach-observations.txt` is the later detachment run, and `results/detach-conclusions.txt` is the judgment from that run. The other files named above are the prover output, the revision and hash comparisons, and the hostname allow and deny. The folder also holds the raw sandbox logs and policy dumps from both runs.

```
cases/network-boundary/
  boundary.yaml                   # curl to host.docker.internal:18081 and :18082
  candidate-within.yaml           # port 18081 only
  candidate-exceeds.yaml          # ports 18081 and 18083
  hold-base.yaml                  # read /usr and /etc, no network destination
  hold-profile.yaml               # provider: curl to host.docker.internal:18081
  results/
    observations.txt
    conclusions.txt
```

`network-boundary/results/observations.txt` is the control and the open-connection detach. `conclusions.txt` is the judgment. The folder also holds the prover output, policy dumps, curl output, and logs.

Sandbox logs in the filesystem case were moved and left as they were. `run.sh` uses these paths, and the prover checks were re-run so the JSON input paths match. `prover-version.txt` says `openshell-prover 0.1.12` and sits at the filesystem case root. `provider-attachment/results/environment.txt` says OpenShell 0.1.12 for the provider run. `network-boundary/results/environment.txt` says OpenShell 0.1.12 for the network run.

The provider step is recorded. Attaching the provider left the stored revision and its hash in place, changed the effective hash, and the prover then reported `exceeds_boundary` for the effective policy. The original file still reported `within_boundary`. On the sandbox that could read `/etc`, `example.com` was denied before attach and returned HTTP 200 after attach. `example.org` stayed denied.

Detachment is recorded on a new sandbox, `arcf-detach-dns`, with the same DNS-capable policy. The stored revision stayed version 1 and kept hash `948486e1...`. After detach, the effective hash returned to that value, the provider rule was gone, the prover reported `within_boundary`, and new requests to `example.com` were denied. The write-up is `results/detach-observations.txt`. The judgment is `results/detach-conclusions.txt`: the restored hash agreed with the restored body in this run, and the requests made after the reload are the evidence that `example.com` was denied again.

The network-boundary control is recorded in `cases/network-boundary/`. No provider was attached. The file `candidate-within.yaml` is `within_boundary` and the sandbox allowed port 18081 only. The file `candidate-exceeds.yaml` is `exceeds_boundary` and the sandbox also allowed port 18083. Loading either network policy stored a second revision that adds baseline filesystem paths. The write-up is `results/observations.txt`. The separate judgment is `results/conclusions.txt`.

The same folder records provider detach while a curl to the synthetic hold endpoint was still reading. The stored revision stayed version 1. After the reload back to hash `948486e1...`, the sandbox log says the L7 tunnel closed because the policy generation was stale, and a new curl could not resolve the host.

`assurance/` replays those saved files. `assurance/replay.py` reads `cases/`. `assurance/tracker.py` compares the samples and decides whether a recorded result still applies. The case files are left as they were. A sample keeps the sandbox name, sandbox id, boundary policy, effective policy hash, stored revision, config revision, policy generation, and observation time when the file has them. A missing field stays missing. The recorded prover outcome stays that outcome. Applicability is reusable, stale, or unresolved. ARCF does not guarantee continuous runtime enforcement. A repeated effective hash is two samples.

Formal reuse of a saved historical record needs a recorded SHA-256 candidate digest, a recorded SHA-256 boundary digest, a recorded SHA-256 prover digest, a recorded check type, recorded coverage, recorded assumptions, and one recorded outcome field. Those values must be recorded on the evidence and on the subject. A value that is only established later does not authorize reuse and does not confirm a historical mismatch. A prover name and version do not identify the prover. A recorded SHA-256 string is not authenticated: the historical check accepts the 64-character form and does not hash a known file or prover binary. An empty or malformed digest, check type, coverage set, or provenance set does not match. Two outcome fields, or different outcome field names, do not match. The SHA-256 of the one saved file a path resolves to is a replay observation, not a verification-bound digest. A filename match is not a content match. A replay-time digest difference is not a confirmed historical mismatch, and a missing required field is unresolved rather than a mismatch.

Collected reuse is a different check. `classify_request` rejects duplicate JSON object keys in captured stdout, in the original prover document, and in a loaded evidence file. It compares captured stdout with the stored prover document by recursive typed equality. `false` is not exit code `0`, and `true` is not schema version `1`, including when the contradiction is nested. `NaN`, `Infinity`, and `-Infinity` stay `unresolved`. Malformed JSON does not raise. It requires the argv to be the contract's positional command: the prover snapshot, `check`, the candidate snapshot, `--boundary`, the boundary snapshot, `--output`, `json`, `--timeout`, and the recorded timeout. A swapped path, a moved flag, a different timeout, or an extra argument stays `unresolved`. `classify_request` requires execution-bound provenance for `parsed_outcome` and for `exit_code`. For OpenShell Policy Prover 0.1.12, `within_boundary` pairs with exit 0 and `exceeds_boundary` pairs with exit 1. Exit 1 is a completed violation, not a failed process. `error` pairs with exit 2. `unsupported` pairs with exit 3. `inconclusive` pairs with exit 3, or 130 when the check is cancelled. A different pairing stays `unresolved`. The outcome text is kept. `exceeds_boundary` is not authorization. When the saved prover document contains `result`, `exit_code`, or `check`, that value has to be the same type and the same value as the extracted field. `schema_version` has to be the integer `1`. Boolean `True` is not that version. `parse_errors` has to be an empty sequence of strings. `None` is not empty. A dependency whose own provenance is present but not a non-empty string stays malformed even if the provenance map is valid. These checks do not show that the evidence is authentic or that the environment was complete. A separately recorded mismatch, such as a different candidate digest, stays `stale`. A digest field that is not a SHA-256 string is malformed even when `identity` looks valid. Absence identities still use a null digest and the absence token. Dependency identities are compared only when both sides name `arcf-host-prover-v1`. Another model does not turn an identity difference into `stale`. A candidate mismatch can still be `stale`. Schema completeness of that five-role inventory is not dependency closure. The active release contract requires closure and still names `dyld_shared_cache`, so it is not reusable. A synthetic reusable record uses a separate contract whose unidentified set is empty. The request must accept that contract's fingerprint, claim scope, trusted-host assumptions, and collector assumptions. `None` for coverage or assumptions is not acceptance. Before use, the registry entry's schema, content digest, and fingerprint are recalculated. A bad identity, a duplicate id and revision, or two contract ids for one digest stays `unresolved`. That check is not publisher authentication. `_in_process_trust` and `integrity_ok` must be the boolean `True`. A string does not count. The trust field is not a boundary against other code in this process. A list or other non-string provenance value stays `unresolved` and does not raise.

Runtime applicability needs a recorded sandbox id and a recorded policy generation on the evidence and on the subject. An established sandbox id or policy generation does not confirm a mismatch. Runtime evidence is not reused. A sandbox name or a returned effective hash does not restore runtime evidence. The basis is `recorded` when a recorded dependency was compared. The basis is `missing` when no recorded dependency was compared.

`assurance/collect.py` runs a new check. It copies the prover into the snapshot directory, hashes that copy, and executes the copy. The original path is not a fallback. `assurance/evidence.py` compares a request with that execution. The host dependency model is `arcf-host-prover-v1`. An empty dependency list does not satisfy it. A matching dependency identity does not authorize reuse while coverage, assumptions, or another required field is missing. The OpenShell run in `collection/prover-identity/within/` executed the protected copy and stayed `unresolved`. Its `coverage.domains` value is `reported_coverage`, not run-specific coverage. Assumptions were not in the result.

Repeated prover results are kept. The write-ups in `observations.txt` and `conclusions.txt` are not parsed into findings or measurements. `python3 -m assurance.replay` prints the findings. `python3 -m unittest assurance.test_replay assurance.test_validity assurance.test_collect -v` checks them.

The rules in `README.md` are the current implementation. Formal collection of one prover execution is implemented. Live runtime collection is not. The OpenShell 0.1.12 verification contract is recorded in `README.md` and in `ARCF_Verification_Contract_Review.md`, and `assurance/contracts.py` stores that reading as three immutable revisions of one default contract. `classify_request` selects the highest verified revision by the executed prover digest. A verdict that selected a valid contract carries the contract id, revision, content digest, composite fingerprint, and executed prover digest. Those fields name the registry entry. The reason string does not. The version string is not the lookup key. The prover bytes on this machine match the published macOS archive and the digest in `collection/prover-identity/within/evidence.json`. `coverage.domains` is the static five-domain list. The result JSON has no assumptions field. A reusable claim leaves `actual_coverage` and `assumptions` missing and says those facts are contract knowledge. That claim also requires an explicit acceptance and a contract whose material dependencies are closed. The default contract is not that contract. The saved run stays `unresolved`. The contract does not authorize a policy, reuse runtime evidence, or add a container.

`ARCF_Formal_Evidence_Contract_Design.md` is the design this branch implements. Section 16 is the corrective rule for strict JSON, positional invocation, and composite contract identity. Section 17 separates schema completeness from dependency closure, requires explicit acceptance, compares prover documents with typed equality, and validates the registry before use. A synthetic in-process record whose prover document is missing, empty, or not an object stays `unresolved`. A document with duplicate keys stays `unresolved`. A document schema other than the integer `1`, including boolean `True`, stays `unresolved`. A digest that is not the release digest stays `unresolved` on the default registry even when both version strings are `0.1.12`. The saved collection stays `unresolved`. The open questions in that design are still open. The default contract stays unresolved until the dyld shared cache is identified. This branch does not start runtime authorization or attestation.

## What not to produce

- Code the owner cannot open and follow.
- Extra cases, providers, agents, or tooling that were not the agreed step.
- A rewrite of results that are already saved.
- A long plan in place of the next concrete step.
