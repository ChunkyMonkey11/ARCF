# ARCF development checkpoint

This checkpoint records the classifier-correctness milestone on `dev/classifier-correctness-hardening`. The branch was not merged into `main`.

The previous checkpoint on `dev/prover-identity-and-dependencies` closed protected prover identity and the host dependency inventory. This file replaces that checkpoint in the working tree. The previous text remains on that branch.

## What this milestone implements

`classify_request` no longer treats a `within_boundary` string as reusable when `parsed_outcome` provenance is missing, malformed, or contradicted by the saved prover document.

OpenShell Policy Prover 0.1.12 exit codes are checked in `interpret_prover_output` and in `classify_request`. `within_boundary` requires exit 0. `exceeds_boundary` requires exit 1. `error` requires exit 2. `unsupported` requires exit 3. `inconclusive` requires exit 3, or 130 when the check is cancelled. A completed `exceeds_boundary` result with exit 1 can still be `reusable`, and it remains evidence of a violation. The outcome text is not rewritten.

A dependency digest must be a SHA-256 string or be absent. An integer digest is malformed even when `identity` is a valid `sha256:` token. Conflicting digest and identity strings are malformed. Explicit absence identities, with digest `None` and the model absence token, still match.

Non-string provenance values are rejected before membership tests. `classify_request` returns `unresolved` instead of raising `TypeError`.

`_in_process_trust` and `integrity_ok` must be the boolean `True`. The trust field is not serialized and is not a boundary against other code in the collector process.

Dependency identities are compared only when both records name `arcf-host-prover-v1`. An unrecognized or disagreeing model does not establish a confirmed dependency mismatch. A mismatch of another recorded field, such as the candidate digest, can still be `stale`.

## Commands

Tests:

```sh
python3 -m unittest assurance.test_replay assurance.test_validity assurance.test_collect -v
```

Result on this machine: `Ran 101 tests in 0.488s` and `OK`. Failed: 0. Skipped: 0. Python 3.9.6, macOS 26.6.2, arm64.

The previous baseline was 91 passing tests. The difference is 10 regression tests in `assurance/test_collect.py`. One existing test now expects `exceeds_boundary` with exit 0 to stay unresolved. That is the corrected contract, not a change made to preserve the old count.

Replay:

```sh
python3 -m assurance.replay
```

21 findings. `modified case files: 0`. Applicability from `load_report`: 385 unresolved, 0 reusable, 0 stale. Basis `recorded` 361 and `missing` 24. These counts match the previous baseline. `git diff -- cases/` produced no output.

## Demonstrated limits

The owner and root can clear `UF_IMMUTABLE`. The trust flag does not confine the collector process. The exit-code table is the 0.1.12 CLI contract, not a proof of the binary's build identity. The real OpenShell record stays `unresolved`. Runtime evidence is not reused. Original files in `cases/` were not edited.

## GitHub

Repository: https://github.com/ChunkyMonkey11/ARCF

Development branch: `dev/classifier-correctness-hardening`

`main` is not updated by this milestone. Implementation commit: `00e658ee97d9a793bd25324d6d6af214e0c21c6e`. This checkpoint records that SHA. The branch tip is the commit that adds this recorded SHA.
