# ARCF formal evidence collection review

This report records the milestone 4 implementation and the one controlled prover experiment. Measurements below come from commands run on this machine on 18 December 2026 (local time). They are not examples invented for the write-up.

## 1. Executive summary

ARCF can now collect one formal evidence record while a controlled `openshell-prover check` runs. The collector copies the candidate and boundary into a new directory, locks that directory with the macOS user-immutable flag, hashes those bytes, and invokes the resolved prover binary on the copies. The administrator's original files are not locked.

The research question was: can ARCF establish that a particular formal verification result belongs to the exact policy bytes and the relevant verification environment that produced it?

The experiment answers that question only in part.

- The baseline run bound `within_boundary` to the snapshot bytes of `cases/filesystem-boundary/read/candidate-within.yaml` and `read/boundary.yaml`, and to the resolved `openshell-prover` file that was hashed before `exec`. The prover's JSON names those snapshot paths. An independent `shasum -a 256` of the snapshot files matches the record.
- The same run does not establish the verification environment. The prover JSON has no `assumptions` field. Its `coverage.domains` list is the same list it prints for `unsupported` and `inconclusive`, so it was stored as reported coverage and not as run-specific coverage. The three libraries named by `otool -L` are not files on this machine, so their bytes were not hashed. Other files the prover may open were not traced.
- Because those dependencies are missing, the in-process applicability verdict for the real evidence is `unresolved`, not `reusable`. A changed candidate digest is `stale`. A reloaded `evidence.json` is `unresolved` because a well-formed document is not trusted.

The milestone is **partially complete**. Collection, snapshot protection within the stated trust boundary, outcome preservation, and request-versus-evidence classification are implemented and were exercised. Positive reuse of this real prover result is not justified and was not forced. Nothing here shows that a running sandbox enforces the verified policy.

## 2. Repository baseline

| Item | Value |
|---|---|
| Branch | `dev/evidence-validity` |
| Starting commit | `0851e43df23192ceecc5b7bb88ac4d9a0d7521f2` |
| Commit subject | Record the push of the evidence-validity branch. |
| Difference from that commit at start | No tracked diff. Four untracked review drafts were already present: `ARCF_Correctness_Patch_Review.md`, `ARCF_Final_Correctness_Review.md`, `ARCF_Implementation_Review.md`, `ARCF_Provenance_Correctness_Review.md`. |
| Python | 3.9.6 |
| macOS | 26.6.2, build 25G83, Darwin 25.6.0, arm64 |
| OpenShell | 0.1.12 (`openshell --version`) |
| Prover | `openshell-prover 0.1.12` |
| Prover on `PATH` | `/opt/homebrew/bin/openshell-prover` |
| Prover symlink | `../Cellar/openshell/0.1.12/bin/openshell-prover` |
| Resolved executable | `/opt/homebrew/Cellar/openshell/0.1.12/bin/openshell-prover` |
| Executable type | Mach-O 64-bit executable arm64 |
| Executable SHA-256 | `c8028d3cfb6c93f2d3fd0422516208834896eedbda6c00eac17f1c030dd68c9b` |

The collector records `source_commit` as that SHA and `source_commit_contains_collector` as false, because `assurance/collect.py` is not in that commit. The collector was not committed.

Inspection of the installed prover, captured before the experiment and again after it:

```text
==== which ====
/opt/homebrew/bin/openshell-prover
lrwxr-xr-x@ 1 revant  admin  47 Dec 16 11:48 /opt/homebrew/bin/openshell-prover -> ../Cellar/openshell/0.1.12/bin/openshell-prover
==== versions ====
openshell 0.1.12
openshell-prover 0.1.12
==== file ====
/opt/homebrew/Cellar/openshell/0.1.12/bin/openshell-prover: Mach-O 64-bit executable arm64
==== otool ====
/opt/homebrew/Cellar/openshell/0.1.12/bin/openshell-prover:
	/usr/lib/libc++.1.dylib (compatibility version 1.0.0, current version 1700.255.0)
	/usr/lib/libiconv.2.dylib (compatibility version 7.0.0, current version 7.0.0)
	/usr/lib/libSystem.B.dylib (compatibility version 1.0.0, current version 1345.100.2)
==== help ====
Verify OpenShell policy boundaries

Usage: openshell-prover [COMMAND]

Commands:
  check  Check whether a candidate policy is contained within a boundary policy
  help   Print this message or the help of the given subcommand(s)

Options:
  -h, --help     Print help
  -V, --version  Print version
==== check help ====
Check whether a candidate policy is contained within a boundary policy

Usage: openshell-prover check [OPTIONS] --boundary <FILE> <CANDIDATE>

Arguments:
  <CANDIDATE>  Fully composed effective candidate policy

Options:
      --boundary <FILE>    Operator-owned boundary policy
  -o, --output <OUTPUT>    Result output format [default: text] [possible values: text, json]
      --timeout <TIMEOUT>  Solver time budget (integer followed by ms, s, or m) [default: 10s]
  -h, --help               Print help
==== shapes ====
-- within --
exit:0
['check', 'counterexample', 'coverage', 'exit_code', 'inputs', 'prover_version', 'reason', 'reason_code', 'result', 'schema_version']
False {'domains': ['filesystem', 'network_l4', 'network_rest', 'process', 'landlock']}
-- unsupported --
{
  "schema_version": 1,
  "prover_version": "0.1.12",
  "check": "boundary",
  "coverage": {
    "domains": [
      "filesystem",
      "network_l4",
      "network_rest",
      "process",
      "landlock"
    ]
  },
  "result": "unsupported",
  "exit_code": 3,
  "inputs": {
    "candidate": "nested-write/candidate.yaml",
    "boundary": "nested-write/boundary.yaml"
  },
  "counterexample": null,
  "reason_code": "unresolved_filesystem_path",
  "reason": "filesystem write containment for '/tmp/cache' depends on sandbox path resolution; use matching paths in candidate and boundary"
}
exit:3
-- error --
{
  "schema_version": 1,
  "prover_version": "0.1.12",
  "check": "boundary",
  "coverage": null,
  "result": "error",
  "exit_code": 2,
  "inputs": {
    "candidate": "error/candidate.yaml",
    "boundary": "read/boundary.yaml"
  },
  "counterexample": null,
  "reason_code": "invalid_input",
  "reason": "invalid candidate policy: invalid policy: failed to parse sandbox policy YAML: YAML parse error at line 3, column 1: expected a node but found StreamEnd"
}
exit:2
-- inconclusive --
{
  "schema_version": 1,
  "prover_version": "0.1.12",
  "check": "boundary",
  "coverage": {
    "domains": [
      "filesystem",
      "network_l4",
      "network_rest",
      "process",
      "landlock"
    ]
  },
  "result": "inconclusive",
  "exit_code": 3,
  "inputs": {
    "candidate": "rule-limit/candidate.yaml",
    "boundary": "read/boundary.yaml"
  },
  "counterexample": null,
  "reason_code": "resource_limit",
  "reason": "containment model exceeds resource limit (rules=1025, limit=1024)"
}
exit:3
==== shasum final artifacts ====
6ddd05e09003ebd6a03b6a52a20ff6aeccdb1831bd287c750b2f9d6ad5d1da13  collection/filesystem-boundary/baseline/snapshots/candidate.snapshot
03a2eb4ce4757be4ab689a8f8237282ef6dd7943d00b3c7527c7ddbfaa5d14b7  collection/filesystem-boundary/baseline/snapshots/boundary.snapshot
6ddd05e09003ebd6a03b6a52a20ff6aeccdb1831bd287c750b2f9d6ad5d1da13  collection/filesystem-boundary/mutation/snapshots/candidate.snapshot
3f864d6e01807c6c3a48909c1816fcf157b215cf523f2236db4d7b03bd8e2f19  collection/filesystem-boundary/mutation/candidate.yaml
6ddd05e09003ebd6a03b6a52a20ff6aeccdb1831bd287c750b2f9d6ad5d1da13  cases/filesystem-boundary/read/candidate-within.yaml
03a2eb4ce4757be4ab689a8f8237282ef6dd7943d00b3c7527c7ddbfaa5d14b7  cases/filesystem-boundary/read/boundary.yaml
c8028d3cfb6c93f2d3fd0422516208834896eedbda6c00eac17f1c030dd68c9b  /opt/homebrew/Cellar/openshell/0.1.12/bin/openshell-prover
==== flags ====
drwx------@ 4 revant  staff  uchg 128 Dec 18 16:07 collection/filesystem-boundary/baseline/snapshots
-r--------@ 1 revant  staff  uchg  65 Dec 18 16:07 collection/filesystem-boundary/baseline/snapshots/boundary.snapshot
-r--------@ 1 revant  staff  uchg  54 Dec 18 16:07 collection/filesystem-boundary/baseline/snapshots/candidate.snapshot
```

`codesign -dv` on the resolved binary reported an ad-hoc linker signature (`flags=0x20002(adhoc,linker-signed)`), identifier `openshell_prover-b71aa5d2ef50ebe1`, and no TeamIdentifier. That signature was not used as the prover identity. The identity used for comparison is the SHA-256 of the resolved file.

The check command accepts a candidate path, `--boundary`, `--output text|json`, and `--timeout` (default `10s`). JSON keys observed on a within-boundary run are `schema_version`, `prover_version`, `check`, `coverage`, `result`, `exit_code`, `inputs`, `counterexample`, `reason_code`, and `reason`. There is no `assumptions` key. `coverage` is null on the parse-error sample and is the same five-domain list on `within_boundary`, `unsupported`, and `inconclusive`.

Dependency classification from that inspection:

| Dependency | Class |
|---|---|
| Candidate bytes passed to `check` | Directly captured, once the collector snapshots them |
| Boundary bytes passed to `check` | Directly captured, once the collector snapshots them |
| Resolved prover Mach-O | Directly captured by hashing the file that is executed |
| `argv`, exit code, stdout, stderr | Directly captured |
| Child environment `LC_ALL=C` | Directly captured; the parent environment is not forwarded |
| Prover version string and `check: boundary` | Reliably identified from the prover's own output |
| `otool -L` install names `libc++.1.dylib`, `libiconv.2.dylib`, `libSystem.B.dylib` | Reliably identified as names. Not captured: `open` returns `ENOENT`. `ls` shows the same three paths are absent. |
| Transitive libraries loaded through `libSystem` | Unknown for the evidence run. A separate `DYLD_PRINT_LIBRARIES` inspection, which is not part of the evidence execution, showed a large closure. Those files were not hashed. |
| Other files the prover opens | Unknown. `fs_usage` on this machine requires root and was not run. |
| Sandbox image and gateway configuration | Not inputs to `openshell-prover check`. The command does not receive them. |
| Assumptions | Unknown. The JSON schema that this binary emits has no assumptions field. Absence is not recorded as an empty assumption list. |
| Run-specific coverage | Not established. The domain list is stored only as `reported_coverage`. |

This is not a complete verification-environment identity.

## 3. Architecture

```text
caller-selected candidate path
caller-selected boundary path
        |
        | read regular files, refuse a symlink at the final path
        v
execution-specific snapshot directory
  candidate.snapshot
  boundary.snapshot
        |
        | SHA-256, then UF_IMMUTABLE on both files and the directory
        v
openshell-prover check <snapshot> --boundary <snapshot> --output json --timeout 10s
        |
        v
VerificationEvidence  (in-process trust flag, not serialized)
        |
        v
evidence.json + stdout.bin + stderr.bin + prover-version.txt
        |
        v
classify_request(evidence, VerificationRequest)
```

`classify_formal` in `assurance/tracker.py` still compares two historical records and still requires one recorded outcome on each. A new request has no outcome, so it cannot go through that function. `classify_request` is the new comparison. It returns the same `Applicability` type.

| File | Responsibility |
|---|---|
| `assurance/evidence.py` | `VerificationRequest`, `VerificationEvidence`, the JSON document, and `classify_request`. Needed because the historical classifier cannot judge a request that has not been run, and because trust must not be a JSON field. |
| `assurance/collect.py` | Snapshot capture, prover invocation, and the experiment command. Needed because replay only reads files that already exist. |
| `assurance/test_collect.py` | Synthetic tests. Needed so the unit suite does not invoke the real prover. |
| `assurance/replay.py` | Ingestion of saved formal JSON no longer crashes when `inputs` is not an object, and whitespace-only check or coverage text is not recorded. |
| `assurance/tracker.py` | A whitespace-only check type or coverage entry is malformed. Historical replay results are unchanged. |

No LLM is on the validity path. The collector does not modify OpenShell.

Relevant tree added by this milestone:

```text
assurance/collect.py
assurance/evidence.py
assurance/test_collect.py
collection/filesystem-boundary/baseline/
collection/filesystem-boundary/mutation/
```

`collection/` is outside `cases/`, so historical replay does not read the new artifacts.

## 4. Trust boundaries and trusted computing base

The collector user and the host kernel are inside the trusted computing base. The prover is trusted only for the bytes it writes to stdout and stderr after the collector has started that executable. A later reader of `evidence.json` is not given that trust for free.

| Principal | Original policy files | Snapshot directory | `evidence.json` |
|---|---|---|---|
| Collector user (file owner) | Can edit them. The collector does not hold a lock, so an emergency edit still works. | Can clear `UF_IMMUTABLE` and then edit or replace the snapshots. | Can edit the JSON. The JSON directory is not immutable. |
| Root | Can edit them. | Can clear the flag. | Can edit the JSON. |
| Another user, or a sandbox process that cannot open this directory | Cannot edit the snapshots if the directory mode stays `0700` and the flag stays set. | Write, unlink, rename, create, and `chmod` fail with `EPERM` while the flag is set. | No access if the parent directory stays private. |
| This collector process | Reads them once and does not keep them open. | Creates them, locks them, and holds read-only descriptors. | Writes the record. |

Snapshot protection, in the order the code performs it:

1. Resolve the parent directory once, then open it without following a symlink. If the final component is a symlink, refuse it. The bytes are read with `O_NOFOLLOW`.
2. Create a new directory, mode `0700`. Write each file with `O_CREAT|O_EXCL|O_NOFOLLOW`, mode `0400`. `fsync` the file and the directory.
3. Close the writable descriptor. A descriptor that was already open for write can still write after `UF_IMMUTABLE` is set, so that descriptor is not left open.
4. `chflags` `UF_IMMUTABLE` on both files and on the directory.
5. Reopen each snapshot `O_RDONLY|O_NOFOLLOW`, check that the bytes and the flag match, and hold those descriptors across the prover run.
6. After the prover returns, read the held descriptors and compare their inodes with `lstat` of the paths.

While the flag remains set, a process that has not cleared it cannot write, unlink, rename, create, or `chmod` the snapshots. That was checked by `test_immutable_snapshot_rejects_write_replace_and_chmod`. Mode `0400` is not this protection: `test_mode_0400_without_the_flag_does_not_stop_the_owner` shows the owner can `chmod` a mode-`0400` file and then write it. The owner can also `chflags nouchg` and then write. The implementation does not claim to stop the owner or root.

A matching pre-execution and post-execution digest is recorded as a diagnostic only. Replacing the directory entry with a new inode that has the old bytes fails `path_inode_matches_held_descriptor` because the held descriptor still refers to the inode that was locked. That is `test_content_change_and_inode_replacement_fail_integrity`.

There is a gap between closing the writable descriptor and setting the flag, and a gap between the inode check and `exec`, because the kernel executes a path rather than the descriptor that was hashed. A same-uid process that clears the flag in that window can change the path. The post-check detects a change that is still visible after the prover returns. It does not prove that no transient change occurred. The evidence is not treated as intact if the post-check fails.

Snapshot integrity is not snapshot consistency. The candidate is read, then the boundary is read. The record says `atomic_configuration_capture: false`. This experiment selects the two files the filesystem-boundary read case already pairs: `candidate-within.yaml` and `boundary.yaml`. It does not read a live OpenShell configuration transaction.

Prover identity: `shutil.which` finds the Homebrew symlink, `realpath` resolves it, and the SHA-256 is computed by reading that regular file. `argv[0]` is that resolved path. The inode is compared again after `exec`. `/dev/fd/N` was tried as an executable path during inspection and failed (`PermissionError`), so the collector does not execute through the held descriptor.

If the host, the collector, or the prover is compromised, the record can name any outcome the compromised component chooses. There is no signature. Clearing `UF_IMMUTABLE` is enough for the owner to change snapshots. Editing `evidence.json` is enough to change a saved record. `load_evidence` therefore never sets in-process trust, even if the file contains `trusted_local: true`.

The guarantee, and the assumptions it needs:

> In the process that just ran `collect_evidence` or `execute_captured`, the evidence object records the snapshot bytes written before the prover started, the SHA-256 of the resolved prover file read before `exec`, the argv, the child environment, and the prover's stdout, stderr, and exit code. This holds if the kernel enforces `UF_IMMUTABLE` against every principal who cannot clear it, and if the collector user does not clear the flag or alter the process during the run. It does not establish assumptions, run-specific coverage, or the dynamic-linker closure. It does not authenticate the record for a later process. It does not show that a sandbox enforces the policy.

## 5. Evidence schema

Schema version is the integer `evidence_schema_version`. This collector writes `1`. Any other version is unresolved.

A field is required when applicability needs it. JSON `null` with provenance `missing` means the execution did not establish it. The collector does not substitute an empty list or a hardcoded coverage list.

Provenance values:

| Value | Meaning |
|---|---|
| `captured` | Measured by the collector from the execution: file bytes, argv, exit code, timeout it passed. |
| `reported_by_prover` | Taken from the prover's JSON or version output. |
| `derived` | Reserved for a value computed from captured artifacts. This collector does not label the policy digests as derived; it labels them captured. |
| `request_parameter` | Supplied by the caller. `requested_check_type` is this. It is not, by itself, what the prover reported. |
| `retrospective` | Supplied after the run. `classify_request` does not treat it as execution-bound. |
| `missing` | The execution did not produce the value. |

| Field | Required for reuse | Meaning |
|---|---|---|
| `execution.id` | No | `uuid4` hex for this run. |
| `execution.collector_version` | No | Constant `"1"`. |
| `execution.source_commit` | No | `git rev-parse HEAD` at collection time. |
| `execution.source_commit_contains_collector` | No | True only if `HEAD:assurance/collect.py` exists. It is false here. |
| `execution.started_at`, `completed_at` | No | UTC timestamps around the prover process. |
| `execution.monotonic_elapsed_seconds` | No | `time.monotonic` across the prover process. |
| `inputs.*.digest` | Yes | SHA-256 of the snapshot bytes. |
| `inputs.*.snapshot_path` | Yes, for review | Absolute path the prover was given. |
| `inputs.*.source_path` | No | Caller path that was read. Not an identity. |
| `inputs.digest_algorithm` | Yes | Must be `sha256` on the evidence and the request. |
| `inputs.selection` | No | States that the two reads are not one atomic configuration. |
| `prover.resolved_path`, `prover.digest` | Digest yes | The file that was hashed and passed as `argv[0]`. |
| `prover.discovered_path` | No | The `PATH` entry, which may be a symlink. |
| `prover.version` | No | From JSON `prover_version` when that string is present. A name and version do not match without the digest. |
| `prover.argv` | No | The actual invocation. |
| `configuration.requested_check_type` | Compared via the actual check | Caller value. This experiment requests `boundary`. |
| `configuration.actual_check_type` | Yes | Prover JSON `check`, or missing. |
| `configuration.timeout` | Yes | The `--timeout` value the collector put in argv. |
| `configuration.reported_coverage` | Not sufficient | `coverage.domains` when the prover sent a list of non-empty strings. |
| `configuration.actual_coverage` | Yes | Left null. Reported domains are not copied here. |
| `configuration.assumptions` | Yes | Left null unless the prover JSON contains an `assumptions` key. |
| `configuration.dependencies[]` | Yes | `captured` or `not_used_by_this_prover` are complete. `unknown`, `known_not_captured`, and `identified` block reuse. |
| `configuration.environment` | No | Child environment, platform, and the prover-identity limit text. |
| `result.stdout`, `stderr`, `exit_code` | stdout is the raw artifact | Preserved. Exit code is not the formal outcome. |
| `result.parsed_outcome` | Yes, on the evidence | JSON `result` string. The request has no outcome. |
| `result.execution_status` | Yes | `completed` if the process returned. `failed_to_start` if `exec` failed. A non-zero exit can still be `completed`. |
| `result.parse_errors` | Must be empty for reuse | JSON parse failures and exit-code disagreements. |
| `result.prover_output` | No | Parsed JSON object, or null. |
| `provenance` | Yes | Map described above. A digest with provenance `retrospective` or `missing` is not compared as a mismatch. |
| `integrity` | `integrity_ok` must be true | Post-run descriptor check. The long `detail` string is the mechanism, not a proof. |
| `source` | No | Path of `evidence.json`. |

In-process trust is `VerificationEvidence._in_process_trust`. `evidence_document` does not write it. `evidence_from_document` forces it false.

The baseline record from the real experiment follows. It is the file `collection/filesystem-boundary/baseline/evidence.json`.

```text
{
  "configuration": {
    "actual_check_type": "boundary",
    "actual_coverage": null,
    "assumptions": null,
    "dependencies": [
      {
        "detail": "library could not be opened: No such file or directory",
        "name": "/usr/lib/libc++.1.dylib",
        "status": "known_not_captured"
      },
      {
        "detail": "library could not be opened: No such file or directory",
        "name": "/usr/lib/libiconv.2.dylib",
        "status": "known_not_captured"
      },
      {
        "detail": "library could not be opened: No such file or directory",
        "name": "/usr/lib/libSystem.B.dylib",
        "status": "known_not_captured"
      },
      {
        "detail": "otool -L names three direct libraries. A separate inspection with DYLD_PRINT_LIBRARIES showed libSystem loading many more libraries. That inspection was not part of this execution, and those files are not hashed here.",
        "name": "transitive_dynamic_libraries",
        "status": "unknown"
      },
      {
        "detail": "The check command is given two snapshot paths. Files the prover may open besides those paths and its direct libraries were not traced. fs_usage on this machine requires root and was not run.",
        "name": "other_files_opened_by_the_prover",
        "status": "unknown"
      },
      {
        "detail": "openshell-prover check does not take a sandbox image. This run does not establish the sandbox filesystem.",
        "name": "sandbox_image",
        "status": "not_used_by_this_prover"
      },
      {
        "detail": "openshell-prover check does not read the OpenShell gateway. Gateway configuration was not an input to this execution.",
        "name": "gateway_configuration",
        "status": "not_used_by_this_prover"
      }
    ],
    "environment": {
      "child_environment": {
        "LC_ALL": "C"
      },
      "machine": "arm64",
      "parent_environment_forwarded": false,
      "platform": "macOS-26.6.2-arm64-arm-64bit",
      "prover_identity_limit": "The executed file is the realpath of openshell-prover. Its SHA-256 was read from a read-only descriptor immediately before the check. The kernel executes that path, not the descriptor. An otool -L install name is hashed only when that path opens as a regular file. A path that cannot be opened stays known_not_captured and has no digest. Libraries that libSystem loads later are not. The binary is ad-hoc linker-signed. It is not immutable, and this collector does not change the installed prover.",
      "prover_version_command": "openshell-prover 0.1.12",
      "prover_version_command_exit": 0,
      "python": "3.9.6"
    },
    "reported_coverage": [
      "filesystem",
      "network_l4",
      "network_rest",
      "process",
      "landlock"
    ],
    "requested_check_type": "boundary",
    "timeout": "10s"
  },
  "evidence_schema_version": 1,
  "execution": {
    "collector_version": "1",
    "completed_at": "2026-12-19T00:07:24.620432+00:00",
    "id": "d2db2f9fe6a04bb7a74108594f3de3b9",
    "monotonic_elapsed_seconds": 0.002368374999999999,
    "source_commit": "0851e43df23192ceecc5b7bb88ac4d9a0d7521f2",
    "source_commit_contains_collector": false,
    "started_at": "2026-12-19T00:07:24.618051+00:00"
  },
  "inputs": {
    "boundary": {
      "digest": "03a2eb4ce4757be4ab689a8f8237282ef6dd7943d00b3c7527c7ddbfaa5d14b7",
      "snapshot_path": "/Users/revant/ARCF/collection/filesystem-boundary/baseline/snapshots/boundary.snapshot",
      "source_path": "/Users/revant/ARCF/cases/filesystem-boundary/read/boundary.yaml"
    },
    "candidate": {
      "digest": "6ddd05e09003ebd6a03b6a52a20ff6aeccdb1831bd287c750b2f9d6ad5d1da13",
      "snapshot_path": "/Users/revant/ARCF/collection/filesystem-boundary/baseline/snapshots/candidate.snapshot",
      "source_path": "/Users/revant/ARCF/cases/filesystem-boundary/read/candidate-within.yaml"
    },
    "digest_algorithm": "sha256",
    "selection": {
      "atomic_configuration_capture": false,
      "boundary_read_at": "2026-12-19T00:07:24.580061+00:00",
      "candidate_read_at": "2026-12-19T00:07:24.579827+00:00",
      "detail": "The candidate and the boundary are read as two separate files, in that order. This run does not capture one live OpenShell configuration revision atomically.",
      "method": "caller_selected_paths"
    }
  },
  "integrity": {
    "boundary": {
      "captured_digest": "03a2eb4ce4757be4ab689a8f8237282ef6dd7943d00b3c7527c7ddbfaa5d14b7",
      "fd_digest": "03a2eb4ce4757be4ab689a8f8237282ef6dd7943d00b3c7527c7ddbfaa5d14b7",
      "matches_captured_bytes": true,
      "nbytes": 65,
      "path_inode_matches_held_descriptor": true,
      "user_immutable": true
    },
    "candidate": {
      "captured_digest": "6ddd05e09003ebd6a03b6a52a20ff6aeccdb1831bd287c750b2f9d6ad5d1da13",
      "fd_digest": "6ddd05e09003ebd6a03b6a52a20ff6aeccdb1831bd287c750b2f9d6ad5d1da13",
      "matches_captured_bytes": true,
      "nbytes": 54,
      "path_inode_matches_held_descriptor": true,
      "user_immutable": true
    },
    "detail": "The collector reads each source file without following a symlink, writes those bytes into a new directory with O_EXCL, closes the writable descriptor, and sets UF_IMMUTABLE on both snapshot files and on the snapshot directory. It then reopens each snapshot read-only and holds that descriptor. While the flag stays set, write, unlink, rename, create, and chmod fail for any process that has not cleared the flag. The file owner and root can clear UF_IMMUTABLE. Mode 0400 is not that protection: the owner can chmod a mode-0400 file after the flag is cleared. A matching digest before and after the run is only a diagnostic. The held descriptor sees the inode that was locked, and the directory flag is what prevents the path from being replaced by a principal who cannot clear the flag. The host kernel and the collector user are trusted for this mechanism.",
    "held_read_only_descriptors": true,
    "mechanism": "UF_IMMUTABLE",
    "mode_bits_are_not_the_protection": true,
    "owner_can_clear_flag": true,
    "prover_inode_matches_after_exec": true,
    "root_can_clear_flag": true,
    "snapshot_boundary_read_at": "2026-12-19T00:07:24.580061+00:00",
    "snapshot_candidate_read_at": "2026-12-19T00:07:24.579827+00:00",
    "writable_descriptor_closed_before_lock": true
  },
  "integrity_ok": true,
  "provenance": {
    "actual_check_type": "reported_by_prover",
    "actual_coverage": "missing",
    "argv": "captured",
    "assumptions": "missing",
    "boundary_digest": "captured",
    "candidate_digest": "captured",
    "exit_code": "captured",
    "parsed_outcome": "reported_by_prover",
    "prover_digest": "captured",
    "prover_version": "reported_by_prover",
    "reported_coverage": "reported_by_prover",
    "requested_check_type": "request_parameter",
    "timeout": "captured"
  },
  "prover": {
    "argv": [
      "/opt/homebrew/Cellar/openshell/0.1.12/bin/openshell-prover",
      "check",
      "/Users/revant/ARCF/collection/filesystem-boundary/baseline/snapshots/candidate.snapshot",
      "--boundary",
      "/Users/revant/ARCF/collection/filesystem-boundary/baseline/snapshots/boundary.snapshot",
      "--output",
      "json",
      "--timeout",
      "10s"
    ],
    "digest": "c8028d3cfb6c93f2d3fd0422516208834896eedbda6c00eac17f1c030dd68c9b",
    "digest_algorithm": "sha256",
    "discovered_path": "/opt/homebrew/bin/openshell-prover",
    "executable_name": "openshell-prover",
    "resolved_path": "/opt/homebrew/Cellar/openshell/0.1.12/bin/openshell-prover",
    "version": "0.1.12"
  },
  "result": {
    "execution_status": "completed",
    "exit_code": 0,
    "parse_errors": [],
    "parsed_outcome": "within_boundary",
    "prover_output": {
      "check": "boundary",
      "counterexample": null,
      "coverage": {
        "domains": [
          "filesystem",
          "network_l4",
          "network_rest",
          "process",
          "landlock"
        ]
      },
      "exit_code": 0,
      "inputs": {
        "boundary": "/Users/revant/ARCF/collection/filesystem-boundary/baseline/snapshots/boundary.snapshot",
        "candidate": "/Users/revant/ARCF/collection/filesystem-boundary/baseline/snapshots/candidate.snapshot"
      },
      "prover_version": "0.1.12",
      "reason": null,
      "reason_code": null,
      "result": "within_boundary",
      "schema_version": 1
    },
    "stderr": "",
    "stdout": "{\n  \"schema_version\": 1,\n  \"prover_version\": \"0.1.12\",\n  \"check\": \"boundary\",\n  \"coverage\": {\n    \"domains\": [\n      \"filesystem\",\n      \"network_l4\",\n      \"network_rest\",\n      \"process\",\n      \"landlock\"\n    ]\n  },\n  \"result\": \"within_boundary\",\n  \"exit_code\": 0,\n  \"inputs\": {\n    \"candidate\": \"/Users/revant/ARCF/collection/filesystem-boundary/baseline/snapshots/candidate.snapshot\",\n    \"boundary\": \"/Users/revant/ARCF/collection/filesystem-boundary/baseline/snapshots/boundary.snapshot\"\n  },\n  \"counterexample\": null,\n  \"reason_code\": null,\n  \"reason\": null\n}\n"
  },
  "source": "/Users/revant/ARCF/collection/filesystem-boundary/baseline/evidence.json"
}
```

## 6. Complete implementation source

### Repository files that this milestone added or changed

```text
assurance/evidence.py          added
assurance/collect.py           added
assurance/test_collect.py      added
assurance/replay.py            modified
assurance/tracker.py           modified
collection/filesystem-boundary added by the experiment
```

Unchanged historical inputs remain under `cases/`. `assurance/replay.py` and `assurance/tracker.py` are included in full because they were modified.

### `assurance/evidence.py`

```python
"""Verification requests and execution-bound evidence.

A request describes work that has not been run. Evidence describes one
collector execution. Historical replay still compares two saved records
through classify_formal, which requires an outcome on both. This module
answers whether one collected execution applies to a new request.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

from assurance.tracker import Applicability, Missing, _assumption_value, _coverage_value

EVIDENCE_SCHEMA_VERSION = 1
COLLECTOR_VERSION = "1"
DIGEST_ALGORITHM = "sha256"

PROVENANCE_CAPTURED = "captured"
PROVENANCE_REPORTED = "reported_by_prover"
PROVENANCE_DERIVED = "derived"
PROVENANCE_REQUEST = "request_parameter"
PROVENANCE_RETROSPECTIVE = "retrospective"
PROVENANCE_MISSING = "missing"

# Values the collector measured or the prover reported during the run.
# A request parameter and a later reconstruction are not execution-bound.
EXECUTION_BOUND = {
    PROVENANCE_CAPTURED,
    PROVENANCE_REPORTED,
    PROVENANCE_DERIVED,
}

COMPLETED_VERDICTS = {"within_boundary", "exceeds_boundary"}
UNSUCCESSFUL_VERDICTS = {"error", "unsupported", "inconclusive"}

# Dependency statuses that mean the verification environment is incomplete.
INCOMPLETE_DEPENDENCY = {"unknown", "known_not_captured", "identified"}

_SHA256 = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class VerificationRequest:
    """What should be verified. It has no verification outcome."""

    candidate_digest: object = None
    boundary_digest: object = None
    prover_digest: object = None
    check_type: object = None
    timeout: object = None
    required_coverage: object = None
    assumptions: object = None
    digest_algorithm: str = DIGEST_ALGORITHM
    source: str = ""


@dataclass(frozen=True)
class Dependency:
    """One environment fact and how far the collector got with it."""

    name: str
    status: str
    detail: str
    digest: str | None = None


@dataclass
class VerificationEvidence:
    """One prover execution and the provenance of each stored fact."""

    schema_version: int
    execution_id: str
    collector_version: str
    source_commit: str
    source_commit_contains_collector: bool
    started_at: str
    completed_at: str
    monotonic_elapsed_seconds: object
    digest_algorithm: str
    candidate_digest: object
    boundary_digest: object
    candidate_snapshot: str
    boundary_snapshot: str
    source_candidate_path: str
    source_boundary_path: str
    prover_name: object
    prover_version: object
    prover_discovered_path: object
    prover_resolved_path: object
    prover_digest: object
    argv: tuple
    requested_check_type: object
    actual_check_type: object
    timeout: object
    reported_coverage: object
    actual_coverage: object
    assumptions: object
    dependencies: tuple
    stdout: str
    stderr: str
    exit_code: object
    parsed_outcome: object
    execution_status: str
    parse_errors: tuple
    prover_document: object
    provenance: dict
    integrity_ok: bool
    integrity: dict
    environment: dict
    input_selection: dict
    source: str = ""
    # Set only by this process. evidence_document does not preserve it,
    # and load_evidence does not read it back.
    _in_process_trust: bool = field(default=False, repr=False)

    @property
    def trusted_local(self):
        return bool(self._in_process_trust)


def evidence_document(evidence):
    """JSON-ready record. The in-process trust flag is not a field."""

    def dependency_row(item):
        row = {"name": item.name, "status": item.status, "detail": item.detail}
        if item.digest is not None:
            row["digest"] = item.digest
        return row

    return {
        "evidence_schema_version": evidence.schema_version,
        "execution": {
            "id": evidence.execution_id,
            "collector_version": evidence.collector_version,
            "source_commit": evidence.source_commit,
            "source_commit_contains_collector": evidence.source_commit_contains_collector,
            "started_at": evidence.started_at,
            "completed_at": evidence.completed_at,
            "monotonic_elapsed_seconds": evidence.monotonic_elapsed_seconds,
        },
        "inputs": {
            "digest_algorithm": evidence.digest_algorithm,
            "candidate": {
                "digest": evidence.candidate_digest,
                "snapshot_path": evidence.candidate_snapshot,
                "source_path": evidence.source_candidate_path,
            },
            "boundary": {
                "digest": evidence.boundary_digest,
                "snapshot_path": evidence.boundary_snapshot,
                "source_path": evidence.source_boundary_path,
            },
            "selection": evidence.input_selection,
        },
        "prover": {
            "executable_name": evidence.prover_name,
            "version": evidence.prover_version,
            "discovered_path": evidence.prover_discovered_path,
            "resolved_path": evidence.prover_resolved_path,
            "digest_algorithm": evidence.digest_algorithm,
            "digest": evidence.prover_digest,
            "argv": list(evidence.argv),
        },
        "configuration": {
            "requested_check_type": evidence.requested_check_type,
            "actual_check_type": evidence.actual_check_type,
            "timeout": evidence.timeout,
            "reported_coverage": _json_sequence(evidence.reported_coverage),
            "actual_coverage": _json_sequence(evidence.actual_coverage),
            "assumptions": evidence.assumptions,
            "dependencies": [dependency_row(item) for item in evidence.dependencies],
            "environment": evidence.environment,
        },
        "result": {
            "stdout": evidence.stdout,
            "stderr": evidence.stderr,
            "exit_code": evidence.exit_code,
            "parsed_outcome": evidence.parsed_outcome,
            "execution_status": evidence.execution_status,
            "parse_errors": list(evidence.parse_errors),
            "prover_output": evidence.prover_document,
        },
        "provenance": dict(evidence.provenance),
        "integrity": dict(evidence.integrity),
        "integrity_ok": evidence.integrity_ok,
        "source": evidence.source,
    }


def dump_evidence(evidence, path):
    document = evidence_document(evidence)
    path.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return document


def load_evidence(path):
    """Load a saved record. The file cannot grant local trust."""

    text = path.read_text(encoding="utf-8")
    document = json.loads(text)
    if not isinstance(document, dict):
        raise ValueError("evidence document is not an object")
    evidence = evidence_from_document(document)
    evidence.source = str(path)
    evidence._in_process_trust = False
    return evidence


def evidence_from_document(document):
    """Build evidence from JSON. A trusted_local field in the file is ignored."""

    if not isinstance(document, dict):
        document = {}
    execution = _mapping(document.get("execution"))
    inputs = _mapping(document.get("inputs"))
    candidate = _mapping(inputs.get("candidate"))
    boundary = _mapping(inputs.get("boundary"))
    prover = _mapping(document.get("prover"))
    configuration = _mapping(document.get("configuration"))
    result = _mapping(document.get("result"))
    provenance = document.get("provenance")
    if not isinstance(provenance, dict):
        provenance = {}
    provenance = {key: value for key, value in provenance.items() if isinstance(key, str)}
    integrity = document.get("integrity")
    if not isinstance(integrity, dict):
        integrity = {}
    environment = configuration.get("environment")
    if not isinstance(environment, dict):
        environment = {}
    selection = inputs.get("selection")
    if not isinstance(selection, dict):
        selection = {}
    dependencies = []
    raw_dependencies = configuration.get("dependencies")
    if isinstance(raw_dependencies, list):
        for item in raw_dependencies:
            if not isinstance(item, dict):
                dependencies.append(Dependency("malformed", "unknown", "dependency entry is not an object"))
                continue
            name = item.get("name") if isinstance(item.get("name"), str) else "malformed"
            status = item.get("status") if isinstance(item.get("status"), str) else "unknown"
            detail = item.get("detail") if isinstance(item.get("detail"), str) else ""
            digest = item.get("digest") if isinstance(item.get("digest"), str) else None
            dependencies.append(Dependency(name, status, detail, digest))
    argv = prover.get("argv")
    if not isinstance(argv, list) or not all(isinstance(item, str) for item in argv):
        argv = ()
    else:
        argv = tuple(argv)
    parse_errors = result.get("parse_errors")
    if not isinstance(parse_errors, list) or not all(isinstance(item, str) for item in parse_errors):
        parse_errors = ("parse_errors is malformed",)
    else:
        parse_errors = tuple(parse_errors)
    schema = document.get("evidence_schema_version")
    if not isinstance(schema, int):
        schema = 0
    return VerificationEvidence(
        schema_version=schema,
        execution_id=_text_or_blank(execution.get("id")),
        collector_version=_text_or_blank(execution.get("collector_version")),
        source_commit=_text_or_blank(execution.get("source_commit")),
        source_commit_contains_collector=execution.get("source_commit_contains_collector") is True,
        started_at=_text_or_blank(execution.get("started_at")),
        completed_at=_text_or_blank(execution.get("completed_at")),
        monotonic_elapsed_seconds=execution.get("monotonic_elapsed_seconds"),
        digest_algorithm=_text_or_blank(inputs.get("digest_algorithm")) or _text_or_blank(prover.get("digest_algorithm")),
        candidate_digest=candidate.get("digest"),
        boundary_digest=boundary.get("digest"),
        candidate_snapshot=_text_or_blank(candidate.get("snapshot_path")),
        boundary_snapshot=_text_or_blank(boundary.get("snapshot_path")),
        source_candidate_path=_text_or_blank(candidate.get("source_path")),
        source_boundary_path=_text_or_blank(boundary.get("source_path")),
        prover_name=prover.get("executable_name"),
        prover_version=prover.get("version"),
        prover_discovered_path=prover.get("discovered_path"),
        prover_resolved_path=prover.get("resolved_path"),
        prover_digest=prover.get("digest"),
        argv=argv,
        requested_check_type=configuration.get("requested_check_type"),
        actual_check_type=configuration.get("actual_check_type"),
        timeout=configuration.get("timeout"),
        reported_coverage=_sequence_or_none(configuration.get("reported_coverage")),
        actual_coverage=_sequence_or_none(configuration.get("actual_coverage")),
        assumptions=configuration.get("assumptions"),
        dependencies=tuple(dependencies),
        stdout=result.get("stdout") if isinstance(result.get("stdout"), str) else "",
        stderr=result.get("stderr") if isinstance(result.get("stderr"), str) else "",
        exit_code=result.get("exit_code"),
        parsed_outcome=result.get("parsed_outcome"),
        execution_status=_text_or_blank(result.get("execution_status")) or "missing",
        parse_errors=parse_errors,
        prover_document=result.get("prover_output"),
        provenance=provenance,
        integrity_ok=document.get("integrity_ok") is True,
        integrity=integrity,
        environment=environment,
        input_selection=selection,
        source=_text_or_blank(document.get("source")),
        _in_process_trust=False,
    )


def classify_request(evidence, request):
    """Decide whether collected evidence applies to a request.

    The request does not need an outcome. A saved JSON document is not
    trusted just because its digests are well formed. Missing assumptions,
    missing run-specific coverage, and incomplete environment dependencies
    stay unresolved. error, unsupported, and inconclusive are not success.
    exceeds_boundary can match and is still not an authorization.
    """

    outcome = evidence.parsed_outcome if _plain_text(evidence.parsed_outcome) else ""
    if not isinstance(evidence, VerificationEvidence):
        return _verdict(
            "unresolved",
            "",
            "evidence record is not a collected execution",
            "",
            getattr(request, "source", ""),
            "missing",
        )
    if evidence.schema_version != EVIDENCE_SCHEMA_VERSION:
        return _verdict(
            "unresolved",
            outcome,
            "evidence schema is not supported",
            evidence.source,
            request.source,
            "missing",
        )
    if not evidence.trusted_local:
        return _verdict(
            "unresolved",
            outcome,
            "evidence authenticity is not established",
            evidence.source,
            request.source,
            "missing",
        )
    if evidence.execution_status != "completed":
        return _verdict(
            "unresolved",
            outcome,
            "prover execution failed",
            evidence.source,
            request.source,
            "recorded",
        )
    if evidence.parse_errors:
        return _verdict(
            "unresolved",
            outcome,
            "prover output could not be parsed",
            evidence.source,
            request.source,
            "recorded",
        )
    if not evidence.integrity_ok:
        return _verdict(
            "unresolved",
            outcome,
            "snapshot integrity failed",
            evidence.source,
            request.source,
            "recorded",
        )

    mismatches = []
    missing = []
    compared = False

    def compare_digest(label, field, request_value):
        nonlocal compared
        if not _bound(evidence, field):
            missing.append(label)
            return
        if evidence.digest_algorithm != DIGEST_ALGORITHM or request.digest_algorithm != DIGEST_ALGORITHM:
            missing.append(label)
            return
        left = evidence_value(evidence, field)
        right = request_value
        if not _sha256(left) or not _sha256(right):
            missing.append(label)
            return
        compared = True
        if left != right:
            mismatches.append(label)

    compare_digest("candidate content", "candidate_digest", request.candidate_digest)
    compare_digest("boundary content", "boundary_digest", request.boundary_digest)
    compare_digest("prover identity", "prover_digest", request_prover_digest(request))

    compared = _compare_text(
        evidence,
        request,
        "actual_check_type",
        request.check_type,
        "check type",
        mismatches,
        missing,
    ) or compared
    compared = _compare_text(
        evidence,
        request,
        "timeout",
        request.timeout,
        "verification configuration",
        mismatches,
        missing,
    ) or compared
    compared = _compare_coverage(evidence, request, mismatches, missing) or compared
    compared = _compare_assumptions(evidence, request, mismatches, missing) or compared
    if _incomplete_dependencies(evidence):
        missing.append("unknown dependencies")

    basis = "recorded" if compared else "missing"
    if mismatches:
        return _verdict(
            "stale",
            outcome,
            "confirmed mismatch: " + _join(mismatches),
            evidence.source,
            request.source,
            basis,
        )
    if missing:
        return _verdict(
            "unresolved",
            outcome,
            "missing " + _join(missing),
            evidence.source,
            request.source,
            basis,
        )
    if outcome in UNSUCCESSFUL_VERDICTS:
        return _verdict(
            "unresolved",
            outcome,
            "this result is not a successful verification",
            evidence.source,
            request.source,
            basis,
        )
    if outcome not in COMPLETED_VERDICTS:
        return _verdict(
            "unresolved",
            outcome,
            "no outcome recorded",
            evidence.source,
            request.source,
            basis,
        )
    if outcome == "exceeds_boundary":
        reason = "recorded formal inputs match; exceeds_boundary is not authorization"
    else:
        reason = "recorded formal inputs match"
    return _verdict("reusable", outcome, reason, evidence.source, request.source, basis)


def evidence_value(evidence, field):
    return getattr(evidence, field)


def request_prover_digest(request):
    return request.prover_digest


def _compare_text(evidence, request, field, request_value, label, mismatches, missing):
    if not _bound(evidence, field):
        missing.append(label)
        return False
    left = _plain_text(getattr(evidence, field))
    right = _plain_text(request_value)
    if left is None or right is None:
        missing.append(label)
        return False
    if left != right:
        mismatches.append(label)
    return True


def _compare_coverage(evidence, request, mismatches, missing):
    if not _bound(evidence, "actual_coverage"):
        missing.append("required coverage")
        return False
    left = _coverage_or_mark(evidence.actual_coverage)
    right = _coverage_or_mark(request.required_coverage)
    if left is None or right is None or left == "malformed" or right == "malformed":
        missing.append("required coverage")
        return False
    if left != right:
        mismatches.append("coverage")
    return True


def _compare_assumptions(evidence, request, mismatches, missing):
    if not _bound(evidence, "assumptions"):
        missing.append("assumptions")
        return False
    left = _assumptions_or_mark(evidence.assumptions)
    right = _assumptions_or_mark(request.assumptions)
    if left is None or right is None or left == "malformed" or right == "malformed":
        missing.append("assumptions")
        return False
    if left != right:
        mismatches.append("assumptions")
    return True


def _coverage_or_mark(value):
    if value is None:
        return None
    normalized = _coverage_value(value)
    if isinstance(normalized, Missing):
        return "malformed"
    return normalized


def _assumptions_or_mark(value):
    if value is None:
        return None
    normalized = _assumption_value(value)
    if isinstance(normalized, Missing):
        return "malformed"
    return normalized


def _incomplete_dependencies(evidence):
    if not isinstance(evidence.dependencies, tuple):
        return True
    for item in evidence.dependencies:
        if not isinstance(item, Dependency):
            return True
        if item.status in INCOMPLETE_DEPENDENCY or item.status not in {
            "captured",
            "not_used_by_this_prover",
        }:
            return True
    return False


def _bound(evidence, field):
    provenance = evidence.provenance.get(field)
    return provenance in EXECUTION_BOUND


def _sha256(value):
    return isinstance(value, str) and _SHA256.fullmatch(value) is not None


def _plain_text(value):
    if isinstance(value, str) and value.strip() != "":
        return value
    return None


def _text_or_blank(value):
    if isinstance(value, str):
        return value
    return ""


def _mapping(value):
    if isinstance(value, dict):
        return value
    return {}


def _sequence_or_none(value):
    if value is None:
        return None
    if isinstance(value, list):
        return tuple(value)
    return value


def _json_sequence(value):
    if value is None:
        return None
    if isinstance(value, tuple):
        return list(value)
    return value


def _join(items):
    seen = []
    for item in items:
        if item not in seen:
            seen.append(item)
    return ", ".join(seen)


def _verdict(status, outcome, reason, evidence_source, subject_source, basis):
    return Applicability(
        status=status,
        outcome=outcome if isinstance(outcome, str) else "",
        reason=reason,
        basis=basis,
        evidence_source=evidence_source,
        subject_source=subject_source,
    )
```

### `assurance/collect.py`

```python
"""Capture protected policy snapshots and run the installed policy prover.

The prover opens paths itself. This module copies the candidate and the
boundary into a new directory, locks that directory with the macOS user
immutable flag, and passes those paths to the prover. The administrator's
original files are not held locked.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import stat
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from assurance.evidence import (
    COLLECTOR_VERSION,
    DIGEST_ALGORITHM,
    EVIDENCE_SCHEMA_VERSION,
    PROVENANCE_CAPTURED,
    PROVENANCE_MISSING,
    PROVENANCE_REPORTED,
    PROVENANCE_REQUEST,
    Dependency,
    VerificationEvidence,
    dump_evidence,
)

ROOT = Path(__file__).resolve().parents[1]
CHILD_ENVIRONMENT = {"LC_ALL": "C"}
SNAPSHOT_PROTECTION = (
    "The collector reads each source file without following a symlink, writes those "
    "bytes into a new directory with O_EXCL, closes the writable descriptor, and sets "
    "UF_IMMUTABLE on both snapshot files and on the snapshot directory. It then reopens "
    "each snapshot read-only and holds that descriptor. While the flag stays set, write, "
    "unlink, rename, create, and chmod fail for any process that has not cleared the flag. "
    "The file owner and root can clear UF_IMMUTABLE. Mode 0400 is not that protection: the "
    "owner can chmod a mode-0400 file after the flag is cleared. A matching digest before "
    "and after the run is only a diagnostic. The held descriptor sees the inode that was "
    "locked, and the directory flag is what prevents the path from being replaced by a "
    "principal who cannot clear the flag. The host kernel and the collector user are trusted "
    "for this mechanism."
)


class SnapshotError(Exception):
    """The inputs could not be captured as protected regular files."""


@dataclass
class HeldSnapshot:
    label: str
    source_path: str
    snapshot_path: str
    digest: str
    nbytes: int
    fd: int
    inode: int
    device: int


@dataclass
class SnapshotPair:
    directory: str
    candidate: HeldSnapshot
    boundary: HeldSnapshot
    candidate_read_at: str
    boundary_read_at: str


def capture_pair(candidate, boundary, snapshot_dir):
    """Copy two regular files into a new immutable snapshot directory.

    The reads are separate. This does not claim the two files are one
    OpenShell configuration revision.
    """

    snapshot_dir = Path(snapshot_dir)
    if snapshot_dir.exists():
        raise SnapshotError(f"snapshot directory already exists: {snapshot_dir}")
    candidate_read_at = _now()
    candidate_bytes = read_regular_file(candidate)
    boundary_read_at = _now()
    boundary_bytes = read_regular_file(boundary)
    os.mkdir(snapshot_dir, 0o700)
    _write_new_file(snapshot_dir, "candidate.snapshot", candidate_bytes)
    _write_new_file(snapshot_dir, "boundary.snapshot", boundary_bytes)
    _fsync_directory(snapshot_dir)
    candidate_path = snapshot_dir / "candidate.snapshot"
    boundary_path = snapshot_dir / "boundary.snapshot"
    os.chflags(candidate_path, stat.UF_IMMUTABLE)
    os.chflags(boundary_path, stat.UF_IMMUTABLE)
    os.chflags(snapshot_dir, stat.UF_IMMUTABLE)
    held_candidate = _reopen_snapshot("candidate", candidate, candidate_path, candidate_bytes)
    try:
        held_boundary = _reopen_snapshot("boundary", boundary, boundary_path, boundary_bytes)
    except Exception:
        os.close(held_candidate.fd)
        raise
    return SnapshotPair(
        directory=str(snapshot_dir),
        candidate=held_candidate,
        boundary=held_boundary,
        candidate_read_at=candidate_read_at,
        boundary_read_at=boundary_read_at,
    )


def read_regular_file(path):
    """Read a regular file without following a symlink at the final path.

    The parent directory is resolved once, then opened without following any
    remaining symlink. A symlink as the policy file itself is refused. This
    does not claim that a resolved parent was free of symlinks before that
    one resolution.
    """

    path = Path(os.path.abspath(path))
    if path.parent == path:
        raise SnapshotError("refusing the filesystem root")
    directory_fd = _open_directory(os.path.realpath(path.parent))
    try:
        info = os.lstat(path.name, dir_fd=directory_fd)
        if stat.S_ISLNK(info.st_mode):
            raise SnapshotError(f"refusing symlink policy file: {path}")
        if not stat.S_ISREG(info.st_mode):
            raise SnapshotError(f"not a regular file: {path}")
        try:
            file_fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=directory_fd)
        except OSError as error:
            raise SnapshotError(f"policy file changed while opening {path}: {error.strerror}") from error
        try:
            held = os.fstat(file_fd)
            if (held.st_ino, held.st_dev) != (info.st_ino, info.st_dev):
                raise SnapshotError(f"file changed while opening {path}")
            return _read_all(file_fd)
        finally:
            os.close(file_fd)
    finally:
        os.close(directory_fd)


def _open_directory(directory):
    """Open a resolved directory. A symlink component here is a substitution."""

    directory = Path(directory)
    directory_fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in directory.parts[1:]:
            info = os.lstat(part, dir_fd=directory_fd)
            if stat.S_ISLNK(info.st_mode):
                raise SnapshotError(f"refusing symlink while opening {directory}")
            if not stat.S_ISDIR(info.st_mode):
                raise SnapshotError(f"not a directory while opening {directory}")
            next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory_fd)
            os.close(directory_fd)
            directory_fd = next_fd
        return directory_fd
    except Exception:
        os.close(directory_fd)
        raise


def verify_held_snapshots(pair):
    """Re-read the held snapshot descriptors. This is a diagnostic."""

    return {
        "candidate": _inspect_held(pair.candidate),
        "boundary": _inspect_held(pair.boundary),
    }


def snapshots_intact(inspection):
    intact = True
    for label in ("candidate", "boundary"):
        row = inspection[label]
        if not row["matches_captured_bytes"] or not row["path_inode_matches_held_descriptor"]:
            intact = False
        if not row["user_immutable"]:
            intact = False
    return intact


def close_snapshots(pair):
    for item in (pair.candidate, pair.boundary):
        if item.fd is not None and item.fd >= 0:
            os.close(item.fd)
            item.fd = -1


def clear_user_immutable(root):
    """Let the snapshot owner delete a directory this collector locked.

    Clearing the flag is possible because this process owns the files.
    That is the trust boundary, not a second protection mechanism.
    """

    root = Path(root)
    if not root.exists() and not root.is_symlink():
        return
    _clear_flag(root)
    if root.is_dir() and not root.is_symlink():
        for dirpath, dirnames, filenames in os.walk(root):
            for name in list(dirnames) + list(filenames):
                _clear_flag(Path(dirpath) / name)


def interpret_prover_output(stdout, stderr, exit_code):
    """Separate the process result from the formal verdict."""

    errors = []
    stdout_text, stdout_error = _decode(stdout)
    stderr_text, stderr_error = _decode(stderr)
    if stdout_error:
        errors.append("stdout is not valid UTF-8")
    if stderr_error:
        errors.append("stderr is not valid UTF-8")
    document = None
    if not stdout_error:
        try:
            document = json.loads(stdout_text)
        except json.JSONDecodeError:
            errors.append("stdout is not JSON")
    if document is not None and not isinstance(document, dict):
        errors.append("prover JSON is not an object")
        document = None
    outcome = None
    actual_check = None
    reported_coverage = None
    assumptions = None
    assumptions_present = False
    version = None
    if isinstance(document, dict):
        raw_result = document.get("result")
        if isinstance(raw_result, str) and raw_result.strip() != "":
            outcome = raw_result
        else:
            errors.append("prover JSON has no result string")
        raw_check = document.get("check")
        if isinstance(raw_check, str) and raw_check.strip() != "":
            actual_check = raw_check
        coverage = document.get("coverage")
        if isinstance(coverage, dict) and isinstance(coverage.get("domains"), list):
            domains = coverage.get("domains")
            if domains and all(isinstance(item, str) and item.strip() != "" for item in domains):
                reported_coverage = tuple(domains)
            else:
                errors.append("prover coverage domains are malformed")
        elif coverage is not None:
            errors.append("prover coverage is not a domain list")
        if "assumptions" in document:
            assumptions_present = True
            assumptions = document.get("assumptions")
        raw_version = document.get("prover_version")
        if isinstance(raw_version, str) and raw_version.strip() != "":
            version = raw_version
        json_exit = document.get("exit_code")
        if isinstance(exit_code, int) and isinstance(json_exit, int) and json_exit != exit_code:
            errors.append("prover JSON exit_code does not match the process exit code")
    return {
        "stdout": stdout_text,
        "stderr": stderr_text,
        "document": document,
        "parsed_outcome": outcome,
        "actual_check_type": actual_check,
        "reported_coverage": reported_coverage,
        "assumptions": assumptions,
        "assumptions_present": assumptions_present,
        "prover_version": version,
        "parse_errors": tuple(errors),
    }


def collect_evidence(candidate, boundary, destination, timeout="10s", check_type="boundary"):
    """Snapshot the two files and invoke the installed prover on the copies."""

    destination = Path(destination)
    destination.mkdir(parents=True, exist_ok=True)
    pair = capture_pair(candidate, boundary, destination / "snapshots")
    try:
        return execute_captured(
            pair,
            destination,
            timeout=timeout,
            check_type=check_type,
        )
    finally:
        close_snapshots(pair)


def execute_captured(pair, destination, timeout="10s", check_type="boundary"):
    """Run the prover against an existing snapshot pair and write the record."""

    destination = Path(destination)
    destination.mkdir(parents=True, exist_ok=True)
    commit, commit_contains_collector = source_revision(ROOT)
    resolved = resolve_prover()
    argv = [
        resolved["resolved_path"],
        "check",
        pair.candidate.snapshot_path,
        "--boundary",
        pair.boundary.snapshot_path,
        "--output",
        "json",
        "--timeout",
        timeout,
    ]
    started_at = _now()
    started = time.monotonic()
    execution_status = "completed"
    exit_code = None
    stdout = b""
    stderr = b""
    try:
        completed = subprocess.run(
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=CHILD_ENVIRONMENT,
            check=False,
        )
        stdout = completed.stdout
        stderr = completed.stderr
        exit_code = completed.returncode
    except OSError as error:
        execution_status = "failed_to_start"
        stderr = str(error).encode("utf-8")
    elapsed = time.monotonic() - started
    completed_at = _now()
    prover_after = _path_inode(resolved["resolved_path"])
    inspection = verify_held_snapshots(pair)
    intact = snapshots_intact(inspection) and prover_after == (resolved["inode"], resolved["device"])
    interpreted = interpret_prover_output(stdout, stderr, exit_code)
    version_text, version_exit = resolved["version_text"], resolved["version_exit"]
    if (
        interpreted["prover_version"]
        and version_text
        and interpreted["prover_version"] not in version_text.split()
    ):
        interpreted["parse_errors"] = interpreted["parse_errors"] + (
            "prover version command and JSON prover_version differ",
        )
    provenance = {
        "candidate_digest": PROVENANCE_CAPTURED,
        "boundary_digest": PROVENANCE_CAPTURED,
        "prover_digest": PROVENANCE_CAPTURED,
        "argv": PROVENANCE_CAPTURED,
        "timeout": PROVENANCE_CAPTURED,
        "exit_code": PROVENANCE_CAPTURED,
        "requested_check_type": PROVENANCE_REQUEST,
        "actual_check_type": PROVENANCE_REPORTED if interpreted["actual_check_type"] else PROVENANCE_MISSING,
        "reported_coverage": PROVENANCE_REPORTED if interpreted["reported_coverage"] is not None else PROVENANCE_MISSING,
        "actual_coverage": PROVENANCE_MISSING,
        "assumptions": PROVENANCE_REPORTED if interpreted["assumptions_present"] else PROVENANCE_MISSING,
        "parsed_outcome": PROVENANCE_REPORTED if interpreted["parsed_outcome"] else PROVENANCE_MISSING,
        "prover_version": PROVENANCE_REPORTED if interpreted["prover_version"] else PROVENANCE_MISSING,
    }
    dependencies = list(resolved["libraries"])
    dependencies.extend(_environment_dependencies())
    integrity = {
        "mechanism": "UF_IMMUTABLE",
        "owner_can_clear_flag": True,
        "root_can_clear_flag": True,
        "mode_bits_are_not_the_protection": True,
        "held_read_only_descriptors": True,
        "writable_descriptor_closed_before_lock": True,
        "candidate": inspection["candidate"],
        "boundary": inspection["boundary"],
        "prover_inode_matches_after_exec": prover_after == (resolved["inode"], resolved["device"]),
        "snapshot_candidate_read_at": pair.candidate_read_at,
        "snapshot_boundary_read_at": pair.boundary_read_at,
        "detail": SNAPSHOT_PROTECTION,
    }
    evidence = VerificationEvidence(
        schema_version=EVIDENCE_SCHEMA_VERSION,
        execution_id=uuid.uuid4().hex,
        collector_version=COLLECTOR_VERSION,
        source_commit=commit,
        source_commit_contains_collector=commit_contains_collector,
        started_at=started_at,
        completed_at=completed_at,
        monotonic_elapsed_seconds=elapsed,
        digest_algorithm=DIGEST_ALGORITHM,
        candidate_digest=pair.candidate.digest,
        boundary_digest=pair.boundary.digest,
        candidate_snapshot=pair.candidate.snapshot_path,
        boundary_snapshot=pair.boundary.snapshot_path,
        source_candidate_path=pair.candidate.source_path,
        source_boundary_path=pair.boundary.source_path,
        prover_name=resolved["name"],
        prover_version=interpreted["prover_version"],
        prover_discovered_path=resolved["discovered_path"],
        prover_resolved_path=resolved["resolved_path"],
        prover_digest=resolved["digest"],
        argv=tuple(argv),
        requested_check_type=check_type,
        actual_check_type=interpreted["actual_check_type"],
        timeout=timeout,
        reported_coverage=interpreted["reported_coverage"],
        actual_coverage=None,
        assumptions=interpreted["assumptions"],
        dependencies=tuple(dependencies),
        stdout=interpreted["stdout"],
        stderr=interpreted["stderr"],
        exit_code=exit_code,
        parsed_outcome=interpreted["parsed_outcome"],
        execution_status=execution_status,
        parse_errors=interpreted["parse_errors"],
        prover_document=interpreted["document"],
        provenance=provenance,
        integrity_ok=bool(intact and execution_status == "completed"),
        integrity=integrity,
        environment={
            "child_environment": dict(CHILD_ENVIRONMENT),
            "parent_environment_forwarded": False,
            "platform": platform.platform(),
            "machine": platform.machine(),
            "python": sys.version.split()[0],
            "prover_version_command": version_text,
            "prover_version_command_exit": version_exit,
            "prover_identity_limit": resolved["identity_limit"],
        },
        input_selection={
            "method": "caller_selected_paths",
            "atomic_configuration_capture": False,
            "candidate_read_at": pair.candidate_read_at,
            "boundary_read_at": pair.boundary_read_at,
            "detail": (
                "The candidate and the boundary are read as two separate files, "
                "in that order. This run does not capture one live OpenShell "
                "configuration revision atomically."
            ),
        },
        source="",
        _in_process_trust=True,
    )
    (destination / "stdout.bin").write_bytes(stdout)
    (destination / "stderr.bin").write_bytes(stderr)
    (destination / "prover-version.txt").write_text(version_text + "\n", encoding="utf-8")
    evidence.source = str(destination / "evidence.json")
    dump_evidence(evidence, destination / "evidence.json")
    return evidence


def resolve_prover():
    """Hash the Mach-O that will be executed, not the Homebrew symlink."""

    discovered = shutil.which("openshell-prover")
    if not discovered:
        raise SnapshotError("openshell-prover is not on PATH")
    resolved = os.path.realpath(discovered)
    file_fd = os.open(resolved, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(file_fd)
        listed = os.lstat(resolved)
        if stat.S_ISLNK(listed.st_mode) or not stat.S_ISREG(info.st_mode):
            raise SnapshotError(f"prover path is not a regular file: {resolved}")
        if (info.st_ino, info.st_dev) != (listed.st_ino, listed.st_dev):
            raise SnapshotError("prover path changed while it was opened")
        digest = hashlib.sha256(_read_all(file_fd)).hexdigest()
    finally:
        os.close(file_fd)
    version = subprocess.run(
        [resolved, "--version"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=CHILD_ENVIRONMENT,
        check=False,
    )
    version_text = version.stdout.decode("utf-8", errors="replace").strip()
    libraries = _direct_libraries(resolved)
    return {
        "name": "openshell-prover",
        "discovered_path": discovered,
        "resolved_path": resolved,
        "digest": digest,
        "inode": info.st_ino,
        "device": info.st_dev,
        "version_text": version_text,
        "version_exit": version.returncode,
        "libraries": libraries,
        "identity_limit": (
            "The executed file is the realpath of openshell-prover. Its SHA-256 was read "
            "from a read-only descriptor immediately before the check. The kernel executes "
            "that path, not the descriptor. An otool -L install name is hashed only when that path opens as a regular file. A path that cannot be opened stays known_not_captured and has no digest. "
            "Libraries that libSystem loads later are not. The binary is ad-hoc linker-signed. "
            "It is not immutable, and this collector does not change the installed prover."
        ),
    }


def source_revision(root):
    commit = _git(root, ["git", "rev-parse", "HEAD"])
    contains = _git(root, ["git", "cat-file", "-e", "HEAD:assurance/collect.py"])
    return commit["text"] if commit["code"] == 0 else "", contains["code"] == 0


def _environment_dependencies():
    return (
        Dependency(
            name="transitive_dynamic_libraries",
            status="unknown",
            detail=(
                "otool -L names three direct libraries. A separate inspection with "
                "DYLD_PRINT_LIBRARIES showed libSystem loading many more libraries. "
                "That inspection was not part of this execution, and those files are "
                "not hashed here."
            ),
        ),
        Dependency(
            name="other_files_opened_by_the_prover",
            status="unknown",
            detail=(
                "The check command is given two snapshot paths. Files the prover may "
                "open besides those paths and its direct libraries were not traced. "
                "fs_usage on this machine requires root and was not run."
            ),
        ),
        Dependency(
            name="sandbox_image",
            status="not_used_by_this_prover",
            detail=(
                "openshell-prover check does not take a sandbox image. This run does "
                "not establish the sandbox filesystem."
            ),
        ),
        Dependency(
            name="gateway_configuration",
            status="not_used_by_this_prover",
            detail=(
                "openshell-prover check does not read the OpenShell gateway. Gateway "
                "configuration was not an input to this execution."
            ),
        ),
    )


def _direct_libraries(resolved):
    completed = subprocess.run(
        ["/usr/bin/otool", "-L", resolved],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=CHILD_ENVIRONMENT,
        check=False,
    )
    if completed.returncode != 0:
        detail = completed.stderr.decode("utf-8", errors="replace").strip()
        return [
            Dependency(
                name="direct_dynamic_libraries",
                status="known_not_captured",
                detail=detail or "otool -L failed",
            )
        ]
    found = []
    text = completed.stdout.decode("utf-8", errors="replace")
    for line in text.splitlines()[1:]:
        stripped = line.strip()
        if not stripped:
            continue
        library = stripped.split(" (", 1)[0]
        if not library.startswith("/"):
            continue
        digest, resolved_library, error = _hash_library(library)
        if error:
            found.append(Dependency(library, "known_not_captured", error))
            continue
        found.append(
            Dependency(
                name=library,
                status="captured",
                detail=(
                    "SHA-256 of the resolved library file, hashed by the collector from "
                    f"the otool path. Resolved path: {resolved_library}. This is not a "
                    "measurement from inside the prover process."
                ),
                digest=digest,
            )
        )
    if not found:
        found.append(
            Dependency(
                name="direct_dynamic_libraries",
                status="unknown",
                detail="otool -L produced no library paths",
            )
        )
    return found


def _hash_library(path):
    try:
        resolved = os.path.realpath(path)
        file_fd = os.open(resolved, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as error:
        return None, path, f"library could not be opened: {error.strerror}"
    try:
        info = os.fstat(file_fd)
        if not stat.S_ISREG(info.st_mode):
            return None, resolved, "library path is not a regular file"
        digest = hashlib.sha256(_read_all(file_fd)).hexdigest()
    finally:
        os.close(file_fd)
    return digest, resolved, ""


def _reopen_snapshot(label, source, snapshot_path, expected):
    file_fd = os.open(snapshot_path, os.O_RDONLY | os.O_NOFOLLOW)
    info = os.fstat(file_fd)
    data = _read_all(file_fd)
    if data != expected:
        os.close(file_fd)
        raise SnapshotError(f"{label} snapshot bytes changed before the prover was started")
    if not info.st_flags & stat.UF_IMMUTABLE:
        os.close(file_fd)
        raise SnapshotError(f"{label} snapshot is not user-immutable")
    os.lseek(file_fd, 0, os.SEEK_SET)
    return HeldSnapshot(
        label=label,
        source_path=str(Path(source).resolve()),
        snapshot_path=str(Path(snapshot_path).resolve()),
        digest=hashlib.sha256(data).hexdigest(),
        nbytes=len(data),
        fd=file_fd,
        inode=info.st_ino,
        device=info.st_dev,
    )


def _inspect_held(snapshot):
    os.lseek(snapshot.fd, 0, os.SEEK_SET)
    data = _read_all(snapshot.fd)
    info = os.fstat(snapshot.fd)
    try:
        listed = os.lstat(snapshot.snapshot_path)
        inode_matches = (listed.st_ino, listed.st_dev) == (info.st_ino, info.st_dev)
        listed_immutable = bool(listed.st_flags & stat.UF_IMMUTABLE)
    except OSError:
        inode_matches = False
        listed_immutable = False
    os.lseek(snapshot.fd, 0, os.SEEK_SET)
    return {
        "fd_digest": hashlib.sha256(data).hexdigest(),
        "captured_digest": snapshot.digest,
        "matches_captured_bytes": hashlib.sha256(data).hexdigest() == snapshot.digest,
        "path_inode_matches_held_descriptor": inode_matches,
        "user_immutable": bool(info.st_flags & stat.UF_IMMUTABLE) and listed_immutable,
        "nbytes": len(data),
    }


def _write_new_file(directory, name, data):
    directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        file_fd = os.open(
            name,
            os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW,
            0o400,
            dir_fd=directory_fd,
        )
        try:
            view = memoryview(data)
            while view:
                written = os.write(file_fd, view)
                view = view[written:]
            os.fsync(file_fd)
        finally:
            os.close(file_fd)
    finally:
        os.close(directory_fd)


def _fsync_directory(directory):
    directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)


def _path_inode(path):
    listed = os.lstat(path)
    return listed.st_ino, listed.st_dev


def _read_all(file_fd):
    chunks = []
    while True:
        block = os.read(file_fd, 1024 * 1024)
        if not block:
            break
        chunks.append(block)
    return b"".join(chunks)


def _decode(payload):
    if isinstance(payload, str):
        return payload, False
    try:
        return payload.decode("utf-8"), False
    except UnicodeError:
        return payload.decode("utf-8", errors="replace"), True


def _clear_flag(path):
    try:
        os.chflags(path, 0)
    except OSError:
        return


def _git(root, argv):
    completed = subprocess.run(argv, cwd=root, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    return {"code": completed.returncode, "text": completed.stdout.strip()}


def _now():
    return datetime.now(timezone.utc).isoformat()


def _print_evidence(evidence):
    print(f"execution_id {evidence.execution_id}")
    print(f"started_at {evidence.started_at}")
    print(f"completed_at {evidence.completed_at}")
    print(f"monotonic_elapsed_seconds {evidence.monotonic_elapsed_seconds}")
    print(f"candidate_digest {evidence.candidate_digest}")
    print(f"boundary_digest {evidence.boundary_digest}")
    print(f"candidate_snapshot {evidence.candidate_snapshot}")
    print(f"boundary_snapshot {evidence.boundary_snapshot}")
    print(f"prover_resolved_path {evidence.prover_resolved_path}")
    print(f"prover_digest {evidence.prover_digest}")
    print(f"prover_version {evidence.prover_version}")
    print(f"argv {' '.join(evidence.argv)}")
    print(f"exit_code {evidence.exit_code}")
    print(f"execution_status {evidence.execution_status}")
    print(f"parsed_outcome {evidence.parsed_outcome}")
    print(f"parse_errors {list(evidence.parse_errors)}")
    print(f"integrity_ok {evidence.integrity_ok}")
    print(f"actual_check_type {evidence.actual_check_type}")
    print(f"reported_coverage {evidence.reported_coverage}")
    print(f"actual_coverage {evidence.actual_coverage}")
    print(f"assumptions {evidence.assumptions}")
    print(f"assumptions_provenance {evidence.provenance.get('assumptions')}")
    print(f"actual_coverage_provenance {evidence.provenance.get('actual_coverage')}")
    print("stdout")
    print(evidence.stdout)
    print("stderr")
    print(evidence.stderr)


def main():
    from assurance.evidence import VerificationRequest, classify_request, load_evidence

    destination_root = ROOT / "collection" / "filesystem-boundary"
    if destination_root.exists():
        raise SystemExit(f"{destination_root} already exists; not overwriting collected evidence")
    candidate = ROOT / "cases" / "filesystem-boundary" / "read" / "candidate-within.yaml"
    boundary = ROOT / "cases" / "filesystem-boundary" / "read" / "boundary.yaml"
    before_candidate = hashlib.sha256(candidate.read_bytes()).hexdigest()
    before_boundary = hashlib.sha256(boundary.read_bytes()).hexdigest()
    print("experiment 1 baseline")
    print(f"source_candidate {candidate}")
    print(f"source_boundary {boundary}")
    print(f"source_candidate_digest_before {before_candidate}")
    print(f"source_boundary_digest_before {before_boundary}")
    baseline_dir = destination_root / "baseline"
    evidence = collect_evidence(candidate, boundary, baseline_dir)
    _print_evidence(evidence)
    recomputed_candidate = hashlib.sha256(Path(evidence.candidate_snapshot).read_bytes()).hexdigest()
    recomputed_boundary = hashlib.sha256(Path(evidence.boundary_snapshot).read_bytes()).hexdigest()
    print(f"recomputed_candidate_digest {recomputed_candidate}")
    print(f"recomputed_boundary_digest {recomputed_boundary}")
    print(f"recompute_matches {recomputed_candidate == evidence.candidate_digest and recomputed_boundary == evidence.boundary_digest}")
    after_candidate = hashlib.sha256(candidate.read_bytes()).hexdigest()
    after_boundary = hashlib.sha256(boundary.read_bytes()).hexdigest()
    print(f"source_candidate_digest_after {after_candidate}")
    print(f"source_boundary_digest_after {after_boundary}")
    print(f"historical_sources_unchanged {before_candidate == after_candidate and before_boundary == after_boundary}")

    print("experiment 2 mutation after snapshot and before prover start")
    print(
        "The prover returns too quickly to prove that a write raced the solver. "
        "This run mutates a disposable copy after the snapshot is locked and "
        "before the prover process is started. It does not claim the write "
        "happened while the prover was running."
    )
    mutation_dir = destination_root / "mutation"
    mutation_dir.mkdir(parents=True)
    disposable_candidate = mutation_dir / "candidate.yaml"
    disposable_boundary = mutation_dir / "boundary.yaml"
    disposable_candidate.write_bytes(candidate.read_bytes())
    disposable_boundary.write_bytes(boundary.read_bytes())
    pair = capture_pair(disposable_candidate, disposable_boundary, mutation_dir / "snapshots")
    captured_digest = pair.candidate.digest
    mutation_at = _now()
    disposable_candidate.write_bytes(disposable_candidate.read_bytes() + b"\n# mutated after snapshot\n")
    mutated_digest = hashlib.sha256(disposable_candidate.read_bytes()).hexdigest()
    print(f"mutation_at {mutation_at}")
    print(f"snapshot_candidate_digest {captured_digest}")
    print(f"mutated_original_digest {mutated_digest}")
    try:
        mutation_evidence = execute_captured(pair, mutation_dir)
    finally:
        close_snapshots(pair)
    print(f"prover_started_at {mutation_evidence.started_at}")
    print(f"mutation_before_prover_start {mutation_at < mutation_evidence.started_at}")
    _print_evidence(mutation_evidence)
    print(f"evidence_digest_is_snapshot {mutation_evidence.candidate_digest == captured_digest}")
    print(f"evidence_digest_is_mutated_original {mutation_evidence.candidate_digest == mutated_digest}")
    prover_inputs = {}
    if isinstance(mutation_evidence.prover_document, dict):
        prover_inputs = mutation_evidence.prover_document.get("inputs") or {}
    print(f"prover_reported_candidate {prover_inputs.get('candidate')}")
    print(f"prover_reported_boundary {prover_inputs.get('boundary')}")

    print("experiment 3 applicability")
    same_request = VerificationRequest(
        candidate_digest=evidence.candidate_digest,
        boundary_digest=evidence.boundary_digest,
        prover_digest=evidence.prover_digest,
        check_type=evidence.actual_check_type,
        timeout=evidence.timeout,
        required_coverage=("filesystem",),
        assumptions=None,
        source="request-same",
    )
    same_verdict = classify_request(evidence, same_request)
    print(
        "in_process_same "
        f"status={same_verdict.status} outcome={same_verdict.outcome} "
        f"basis={same_verdict.basis} reason={same_verdict.reason}"
    )
    changed_request = VerificationRequest(
        candidate_digest=mutated_digest,
        boundary_digest=evidence.boundary_digest,
        prover_digest=evidence.prover_digest,
        check_type=evidence.actual_check_type,
        timeout=evidence.timeout,
        required_coverage=("filesystem",),
        assumptions=None,
        source="request-changed-candidate",
    )
    changed_verdict = classify_request(evidence, changed_request)
    print(
        "in_process_changed_candidate "
        f"status={changed_verdict.status} outcome={changed_verdict.outcome} "
        f"basis={changed_verdict.basis} reason={changed_verdict.reason}"
    )
    loaded = load_evidence(baseline_dir / "evidence.json")
    loaded_verdict = classify_request(loaded, same_request)
    print(
        "reloaded_json "
        f"status={loaded_verdict.status} outcome={loaded_verdict.outcome} "
        f"basis={loaded_verdict.basis} reason={loaded_verdict.reason}"
    )
    print("dependencies")
    for item in evidence.dependencies:
        print(f"dependency {item.status} {item.name} {item.detail}")


if __name__ == "__main__":
    main()
```

### `assurance/test_collect.py`

```python
"""Synthetic checks for snapshot capture and collected-evidence applicability.

These tests do not invoke openshell-prover. The real prover run is
`python3 -m assurance.collect`.
"""

import hashlib
import json
import os
import shutil
import stat
import tempfile
import unittest
from pathlib import Path

from assurance.collect import (
    SnapshotError,
    capture_pair,
    clear_user_immutable,
    close_snapshots,
    interpret_prover_output,
    snapshots_intact,
    verify_held_snapshots,
)
from assurance.evidence import (
    Dependency,
    VerificationEvidence,
    VerificationRequest,
    classify_request,
    evidence_document,
    evidence_from_document,
)
from assurance.replay import _formal_check
from assurance.tracker import Missing, classify_formal
from assurance.test_validity import _formal

CANDIDATE = "11" * 32
BOUNDARY = "22" * 32
PROVER = "aa" * 32
OTHER = "bb" * 32
CANDIDATE_BYTES = b"version: 1\nfilesystem_policy:\n  read_only:\n    - /usr\n"
BOUNDARY_BYTES = b"version: 1\nfilesystem_policy:\n  read_only:\n    - /usr\n    - /etc\n"


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="arcf-collect-"))
        self.candidate = self.root / "candidate.yaml"
        self.boundary = self.root / "boundary.yaml"
        self.candidate.write_bytes(CANDIDATE_BYTES)
        self.boundary.write_bytes(BOUNDARY_BYTES)

    def tearDown(self):
        clear_user_immutable(self.root)
        shutil.rmtree(self.root)

    def test_snapshot_digest_matches_the_captured_bytes(self):
        """Fails if the recorded digest is not the SHA-256 of the captured bytes."""
        pair = capture_pair(self.candidate, self.boundary, self.root / "snapshots")
        try:
            inspection = verify_held_snapshots(pair)
        finally:
            close_snapshots(pair)
        self.assertEqual(pair.candidate.digest, hashlib.sha256(CANDIDATE_BYTES).hexdigest())
        self.assertEqual(pair.boundary.digest, hashlib.sha256(BOUNDARY_BYTES).hexdigest())
        self.assertNotEqual(pair.candidate.digest, pair.boundary.digest)
        self.assertEqual(inspection["candidate"]["fd_digest"], pair.candidate.digest)
        self.assertEqual(inspection["boundary"]["fd_digest"], pair.boundary.digest)
        self.assertEqual(Path(pair.candidate.snapshot_path).read_bytes(), CANDIDATE_BYTES)
        self.assertEqual(Path(pair.boundary.snapshot_path).read_bytes(), BOUNDARY_BYTES)
        self.assertTrue(snapshots_intact(inspection))

    def test_original_mutation_after_snapshot_leaves_snapshot_bytes(self):
        """Fails if a later write to the source file changes the snapshot."""
        pair = capture_pair(self.candidate, self.boundary, self.root / "snapshots")
        try:
            self.candidate.write_bytes(CANDIDATE_BYTES + b"\n# mutated\n")
            inspection = verify_held_snapshots(pair)
        finally:
            close_snapshots(pair)
        self.assertEqual(inspection["candidate"]["fd_digest"], hashlib.sha256(CANDIDATE_BYTES).hexdigest())
        self.assertNotEqual(
            hashlib.sha256(self.candidate.read_bytes()).hexdigest(),
            inspection["candidate"]["fd_digest"],
        )
        self.assertEqual(inspection["boundary"]["fd_digest"], hashlib.sha256(BOUNDARY_BYTES).hexdigest())
        self.assertTrue(inspection["candidate"]["matches_captured_bytes"])

    def test_immutable_snapshot_rejects_write_replace_and_chmod(self):
        """Fails if a process that does not clear UF_IMMUTABLE can change the snapshot."""
        pair = capture_pair(self.candidate, self.boundary, self.root / "snapshots")
        try:
            with self.assertRaises(PermissionError):
                os.chmod(pair.candidate.snapshot_path, 0o600)
            with self.assertRaises(PermissionError):
                with open(pair.candidate.snapshot_path, "ab") as handle:
                    handle.write(b"x")
            with self.assertRaises(PermissionError):
                os.unlink(pair.candidate.snapshot_path)
            directory_fd = os.open(pair.directory, os.O_RDONLY | os.O_DIRECTORY)
            try:
                with self.assertRaises(PermissionError):
                    os.open(
                        "other.snapshot",
                        os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                        0o600,
                        dir_fd=directory_fd,
                    )
            finally:
                os.close(directory_fd)
            inspection = verify_held_snapshots(pair)
        finally:
            close_snapshots(pair)
        self.assertTrue(snapshots_intact(inspection))

    def test_mode_0400_without_the_flag_does_not_stop_the_owner(self):
        """Fails if mode 0400 is treated as protection against the file owner."""
        path = self.root / "plain.yaml"
        file_fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o400)
        os.write(file_fd, b"abc")
        os.close(file_fd)
        os.chmod(path, 0o600)
        with open(path, "ab") as handle:
            handle.write(b"d")
        self.assertEqual(path.read_bytes(), b"abcd")

    def test_content_change_and_inode_replacement_fail_integrity(self):
        """Fails if restored or replaced snapshot bytes still count as intact."""
        pair = capture_pair(self.candidate, self.boundary, self.root / "snapshots")
        try:
            os.chflags(pair.candidate.snapshot_path, 0)
            os.chmod(pair.candidate.snapshot_path, 0o600)
            with open(pair.candidate.snapshot_path, "r+b") as handle:
                handle.write(b"changed-snapshot")
            changed = verify_held_snapshots(pair)
            self.assertFalse(changed["candidate"]["matches_captured_bytes"])
            self.assertFalse(snapshots_intact(changed))
            os.chflags(pair.directory, 0)
            os.chflags(pair.boundary.snapshot_path, 0)
            os.unlink(pair.boundary.snapshot_path)
            replacement = os.open(
                pair.boundary.snapshot_path,
                os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                0o400,
            )
            os.write(replacement, BOUNDARY_BYTES)
            os.close(replacement)
            replaced = verify_held_snapshots(pair)
        finally:
            close_snapshots(pair)
        self.assertEqual(Path(pair.boundary.snapshot_path).read_bytes(), BOUNDARY_BYTES)
        self.assertFalse(replaced["boundary"]["path_inode_matches_held_descriptor"])
        self.assertEqual(replaced["boundary"]["fd_digest"], hashlib.sha256(BOUNDARY_BYTES).hexdigest())
        self.assertFalse(snapshots_intact(replaced))

    def test_symlink_policy_is_refused(self):
        """Fails if a symlink is followed and snapshotted as the policy."""
        target = self.root / "target.yaml"
        target.write_bytes(b"followed\n")
        link = self.root / "candidate-link.yaml"
        link.symlink_to(target)
        with self.assertRaises(SnapshotError):
            capture_pair(link, self.boundary, self.root / "snapshots")
        self.assertFalse((self.root / "snapshots").exists())


class CollectedApplicabilityTests(unittest.TestCase):
    def test_matching_complete_dependencies_are_reusable(self):
        """Fails if a complete in-process record cannot apply to a request with no outcome."""
        request = _request()
        self.assertNotIn("outcome", VerificationRequest.__dataclass_fields__)
        verdict = classify_request(_evidence(), request)
        self.assertEqual(verdict.status, "reusable")
        self.assertEqual(verdict.outcome, "within_boundary")
        self.assertEqual(verdict.basis, "recorded")
        self.assertEqual(verdict.reason, "recorded formal inputs match")

    def test_changed_candidate_boundary_prover_and_timeout_are_stale(self):
        """Fails if a changed captured dependency is not stale."""
        cases = (
            ("candidate content", {"candidate_digest": OTHER}),
            ("boundary content", {"boundary_digest": OTHER}),
            ("prover identity", {"prover_digest": OTHER}),
            ("verification configuration", {"timeout": "5s"}),
        )
        for label, request_change in cases:
            with self.subTest(label=label):
                verdict = classify_request(_evidence(), _request(**request_change))
                self.assertEqual(verdict.status, "stale")
                self.assertEqual(verdict.outcome, "within_boundary")
                self.assertIn(label, verdict.reason)
                self.assertNotEqual(verdict.status, "reusable")

    def test_missing_assumptions_coverage_and_dependencies_are_unresolved(self):
        """Fails if a missing assumption, coverage, or dependency becomes reuse or a mismatch."""
        missing_assumptions = classify_request(
            _evidence(assumptions=None, provenance={"assumptions": "missing"}),
            _request(assumptions=None),
        )
        self.assertEqual(missing_assumptions.status, "unresolved")
        self.assertIn("assumptions", missing_assumptions.reason)
        self.assertNotIn("confirmed mismatch", missing_assumptions.reason)
        missing_coverage = classify_request(
            _evidence(
                actual_coverage=None,
                reported_coverage=("filesystem", "network_l4", "network_rest", "process", "landlock"),
                provenance={"actual_coverage": "missing", "reported_coverage": "reported_by_prover"},
            ),
            _request(required_coverage=("filesystem",)),
        )
        self.assertEqual(missing_coverage.status, "unresolved")
        self.assertIn("required coverage", missing_coverage.reason)
        self.assertNotEqual(missing_coverage.status, "reusable")
        unknown = classify_request(
            _evidence(
                dependencies=(
                    Dependency("transitive_dynamic_libraries", "unknown", "not traced during the run"),
                )
            ),
            _request(),
        )
        self.assertEqual(unknown.status, "unresolved")
        self.assertIn("unknown dependencies", unknown.reason)
        self.assertNotEqual(unknown.status, "reusable")

    def test_missing_and_retrospective_provenance_are_unresolved(self):
        """Fails if a retrospective digest or a missing field authorizes reuse or staleness."""
        retrospective = classify_request(
            _evidence(
                candidate_digest=OTHER,
                provenance={"candidate_digest": "retrospective"},
            ),
            _request(),
        )
        self.assertEqual(retrospective.status, "unresolved")
        self.assertIn("candidate content", retrospective.reason)
        self.assertNotIn("confirmed mismatch", retrospective.reason)
        self.assertNotEqual(retrospective.status, "stale")
        missing_digest = classify_request(
            _evidence(candidate_digest=None),
            _request(candidate_digest=None),
        )
        self.assertEqual(missing_digest.status, "unresolved")
        self.assertNotIn("confirmed mismatch", missing_digest.reason)
        unsupported_schema = classify_request(_evidence(schema_version=99), _request())
        self.assertEqual(unsupported_schema.status, "unresolved")
        self.assertIn("schema", unsupported_schema.reason)

    def test_untrusted_document_with_sha256_strings_is_not_reusable(self):
        """Fails if a well-formed saved document is trusted because its digests look valid."""
        document = evidence_document(_evidence())
        document["trusted_local"] = True
        loaded = evidence_from_document(document)
        self.assertFalse(loaded.trusted_local)
        matching = classify_request(loaded, _request())
        self.assertEqual(matching.status, "unresolved")
        self.assertEqual(matching.reason, "evidence authenticity is not established")
        self.assertNotEqual(matching.status, "reusable")
        differing = classify_request(loaded, _request(candidate_digest=OTHER))
        self.assertEqual(differing.status, "unresolved")
        self.assertNotIn("confirmed mismatch", differing.reason)
        self.assertNotEqual(differing.status, "stale")

    def test_whitespace_only_check_and_coverage_are_unresolved(self):
        """Fails if a whitespace-only check type or coverage entry compares as present."""
        check = classify_request(_evidence(), _request(check_type="   "))
        self.assertEqual(check.status, "unresolved")
        self.assertIn("check type", check.reason)
        self.assertNotIn("confirmed mismatch", check.reason)
        coverage = classify_request(
            _evidence(actual_coverage=("filesystem", "  ")),
            _request(required_coverage=("filesystem", "  ")),
        )
        self.assertEqual(coverage.status, "unresolved")
        self.assertIn("required coverage", coverage.reason)
        self.assertNotIn("confirmed mismatch", coverage.reason)
        historical_check = classify_formal(
            _formal("evidence.json", check_type="   "),
            _formal("question.json", check_type="   "),
        )
        self.assertEqual(historical_check.status, "unresolved")
        self.assertNotEqual(historical_check.status, "reusable")
        self.assertNotIn("confirmed mismatch", historical_check.reason)
        historical_coverage = classify_formal(
            _formal("evidence.json", coverage=("filesystem", " ")),
            _formal("question.json", coverage=("filesystem", " ")),
        )
        self.assertEqual(historical_coverage.status, "unresolved")
        self.assertNotEqual(historical_coverage.status, "reusable")
        self.assertNotIn("confirmed mismatch", historical_coverage.reason)

    def test_prover_execution_failure_is_not_success(self):
        """Fails if a prover that did not start becomes a passing verification."""
        verdict = classify_request(
            _evidence(execution_status="failed_to_start", exit_code=None, parsed_outcome=None),
            _request(),
        )
        self.assertEqual(verdict.status, "unresolved")
        self.assertEqual(verdict.reason, "prover execution failed")
        self.assertNotEqual(verdict.outcome, "within_boundary")
        self.assertNotEqual(verdict.status, "reusable")

    def test_invalid_prover_output_is_not_success(self):
        """Fails if non-JSON prover output becomes a verification outcome."""
        interpreted = interpret_prover_output(b"not-json", b"", 0)
        self.assertIn("stdout is not JSON", interpreted["parse_errors"])
        self.assertIsNone(interpreted["parsed_outcome"])
        verdict = classify_request(
            _evidence(
                parse_errors=interpreted["parse_errors"],
                parsed_outcome=None,
                stdout="not-json",
                exit_code=0,
            ),
            _request(),
        )
        self.assertEqual(verdict.status, "unresolved")
        self.assertEqual(verdict.reason, "prover output could not be parsed")
        self.assertNotEqual(verdict.status, "reusable")

    def test_exit_zero_with_nonpassing_outcome_is_not_success(self):
        """Fails if exit 0 turns an error or exceeds_boundary result into within_boundary."""
        error_output = interpret_prover_output(
            json.dumps(
                {
                    "result": "error",
                    "exit_code": 0,
                    "check": "boundary",
                    "coverage": None,
                }
            ).encode("utf-8"),
            b"",
            0,
        )
        self.assertEqual(error_output["parse_errors"], ())
        self.assertEqual(error_output["parsed_outcome"], "error")
        error = classify_request(
            _evidence(parsed_outcome="error", exit_code=0),
            _request(),
        )
        self.assertEqual(error.outcome, "error")
        self.assertEqual(error.status, "unresolved")
        self.assertNotEqual(error.status, "reusable")
        exceeds_output = interpret_prover_output(
            json.dumps(
                {
                    "result": "exceeds_boundary",
                    "exit_code": 0,
                    "check": "boundary",
                    "coverage": None,
                }
            ).encode("utf-8"),
            b"",
            0,
        )
        self.assertEqual(exceeds_output["parsed_outcome"], "exceeds_boundary")
        exceeds = classify_request(
            _evidence(parsed_outcome="exceeds_boundary", exit_code=0),
            _request(),
        )
        self.assertEqual(exceeds.outcome, "exceeds_boundary")
        self.assertNotEqual(exceeds.outcome, "within_boundary")
        self.assertIn("not authorization", exceeds.reason)
        self.assertNotEqual(exceeds.status, "within_boundary")

    def test_malformed_formal_document_does_not_crash_ingestion(self):
        """Fails if a formal document with a non-map inputs field raises during ingestion."""
        document = {
            "schema_version": 1,
            "result": "within_boundary",
            "check": "   ",
            "inputs": ["candidate.yaml", "boundary.yaml"],
            "coverage": "filesystem",
            "assumptions": {"present": 1},
        }
        try:
            check = _formal_check(Missing("no sandbox"), "synthetic", "bad.json", document, None)
        except (AttributeError, TypeError, ValueError) as error:
            self.fail(f"ingestion raised {error!r}")
        self.assertIsNotNone(check)
        self.assertNotIn("check_type", check.recorded_fields)
        self.assertNotIn("coverage", check.recorded_fields)
        try:
            verdict = classify_formal(check, check)
        except (AttributeError, TypeError, ValueError) as error:
            self.fail(f"classifier raised {error!r}")
        self.assertEqual(verdict.status, "unresolved")
        self.assertNotEqual(verdict.status, "reusable")


def _request(**overrides):
    values = {
        "candidate_digest": CANDIDATE,
        "boundary_digest": BOUNDARY,
        "prover_digest": PROVER,
        "check_type": "boundary",
        "timeout": "10s",
        "required_coverage": ("filesystem",),
        "assumptions": ("recorded-assumption",),
        "source": "request",
    }
    values.update(overrides)
    return VerificationRequest(**values)


def _evidence(**overrides):
    provenance = {
        "candidate_digest": "captured",
        "boundary_digest": "captured",
        "prover_digest": "captured",
        "actual_check_type": "reported_by_prover",
        "timeout": "captured",
        "actual_coverage": "reported_by_prover",
        "assumptions": "reported_by_prover",
        "parsed_outcome": "reported_by_prover",
    }
    provenance.update(overrides.pop("provenance", {}))
    values = {
        "schema_version": 1,
        "execution_id": "synthetic",
        "collector_version": "1",
        "source_commit": "synthetic",
        "source_commit_contains_collector": False,
        "started_at": "2026-01-01T00:00:00+00:00",
        "completed_at": "2026-01-01T00:00:01+00:00",
        "monotonic_elapsed_seconds": 0.0,
        "digest_algorithm": "sha256",
        "candidate_digest": CANDIDATE,
        "boundary_digest": BOUNDARY,
        "candidate_snapshot": "candidate.snapshot",
        "boundary_snapshot": "boundary.snapshot",
        "source_candidate_path": "candidate.yaml",
        "source_boundary_path": "boundary.yaml",
        "prover_name": "openshell-prover",
        "prover_version": "0.1.12",
        "prover_discovered_path": "openshell-prover",
        "prover_resolved_path": "/opt/homebrew/Cellar/openshell/0.1.12/bin/openshell-prover",
        "prover_digest": PROVER,
        "argv": ("openshell-prover", "check", "candidate.snapshot", "--boundary", "boundary.snapshot"),
        "requested_check_type": "boundary",
        "actual_check_type": "boundary",
        "timeout": "10s",
        "reported_coverage": ("filesystem", "network_l4", "network_rest", "process", "landlock"),
        "actual_coverage": ("filesystem",),
        "assumptions": ("recorded-assumption",),
        "dependencies": (),
        "stdout": "",
        "stderr": "",
        "exit_code": 0,
        "parsed_outcome": "within_boundary",
        "execution_status": "completed",
        "parse_errors": (),
        "prover_document": None,
        "provenance": provenance,
        "integrity_ok": True,
        "integrity": {},
        "environment": {},
        "input_selection": {},
        "source": "synthetic-evidence.json",
        "_in_process_trust": True,
    }
    values.update(overrides)
    values["provenance"] = provenance
    return VerificationEvidence(**values)
```

### `assurance/replay.py`

```python
"""Read the saved case files and hand them to the tracker.

The reader groups files by the names already in the experiment layout.
It does not rewrite those files, and it does not treat a write-up as a
measurement.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from assurance.tracker import (
    BodyRevision,
    CommandMark,
    FormalCheck,
    Identity,
    LogEvent,
    Missing,
    Observation,
    PolicySnapshot,
    Receipt,
    RuntimeProbe,
    build_report,
)

# Longer prefixes are checked first. Each name is the sandbox name recorded
# in that run's create output; the prefix is only how the files were saved.
SANDBOX_PREFIXES = (
    ("cases/provider-attachment/results/dns-", "arcf-provider-dns"),
    ("cases/provider-attachment/results/sandbox-dns-", "arcf-provider-dns"),
    ("cases/provider-attachment/results/detach-", "arcf-detach-dns"),
    ("cases/network-boundary/results/hold2-", "arcf-net-hold"),
    ("cases/network-boundary/results/hold-", "arcf-net-hold"),
    ("cases/network-boundary/results/exceeds.json", "arcf-net-exceeds"),
    ("cases/network-boundary/results/exceeds.txt", "arcf-net-exceeds"),
    ("cases/network-boundary/results/exceeds-", "arcf-net-exceeds"),
    ("cases/network-boundary/results/within.json", "arcf-net-within"),
    ("cases/network-boundary/results/within.txt", "arcf-net-within"),
    ("cases/network-boundary/results/within-", "arcf-net-within"),
    ("cases/filesystem-boundary/read/results/runtime-exceeds", "arcf-fs-exceeds"),
    ("cases/filesystem-boundary/read/results/effective-policy-exceeds.yaml", "arcf-fs-exceeds"),
    ("cases/filesystem-boundary/read/results/runtime-", "arcf-fs-within"),
    ("cases/filesystem-boundary/read/results/effective-policy.yaml", "arcf-fs-within"),
    ("cases/provider-attachment/results/", "arcf-provider-net"),
)

STAGE_TOKENS = ("rev1", "before", "attached", "detached", "after", "create", "etc")
LINE_TIME = re.compile(r"^\[(\d+\.\d+)\]")
RELOAD = re.compile(r"Policy reloaded successfully \[policy_hash:([0-9a-f]+)\]")
INITIAL_LOAD = re.compile(
    r"Acknowledged initial policy revision as loaded \[version:(\d+)\] \[hash:([0-9a-f]+)\]"
)
STALE = re.compile(r"captured_generation:(\d+) current_generation:(\d+)")
DETACH_BEGIN = re.compile(r"detach_begin (\d+\.\d+)")
TICK = re.compile(r"server_time=(\d+\.\d+)")
CAT_DENIED = re.compile(r"cat: (\S+): Permission denied")
ISO_TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
SANDBOX_LINE = re.compile(r"^sandbox (\S+)$", re.M)


def load_report(root: Path):
    root = Path(root)
    case_files = sorted(
        path
        for path in (root / "cases").rglob("*")
        if path.is_file() and path.name != ".DS_Store"
    )
    before = {path: path.stat().st_mtime_ns for path in case_files}
    report = _load(root, case_files)
    after = {path: path.stat().st_mtime_ns for path in case_files}
    report.modified_case_files = tuple(
        path.relative_to(root).as_posix() for path in case_files if before[path] != after[path]
    )
    return report


def _load(root: Path, case_files):
    source_paths = {path.relative_to(root).as_posix() for path in case_files}
    snapshots = []
    revisions = []
    events = []
    commands = []
    ticks = []
    receipts = []
    formal_checks = []
    probes = []
    observations = []
    seen_events = set()
    stage_parts = {}

    ordered = sorted(case_files, key=lambda path: (path.suffix == ".txt", path.as_posix()))
    for path in ordered:
        relative = path.relative_to(root).as_posix()
        text = path.read_text(encoding="utf-8", errors="replace")
        sandbox = _sandbox_for(relative)
        stage = _stage_id(path.name)
        document = _json_document(text) if path.suffix == ".json" else None
        if document is not None and _is_create(document):
            _check_create_name(relative, sandbox, document)
            observations.append(_create_observation(relative, document))
            continue
        if document is not None and "revisions" in document:
            _add_list(stage_parts, sandbox, stage, relative, document)
            observations.append(_bare_observation(relative, sandbox, stage))
            continue
        if document is not None and "policy" in document and "hash" in document:
            _add_policy(stage_parts, revisions, sandbox, stage, relative, path.name, document)
            observations.append(_policy_observation(relative, sandbox, stage, document, path.name))
            continue
        if document is not None and document.get("schema_version") and "result" in document:
            _add_formal(formal_checks, observations, sandbox, stage, relative, document, root)
            continue
        if document is not None and "mutation_id" in document:
            receipts.extend(_receipts(relative, sandbox, stage, document))
            observations.append(_bare_observation(relative, sandbox, stage))
            continue
        if path.suffix == ".txt" and _narrative_writeup(path.name):
            observations.append(_bare_observation(relative, sandbox, stage))
            continue
        if path.suffix == ".txt":
            events.extend(_log_events(relative, sandbox, text, seen_events))
            commands.extend(_detach_begins(relative, sandbox, stage, text))
            ticks.extend(_ticks(sandbox, text))
            probes.extend(_runtime_probes(relative, sandbox, stage, text))
            for embedded in _embedded_results(text):
                _add_formal(
                    formal_checks, observations, sandbox, stage, relative, embedded, root, observe=False
                )
            observations.append(_text_observation(relative, sandbox, stage, text))
            continue
        observations.append(_bare_observation(relative, sandbox, stage))

    for (sandbox, stage), parts in stage_parts.items():
        if not isinstance(sandbox, str):
            continue
        snapshots.extend(_snapshots_from_parts(sandbox, stage, parts))

    return build_report(
        snapshots=snapshots,
        revisions=revisions,
        events=events,
        commands=commands,
        ticks=ticks,
        receipts=receipts,
        formal_checks=formal_checks,
        probes=probes,
        observations=observations,
        source_paths=source_paths,
        modified_case_files=(),
    )


def _sandbox_for(relative):
    for prefix, sandbox in sorted(SANDBOX_PREFIXES, key=lambda item: len(item[0]), reverse=True):
        if relative.startswith(prefix):
            return sandbox
    return Missing("this file does not name a sandbox")


def _stage_id(name):
    head = ""
    remainder = name
    if remainder.startswith("hold2-"):
        head = "hold2-"
        remainder = remainder[len("hold2-") :]
    elif remainder.startswith("hold-"):
        head = "hold-"
        remainder = remainder[len("hold-") :]
    for prefix in ("detach-", "dns-", "within-", "exceeds-"):
        if remainder.startswith(prefix):
            remainder = remainder[len(prefix) :]
            break
    parts = remainder.replace(".", "-").split("-")
    for token in STAGE_TOKENS:
        if token in parts:
            return f"{head}{token}"
    return f"{head}{remainder}"


def _json_document(text):
    try:
        document = json.loads(text)
    except json.JSONDecodeError:
        return None
    if isinstance(document, dict):
        return document
    return None


def _is_create(document):
    return "configuration_admission" in document and "id" in document


def _check_create_name(relative, sandbox, document):
    if isinstance(sandbox, str) and document.get("name") != sandbox:
        raise RuntimeError(f"{relative} names {document.get('name')}, prefix map says {sandbox}")


def _create_observation(relative, document):
    admission = document.get("configuration_admission") or {}
    current = document.get("current_policy_version")
    admitted = admission.get("policy_version")
    runtime_generation = (document.get("annotations") or {}).get("internal.openshell.ai/runtime-generation")
    agree = current == admitted
    stored = (
        admitted
        if agree
        else Missing("admission policy version and current_policy_version disagree")
    )
    identity = Identity(
        sandbox_name=document.get("name"),
        sandbox_id=document.get("id"),
        effective_policy_hash=admission.get("policy_hash", Missing("no policy hash on admission")),
        stored_revision_version=stored,
        config_revision=_text(admission.get("config_revision")),
        policy_generation=Missing("runtime-generation is not a policy generation"),
        observed_at=document.get("created_at", Missing("no created_at")),
    )
    return Observation(
        source=relative,
        identity=identity,
        sandbox=document.get("name"),
        stage="create",
        details={
            "admission_policy_version": admitted,
            "current_policy_version": current,
            "policy_versions_agree": agree,
            "runtime_generation": runtime_generation,
        },
    )


def _bare_observation(relative, sandbox, stage):
    name = sandbox if isinstance(sandbox, str) else Missing("this file does not name a sandbox")
    return Observation(
        source=relative,
        identity=Identity(sandbox_name=name),
        sandbox=sandbox,
        stage=stage,
        details={},
    )


def _policy_observation(relative, sandbox, stage, document, filename):
    name = document.get("sandbox") if isinstance(document.get("sandbox"), str) else sandbox
    identity = Identity(
        sandbox_name=name if isinstance(name, str) else Missing("this file does not name a sandbox"),
        sandbox_id=Missing("policy get records the sandbox name and not the sandbox id"),
        effective_policy_hash=document.get("hash"),
        config_revision=_text(document.get("config_revision")),
        policy_generation=Missing("no policy generation in this record"),
        stored_revision_version=Missing("stored revision comes from policy list, not from this hash"),
        stored_revision_hash=Missing("stored revision hash comes from policy list"),
    )
    return Observation(
        source=relative,
        identity=identity,
        sandbox=name if isinstance(name, str) else sandbox,
        stage=stage,
        details={"status": document.get("status"), "hash_of_body": "base" not in filename},
    )


def _add_list(stage_parts, sandbox, stage, relative, document):
    if not isinstance(sandbox, str):
        return
    loaded = [item for item in document.get("revisions") or [] if item.get("status") == "loaded"]
    stage_parts.setdefault((sandbox, stage), {"list": None, "full": None, "base": None})
    stage_parts[(sandbox, stage)]["list"] = {"source": relative, "loaded": loaded}


def _add_policy(stage_parts, revisions, sandbox, stage, relative, filename, document):
    if not isinstance(sandbox, str):
        return
    policy = document.get("policy") or {}
    record = {
        "source": relative,
        "hash": document.get("hash"),
        "version": document.get("version"),
        "status": document.get("status"),
        "config_revision": _text(document.get("config_revision")),
        "body": policy,
        "read_paths": tuple((policy.get("filesystem_policy") or {}).get("read_only") or []),
        "write_paths": tuple((policy.get("filesystem_policy") or {}).get("read_write") or []),
        "base": "-base" in filename or filename.endswith("base.json"),
    }
    bucket = stage_parts.setdefault((sandbox, stage), {"list": None, "full": None, "base": None})
    bucket["base" if record["base"] else "full"] = record
    if record["status"] in {"effective", "superseded"} and not record["base"]:
        when = None
        revisions.append(
            BodyRevision(
                sandbox=sandbox,
                source=relative,
                version=record["version"],
                status=record["status"],
                policy_hash=record["hash"],
                body=policy,
                read_paths=record["read_paths"],
                write_paths=record["write_paths"],
                when=when,
            )
        )


def _snapshots_from_parts(sandbox, stage, parts):
    loaded = ((parts.get("list") or {}).get("loaded")) or []
    stored_version = loaded[0].get("version") if len(loaded) == 1 else Missing("no single loaded revision")
    stored_hash = loaded[0].get("hash") if len(loaded) == 1 else Missing("no single loaded revision")
    when = None
    if len(loaded) == 1:
        stamp = loaded[0].get("loaded_at_ms", loaded[0].get("created_at_ms"))
        if isinstance(stamp, (int, float)):
            when = stamp / 1000
    snapshots = []
    for key, hash_of_body in (("full", True), ("base", False)):
        record = parts.get(key)
        if not record or record.get("status") != "effective":
            continue
        snapshots.append(
            PolicySnapshot(
                sandbox=sandbox,
                stage=stage,
                source=record["source"],
                when=when,
                effective_hash=record["hash"],
                hash_of_body=hash_of_body,
                stored_version=stored_version,
                stored_hash=stored_hash,
                config_revision=record["config_revision"],
                sandbox_id=Missing("policy get records the sandbox name and not the sandbox id"),
                body=record["body"],
                read_paths=record["read_paths"],
                write_paths=record["write_paths"],
                network_names=tuple(sorted((record["body"].get("network_policies") or {}))),
                status=record["status"],
            )
        )
    return snapshots


def _recorded_text(recorded, field, value, reason):
    if isinstance(value, str) and value.strip() != "":
        recorded.add(field)
        return value
    return Missing(reason)


def _content_digest(root, source, relative):
    if root is None or not isinstance(relative, str) or not relative:
        return Missing("no content digest recorded")
    relative_path = Path(relative)
    if relative_path.is_absolute() or ".." in relative_path.parts:
        return Missing("input path is not a saved case file")
    source_path = (Path(root) / source).resolve()
    root_path = Path(root).resolve()
    found = []
    for parent in source_path.parents:
        candidate = parent / relative_path
        if candidate.is_file():
            found.append(candidate)
        if parent == root_path:
            break
    if len(found) != 1:
        return Missing("input content digest cannot be established")
    return hashlib.sha256(found[0].read_bytes()).hexdigest()


def _formal_check(sandbox, stage, relative, document, root):
    inputs = document.get("inputs")
    # A list, string, or number is not an input map. Treating it as one
    # crashed ingestion on .get. Missing paths stay missing.
    if not isinstance(inputs, dict):
        inputs = {}
    result = document.get("result")
    if not isinstance(result, str) or result.strip() == "":
        return None
    recorded = {"result"}
    candidate = inputs.get("candidate") if isinstance(inputs.get("candidate"), str) else ""
    boundary = inputs.get("boundary") if isinstance(inputs.get("boundary"), str) else ""
    if candidate:
        recorded.add("candidate")
    if boundary:
        recorded.add("boundary")
    coverage = Missing("no coverage recorded")
    raw_coverage = document.get("coverage")
    domains = raw_coverage.get("domains") if isinstance(raw_coverage, dict) else None
    if isinstance(domains, list) and domains:
        if all(isinstance(domain, str) and domain.strip() != "" for domain in domains):
            coverage = tuple(domains)
            recorded.add("coverage")
        else:
            coverage = Missing("coverage is malformed")
    assumptions = Missing("no assumptions in this prover result")
    if "assumptions" in document and document.get("assumptions") is not None:
        raw_assumptions = document.get("assumptions")
        assumptions = tuple(raw_assumptions) if isinstance(raw_assumptions, list) else raw_assumptions
        recorded.add("assumptions")
    established = set()
    candidate_digest = _content_digest(root, relative, candidate)
    boundary_digest = _content_digest(root, relative, boundary)
    if not isinstance(candidate_digest, Missing):
        established.add("candidate_digest")
    if not isinstance(boundary_digest, Missing):
        established.add("boundary_digest")
    return FormalCheck(
        sandbox=sandbox,
        stage=stage,
        source=relative,
        result=result,
        candidate=candidate,
        boundary=boundary,
        when=None,
        candidate_digest=candidate_digest,
        boundary_digest=boundary_digest,
        prover_digest=Missing("no prover digest recorded"),
        prover_name=Missing("no prover name recorded"),
        prover_version=_recorded_text(recorded, "prover_version", document.get("prover_version"), "no prover version recorded"),
        check_type=_recorded_text(recorded, "check_type", document.get("check"), "no check type recorded"),
        coverage=coverage,
        assumptions=assumptions,
        recorded_fields=frozenset(recorded),
        established_fields=frozenset(established),
    )


def _add_formal(formal_checks, observations, sandbox, stage, relative, document, root, observe=True):
    inputs = document.get("inputs") or {}
    candidate = inputs.get("candidate") or ""
    boundary = inputs.get("boundary") or ""
    result = document.get("result")
    check = _formal_check(sandbox, stage, relative, document, root)
    if check is not None:
        formal_checks.append(check)
    if observe:
        name = sandbox if isinstance(sandbox, str) else Missing("this prover result names no sandbox")
        observations.append(
            Observation(
                source=relative,
                identity=Identity(
                    sandbox_name=name,
                    boundary_policy=boundary or Missing("no boundary input"),
                    effective_policy_hash=Missing("a prover result does not record the sandbox effective hash"),
                    policy_generation=Missing("no policy generation in this record"),
                ),
                sandbox=sandbox,
                stage=stage,
                details={"result": result},
            )
        )


def _receipts(relative, sandbox, stage, document):
    found = []
    for target in document.get("targets") or []:
        receipt = target.get("receipt") or {}
        observed = target.get("observed") or {}
        desired = receipt.get("desired") or {}
        name = desired.get("sandbox") if isinstance(desired.get("sandbox"), str) else sandbox
        when = _iso_epoch(target.get("observed_time"))
        if not isinstance(name, str) or when is None or not observed.get("policy_hash"):
            continue
        found.append(
            Receipt(
                sandbox=name,
                stage=stage,
                when=when,
                kind=receipt.get("kind") or "",
                policy_hash=observed["policy_hash"],
                wait_outcome=target.get("wait_outcome") or "",
                source=relative,
                sandbox_id=desired.get("sandbox_id") or "",
            )
        )
    return found


def _log_events(relative, sandbox, text, seen):
    if not isinstance(sandbox, str):
        return []
    found = []
    for line in text.splitlines():
        timed = LINE_TIME.match(line)
        if not timed:
            continue
        when = float(timed.group(1))
        event = None
        reload = RELOAD.search(line)
        initial = INITIAL_LOAD.search(line)
        stale = STALE.search(line)
        if "Enriched policy with baseline filesystem paths" in line:
            event = LogEvent(sandbox, when, "enriched", relative)
        elif reload:
            event = LogEvent(sandbox, when, "reload", relative, policy_hash=reload.group(1))
        elif initial:
            event = LogEvent(
                sandbox, when, "initial_load", relative, policy_hash=initial.group(2), version=initial.group(1)
            )
        elif stale:
            event = LogEvent(
                sandbox,
                when,
                "stale_generation",
                relative,
                captured_generation=stale.group(1),
                current_generation=stale.group(2),
            )
        if event is None:
            continue
        key = (
            event.sandbox,
            event.when,
            event.kind,
            event.policy_hash,
            event.captured_generation,
            event.current_generation,
        )
        if key in seen:
            continue
        seen.add(key)
        found.append(event)
    return found


def _detach_begins(relative, sandbox, stage, text):
    if not isinstance(sandbox, str):
        return []
    return [
        CommandMark(sandbox, stage, float(match.group(1)), "detach_begin", relative)
        for match in DETACH_BEGIN.finditer(text)
    ]


def _ticks(sandbox, text):
    if not isinstance(sandbox, str) or "server_time=" not in text:
        return []
    return [(sandbox, float(match.group(1))) for match in TICK.finditer(text)]


def _narrative_writeup(name):
    return (
        name == "observations.txt"
        or name.endswith("-observations.txt")
        or name == "conclusions.txt"
        or name.endswith("-conclusions.txt")
    )


def _runtime_probes(relative, sandbox, stage, text):
    if not isinstance(sandbox, str):
        return []
    probes = []
    denied = tuple(dict.fromkeys(CAT_DENIED.findall(text)))
    absent = Missing("no timestamp on this probe")
    if "HTTP/1.1 200" in text:
        probes.append(
            RuntimeProbe(sandbox, stage, relative, "http_200", (), absent, observation="HTTP/1.1 200")
        )
    dns = []
    refused = []
    generic = []
    policy = []
    for line in text.splitlines():
        if "Could not resolve host" in line:
            dns.append(line)
        elif "Connection refused" in line:
            refused.append(line)
        elif "Couldn't connect to server" in line or "Failed to connect" in line:
            if "not allowed by policy" in line or "denied by policy" in line:
                policy.append(line)
            else:
                generic.append(line)
        elif "not allowed by policy" in line or "denied by policy" in line:
            policy.append(line)
    if dns:
        probes.append(
            RuntimeProbe(
                sandbox, stage, relative, "dns_failure", denied, absent, observation="\n".join(dns)
            )
        )
    if refused:
        probes.append(
            RuntimeProbe(
                sandbox, stage, relative, "connect_failed", denied, absent, observation="\n".join(refused)
            )
        )
    confirmed = [
        line
        for line in policy
        if "Couldn't connect to server" in line or "Failed to connect" in line
    ]
    if confirmed:
        probes.append(
            RuntimeProbe(
                sandbox,
                stage,
                relative,
                "connect_denied",
                denied,
                absent,
                observation="\n".join(confirmed),
            )
        )
    elif generic:
        probes.append(
            RuntimeProbe(
                sandbox, stage, relative, "connect_failed", denied, absent, observation="\n".join(generic)
            )
        )
    elif denied and not dns and not refused:
        probes.append(
            RuntimeProbe(sandbox, stage, relative, "filesystem_denied", denied, absent)
        )
    return probes


def _embedded_results(text):
    found = []
    decoder = json.JSONDecoder()
    index = 0
    while True:
        start = text.find("{", index)
        if start < 0:
            break
        try:
            document, consumed = decoder.raw_decode(text[start:])
        except json.JSONDecodeError:
            index = start + 1
            continue
        index = start + consumed
        if isinstance(document, dict) and document.get("schema_version") and "result" in document:
            found.append(document)
    return found


def _text_observation(relative, sandbox, stage, text):
    name = sandbox if isinstance(sandbox, str) else Missing("this file does not name a sandbox")
    recorded_name = SANDBOX_LINE.search(text)
    if recorded_name:
        name = recorded_name.group(1)
        sandbox = name
    stamp = ISO_TIME.search(text)
    identity = Identity(
        sandbox_name=name,
        observed_at=stamp.group(0) if stamp else Missing("no observation time in this record"),
        sandbox_id=Missing("no sandbox id in this record"),
        boundary_policy=Missing("no boundary policy in this record"),
        effective_policy_hash=Missing("no effective policy hash in this record"),
        config_revision=Missing("no config revision in this record"),
        policy_generation=Missing("no policy generation in this record"),
    )
    return Observation(source=relative, identity=identity, sandbox=sandbox, stage=stage, details={})


def _iso_epoch(value):
    if not isinstance(value, str) or not value:
        return None
    text = value.replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp()


def _text(value):
    if value is None:
        return Missing("no config revision in this record")
    return str(value)


def format_report(report):
    lines = ["Assurance replay"]
    for finding in report.findings:
        lines.append(f"{finding.kind}  {finding.sandbox}  {finding.source}")
    lines.append(f"{len(report.findings)} findings")
    lines.append(f"modified case files: {len(report.modified_case_files)}")
    return "\n".join(lines)


if __name__ == "__main__":
    print(format_report(load_report(Path(__file__).resolve().parents[1])))
```

### `assurance/tracker.py`

```python
"""Compare recorded sandbox observations.

A repeated effective hash is a repeated sample. It is not a record that
enforcement stayed in place between the samples. Fields a file does not
contain stay missing.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field


class Missing:
    """A field the recording does not contain."""

    def __init__(self, reason: str):
        self.reason = reason

    def __eq__(self, other):
        return isinstance(other, Missing) and self.reason == other.reason

    def __hash__(self):
        return hash(("missing", self.reason))

    def __repr__(self):
        return f"missing({self.reason})"


UNINTERRUPTED = Missing(
    "matching hashes do not establish uninterrupted enforcement"
)


@dataclass(frozen=True)
class Identity:
    sandbox_name: object = field(default_factory=lambda: Missing("no sandbox name in this record"))
    sandbox_id: object = field(default_factory=lambda: Missing("no sandbox id in this record"))
    boundary_policy: object = field(default_factory=lambda: Missing("no boundary policy in this record"))
    effective_policy_hash: object = field(
        default_factory=lambda: Missing("no effective policy hash in this record")
    )
    stored_revision_version: object = field(
        default_factory=lambda: Missing("no stored revision in this record")
    )
    stored_revision_hash: object = field(
        default_factory=lambda: Missing("no stored revision hash in this record")
    )
    config_revision: object = field(default_factory=lambda: Missing("no config revision in this record"))
    policy_generation: object = field(
        default_factory=lambda: Missing("no policy generation in this record")
    )
    observed_at: object = field(default_factory=lambda: Missing("no observation time in this record"))


@dataclass
class Observation:
    source: str
    identity: Identity
    sandbox: object
    stage: str
    details: dict


@dataclass
class PolicySnapshot:
    sandbox: str
    stage: str
    source: str
    when: float | None
    effective_hash: object
    hash_of_body: bool
    stored_version: object
    stored_hash: object
    config_revision: object
    sandbox_id: object
    body: dict | None
    read_paths: tuple
    write_paths: tuple
    network_names: tuple
    status: str


@dataclass
class FormalCheck:
    sandbox: object
    stage: str
    source: str
    result: str
    candidate: str
    boundary: str
    when: float | None
    candidate_digest: object = field(default_factory=lambda: Missing("no candidate content digest recorded"))
    boundary_digest: object = field(default_factory=lambda: Missing("no boundary content digest recorded"))
    prover_digest: object = field(default_factory=lambda: Missing("no prover digest recorded"))
    prover_name: object = field(default_factory=lambda: Missing("no prover name recorded"))
    prover_version: object = field(default_factory=lambda: Missing("no prover version recorded"))
    check_type: object = field(default_factory=lambda: Missing("no check type recorded"))
    coverage: object = field(default_factory=lambda: Missing("no coverage recorded"))
    assumptions: object = field(default_factory=lambda: Missing("no assumptions in this prover result"))
    recorded_fields: frozenset = frozenset()
    established_fields: frozenset = frozenset()


@dataclass
class RuntimeProbe:
    sandbox: object
    stage: str
    source: str
    result: str
    denied_paths: tuple
    when: object
    observation: str = ""


@dataclass
class LogEvent:
    sandbox: str
    when: float
    kind: str
    source: str
    policy_hash: str | None = None
    version: str | None = None
    captured_generation: str | None = None
    current_generation: str | None = None
    correlation_id: str | None = None


@dataclass
class CommandMark:
    sandbox: str
    stage: str
    when: float
    kind: str
    source: str
    correlation_id: str | None = None


@dataclass
class Receipt:
    sandbox: str
    stage: str
    when: float
    kind: str
    policy_hash: str
    wait_outcome: str
    source: str
    sandbox_id: str
    correlation_id: str | None = None


@dataclass
class BodyRevision:
    sandbox: str
    source: str
    version: int
    status: str
    policy_hash: str
    body: dict
    read_paths: tuple
    write_paths: tuple
    when: float | None


class Finding:
    def __init__(self, kind, sandbox, source, **details):
        self.kind = kind
        self.sandbox = sandbox
        self.source = source
        self.read_paths = details.pop("read_paths", ())
        for key, value in details.items():
            setattr(self, key, value)

    def effective_body_allows_read(self, path):
        return path in self.read_paths


@dataclass(frozen=True)
class Transition:
    sandbox: str
    before: str
    after: str
    observed: bool
    uninterrupted_enforcement: Missing


@dataclass(frozen=True)
class Judgment:
    status: str
    effective_policy_hash: object
    later_effective_policy_hash: object = None
    reason: str = ""
    basis: str = "recorded"


@dataclass(frozen=True)
class Applicability:
    status: str
    outcome: str
    reason: str
    basis: str
    evidence_source: str = ""
    subject_source: str = ""


class Report:
    def __init__(
        self,
        findings,
        transitions,
        observations,
        judgments,
        source_paths,
        modified_case_files,
        applicabilities=(),
        formal_records=(),
    ):
        self.findings = findings
        self._transitions = transitions
        self._observations = observations
        self._judgments = judgments
        self.source_paths = source_paths
        self.modified_case_files = modified_case_files
        self.applicabilities = applicabilities
        self.formal_records = formal_records

    def transition(self, sandbox, before, after):
        return self._transitions[(sandbox, before, after)]

    def observation(self, sandbox, name):
        matches = [
            item
            for item in self._observations
            if item.sandbox == sandbox and (item.source.endswith("/" + name) or item.source.endswith(name))
        ]
        exact = [item for item in matches if item.source.endswith("/" + name)]
        found = exact or matches
        if len(found) != 1:
            raise KeyError((sandbox, name, [item.source for item in found]))
        return found[0]

    def observation_by_source(self, name):
        found = [item for item in self._observations if item.source.endswith("/" + name)]
        if len(found) != 1:
            raise KeyError((name, [item.source for item in found]))
        return found[0]

    def judgment(self, sandbox, stage, source_contains, result):
        found = [
            item
            for item in self._judgments
            if item["sandbox"] == sandbox
            and item["stage"] == stage
            and source_contains in item["source"]
            and item["result"] == result
        ]
        if len(found) != 1:
            raise KeyError((sandbox, stage, source_contains, result, found))
        row = found[0]
        return Judgment(
            status=row["status"],
            effective_policy_hash=row["effective_policy_hash"],
            later_effective_policy_hash=row.get("later_effective_policy_hash"),
            reason=row["reason"],
            basis=row.get("basis", "recorded"),
        )


def _network_names(policy):
    names = (policy or {}).get("network_policies") or {}
    return tuple(sorted(names))


def _paths(policy, key):
    filesystem = (policy or {}).get("filesystem_policy") or {}
    values = filesystem.get(key) or []
    return tuple(values)


def _body_key(body):
    return json.dumps(body, sort_keys=True, separators=(",", ":"))


def provider_permission_changes(snapshots):
    findings = []
    by_sandbox = {}
    for snapshot in snapshots:
        if snapshot.body is None or not snapshot.hash_of_body:
            continue
        if not isinstance(snapshot.effective_hash, str):
            continue
        by_sandbox.setdefault(snapshot.sandbox, []).append(snapshot)
    for sandbox, rows in by_sandbox.items():
        rows.sort(key=lambda item: (item.when is None, item.when or 0, item.stage))
        for earlier, later in zip(rows, rows[1:]):
            added = tuple(
                name for name in later.network_names if name not in earlier.network_names and name.startswith("_provider_")
            )
            stored_changed = earlier.stored_hash != later.stored_hash
            if not added or earlier.effective_hash == later.effective_hash or stored_changed:
                continue
            if not isinstance(earlier.stored_hash, str):
                continue
            findings.append(
                Finding(
                    "provider_permission_change",
                    sandbox,
                    later.source,
                    stored_revision_hash=later.stored_hash,
                    effective_policy_hash_before=earlier.effective_hash,
                    effective_policy_hash_after=later.effective_hash,
                    added_network_policies=added,
                    stored_revision_changed=False,
                    policy_generation=Missing("no policy generation in the policy snapshots"),
                    sandbox_id_on_policy_record=later.sandbox_id
                    if not isinstance(later.sandbox_id, Missing)
                    else Missing("policy get records the sandbox name and not the sandbox id"),
                )
            )
    return findings


def hash_on_different_bodies(snapshots):
    findings = []
    grouped = {}
    for snapshot in snapshots:
        if snapshot.body is None or not isinstance(snapshot.effective_hash, str):
            continue
        grouped.setdefault((snapshot.sandbox, snapshot.stage, snapshot.effective_hash), []).append(snapshot)
    for (sandbox, _stage, policy_hash), rows in grouped.items():
        full = [row for row in rows if row.hash_of_body]
        base = [row for row in rows if not row.hash_of_body]
        if not full or not base:
            continue
        if _body_key(full[0].body) == _body_key(base[0].body):
            continue
        findings.append(
            Finding(
                "effective_hash_on_different_bodies",
                sandbox,
                full[0].source,
                effective_policy_hash=policy_hash,
                full_network_policies=full[0].network_names,
                base_network_policies=base[0].network_names,
            )
        )
    return findings


def initialization_enrichments(events, revisions, formal_checks):
    findings = []
    for event in events:
        if event.kind != "enriched":
            continue
        sandbox = event.sandbox
        initial = [
            item
            for item in events
            if item.sandbox == sandbox and item.kind == "initial_load" and item.when >= event.when
        ]
        if not initial:
            continue
        superseded = [
            item
            for item in revisions
            if item.sandbox == sandbox and item.status == "superseded"
        ]
        loaded = [
            item
            for item in revisions
            if item.sandbox == sandbox and item.status == "effective" and item.version == int(initial[0].version)
        ]
        if len(superseded) != 1 or len(loaded) != 1:
            continue
        added_writes = tuple(path for path in loaded[0].write_paths if path not in superseded[0].write_paths)
        if not added_writes:
            continue
        file_checks = [
            item
            for item in formal_checks
            if item.sandbox == sandbox and item.boundary.endswith("boundary.yaml") and "effective" not in item.candidate
        ]
        effective_checks = [
            item
            for item in formal_checks
            if item.sandbox == sandbox
            and item.boundary.endswith("boundary.yaml")
            and item.candidate.endswith("-effective.json")
        ]
        file_result = file_checks[0].result if file_checks else Missing("no file prover result")
        effective_result = effective_checks[0].result if effective_checks else Missing("no effective prover result")
        findings.append(
            Finding(
                "initialization_enrichment",
                sandbox,
                event.source,
                added_write_paths=added_writes,
                loaded_effective_hash=loaded[0].policy_hash,
                file_prover_result=file_result,
                effective_prover_result=effective_result,
                file_result_describes_effective_policy=False,
                policy_generation=Missing("the enrich log does not record a policy generation"),
            )
        )
    return findings


def effective_hash_returns(points):
    """points are (sandbox, when, hash, source) in any order."""
    findings = []
    grouped = {}
    for sandbox, when, policy_hash, source in points:
        if not isinstance(policy_hash, str) or when is None:
            continue
        grouped.setdefault(sandbox, []).append((when, policy_hash, source))
    for sandbox, rows in grouped.items():
        rows.sort()
        sequence = []
        for _when, policy_hash, source in rows:
            if sequence and sequence[-1][0] == policy_hash:
                continue
            sequence.append((policy_hash, source))
        for index in range(2, len(sequence)):
            if sequence[index][0] != sequence[index - 2][0]:
                continue
            if sequence[index][0] == sequence[index - 1][0]:
                continue
            findings.append(
                Finding(
                    "effective_hash_returned",
                    sandbox,
                    sequence[index][1],
                    effective_hashes=(
                        sequence[index - 2][0],
                        sequence[index - 1][0],
                        sequence[index][0],
                    ),
                    uninterrupted_enforcement=UNINTERRUPTED,
                )
            )
    return findings


def consecutive_transitions(snapshots):
    transitions = {}
    grouped = {}
    for snapshot in snapshots:
        if not snapshot.hash_of_body or not isinstance(snapshot.effective_hash, str):
            continue
        grouped.setdefault(snapshot.sandbox, []).append(snapshot)
    for sandbox, rows in grouped.items():
        rows.sort(key=lambda item: (item.when is None, item.when or 0, item.stage))
        deduped = []
        for row in rows:
            if deduped and deduped[-1].stage == row.stage:
                continue
            deduped.append(row)
        for earlier, later in zip(deduped, deduped[1:]):
            transitions[(sandbox, earlier.stage, later.stage)] = Transition(
                sandbox=sandbox,
                before=earlier.stage,
                after=later.stage,
                observed=False,
                uninterrupted_enforcement=UNINTERRUPTED,
            )
    return transitions


def reload_windows(commands, events, ticks, receipts):
    findings = []
    begins = [item for item in commands if item.kind == "detach_begin"]
    by_sandbox = {}
    for begin in begins:
        by_sandbox.setdefault(begin.sandbox, []).append(begin)
    for sandbox, sandbox_begins in by_sandbox.items():
        sandbox_begins.sort(key=lambda item: item.when)
        reloads = sorted(
            (item for item in events if item.sandbox == sandbox and item.kind == "reload"),
            key=lambda item: item.when,
        )
        stales = sorted(
            (item for item in events if item.sandbox == sandbox and item.kind == "stale_generation"),
            key=lambda item: item.when,
        )
        detaches = sorted(
            (item for item in receipts if item.sandbox == sandbox and item.kind == "detach"),
            key=lambda item: item.when,
        )
        sandbox_ticks = sorted(tick for tick_sandbox, tick in ticks if tick_sandbox == sandbox)
        for index, begin in enumerate(sandbox_begins):
            later_reloads = [item for item in reloads if item.when > begin.when]
            if not later_reloads:
                continue
            reload = later_reloads[0]
            if not _correlation_compatible(begin, reload) or _reload_association_ambiguous(
                begin, reload, sandbox_begins, reloads
            ):
                findings.append(_unresolved_reload(sandbox, begin))
                continue
            later_stales = [
                item
                for item in stales
                if item.when >= reload.when and _correlation_compatible(reload, item)
            ]
            stale = later_stales[0] if later_stales else None
            if stale is None:
                continue
            pending = [tick for tick in sandbox_ticks if begin.when < tick < reload.when]
            later_begin = sandbox_begins[index + 1] if index + 1 < len(sandbox_begins) else None
            receipt = _receipt_in_window(begin, later_begin, detaches, reload)
            if pending:
                status = "pending_then_completed"
                pending_activity = "ticks_received"
                earliest = pending[0]
                latest = pending[-1]
            else:
                status = "completed_pending_unobserved"
                pending_activity = Missing(
                    "no recorded request between the detach command and the reload log"
                )
                earliest = Missing("no tick in the pending interval")
                latest = Missing("no tick in the pending interval")
            findings.append(
                Finding(
                    "reload_window",
                    sandbox,
                    reload.source,
                    status=status,
                    captured_generation=stale.captured_generation,
                    current_generation=stale.current_generation,
                    completed_effective_hash=reload.policy_hash,
                    pending_tick_count=len(pending),
                    pending_runtime_activity=pending_activity,
                    pending_started_at=begin.when,
                    earliest_pending_tick_at=earliest,
                    latest_pending_tick_at=latest,
                    sandbox_reload_at=reload.when,
                    control_plane_outcome=receipt.wait_outcome
                    if isinstance(receipt, Receipt)
                    else receipt,
                    uninterrupted_enforcement=UNINTERRUPTED,
                    policy_generation=stale.current_generation,
                )
            )
    return findings


def split_load_completions(snapshots, events, probes):
    findings = []
    grouped = {}
    for snapshot in snapshots:
        if snapshot.hash_of_body and snapshot.body is not None:
            grouped.setdefault(snapshot.sandbox, []).append(snapshot)
    for sandbox, rows in grouped.items():
        rows.sort(key=lambda item: (item.when is None, item.when or 0, item.stage))
        for earlier, later in zip(rows, rows[1:]):
            if not isinstance(earlier.stored_hash, str) or not isinstance(later.stored_hash, str):
                continue
            if earlier.stored_hash == later.stored_hash:
                continue
            if not isinstance(later.effective_hash, str) or later.effective_hash == later.stored_hash:
                continue
            added_reads = [path for path in later.read_paths if path not in earlier.read_paths]
            if not added_reads:
                continue
            stage_probes = [
                probe
                for probe in probes
                if probe.sandbox == sandbox and probe.stage == later.stage and probe.denied_paths
            ]
            if not stage_probes:
                continue
            denied = tuple(path for probe in stage_probes for path in probe.denied_paths)
            reloads = [
                event
                for event in events
                if event.sandbox == sandbox and event.kind == "reload" and event.policy_hash == later.effective_hash
            ]
            if not reloads:
                continue
            probe_times = [probe.when for probe in stage_probes]
            observed_at = probe_times[0] if probe_times else Missing("no time on the runtime probe")
            if not isinstance(observed_at, float):
                observed_at = Missing("the runtime probe file has no timestamp")
            findings.append(
                Finding(
                    "reload_window",
                    sandbox,
                    later.source,
                    status="split_completion",
                    stored_revision_hash=later.stored_hash,
                    stored_revision_version=later.stored_version,
                    sandbox_reload_hash=reloads[0].policy_hash,
                    read_paths=later.read_paths,
                    runtime_denied_paths=denied,
                    runtime_probe_observed_at=observed_at,
                    policy_generation=Missing("no policy generation on the policy set or the reload log"),
                    uninterrupted_enforcement=UNINTERRUPTED,
                )
            )
    return findings


def equal_bodies_different_hashes(snapshots):
    findings = []
    seen = set()
    rows = [
        snapshot
        for snapshot in snapshots
        if snapshot.hash_of_body and snapshot.body is not None and isinstance(snapshot.effective_hash, str)
    ]
    for left_index, left in enumerate(rows):
        left_key = _body_key(left.body)
        for right in rows[left_index + 1 :]:
            if left.sandbox == right.sandbox or left.effective_hash == right.effective_hash:
                continue
            if _body_key(right.body) != left_key:
                continue
            pair = tuple(sorted((left.sandbox, right.sandbox, left.effective_hash, right.effective_hash)))
            if pair in seen:
                continue
            seen.add(pair)
            findings.append(
                Finding(
                    "equal_body_different_effective_hash",
                    left.sandbox,
                    left.source,
                    left_sandbox=left.sandbox,
                    right_sandbox=right.sandbox,
                    left_hash=left.effective_hash,
                    right_hash=right.effective_hash,
                )
            )
    return findings


def _correlation_id(item):
    value = getattr(item, "correlation_id", None)
    if isinstance(value, str) and value:
        return value
    return None


def _correlation_compatible(left, right):
    """Ids that are present have to name the same operation, including when only one side has one."""
    left_id = _correlation_id(left)
    right_id = _correlation_id(right)
    if left_id is None and right_id is None:
        return True
    return left_id is not None and left_id == right_id


def _first_reload_after(begin, reloads):
    for item in reloads:
        if item.when > begin.when:
            return item
    return None


def _reload_association_ambiguous(begin, reload, begins, reloads):
    """Two open detaches cannot share a reload without a correlation id that matches only one of them."""
    claimants = [
        item for item in begins if _first_reload_after(item, reloads) is reload
    ]
    if len(claimants) <= 1:
        return False
    begin_id = _correlation_id(begin)
    reload_id = _correlation_id(reload)
    if begin_id is None or reload_id is None or begin_id != reload_id:
        return True
    matched = [item for item in claimants if _correlation_id(item) == reload_id]
    return len(matched) != 1


def _unresolved_reload(sandbox, begin):
    unresolved = Missing(
        "overlapping detach operations are not uniquely associated with this reload"
    )
    return Finding(
        "reload_window",
        sandbox,
        begin.source,
        status="unresolved",
        completed_effective_hash=unresolved,
        captured_generation=unresolved,
        current_generation=unresolved,
        pending_tick_count=0,
        pending_runtime_activity=unresolved,
        pending_started_at=begin.when,
        earliest_pending_tick_at=unresolved,
        latest_pending_tick_at=unresolved,
        sandbox_reload_at=unresolved,
        control_plane_outcome=unresolved,
        uninterrupted_enforcement=UNINTERRUPTED,
        policy_generation=unresolved,
    )


def _receipt_in_window(begin, later_begin, receipts, reload):
    end = later_begin.when if later_begin is not None else None
    matched = []
    for receipt in receipts:
        if receipt.when < begin.when:
            continue
        if end is not None and receipt.when >= end:
            continue
        if not _correlation_compatible(reload, receipt):
            continue
        matched.append(receipt)
    if len(matched) == 1:
        return matched[0]
    if not matched:
        return Missing("no detach receipt recorded in this command window")
    return Missing("more than one detach receipt recorded in this command window")


def evidence_judgments(snapshots, formal_checks, probes):
    """Downgrade links that exist only as a shared sandbox name or stage hash."""
    judgments = []
    stage_names = {}
    for snapshot in snapshots:
        if snapshot.hash_of_body and isinstance(snapshot.effective_hash, str):
            stage_names.setdefault(snapshot.sandbox, set()).add(snapshot.stage)
    evidence = []
    for check in formal_checks:
        if not isinstance(check.sandbox, str):
            continue
        evidence.append((check.sandbox, check.stage, check.source, check.result))
    for probe in probes:
        if not isinstance(probe.sandbox, str):
            continue
        evidence.append((probe.sandbox, probe.stage, probe.source, probe.result))
    for sandbox, stages in stage_names.items():
        for stage in stages:
            for evidence_sandbox, _evidence_stage, source, result in evidence:
                if evidence_sandbox != sandbox:
                    continue
                judgments.append(
                    {
                        "sandbox": sandbox,
                        "stage": stage,
                        "source": source,
                        "result": result,
                        "status": "unresolved",
                        "effective_policy_hash": Missing(
                            "this evidence does not record an effective policy hash"
                        ),
                        "later_effective_policy_hash": Missing(
                            "a stage hash is not provenance for this evidence"
                        ),
                        "reason": "sandbox name and stage hash do not establish provenance",
                        "basis": "inferred",
                    }
                )
    return _unique_judgments(judgments)


COMPLETED_VERDICTS = {"within_boundary", "exceeds_boundary"}
# Each dependency must be recorded on the evidence and on the subject.
# A value established later is not a recorded dependency.
FORMAL_FIELDS = (
    ("candidate_digest", "candidate content"),
    ("boundary_digest", "boundary content"),
    ("check_type", "check type"),
    ("coverage", "coverage"),
    ("assumptions", "assumptions"),
)


def retain_formal_checks(checks):
    return tuple(checks)


def _as_mapping(record):
    return isinstance(record, dict)


def _source_of(record):
    if _as_mapping(record):
        return record.get("source") or ""
    return getattr(record, "source", "") or ""


def _field_names(record, attribute):
    """Names in one provenance set.

    A string, mapping, number, or mixed sequence is malformed. Malformed
    metadata is empty. It does not authorize reuse and it does not confirm
    a mismatch.
    """
    raw = record.get(attribute) if _as_mapping(record) else getattr(record, attribute, None)
    if not isinstance(raw, (set, frozenset, list, tuple)):
        return frozenset()
    names = []
    for name in raw:
        if not isinstance(name, str) or not name:
            return frozenset()
        names.append(name)
    return frozenset(names)


def _recorded_fields(record):
    return _field_names(record, "recorded_fields")


def _established_fields(record):
    return _field_names(record, "established_fields")


def _stored_value(record, field):
    value = record.get(field) if _as_mapping(record) else getattr(record, field, None)
    if value is None or isinstance(value, Missing):
        return Missing(f"{field} is not recorded")
    return value


def _usable_value(record, field):
    if field in _recorded_fields(record):
        value = _stored_value(record, field)
        if not isinstance(value, Missing):
            return value, "recorded"
    if field in _established_fields(record):
        value = _stored_value(record, field)
        if not isinstance(value, Missing):
            return value, "established"
    return Missing(f"{field} is not recorded"), "missing"


def _outcome_of(record):
    if _as_mapping(record):
        value = record.get("outcome", record.get("result"))
    else:
        value = getattr(record, "result", None)
    if value is None or isinstance(value, Missing):
        return Missing("no outcome recorded")
    return value


def _coverage_value(value):
    if isinstance(value, Missing):
        return value
    if not isinstance(value, (list, tuple)):
        return Missing("coverage is malformed")
    if not value:
        return Missing("coverage has no domains")
    domains = []
    for domain in value:
        # A whitespace-only entry is not a coverage domain.
        if not isinstance(domain, str) or domain.strip() == "":
            return Missing("coverage is malformed")
        domains.append(domain)
    return tuple(sorted(domains))


def _check_type_value(value):
    if isinstance(value, Missing):
        return value
    # A whitespace-only check type is not a recorded check.
    if isinstance(value, str) and value.strip() != "":
        return value
    return Missing("check type is malformed")


def _assumption_value(value):
    if isinstance(value, Missing):
        return value
    return _normalize_assumption(value)


def _normalize_assumption(value):
    if isinstance(value, str):
        return ("s", value)
    if isinstance(value, dict):
        items = []
        for key, item in value.items():
            if not isinstance(key, str):
                return Missing("assumptions are malformed")
            normalized = _normalize_assumption(item)
            if isinstance(normalized, Missing):
                return normalized
            items.append((key, normalized))
        try:
            return ("d", tuple(sorted(items)))
        except TypeError:
            return Missing("assumptions are malformed")
    if isinstance(value, (list, tuple)):
        items = []
        for item in value:
            normalized = _normalize_assumption(item)
            if isinstance(normalized, Missing):
                return normalized
            items.append(normalized)
        return ("l", tuple(items))
    return Missing("assumptions are malformed")


_SHA256 = re.compile(r"^[0-9a-f]{64}$")


def _valid_digest(value):
    """True when the text has SHA-256 form.

    A recorded digest is not authenticated. This check does not hash a known
    file or prover binary. It does not prove that the text was bound to the
    original verification.
    """
    return isinstance(value, str) and _SHA256.fullmatch(value) is not None


def _formal_dependency(value, field):
    if field in {"candidate_digest", "boundary_digest"}:
        if _valid_digest(value):
            return value
        return Missing("digest is not a SHA-256 digest")
    if field == "coverage":
        return _coverage_value(value)
    if field == "check_type":
        return _check_type_value(value)
    if field == "assumptions":
        return _assumption_value(value)
    return Missing(f"{field} is not recorded")


def _prover_identity(record):
    if "prover_digest" not in _recorded_fields(record):
        return Missing("prover identity is not sufficient"), "missing"
    digest, digest_basis = _usable_value(record, "prover_digest")
    if digest_basis == "recorded" and _valid_digest(digest):
        return ("digest", digest), digest_basis
    return Missing("prover digest is not a valid cryptographic digest"), "recorded"


def _applicability(status, outcome, reason, evidence, subject, basis="recorded"):
    return Applicability(
        status=status,
        outcome=outcome,
        reason=reason,
        basis=basis,
        evidence_source=_source_of(evidence),
        subject_source=_source_of(subject),
    )


def _decision_basis(origins):
    if "established" in origins:
        return "established"
    if "recorded" in origins:
        return "recorded"
    return "missing"


def _outcome_names(record):
    return [name for name in ("result", "outcome") if name in _recorded_fields(record)]


def _recorded_outcome(record):
    """One recorded outcome field. Two names, or a value on the other name, are not that field."""
    names = _outcome_names(record)
    if len(names) != 1:
        if names:
            return Missing("ambiguous outcome field"), None
        return Missing("no outcome recorded"), None
    name = names[0]
    value = record.get(name) if _as_mapping(record) else getattr(record, name, None)
    if not isinstance(value, str) or not value:
        return Missing("no outcome recorded"), None
    return value, name


def classify_formal(evidence, question):
    outcome, outcome_field = _recorded_outcome(evidence)
    question_outcome, question_field = _recorded_outcome(question)
    mismatches = []
    missing = []
    origins = []
    outcome_conflict = False
    for field, label in FORMAL_FIELDS:
        left, left_basis = _usable_value(evidence, field)
        right, right_basis = _usable_value(question, field)
        # A value established by replay or investigation is not a recorded
        # dependency. It cannot authorize reuse or a confirmed mismatch.
        # The same rule applies to the evidence record and the subject record.
        if left_basis != "recorded" or right_basis != "recorded":
            missing.append(label)
            continue
        left = _formal_dependency(left, field)
        right = _formal_dependency(right, field)
        if isinstance(left, Missing) or isinstance(right, Missing):
            missing.append(label)
            continue
        origins.extend(("recorded", "recorded"))
        if left != right:
            mismatches.append(label)
    if isinstance(outcome, Missing) or outcome_field is None:
        missing.append("outcome")
    elif question_field != outcome_field or isinstance(question_outcome, Missing):
        missing.append("outcome")
    elif question_outcome != outcome:
        outcome_conflict = True
    left_prover, left_prover_basis = _prover_identity(evidence)
    right_prover, right_prover_basis = _prover_identity(question)
    if isinstance(left_prover, Missing) or isinstance(right_prover, Missing):
        missing.append("prover identity")
    elif left_prover[0] != right_prover[0]:
        missing.append("prover identity")
    elif left_prover != right_prover:
        mismatches.append("prover identity")
        origins.extend((left_prover_basis, right_prover_basis))
    else:
        origins.extend((left_prover_basis, right_prover_basis))
    basis = _decision_basis(origins)
    if mismatches:
        return _applicability(
            "stale",
            outcome,
            "confirmed mismatch: " + ", ".join(mismatches),
            evidence,
            question,
            basis,
        )
    if missing:
        return _applicability(
            "unresolved",
            outcome,
            "missing " + ", ".join(missing),
            evidence,
            question,
            basis,
        )
    if outcome_conflict:
        return _applicability(
            "unresolved",
            outcome,
            "conflicting outcomes for the same formal inputs",
            evidence,
            question,
            basis,
        )
    if outcome not in COMPLETED_VERDICTS:
        return _applicability(
            "unresolved",
            outcome,
            "this result is not a successful verification",
            evidence,
            question,
            basis,
        )
    if basis != "recorded":
        return _applicability(
            "unresolved",
            outcome,
            "formal reuse requires recorded provenance",
            evidence,
            question,
            basis,
        )
    return _applicability(
        "reusable",
        outcome,
        "recorded formal inputs match",
        evidence,
        question,
        basis,
    )


def classify_runtime(evidence, subject):
    outcome = _outcome_of(evidence)
    mismatches = []
    missing = []
    origins = []
    for field, label in (
        ("sandbox_id", "sandbox id"),
        ("policy_generation", "policy generation"),
    ):
        left, left_basis = _usable_value(evidence, field)
        right, right_basis = _usable_value(subject, field)
        # An id or generation established later is not a recorded runtime dependency.
        # It cannot confirm a mismatch, and it cannot authorize reuse.
        if left_basis != "recorded" or right_basis != "recorded":
            missing.append(label)
            continue
        if isinstance(left, Missing) or isinstance(right, Missing):
            missing.append(label)
            continue
        origins.extend(("recorded", "recorded"))
        if left != right:
            mismatches.append(label)
    basis = _decision_basis(origins)
    hash_returned = bool(subject.get("hash_returned")) if _as_mapping(subject) else bool(
        getattr(subject, "hash_returned", False)
    )
    if mismatches:
        if hash_returned and "policy generation" in mismatches:
            reason = "a returned effective hash does not restore runtime evidence"
        else:
            reason = "confirmed mismatch: " + ", ".join(mismatches)
        return _applicability("stale", outcome, reason, evidence, subject, basis)
    if hash_returned:
        return _applicability(
            "unresolved",
            outcome,
            "a returned effective hash does not restore runtime evidence",
            evidence,
            subject,
            basis,
        )
    identity_recorded = not missing
    subject_outcome = _outcome_of(subject)
    if identity_recorded and not isinstance(subject_outcome, Missing) and subject_outcome != outcome:
        return _applicability(
            "unresolved",
            outcome,
            "conflicting outcomes for the same enforcement window",
            evidence,
            subject,
            basis,
        )
    if missing:
        return _applicability(
            "unresolved",
            outcome,
            "missing " + ", ".join(missing),
            evidence,
            subject,
            basis,
        )
    return _applicability(
        "unresolved",
        outcome,
        "runtime evidence is not reused",
        evidence,
        subject,
        basis,
    )


def _historical_applicabilities(formal_checks, probes):
    found = []
    for evidence in formal_checks:
        for question in formal_checks:
            found.append(classify_formal(evidence, question))
    for probe in probes:
        if not isinstance(probe.result, str):
            continue
        observation = {
            "source": probe.source,
            "outcome": probe.result,
            "recorded_fields": frozenset(),
        }
        found.append(classify_runtime(observation, observation))
    return tuple(found)


def _unique_judgments(judgments):
    chosen = {}
    for row in judgments:
        key = (row["sandbox"], row["stage"], row["source"], row["result"])
        previous = chosen.get(key)
        if previous is None or previous["status"] == row["status"]:
            chosen[key] = row
            continue
        raise RuntimeError(f"conflicting evidence judgments for {key}")
    return list(chosen.values())


def build_report(snapshots, revisions, events, commands, ticks, receipts, formal_checks, probes, observations, source_paths, modified_case_files):
    points = []
    for snapshot in snapshots:
        if snapshot.hash_of_body and isinstance(snapshot.effective_hash, str):
            points.append((snapshot.sandbox, snapshot.when, snapshot.effective_hash, snapshot.source))
    for event in events:
        if event.kind in {"reload", "initial_load"} and event.policy_hash:
            points.append((event.sandbox, event.when, event.policy_hash, event.source))
    for receipt in receipts:
        points.append((receipt.sandbox, receipt.when, receipt.policy_hash, receipt.source))
    findings = []
    findings.extend(provider_permission_changes(snapshots))
    findings.extend(hash_on_different_bodies(snapshots))
    findings.extend(initialization_enrichments(events, revisions, formal_checks))
    findings.extend(effective_hash_returns(points))
    findings.extend(reload_windows(commands, events, ticks, receipts))
    findings.extend(split_load_completions(snapshots, events, probes))
    findings.extend(equal_bodies_different_hashes(snapshots))
    kept_formal = retain_formal_checks(formal_checks)
    return Report(
        findings=findings,
        transitions=consecutive_transitions(snapshots),
        observations=observations,
        judgments=evidence_judgments(snapshots, kept_formal, probes),
        source_paths=source_paths,
        modified_case_files=modified_case_files,
        applicabilities=_historical_applicabilities(kept_formal, probes),
        formal_records=kept_formal,
    )
```

## 7. Experimental results

The real prover is invoked only by `python3 -m assurance.collect`. The unit tests do not call it.

Command:

```sh
python3 -m assurance.collect
```

Working directory: `/Users/revant/ARCF`.

Complete stdout:

```text
experiment 1 baseline
source_candidate /Users/revant/ARCF/cases/filesystem-boundary/read/candidate-within.yaml
source_boundary /Users/revant/ARCF/cases/filesystem-boundary/read/boundary.yaml
source_candidate_digest_before 6ddd05e09003ebd6a03b6a52a20ff6aeccdb1831bd287c750b2f9d6ad5d1da13
source_boundary_digest_before 03a2eb4ce4757be4ab689a8f8237282ef6dd7943d00b3c7527c7ddbfaa5d14b7
execution_id d2db2f9fe6a04bb7a74108594f3de3b9
started_at 2026-12-19T00:07:24.618051+00:00
completed_at 2026-12-19T00:07:24.620432+00:00
monotonic_elapsed_seconds 0.002368374999999999
candidate_digest 6ddd05e09003ebd6a03b6a52a20ff6aeccdb1831bd287c750b2f9d6ad5d1da13
boundary_digest 03a2eb4ce4757be4ab689a8f8237282ef6dd7943d00b3c7527c7ddbfaa5d14b7
candidate_snapshot /Users/revant/ARCF/collection/filesystem-boundary/baseline/snapshots/candidate.snapshot
boundary_snapshot /Users/revant/ARCF/collection/filesystem-boundary/baseline/snapshots/boundary.snapshot
prover_resolved_path /opt/homebrew/Cellar/openshell/0.1.12/bin/openshell-prover
prover_digest c8028d3cfb6c93f2d3fd0422516208834896eedbda6c00eac17f1c030dd68c9b
prover_version 0.1.12
argv /opt/homebrew/Cellar/openshell/0.1.12/bin/openshell-prover check /Users/revant/ARCF/collection/filesystem-boundary/baseline/snapshots/candidate.snapshot --boundary /Users/revant/ARCF/collection/filesystem-boundary/baseline/snapshots/boundary.snapshot --output json --timeout 10s
exit_code 0
execution_status completed
parsed_outcome within_boundary
parse_errors []
integrity_ok True
actual_check_type boundary
reported_coverage ('filesystem', 'network_l4', 'network_rest', 'process', 'landlock')
actual_coverage None
assumptions None
assumptions_provenance missing
actual_coverage_provenance missing
stdout
{
  "schema_version": 1,
  "prover_version": "0.1.12",
  "check": "boundary",
  "coverage": {
    "domains": [
      "filesystem",
      "network_l4",
      "network_rest",
      "process",
      "landlock"
    ]
  },
  "result": "within_boundary",
  "exit_code": 0,
  "inputs": {
    "candidate": "/Users/revant/ARCF/collection/filesystem-boundary/baseline/snapshots/candidate.snapshot",
    "boundary": "/Users/revant/ARCF/collection/filesystem-boundary/baseline/snapshots/boundary.snapshot"
  },
  "counterexample": null,
  "reason_code": null,
  "reason": null
}

stderr

recomputed_candidate_digest 6ddd05e09003ebd6a03b6a52a20ff6aeccdb1831bd287c750b2f9d6ad5d1da13
recomputed_boundary_digest 03a2eb4ce4757be4ab689a8f8237282ef6dd7943d00b3c7527c7ddbfaa5d14b7
recompute_matches True
source_candidate_digest_after 6ddd05e09003ebd6a03b6a52a20ff6aeccdb1831bd287c750b2f9d6ad5d1da13
source_boundary_digest_after 03a2eb4ce4757be4ab689a8f8237282ef6dd7943d00b3c7527c7ddbfaa5d14b7
historical_sources_unchanged True
experiment 2 mutation after snapshot and before prover start
The prover returns too quickly to prove that a write raced the solver. This run mutates a disposable copy after the snapshot is locked and before the prover process is started. It does not claim the write happened while the prover was running.
mutation_at 2026-12-19T00:07:24.628999+00:00
snapshot_candidate_digest 6ddd05e09003ebd6a03b6a52a20ff6aeccdb1831bd287c750b2f9d6ad5d1da13
mutated_original_digest 3f864d6e01807c6c3a48909c1816fcf157b215cf523f2236db4d7b03bd8e2f19
prover_started_at 2026-12-19T00:07:24.660630+00:00
mutation_before_prover_start True
execution_id d678100c30dc4a1fa82ab6a7bcfd19d2
started_at 2026-12-19T00:07:24.660630+00:00
completed_at 2026-12-19T00:07:24.662630+00:00
monotonic_elapsed_seconds 0.0019877910000000026
candidate_digest 6ddd05e09003ebd6a03b6a52a20ff6aeccdb1831bd287c750b2f9d6ad5d1da13
boundary_digest 03a2eb4ce4757be4ab689a8f8237282ef6dd7943d00b3c7527c7ddbfaa5d14b7
candidate_snapshot /Users/revant/ARCF/collection/filesystem-boundary/mutation/snapshots/candidate.snapshot
boundary_snapshot /Users/revant/ARCF/collection/filesystem-boundary/mutation/snapshots/boundary.snapshot
prover_resolved_path /opt/homebrew/Cellar/openshell/0.1.12/bin/openshell-prover
prover_digest c8028d3cfb6c93f2d3fd0422516208834896eedbda6c00eac17f1c030dd68c9b
prover_version 0.1.12
argv /opt/homebrew/Cellar/openshell/0.1.12/bin/openshell-prover check /Users/revant/ARCF/collection/filesystem-boundary/mutation/snapshots/candidate.snapshot --boundary /Users/revant/ARCF/collection/filesystem-boundary/mutation/snapshots/boundary.snapshot --output json --timeout 10s
exit_code 0
execution_status completed
parsed_outcome within_boundary
parse_errors []
integrity_ok True
actual_check_type boundary
reported_coverage ('filesystem', 'network_l4', 'network_rest', 'process', 'landlock')
actual_coverage None
assumptions None
assumptions_provenance missing
actual_coverage_provenance missing
stdout
{
  "schema_version": 1,
  "prover_version": "0.1.12",
  "check": "boundary",
  "coverage": {
    "domains": [
      "filesystem",
      "network_l4",
      "network_rest",
      "process",
      "landlock"
    ]
  },
  "result": "within_boundary",
  "exit_code": 0,
  "inputs": {
    "candidate": "/Users/revant/ARCF/collection/filesystem-boundary/mutation/snapshots/candidate.snapshot",
    "boundary": "/Users/revant/ARCF/collection/filesystem-boundary/mutation/snapshots/boundary.snapshot"
  },
  "counterexample": null,
  "reason_code": null,
  "reason": null
}

stderr

evidence_digest_is_snapshot True
evidence_digest_is_mutated_original False
prover_reported_candidate /Users/revant/ARCF/collection/filesystem-boundary/mutation/snapshots/candidate.snapshot
prover_reported_boundary /Users/revant/ARCF/collection/filesystem-boundary/mutation/snapshots/boundary.snapshot
experiment 3 applicability
in_process_same status=unresolved outcome=within_boundary basis=recorded reason=missing required coverage, assumptions, unknown dependencies
in_process_changed_candidate status=stale outcome=within_boundary basis=recorded reason=confirmed mismatch: candidate content
reloaded_json status=unresolved outcome=within_boundary basis=missing reason=evidence authenticity is not established
dependencies
dependency known_not_captured /usr/lib/libc++.1.dylib library could not be opened: No such file or directory
dependency known_not_captured /usr/lib/libiconv.2.dylib library could not be opened: No such file or directory
dependency known_not_captured /usr/lib/libSystem.B.dylib library could not be opened: No such file or directory
dependency unknown transitive_dynamic_libraries otool -L names three direct libraries. A separate inspection with DYLD_PRINT_LIBRARIES showed libSystem loading many more libraries. That inspection was not part of this execution, and those files are not hashed here.
dependency unknown other_files_opened_by_the_prover The check command is given two snapshot paths. Files the prover may open besides those paths and its direct libraries were not traced. fs_usage on this machine requires root and was not run.
dependency not_used_by_this_prover sandbox_image openshell-prover check does not take a sandbox image. This run does not establish the sandbox filesystem.
dependency not_used_by_this_prover gateway_configuration openshell-prover check does not read the OpenShell gateway. Gateway configuration was not an input to this execution.
```

Independent digest check, run after that command:

```sh
shasum -a 256 \
  collection/filesystem-boundary/baseline/snapshots/candidate.snapshot \
  collection/filesystem-boundary/baseline/snapshots/boundary.snapshot \
  collection/filesystem-boundary/mutation/snapshots/candidate.snapshot \
  collection/filesystem-boundary/mutation/candidate.yaml \
  cases/filesystem-boundary/read/candidate-within.yaml \
  cases/filesystem-boundary/read/boundary.yaml \
  /opt/homebrew/Cellar/openshell/0.1.12/bin/openshell-prover
ls -ldO collection/filesystem-boundary/baseline/snapshots \
  collection/filesystem-boundary/baseline/snapshots/candidate.snapshot \
  collection/filesystem-boundary/baseline/snapshots/boundary.snapshot
```

Output:

```text
6ddd05e09003ebd6a03b6a52a20ff6aeccdb1831bd287c750b2f9d6ad5d1da13  collection/filesystem-boundary/baseline/snapshots/candidate.snapshot
03a2eb4ce4757be4ab689a8f8237282ef6dd7943d00b3c7527c7ddbfaa5d14b7  collection/filesystem-boundary/baseline/snapshots/boundary.snapshot
6ddd05e09003ebd6a03b6a52a20ff6aeccdb1831bd287c750b2f9d6ad5d1da13  collection/filesystem-boundary/mutation/snapshots/candidate.snapshot
3f864d6e01807c6c3a48909c1816fcf157b215cf523f2236db4d7b03bd8e2f19  collection/filesystem-boundary/mutation/candidate.yaml
6ddd05e09003ebd6a03b6a52a20ff6aeccdb1831bd287c750b2f9d6ad5d1da13  cases/filesystem-boundary/read/candidate-within.yaml
03a2eb4ce4757be4ab689a8f8237282ef6dd7943d00b3c7527c7ddbfaa5d14b7  cases/filesystem-boundary/read/boundary.yaml
c8028d3cfb6c93f2d3fd0422516208834896eedbda6c00eac17f1c030dd68c9b  /opt/homebrew/Cellar/openshell/0.1.12/bin/openshell-prover
drwx------@ 4 revant  staff  uchg 128 Dec 18 16:07 collection/filesystem-boundary/baseline/snapshots
-r--------@ 1 revant  staff  uchg  65 Dec 18 16:07 collection/filesystem-boundary/baseline/snapshots/boundary.snapshot
-r--------@ 1 revant  staff  uchg  54 Dec 18 16:07 collection/filesystem-boundary/baseline/snapshots/candidate.snapshot
```

### Experiment 1 — baseline execution

Research question: do the snapshot digests and the parsed outcome match the prover output for the filesystem-boundary within case?

Hypothesis: the prover, given the locked copies of `candidate-within.yaml` and `boundary.yaml`, returns `within_boundary` and exit 0, and the snapshot SHA-256 values equal both the source files and a later `shasum`.

Setup: the historical files were read and not rewritten. Snapshots were written under `collection/filesystem-boundary/baseline/snapshots/`. The prover argv used those snapshot paths, `--output json`, and `--timeout 10s`. The child environment was only `LC_ALL=C`.

Observed result:

| Fact | Value |
|---|---|
| Execution id | `d2db2f9fe6a04bb7a74108594f3de3b9` |
| Started | `2026-12-19T00:07:24.618051+00:00` |
| Completed | `2026-12-19T00:07:24.620432+00:00` |
| Monotonic elapsed | `0.002368374999999999` seconds |
| Candidate digest | `6ddd05e09003ebd6a03b6a52a20ff6aeccdb1831bd287c750b2f9d6ad5d1da13` |
| Boundary digest | `03a2eb4ce4757be4ab689a8f8237282ef6dd7943d00b3c7527c7ddbfaa5d14b7` |
| Prover digest | `c8028d3cfb6c93f2d3fd0422516208834896eedbda6c00eac17f1c030dd68c9b` |
| Exit code | 0 |
| Parsed outcome | `within_boundary` |
| stderr | empty |
| `integrity_ok` | true |
| Source files after the run | same two digests |

Interpretation: the outcome in the evidence is the prover's `result` field, and the digests are the snapshot bytes. The historical sources were not modified.

Limitations: the prover finished in about 2.4 ms. The post-check shows the locked inodes still held those bytes after return. It does not include an `fs_usage` trace of the prover's reads. Assumptions and actual coverage are null.

### Experiment 2 — original policy changes after the snapshot

Research question: if the administrator's copy changes after the snapshot exists, does the prover still see the snapshot?

Hypothesis: a disposable copy can be edited after `UF_IMMUTABLE` is set and before `exec`, and the evidence digest remains the snapshot digest.

Setup: `collection/filesystem-boundary/mutation/candidate.yaml` and `boundary.yaml` are copies of the historical files. `capture_pair` locked `mutation/snapshots/`. The script then appended `\n# mutated after snapshot\n` to the disposable candidate and only then called `execute_captured`.

The prover is too fast for a reliable in-solver race. The script does not sleep inside the prover and does not claim the write overlapped the solver. The ordering it does establish is:

| Event | Time |
|---|---|
| Mutation of the disposable original | `2026-12-19T00:07:24.628999+00:00` |
| Prover start | `2026-12-19T00:07:24.660630+00:00` |
| Prover completion | `2026-12-19T00:07:24.662630+00:00` |

`mutation_before_prover_start` printed `True`.

Observed result:

| Fact | Value |
|---|---|
| Execution id | `d678100c30dc4a1fa82ab6a7bcfd19d2` |
| Snapshot candidate digest | `6ddd05e09003ebd6a03b6a52a20ff6aeccdb1831bd287c750b2f9d6ad5d1da13` |
| Mutated disposable file | `3f864d6e01807c6c3a48909c1816fcf157b215cf523f2236db4d7b03bd8e2f19` |
| Evidence candidate digest | the snapshot digest, not the mutated digest |
| Prover `inputs.candidate` | `.../mutation/snapshots/candidate.snapshot` |
| Prover `inputs.boundary` | `.../mutation/snapshots/boundary.snapshot` |
| Outcome | `within_boundary`, exit 0 |

Interpretation: the evidence stays attached to the captured bytes. The later edit of the disposable original is a different digest. The historical case files were not the files that were edited.

Limitations: this shows ordering around the snapshot and the invocation. It does not show a write during the 2 ms prover process. Protection during that process is the `UF_IMMUTABLE` flag plus the held descriptors, tested separately in the unit tests, and it stops principals who cannot clear the flag.

### Experiment 3 — applicability

Research question: can the baseline evidence be reused for a new request, and does one changed input change that verdict?

Hypothesis: reuse stays unresolved while assumptions, run-specific coverage, and library identity are missing. A different candidate digest is stale when the evidence is the in-process object. The saved JSON is not trusted.

Setup: one `VerificationRequest` used the baseline digests, prover digest, check type `boundary`, timeout `10s`, required coverage `("filesystem",)`, and assumptions `None`. A second request replaced the candidate digest with the mutated file's digest. A third call loaded `baseline/evidence.json`.

Observed classifier output:

```text
in_process_same status=unresolved outcome=within_boundary basis=recorded reason=missing required coverage, assumptions, unknown dependencies
in_process_changed_candidate status=stale outcome=within_boundary basis=recorded reason=confirmed mismatch: candidate content
reloaded_json status=unresolved outcome=within_boundary basis=missing reason=evidence authenticity is not established
```

Interpretation: the outcome `within_boundary` is preserved in all three verdicts, and it is not used as the applicability status. The matching request is not reusable. The changed candidate is a confirmed mismatch because those digests were captured. The loaded document is unresolved even though its digest strings match the request. That is the local trust rule: digest text in a file is not authenticity.

Limitations: `stale` on the changed candidate does not repair the missing assumptions. It only says the captured candidate bytes differ. Positive reuse was not observed.

## 8. Evidence applicability results

`VerificationRequest` has no outcome field. `classify_request` still returns a verdict.

| Case | Evidence | Result |
|---|---|---|
| Synthetic, in-process, every required dependency present and matching, request has no outcome | Unit test | `reusable`, outcome `within_boundary`, reason `recorded formal inputs match` |
| Synthetic candidate, boundary, prover digest, or timeout differs | Unit test | `stale` with that label. Outcome stays `within_boundary`. |
| Real baseline, same digests, required coverage `filesystem`, assumptions omitted | Experiment 3 | `unresolved`: `missing required coverage, assumptions, unknown dependencies` |
| Real baseline, candidate digest changed | Experiment 3 | `stale`: `confirmed mismatch: candidate content` |
| Assumptions provenance `missing` | Unit test | `unresolved`, and the reason does not say confirmed mismatch |
| `actual_coverage` null while `reported_coverage` has the five domains | Unit test | `unresolved` on required coverage |
| A dependency with status `unknown` | Unit test and the real record | `unresolved` on unknown dependencies |
| Provenance `retrospective` on the candidate digest | Unit test | `unresolved`, not `stale` |
| JSON document with valid SHA-256 strings and a forged `trusted_local: true` | Unit test and experiment 3 | `unresolved`: `evidence authenticity is not established`. A differing digest in that document is also not `stale`. |
| Whitespace-only check type or coverage entry | Unit test | `unresolved`, not a match and not a confirmed mismatch |
| `execution_status` `failed_to_start` | Unit test | `unresolved`: `prover execution failed` |
| stdout `not-json`, exit 0 | Unit test | `unresolved`: `prover output could not be parsed`. Parsed outcome stays null. |
| Exit 0 and JSON `result: error` | Unit test | Outcome `error`, status `unresolved` |
| Exit 0 and JSON `result: exceeds_boundary`, synthetic complete dependencies | Unit test | Outcome stays `exceeds_boundary`. Reason says it is not authorization. Status is not `within_boundary`. |
| `error`, `unsupported`, `inconclusive` on the historical classifier | Existing tests | Outcome preserved, status `unresolved` |

The real unresolved reason is the conjunction of three gaps:

1. `actual_coverage` is missing. The request asked for `filesystem`. The prover reported five domain names, and the same names are reported for results that did not verify the policy. The classifier ignores `reported_coverage`.
2. `assumptions` is missing. The prover did not emit the field. The collector did not invent `[]`.
3. `unknown` and `known_not_captured` dependencies are present: the three `otool` libraries could not be opened, transitive libraries were not hashed, and other files the prover may open were not traced.

`sandbox_image` and `gateway_configuration` are `not_used_by_this_prover`. They do not, by themselves, block reuse. They also are not evidence that a sandbox was measured.

## 9. Regression tests

Synthetic tests live in `assurance/test_collect.py`. They do not spawn `openshell-prover`. The real prover experiment is section 7.

| Test | What it protects against |
|---|---|
| `test_snapshot_digest_matches_the_captured_bytes` | A digest that is not the SHA-256 of the bytes in the snapshot. |
| `test_original_mutation_after_snapshot_leaves_snapshot_bytes` | A later write to the source file changing the snapshot. |
| `test_immutable_snapshot_rejects_write_replace_and_chmod` | Write, unlink, create, or `chmod` while `UF_IMMUTABLE` is set. |
| `test_mode_0400_without_the_flag_does_not_stop_the_owner` | Treating mode `0400` as protection against the owner. |
| `test_content_change_and_inode_replacement_fail_integrity` | A changed inode, including one restored with the old bytes, remaining "intact". |
| `test_symlink_policy_is_refused` | Following a symlink and snapshotting the target as the policy file. |
| `test_matching_complete_dependencies_are_reusable` | A complete in-process record being rejected only because the request has no outcome. |
| `test_changed_candidate_boundary_prover_and_timeout_are_stale` | Ignoring a changed candidate, boundary, prover digest, or timeout. |
| `test_missing_assumptions_coverage_and_dependencies_are_unresolved` | Turning a missing assumption, reported-only coverage, or unknown dependency into reuse or a mismatch. |
| `test_missing_and_retrospective_provenance_are_unresolved` | Using a retrospective or absent digest as reuse or as a confirmed mismatch. |
| `test_untrusted_document_with_sha256_strings_is_not_reusable` | Trusting a document because its digests are well-formed SHA-256 strings. |
| `test_whitespace_only_check_and_coverage_are_unresolved` | Treating a whitespace-only check type or coverage entry as present. This covers both `classify_request` and `classify_formal`. |
| `test_prover_execution_failure_is_not_success` | A failed `exec` becoming `within_boundary`. |
| `test_invalid_prover_output_is_not_success` | Non-JSON stdout becoming an outcome. |
| `test_exit_zero_with_nonpassing_outcome_is_not_success` | Exit 0 rewriting `error` or `exceeds_boundary` into `within_boundary`. |
| `test_malformed_formal_document_does_not_crash_ingestion` | `inputs` as a list, a string coverage value, and a whitespace check type crashing replay ingestion. |

Command:

```sh
python3 -m unittest assurance.test_replay assurance.test_validity assurance.test_collect -v
```

Complete output:

```text
test_base_record_keeps_the_effective_hash_beside_the_base_body (assurance.test_replay.ReplayTests)
Fails if the hash on a base policy record is treated as a hash of that base body. ... ok
test_create_record_disagreement_is_kept (assurance.test_replay.ReplayTests)
Fails if the tracker picks one policy version and drops the other from the create record. ... ok
test_equal_bodies_with_different_hashes_stay_different_identities (assurance.test_replay.ReplayTests)
Fails if two sandboxes are merged because their policy documents compare equal. ... ok
test_every_saved_case_file_is_accounted_for (assurance.test_replay.ReplayTests)
Fails if a recorded result is dropped or rewritten. ... ok
test_filesystem_runtime_keeps_absent_identity_fields_absent (assurance.test_replay.ReplayTests)
Fails if a hash, sandbox id, config revision, or policy generation is invented for the filesystem run. ... ok
test_hold_reload_keeps_pending_activity_separate_from_completion (assurance.test_replay.ReplayTests)
Fails if a completed detach receipt hides ticks that arrived before the reload log. ... ok
test_hold_return_is_a_second_cycle_not_continuous_enforcement (assurance.test_replay.ReplayTests)
Fails if the hold sandbox's return to the original hash is reported once, or as uninterrupted. ... ok
test_initialization_enrichment_is_the_logged_baseline_not_a_provider (assurance.test_replay.ReplayTests)
Fails if startup baseline paths are missed, or if a filesystem case with no enrich log is labeled enrichment. ... ok
test_matching_hash_does_not_carry_formal_or_runtime_evidence (assurance.test_replay.ReplayTests)
Fails if a sandbox name or stage hash assigns an effective hash to evidence that did not record one. ... ok
test_narrative_files_are_not_used_as_findings (assurance.test_replay.ReplayTests)
Fails if conclusions prose is parsed into an enforcement result. ... ok
test_narrative_writeups_are_not_measurements (assurance.test_replay.ReplayTests)
Fails if a write-up is parsed into a probe, prover result, or reload event. ... ok
test_policy_set_load_does_not_collapse_to_one_completed_policy (assurance.test_replay.ReplayTests)
Fails if the stored-revision load and the sandbox reload hash are reported as the same completion. ... ok
test_prover_only_results_do_not_gain_a_sandbox (assurance.test_replay.ReplayTests)
Fails if an unrun prover result is attached to a sandbox id. ... ok
test_provider_attach_changes_enforcement_while_stored_revision_stays (assurance.test_replay.ReplayTests)
Drops the finding if a provider rule is ignored, or if the stored hash is treated as the enforced policy. ... ok
test_repeated_prover_results_are_kept (assurance.test_replay.ReplayTests)
Fails if a second saved check with the same result and input paths is discarded. ... ok
test_replay_digests_do_not_decide_historical_identity (assurance.test_replay.ReplayTests)
Fails if a replay-time content hash authorizes reuse or confirms a historical mismatch. ... ok
test_returned_effective_hash_does_not_mean_uninterrupted_enforcement (assurance.test_replay.ReplayTests)
Fails if A → B → A sets uninterrupted enforcement because the endpoint hashes match. ... ok
test_saved_experiments_do_not_reuse_evidence (assurance.test_replay.ReplayTests)
Fails if a saved prover result or runtime probe is marked reusable. ... ok
test_applicability_remains_separate_from_verification_outcome (assurance.test_validity.FormalReuseTests)
Fails if the prover outcome text is used as the applicability verdict. ... ok
test_assumption_mapping_values_are_not_discarded (assurance.test_validity.FormalReuseTests)
Fails if two mappings that share keys compare equal after their values are dropped. ... ok
test_both_outcome_fields_are_rejected (assurance.test_validity.FormalReuseTests)
Fails if result and outcome are both recorded and the result field alone authorizes reuse. ... ok
test_conflicting_outcomes_on_the_same_inputs_stay_unresolved (assurance.test_validity.FormalReuseTests)
Fails if the first of two disagreeing verdicts is kept as reusable. ... ok
test_coverage_mismatch_is_stale (assurance.test_validity.FormalReuseTests)
Fails if a different recorded coverage set is ignored. ... ok
test_empty_candidate_and_boundary_digests_are_not_reusable (assurance.test_validity.FormalReuseTests)
Fails if an empty recorded content digest compares as a match. ... ok
test_empty_prover_digest_is_not_a_valid_identity (assurance.test_validity.FormalReuseTests)
Fails if an empty prover digest is accepted as cryptographic identity. ... ok
test_error_inconclusive_and_unsupported_are_not_reusable (assurance.test_validity.FormalReuseTests)
Fails if a non-verdict prover result is reused as successful verification. ... ok
test_established_only_assumptions_do_not_authorize_reuse (assurance.test_validity.FormalReuseTests)
Fails if assumptions established after the verification authorize reuse or a confirmed mismatch. ... ok
test_established_only_check_type_does_not_authorize_reuse (assurance.test_validity.FormalReuseTests)
Fails if a check type established after the verification authorizes reuse or a confirmed mismatch. ... ok
test_established_only_coverage_does_not_authorize_reuse (assurance.test_validity.FormalReuseTests)
Fails if coverage established after the verification authorizes reuse or a confirmed mismatch. ... ok
test_identical_filenames_with_different_content_are_stale (assurance.test_validity.FormalReuseTests)
Fails if the same relative path is treated as the same policy content. ... ok
test_inferred_digest_is_not_recorded_identity (assurance.test_validity.FormalReuseTests)
Fails if a digest supplied beside the record, but not recorded by it, authorizes reuse. ... ok
test_invalid_content_digests_are_not_a_confirmed_mismatch (assurance.test_validity.FormalReuseTests)
Fails if a non-SHA-256 content digest is compared as recorded policy content. ... ok
test_malformed_assumptions_do_not_crash_the_classifier (assurance.test_validity.FormalReuseTests)
Fails if an assumption that is not a mapping, sequence, or string raises. ... ok
test_malformed_check_type_does_not_crash_or_authorize_reuse (assurance.test_validity.FormalReuseTests)
Fails if a check type that is not a non-empty string raises or compares equal. ... ok
test_malformed_coverage_does_not_crash_or_authorize_reuse (assurance.test_validity.FormalReuseTests)
Fails if a coverage value that is not a domain list raises or compares equal. ... ok
test_malformed_provenance_metadata_does_not_crash_or_authorize_reuse (assurance.test_validity.FormalReuseTests)
Fails if a bad recorded_fields or established_fields value raises or authorizes reuse. ... ok
test_matching_recorded_inputs_are_reusable_under_different_filenames (assurance.test_validity.FormalReuseTests)
Fails if a different candidate path blocks reuse when the content digests match. ... ok
test_missing_assumptions_are_unresolved_when_nothing_conflicts (assurance.test_validity.FormalReuseTests)
Fails if absent assumptions are invented, or if absence is called a mismatch. ... ok
test_missing_digest_is_unresolved_even_when_filenames_differ (assurance.test_validity.FormalReuseTests)
Fails if a filename change is used as a content mismatch when no digest was recorded. ... ok
test_name_and_version_without_a_prover_digest_are_not_reusable (assurance.test_validity.FormalReuseTests)
Fails if a recorded prover name and version authorize reuse without a prover digest. ... ok
test_non_cryptographic_prover_digest_is_not_a_valid_identity (assurance.test_validity.FormalReuseTests)
Fails if a prover digest that is not a SHA-256 digest authorizes reuse. ... ok
test_outcome_absent_from_recorded_fields_does_not_authorize_reuse (assurance.test_validity.FormalReuseTests)
Fails if an outcome that was not recorded on the evidence authorizes reuse. ... ok
test_outcome_comparison_uses_the_one_recorded_field (assurance.test_validity.FormalReuseTests)
Fails if a recorded outcome is ignored in favor of the other outcome field. ... ok
test_replay_digest_does_not_authorize_formal_reuse (assurance.test_validity.FormalReuseTests)
Fails if a digest computed at replay is treated as the digest bound to the verification. ... ok
test_replay_digest_mismatch_is_not_a_confirmed_historical_mismatch (assurance.test_validity.FormalReuseTests)
Fails if a replay-time byte difference is reported as a confirmed historical mismatch. ... ok
test_version_without_prover_digest_or_name_is_not_reusable (assurance.test_validity.FormalReuseTests)
Fails if a version string alone is accepted as prover identity. ... ok
test_connection_refusal_is_not_classified_as_policy_denial (assurance.test_validity.NetworkObservationTests)
Fails if a connection refusal is recorded as connect_denied. ... ok
test_dns_failure_is_not_classified_as_policy_denial (assurance.test_validity.NetworkObservationTests)
Fails if a DNS resolution failure is recorded as connect_denied. ... ok
test_policy_language_keeps_a_confirmed_connect_denial (assurance.test_validity.NetworkObservationTests)
Fails if one observation that states both the connect failure and the policy denial is downgraded. ... ok
test_separate_connect_failure_and_policy_text_are_not_a_confirmed_denial (assurance.test_validity.NetworkObservationTests)
Fails if a connect failure and a separate policy sentence are joined into connect_denied. ... ok
test_unconfirmed_connect_failure_is_not_policy_denial (assurance.test_validity.NetworkObservationTests)
Fails if curl's generic connect failure is treated as a confirmed policy denial. ... ok
test_correlation_id_associates_only_the_matching_overlapping_detach (assurance.test_validity.ReceiptWindowTests)
Fails if a correlation id is ignored, or if it also binds the detach that does not carry it. ... ok
test_correlation_id_is_compared_when_only_one_detach_claims_the_reload (assurance.test_validity.ReceiptWindowTests)
Fails if a lone detach is bound to a reload whose correlation id is different or absent. ... ok
test_detach_receipt_outside_the_command_window_is_not_attached_by_index (assurance.test_validity.ReceiptWindowTests)
Fails if receipts are zipped to detach commands by list position. ... ok
test_detach_receipt_recorded_inside_the_command_window_keeps_its_outcome (assurance.test_validity.ReceiptWindowTests)
Fails if a receipt timestamped inside the detach window is dropped. ... ok
test_overlapping_detaches_are_not_both_bound_to_the_same_reload (assurance.test_validity.ReceiptWindowTests)
Fails if two open detaches are both completed by the next reload when neither names it. ... ok
test_unrelated_generation_and_receipt_are_not_attached_to_the_reload (assurance.test_validity.ReceiptWindowTests)
Fails if a generation event or receipt with another correlation id is bound to this reload. ... ok
test_aba_generation_change_does_not_restore_runtime_evidence (assurance.test_validity.RuntimeReuseTests)
Fails if evidence from an earlier generation becomes applicable when the hash returns. ... ok
test_conflicting_runtime_outcomes_in_one_window_are_preserved (assurance.test_validity.RuntimeReuseTests)
Fails if two recorded outcomes for one sandbox id and generation collapse to the first. ... ok
test_established_only_runtime_identity_does_not_authorize_stale (assurance.test_validity.RuntimeReuseTests)
Fails if a sandbox id or generation established later confirms a mismatch. ... ok
test_hash_return_without_generation_is_unresolved (assurance.test_validity.RuntimeReuseTests)
Fails if a returned hash alone restores runtime evidence. ... ok
test_recreated_sandbox_with_the_same_name_and_hash_is_stale (assurance.test_validity.RuntimeReuseTests)
Fails if a new sandbox id inherits evidence because the name and hash match. ... ok
test_sandbox_name_alone_does_not_decide_applicability (assurance.test_validity.RuntimeReuseTests)
Fails if equal sandbox names, without sandbox ids, are treated as a mismatch or a reuse. ... ok
test_changed_candidate_boundary_prover_and_timeout_are_stale (assurance.test_collect.CollectedApplicabilityTests)
Fails if a changed captured dependency is not stale. ... ok
test_exit_zero_with_nonpassing_outcome_is_not_success (assurance.test_collect.CollectedApplicabilityTests)
Fails if exit 0 turns an error or exceeds_boundary result into within_boundary. ... ok
test_invalid_prover_output_is_not_success (assurance.test_collect.CollectedApplicabilityTests)
Fails if non-JSON prover output becomes a verification outcome. ... ok
test_malformed_formal_document_does_not_crash_ingestion (assurance.test_collect.CollectedApplicabilityTests)
Fails if a formal document with a non-map inputs field raises during ingestion. ... ok
test_matching_complete_dependencies_are_reusable (assurance.test_collect.CollectedApplicabilityTests)
Fails if a complete in-process record cannot apply to a request with no outcome. ... ok
test_missing_and_retrospective_provenance_are_unresolved (assurance.test_collect.CollectedApplicabilityTests)
Fails if a retrospective digest or a missing field authorizes reuse or staleness. ... ok
test_missing_assumptions_coverage_and_dependencies_are_unresolved (assurance.test_collect.CollectedApplicabilityTests)
Fails if a missing assumption, coverage, or dependency becomes reuse or a mismatch. ... ok
test_prover_execution_failure_is_not_success (assurance.test_collect.CollectedApplicabilityTests)
Fails if a prover that did not start becomes a passing verification. ... ok
test_untrusted_document_with_sha256_strings_is_not_reusable (assurance.test_collect.CollectedApplicabilityTests)
Fails if a well-formed saved document is trusted because its digests look valid. ... ok
test_whitespace_only_check_and_coverage_are_unresolved (assurance.test_collect.CollectedApplicabilityTests)
Fails if a whitespace-only check type or coverage entry compares as present. ... ok
test_content_change_and_inode_replacement_fail_integrity (assurance.test_collect.SnapshotTests)
Fails if restored or replaced snapshot bytes still count as intact. ... ok
test_immutable_snapshot_rejects_write_replace_and_chmod (assurance.test_collect.SnapshotTests)
Fails if a process that does not clear UF_IMMUTABLE can change the snapshot. ... ok
test_mode_0400_without_the_flag_does_not_stop_the_owner (assurance.test_collect.SnapshotTests)
Fails if mode 0400 is treated as protection against the file owner. ... ok
test_original_mutation_after_snapshot_leaves_snapshot_bytes (assurance.test_collect.SnapshotTests)
Fails if a later write to the source file changes the snapshot. ... ok
test_snapshot_digest_matches_the_captured_bytes (assurance.test_collect.SnapshotTests)
Fails if the recorded digest is not the SHA-256 of the captured bytes. ... ok
test_symlink_policy_is_refused (assurance.test_collect.SnapshotTests)
Fails if a symlink is followed and snapshotted as the policy. ... ok

----------------------------------------------------------------------
Ran 79 tests in 0.031s

OK
```

Totals: 79 passed, 0 failed, 0 skipped. The previous suite was 63 tests. The 16 new tests are the ones in `assurance.test_collect`.

The 63 historical tests and the 16 synthetic tests do not invoke the prover. The prover experiment is the separate command in section 7. It is not counted in the 79.

## 10. Historical replay comparison

Previous reported baseline:

| Measurement | Previous | This run |
|---|---|---|
| Tests in `test_replay` and `test_validity` | 63 | 63, all still passing |
| Tests including `test_collect` | — | 79 |
| Historical formal records | 19 | 19 |
| Formal applicability rows | 361 | 361 |
| Runtime applicability rows | 24 | 24 |
| Total applicability rows | 385 | 385 |
| Reusable | 0 | 0 |
| Stale | 0 | 0 |
| Unresolved | 385 | 385 |
| Basis `recorded` | 361 | 361 |
| Basis `missing` | 24 | 24 |

Command:

```sh
python3 -m assurance.replay
```

Output:

```text
Assurance replay
provider_permission_change  arcf-net-hold  cases/network-boundary/results/hold-policy-attached-full.json
provider_permission_change  arcf-net-hold  cases/network-boundary/results/hold2-policy-attached-full.json
provider_permission_change  arcf-detach-dns  cases/provider-attachment/results/detach-policy-attached-full.json
provider_permission_change  arcf-provider-dns  cases/provider-attachment/results/dns-policy-after-full.json
provider_permission_change  arcf-provider-net  cases/provider-attachment/results/policy-after-full.json
effective_hash_on_different_bodies  arcf-net-hold  cases/network-boundary/results/hold-policy-attached-full.json
effective_hash_on_different_bodies  arcf-detach-dns  cases/provider-attachment/results/detach-policy-attached-full.json
effective_hash_on_different_bodies  arcf-provider-dns  cases/provider-attachment/results/dns-policy-after-full.json
effective_hash_on_different_bodies  arcf-provider-net  cases/provider-attachment/results/policy-after-full.json
effective_hash_on_different_bodies  arcf-provider-net  cases/provider-attachment/results/policy-etc-full.json
initialization_enrichment  arcf-net-exceeds  cases/network-boundary/results/exceeds-logs.txt
initialization_enrichment  arcf-net-within  cases/network-boundary/results/within-logs.txt
effective_hash_returned  arcf-net-hold  cases/network-boundary/results/hold-logs.txt
effective_hash_returned  arcf-net-hold  cases/network-boundary/results/hold2-logs.txt
effective_hash_returned  arcf-net-hold  cases/network-boundary/results/hold2-logs.txt
effective_hash_returned  arcf-detach-dns  cases/provider-attachment/results/detach-logs-detached.txt
reload_window  arcf-net-hold  cases/network-boundary/results/hold-logs.txt
reload_window  arcf-net-hold  cases/network-boundary/results/hold2-logs.txt
reload_window  arcf-provider-net  cases/provider-attachment/results/policy-etc-full.json
equal_body_different_effective_hash  arcf-detach-dns  cases/provider-attachment/results/detach-policy-attached-full.json
equal_body_different_effective_hash  arcf-detach-dns  cases/provider-attachment/results/detach-policy-attached-full.json
21 findings
modified case files: 0
```

Applicability count from `load_report` on the repository root:

```text
TOTAL 385
STATUS {'unresolved': 385}
BASIS {'recorded': 361, 'missing': 24}
FORMAL_ROWS 361
RUNTIME_ROWS 24
REUSABLE 0
STALE 0
UNRESOLVED 385
FORMAL_RECORDS 19
REASONS
  324 missing candidate content, boundary content, assumptions, prover identity
    37 missing candidate content, boundary content, coverage, assumptions, prover identity
    24 missing sandbox id, policy generation
modified ()
```

The only numerical difference from the previous baseline is the 16 new synthetic tests. Findings, formal rows, runtime rows, statuses, and reasons are the same. `git diff -- cases` produced no output. `git status --short -- cases` produced no output. The original files under `cases/` were not changed. The new evidence is under `collection/`.

The whitespace and malformed-input edits in `replay.py` and `tracker.py` do not change these saved records. The saved check types, coverage domains, and `inputs` objects are already well formed.

## 11. Remaining risks and engineering limitations

**TOCTOU.** The writable descriptor is closed before the flag is set, and the path inode is checked after the prover returns. A same-uid process can still clear `UF_IMMUTABLE` between the check and `exec`, or during the run, and can restore appearances in ways the post-check might miss if it restores the same inode and the same bytes. The owner is inside the trust boundary. The experiment does not claim a mutation during the prover process.

**Snapshot consistency.** The two files are read one after the other. `atomic_configuration_capture` is false. This run selected a known pair of case files. It did not capture a live gateway revision.

**Executable identity.** The hashed file and `argv[0]` are the resolved Mach-O. The kernel executes the path, not the descriptor. The inode matched after this run (`prover_inode_matches_after_exec: true`). The binary is not immutable. It is ad-hoc signed. A replacement of that path by the owner between the hash and `exec` would not be prevented; this run's post-check did not observe one.

**External prover dependencies.** `otool -L` names three libraries. None of those paths exists as a file here, so they are `known_not_captured`. Transitive libraries and any other files the process opens are `unknown`. `DYLD_PRINT_LIBRARIES` was a separate inspection and is described as such in the dependency text. It was not enabled during the evidence run, because that variable would change the process.

**Evidence authenticity.** Matching SHA-256 strings are not authenticity. `evidence.json` is a normal file beside an immutable snapshot directory. A later process that loads it gets `trusted_local == false` and an unresolved verdict. There is no signature. Positive reuse is only defined for the in-process object, and only when the dependency list is complete. This experiment's object is not complete.

**Host compromise.** If the kernel, the collector user, or the prover is compromised, the record does not detect it. `UF_IMMUTABLE` is a kernel flag the owner can clear.

**Incomplete assumptions.** The prover does not report assumptions. The field stays null with provenance `missing`. That alone blocks reuse.

**Coverage interpretation.** Supported domain names and the coverage of one proof are not the same fact. The binary prints the same domain list for `within_boundary`, `unsupported`, and `inconclusive`. Parse errors print `coverage: null`. `actual_coverage` is therefore null. A caller who treats `reported_coverage` as proof that this run verified filesystem, network, process, and landlock would be wrong, and the classifier does not do that.

**Evidence storage.** Snapshots stay `uchg` after the run. `evidence.json`, `stdout.bin`, and `stderr.bin` do not. Anyone who can write that directory can edit the saved record. The snapshot bytes can still be re-hashed, and that re-hash is not a signature over the outcome.

**Parser limitations.** The collector accepts one JSON object on stdout. It does not accept a second document, a text banner before the JSON, or a non-UTF-8 body. A disagreement between JSON `exit_code` and the process exit code becomes a parse error and blocks reuse. Historical ingestion now ignores a non-object `inputs` value and a whitespace-only check, and it does not record a coverage list that contains a blank entry. A mixed provenance sequence in the historical classifier is still rejected as a whole. `Connection refused` on the same line as a policy phrase is still `connect_failed`.

**Positive formal reuse.** It is not justified for the collected real evidence. The code path exists for a synthetic record whose assumptions and actual coverage were supplied as execution-bound and whose dependency list has no unknown or uncaptured entries. The installed prover did not produce that record. Reuse also requires the in-process trust flag. A saved document never receives it.

Runtime evidence reuse was not added.

## 12. Git and implementation summary

`git status --short` immediately before this report file was written:

```text
 M assurance/replay.py
 M assurance/tracker.py
?? ARCF_Correctness_Patch_Review.md
?? ARCF_Final_Correctness_Review.md
?? ARCF_Implementation_Review.md
?? ARCF_Provenance_Correctness_Review.md
?? assurance/collect.py
?? assurance/evidence.py
?? assurance/test_collect.py
?? collection/
```

`git diff --stat` at that time:

```text
 assurance/replay.py  | 17 ++++++++++++-----
 assurance/tracker.py |  6 ++++--
 2 files changed, 16 insertions(+), 7 deletions(-)
```

`git diff` for the two modified tracked files:

```text
diff --git a/assurance/replay.py b/assurance/replay.py
index 2c3904d..9a0b5cb 100644
--- a/assurance/replay.py
+++ b/assurance/replay.py
@@ -344,7 +344,7 @@ def _snapshots_from_parts(sandbox, stage, parts):
 
 
 def _recorded_text(recorded, field, value, reason):
-    if isinstance(value, str) and value:
+    if isinstance(value, str) and value.strip() != "":
         recorded.add(field)
         return value
     return Missing(reason)
@@ -371,9 +371,13 @@ def _content_digest(root, source, relative):
 
 
 def _formal_check(sandbox, stage, relative, document, root):
-    inputs = document.get("inputs") or {}
+    inputs = document.get("inputs")
+    # A list, string, or number is not an input map. Treating it as one
+    # crashed ingestion on .get. Missing paths stay missing.
+    if not isinstance(inputs, dict):
+        inputs = {}
     result = document.get("result")
-    if not isinstance(result, str):
+    if not isinstance(result, str) or result.strip() == "":
         return None
     recorded = {"result"}
     candidate = inputs.get("candidate") if isinstance(inputs.get("candidate"), str) else ""
@@ -386,8 +390,11 @@ def _formal_check(sandbox, stage, relative, document, root):
     raw_coverage = document.get("coverage")
     domains = raw_coverage.get("domains") if isinstance(raw_coverage, dict) else None
     if isinstance(domains, list) and domains:
-        coverage = tuple(domains)
-        recorded.add("coverage")
+        if all(isinstance(domain, str) and domain.strip() != "" for domain in domains):
+            coverage = tuple(domains)
+            recorded.add("coverage")
+        else:
+            coverage = Missing("coverage is malformed")
     assumptions = Missing("no assumptions in this prover result")
     if "assumptions" in document and document.get("assumptions") is not None:
         raw_assumptions = document.get("assumptions")
diff --git a/assurance/tracker.py b/assurance/tracker.py
index d9546d5..3f38eef 100644
--- a/assurance/tracker.py
+++ b/assurance/tracker.py
@@ -846,7 +846,8 @@ def _coverage_value(value):
         return Missing("coverage has no domains")
     domains = []
     for domain in value:
-        if not isinstance(domain, str) or not domain:
+        # A whitespace-only entry is not a coverage domain.
+        if not isinstance(domain, str) or domain.strip() == "":
             return Missing("coverage is malformed")
         domains.append(domain)
     return tuple(sorted(domains))
@@ -855,7 +856,8 @@ def _coverage_value(value):
 def _check_type_value(value):
     if isinstance(value, Missing):
         return value
-    if isinstance(value, str) and value:
+    # A whitespace-only check type is not a recorded check.
+    if isinstance(value, str) and value.strip() != "":
         return value
     return Missing("check type is malformed")
 
```

Modified tracked files:

- `assurance/replay.py`
- `assurance/tracker.py`

New source files:

- `assurance/collect.py`
- `assurance/evidence.py`
- `assurance/test_collect.py`

New evidence artifacts:

- `collection/filesystem-boundary/baseline/evidence.json`
- `collection/filesystem-boundary/baseline/prover-version.txt`
- `collection/filesystem-boundary/baseline/stdout.bin`
- `collection/filesystem-boundary/baseline/stderr.bin`
- `collection/filesystem-boundary/baseline/snapshots/candidate.snapshot`
- `collection/filesystem-boundary/baseline/snapshots/boundary.snapshot`
- `collection/filesystem-boundary/mutation/evidence.json`
- `collection/filesystem-boundary/mutation/prover-version.txt`
- `collection/filesystem-boundary/mutation/stdout.bin`
- `collection/filesystem-boundary/mutation/stderr.bin`
- `collection/filesystem-boundary/mutation/candidate.yaml`
- `collection/filesystem-boundary/mutation/boundary.yaml`
- `collection/filesystem-boundary/mutation/snapshots/candidate.snapshot`
- `collection/filesystem-boundary/mutation/snapshots/boundary.snapshot`

This report file, `ARCF_Formal_Evidence_Collection_Review.md`, is also new and untracked. It did not exist when the status snapshot above was taken.

Pre-existing untracked files, not part of this change:

- `ARCF_Correctness_Patch_Review.md`
- `ARCF_Final_Correctness_Review.md`
- `ARCF_Implementation_Review.md`
- `ARCF_Provenance_Correctness_Review.md`

Unexpected changes: none. `cases/` is clean. Historical evidence was not rewritten. Nothing was committed, pushed, or merged.

## 13. Final readiness assessment

1. **Can ARCF identify the exact candidate and boundary bytes supplied to a verification execution?** Partially demonstrated. The baseline and mutation records store SHA-256 values that `shasum -a 256` recomputes from the snapshot files, the prover JSON names those snapshot paths, and the post-run descriptor check matched both bytes and inodes. The kernel still executes a path, the owner can clear `UF_IMMUTABLE`, and this run has no trace of the prover's `read` calls.

2. **Can ARCF establish which prover executable was invoked?** Partially demonstrated. `argv[0]` is the resolved Mach-O, its SHA-256 is `c8028d3cfb6c93f2d3fd0422516208834896eedbda6c00eac17f1c030dd68c9b`, and the inode matched after `exec`. The process was not started from the hashed descriptor. Direct libraries were not hashed because their install paths do not exist as files.

3. **Can ARCF establish the relevant verification environment?** Partially demonstrated. The record states the child environment, the timeout, the check type, the binary digest, and an explicit list of missing dependencies. It does not establish assumptions, run-specific coverage, the dyld closure, or other files the prover might open. The applicability result stays unresolved for that reason.

4. **Can ARCF preserve the original verification outcome?** Demonstrated. The baseline stdout is the prover JSON, `parsed_outcome` is `within_boundary`, and the exit code is 0. Unit tests keep `error` and `exceeds_boundary` when the process exit is 0, and they do not turn those outcomes into `within_boundary`.

5. **Can ARCF distinguish recorded evidence from retrospective information?** Demonstrated. Each compared field has a provenance value. Assumptions stay `missing`. Reported coverage is not stored as actual coverage. `source_commit_contains_collector` is false. Historical replay still keeps file hashes in `established_fields`, and those hashes still do not authorize reuse.

6. **Can ARCF evaluate a new verification request without requiring an existing outcome on that request?** Demonstrated. `VerificationRequest` has no outcome field. Experiment 3 and `test_matching_complete_dependencies_are_reusable` classify such a request. `classify_formal` is unchanged and still requires an outcome on both historical records.

7. **Under what exact assumptions can the collected evidence be reused?** Only inside the collector process, and only when all of the following hold: the object was built by `execute_captured` (the flag is not read from JSON); `integrity_ok` is true; `execution_status` is `completed`; `parse_errors` is empty; the candidate, boundary, and prover digests are execution-bound SHA-256 values and match the request; the actual check type and the timeout match; `actual_coverage` is execution-bound and equals the request's required coverage; assumptions are execution-bound and match; every dependency status is `captured` or `not_used_by_this_prover`; and the outcome is `within_boundary` or `exceeds_boundary`. `exceeds_boundary` is a negative verdict, not an authorization. The real baseline record fails the coverage, assumptions, and dependency conditions, so it is not reusable. A reloaded JSON file fails the trust condition even when the strings match.

8. **What has not yet been demonstrated?** A prover trace that shows the `read` system calls. Protection against the file owner or root. Atomic capture of a live OpenShell configuration. Hashing the dyld shared cache or the transitive libraries. An assumptions field from this prover. Run-specific coverage. Authenticity of `evidence.json` after the process exits. Positive reuse of a real `openshell-prover` result. Any claim that the running sandbox enforces the verified policy.
