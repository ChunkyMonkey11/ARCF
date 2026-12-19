# ARCF verification dependency research

This report records an investigation of the dependencies that can change an OpenShell policy-prover result, and one narrow correction to `classify_request`. No dependency-tracking framework was built. Nothing was committed, pushed, or merged.

## 1. Executive summary

ARCF can record the SHA-256 of the candidate policy, the boundary policy, and the prover file it opened. It can record the child environment it asked the kernel to pass, the check name, the timeout, the prover's stdout, and the prover's result string. Those measurements do not yet identify the executable the kernel ran, the shared libraries that executable used, the files it may have opened besides the two policies, the coverage of that particular check, or the assumptions under which the result is valid.

The installed prover is `openshell-prover` 0.1.12, a dynamically linked arm64 Mach-O. Its published release archive and the Homebrew file have the same SHA-256. Z3 is inside that file. The dynamic linker still loads `libc++`, `libiconv`, and `libSystem` from the dyld shared cache, where those install names are not regular files. `DYLD_PRINT_LIBRARIES` also printed hundreds of other shared-cache images. The prover's undefined-symbol table does not reference those extra images, and this run did not show that they affect the SMT result. A loaded image is not, by itself, a semantic dependency.

`coverage.domains` is a fixed five-name list attached to completed checks. The invalid-input result omits it. The v0.1.12 containment source uses one static domain array. That list is the prover's model. It is not the set of obligations discharged for one pair of policies. The JSON result has no assumptions field. The v0.1.12 prover page does not use the word "assumption". Documented limits exist, and an absent field does not show that no assumptions exist.

A disposable path-replacement experiment showed that hashing a resolved path and later executing that path can run different bytes. Replacing only a symlink left an execution of the already resolved path unchanged. `os.fexecve` is not available in the Python on this machine, and `man fexecve` has no entry. The smallest reliable binding that fits the existing trust model is to copy the prover bytes into the same immutable snapshot directory ARCF already uses for policies, hash that copy, and execute the copy.

Positive reuse of a real prover result remains unjustified. The saved baseline record is unresolved because actual coverage, assumptions, and several environment dependencies are missing. Matching hashes do not authenticate the record.

`classify_request` did crash on evidence that was not a `VerificationEvidence` object, because it read `parsed_outcome` first. That read now happens after the type check. Malformed evidence returns `unresolved` and does not become `reusable`. The historical replay is unchanged: 385 unresolved rows, 0 reusable, 0 stale, and `cases/` is unmodified.

The next implementation should bind the executed prover bytes and should leave actual coverage, assumptions, and the shared cache explicitly missing. It should not start a container, and it should not treat the static domain list as run coverage.

## 2. Environment and repository baseline

| Item | Value |
|---|---|
| Repository | `ChunkyMonkey11/ARCF` |
| Branch | `dev/evidence-validity`, tracking `origin/dev/evidence-validity` |
| Commit | `0851e43df23192ceecc5b7bb88ac4d9a0d7521f2` |
| Operating system | macOS 26.6.2, build 25G83 |
| Kernel | Darwin 25.6.0, `RELEASE_ARM64_T8142` |
| Architecture | `arm64` |
| Python | 3.9.6 |
| OpenShell | 0.1.12 (`openshell --version`) |
| Prover | `openshell-prover 0.1.12` |
| Prover path | `/opt/homebrew/Cellar/openshell/0.1.12/bin/openshell-prover` |
| Prover SHA-256 | `c8028d3cfb6c93f2d3fd0422516208834896eedbda6c00eac17f1c030dd68c9b` |
| Release archive SHA-256 | `3803eab0272f3613de84fd1b74b66fd3aa894cc07a05269ea7938318a7f2f50a` |

The archive SHA-256 is the value in the Homebrew formula resource `openshell-prover`. The extracted `openshell-prover` member has the same SHA-256 as the Cellar file. That match identifies the installed file with the published v0.1.12 artifact. It does not identify the file that will be executed on a later run.

Git status at the start of this investigation already contained the evidence-collection work: modifications to `assurance/replay.py` and `assurance/tracker.py`, and untracked `assurance/collect.py`, `assurance/evidence.py`, `assurance/test_collect.py`, `collection/`, and the earlier review drafts. This investigation preserved those files. It changed `classify_request` and added one regression test. It added this report. It did not modify `cases/` or `collection/`.

System Integrity Protection is enabled. Passwordless `sudo` is not available. `ldd`, `readelf`, and `strace` are not installed. `otool`, `dtruss`, `dtrace`, and `fs_usage` are installed. `dtruss` and `fs_usage` could not observe the prover, as recorded in section 7.

## 3. Current evidence collector assessment

`assurance/collect.py` copies the candidate and the boundary into a new directory, sets the macOS user-immutable flag on both files and on the directory, and passes those snapshot paths to the prover. It hashes each snapshot from a read-only descriptor. The original policy files are not held locked. The collector's own text says the file owner and root can clear the flag, and that the host kernel and the collector user are trusted for this mechanism.

`resolve_prover` discovers `openshell-prover` with `shutil.which`, resolves it with `os.path.realpath`, opens that path with `O_RDONLY | O_NOFOLLOW`, and hashes the descriptor. `execute_captured` then calls `subprocess.run` with the resolved path as `argv[0]`. The child environment is only `LC_ALL=C`. After the process returns, the collector compares the path's inode with the inode observed at hash time.

The baseline record at `collection/filesystem-boundary/baseline/evidence.json` therefore establishes, for that one execution:

- The candidate and boundary snapshot digests, and a post-run check that the held descriptors still saw those bytes.
- The discovered symlink, the resolved Mach-O path, and the SHA-256 read from the Mach-O before `exec`.
- The argv that was passed, the timeout `10s`, and the requested check name `boundary`.
- The prover JSON, the parsed outcome `within_boundary`, and exit code 0.
- The child environment the parent constructed.
- Direct libraries as `known_not_captured`, because their install paths did not open.
- Transitive libraries and other opened files as `unknown`.
- Sandbox image and gateway configuration as `not_used_by_this_prover`.
- `reported_coverage` taken from `coverage.domains`, with provenance `reported_by_prover`.
- `actual_coverage` and `assumptions` with provenance `missing`.

`classify_request` can return `reusable` only for an in-process `VerificationEvidence` object whose trust flag was set by `execute_captured`, and only when the digests, check, timeout, actual coverage, assumptions, and dependency statuses all satisfy the recorded rules. Loading `evidence.json` does not restore that trust flag. The baseline record fails the coverage, assumptions, and dependency conditions. A matching digest is not authentication.

The collector does not establish that the kernel executed the hashed inode, that the shared cache was unchanged, that the prover opened only the two snapshot paths, or that the five reported domain names are the coverage of that check.

## 4. Prover executable identity

### How ARCF identifies and invokes the prover

Discovery is `shutil.which("openshell-prover")`. On this machine that is the symlink `/opt/homebrew/bin/openshell-prover`, whose target is `../Cellar/openshell/0.1.12/bin/openshell-prover`. `os.path.realpath` yields `/opt/homebrew/Cellar/openshell/0.1.12/bin/openshell-prover`. The hash is of the bytes read from a no-follow descriptor of that resolved path. The process is started by path:

```python
subprocess.run([resolved["resolved_path"], "check", ...], env={"LC_ALL": "C"})
```

The kernel executes the path. It does not execute the descriptor that was hashed. The descriptor is closed before `--version` and again before `check`.

### Replacement between hashing and execution

The Cellar file is mode `0555`, inode `42784520`, and `chflags` flags `0`. It is not user-immutable. The owner can change it. A concurrent Homebrew upgrade replaces the Cellar path with a new file.

The post-execution inode comparison detects a path that still names a different inode when the prover has returned. It does not stop the prover from having run those other bytes. It does not detect an overwrite that keeps the same inode. It does not detect a replacement that is put back before the comparison.

Section 7 records a disposable experiment with the same sequence ARCF uses: open the resolved path, hash it, close it, replace that path, execute the path. The executed bytes differed from the hashed bytes. The inode number changed. A symlink-only swap, performed after the path had already been resolved, did not change the execution of the resolved path.

### Symbolic links and path substitution

ARCF stores both the symlink and the resolved path. Execution uses the resolved path, so a change to `/opt/homebrew/bin/openshell-prover` after resolution does not redirect that execution. A change to the Cellar file does. `O_NOFOLLOW` on the open refuses to open a resolved path that is itself a symlink. It does not bind the later `exec`.

The prover's own `read_policy`, in the v0.1.12 CLI source, uses `path.metadata()` and `OpenOptions::open`, which follow symlinks. ARCF's snapshot directory flag is what stops a principal who cannot clear the flag from replacing a snapshot path with another file. The prover does not receive ARCF's held descriptor.

### Associating the recorded identity with the executed file

`os.fexecve` is absent from this Python, and this system has no `fexecve` manual page. Executing the hashed descriptor is not an available option in the current runtime.

The smallest approach that matches the trust model already written into the collector:

1. Copy the resolved regular file into the snapshot directory with the same `O_EXCL` write and `UF_IMMUTABLE` lock used for the policies.
2. Hash the copy from its read-only descriptor.
3. Pass that copy as `argv[0]`.

The recorded digest is then the digest of the path the parent asked the kernel to execute, and the directory flag is the same protection already accepted for policy bytes. The owner and root can still clear the flag. The kernel still executes a path. Dyld and the shared cache remain outside the copy. A 20,368,432-byte copy is the storage cost. `clonefile` could make that copy cheap later. It is not required to state the mechanism.

Hashing the Cellar path and hoping the inode still matches afterward is a diagnostic. It is not an association between the recorded bytes and the executed bytes.

## 5. Dependency inventory

Evidence labels used below:

- **Observed:** measured on this machine during this investigation.
- **Documented:** stated by NVIDIA's v0.1.12 prover page or by the v0.1.12 CLI README.
- **Source:** read from tag `v0.1.12` of `ai-openshell/openshell`. The installed binary matches the release archive byte for byte. The source tag is consistent with the observed CLI. This investigation did not rebuild the binary from that source.
- **Inferred:** a conclusion from the observations, marked as such.
- **Unknown:** not settled by the evidence above.

| Dependency | Class | Evidence source | Potential effect on verification | Currently captured? | Proposed capture method | Remaining uncertainty |
|---|---|---|---|---|---|---|
| Candidate policy bytes | Required | Observed. Snapshot SHA-256 and held descriptor. Source: `read_policy` reads the candidate path. | The candidate is the object of the check. | Yes. Provenance `captured`. | Keep the immutable snapshot. | The prover opens the path itself and follows symlinks. The directory flag is the current protection. The owner can clear it. |
| Boundary policy bytes | Required | Observed, same as the candidate. | The boundary is the object of the check. | Yes. Provenance `captured`. | Keep the immutable snapshot. | Same path-follow residual as the candidate. The two files are read separately. They are not one atomic configuration revision. |
| Prover executable bytes that were executed | Required | Observed. SHA-256 of the Cellar file before `exec`. Disposable experiment: the path can change before `exec`. | Different prover bytes can change the result, the model, or the parser. | The pre-exec digest is stored. The executed bytes are not bound to it. | Copy the Mach-O into the immutable snapshot directory and execute the copy. | Owner and root can clear the flag. This still does not identify dyld or the shared cache. |
| Homebrew symlink `/opt/homebrew/bin/openshell-prover` | Potentially relevant at discovery | Observed. `ls -l` shows the symlink. The disposable symlink swap did not change an execution of an already resolved path. | A symlink change before `realpath` selects a different file. A symlink change after resolution does not redirect that resolved path. | The discovered path is stored. | Keep storing it as discovery metadata. Do not treat it as the executed identity. | None for the post-resolution case demonstrated here. |
| `libc++.1.dylib` | Potentially relevant | Observed. `otool -L` and `DYLD_PRINT_LIBRARIES`. Undefined symbols include C++ file and locale operations. The path is not a regular file. | The binary's file and C++ runtime come from this library. A change could change parsing or I/O behavior. No experiment showed a semantic change. | Status `known_not_captured`. No digest. | Record the OS build and the dyld shared-cache identity. Do not invent a digest for a path that does not open. | Whether a given cache update changes this check is unknown. |
| `libiconv.2.dylib` | Potentially relevant | Observed. `otool -L`. The path is not a regular file. It appeared in the dyld load list. | Character conversion could affect text the prover reads. This investigation did not show that effect. | Status `known_not_captured`. | Same as `libc++`. | Same as `libc++`. |
| `libSystem.B.dylib` | Potentially relevant | Observed. `otool -L`. Undefined symbols include `open`, `read`, `stat`, `getenv`, `getcwd`, `opendir`, and `pthread_create`. The path is not a regular file. | Process startup, file I/O, and environment lookup go through libSystem. | Status `known_not_captured`. | Same as `libc++`. | A libSystem change that affects this SMT result was not demonstrated. |
| `/usr/lib/dyld` | Potentially relevant | Observed. `LC_LOAD_DYLINKER`. The file exists. SHA-256 `373fce2b3689c2113d5341a6bba735e9f970401ba64896c0a6379680192f1cdf`. `DYLD_INSERT_LIBRARIES` aborted the process with exit 134. | The dynamic linker selects and loads every library. An inserted library can stop or alter the process before `main`. | Not recorded by ARCF. The child environment ARCF passes does not include `DYLD_INSERT_LIBRARIES`. | Record the dyld file digest next to the OS build. Keep the child environment explicit. | The digest of dyld does not identify the shared cache it maps. |
| Other images printed by `DYLD_PRINT_LIBRARIES` | Unknown | Observed. 600 unique paths, including Vision, Metal, and `libcurl`. 553 "move loaded to delayed" lines. The prover's undefined-symbol table does not name `socket`, `connect`, or `curl`. | Some of these images may be mapped because they live in the shared cache. This printout does not show that the prover called them. | One summary dependency, status `unknown`. | Do not hash all 600 paths. Keep the set unknown until a syscall or link trace separates mapped images from used images. | `DYLD_PRINT_LIBRARIES` on this OS is not a list of semantic dependencies. |
| Z3 as a separate shared library | Demonstrably irrelevant as a separate library | Observed. No `libz3` load command. Strings inside the Mach-O include Z3 solver text and `https://github.com/Z3Prover/z3/issues/new`. Source: containment calls the Z3 binding. | The solver is part of the executable image. A Z3 change that ships as a new prover binary changes the executable digest. | Covered only to the extent the executable digest is captured. | No separate library record. | The executable-identity race in section 4 still applies to these bytes. |
| Child environment passed by ARCF | Required | Observed. `execute_captured` passes `{"LC_ALL": "C"}`. `DYLD_INSERT_LIBRARIES=/tmp/does-not-exist.dylib` produced exit 134 and no JSON. | Dyld reads its control variables before the prover runs. Other variables may be read through `getenv`. | The requested dictionary is stored. Provenance is the collector, not a read-back from the child. | Keep passing an explicit dictionary and record it. | The child environment was not read back from the process. Implicit dyld state beyond that dictionary was not traced. |
| `TZ`, `LANG`, `HOME`, `OPENSHELL_GATEWAY_CONFIG`, `OPENSHELL_LOCAL_TLS_DIR` | Potentially relevant | Observed. For `read/candidate-within.yaml` against `read/boundary.yaml`, these settings produced the same JSON digest as an empty environment. | No effect on that one check. Another policy, or a library initializer, could still read them. | Not itemized. The collector does not forward them. | Keep them out of the child environment. | One input pair is not a proof for every policy. |
| Sandbox image contents | Potentially relevant | Documented. The prover page says some comparisons depend on files in the sandbox image, and the prover returns `unsupported` instead of guessing. Source: `unresolved_workdir` mentions an unresolved image workdir. The CLI `check` command has no image argument. | The image can make a comparison unsupported. A `within_boundary` result is a result that did not need the image. The image bytes were not shown to be an input. | Status `not_used_by_this_prover`. | Keep that status, and keep the documented limit as an assumption that the prover did not report. | No syscall trace showed which files were opened. The status is from the command surface and the documentation, not from a trace of this process. |
| Gateway configuration | Potentially relevant | Observed. `check --help` has no gateway option. Setting `OPENSHELL_GATEWAY_CONFIG` did not change this check's JSON. The Homebrew `gateway.env` loader is in the gateway service script, not in the prover command. Documented: the CLI does not need a gateway. | A gateway file that the prover actually read could change a result. This investigation did not show such a read. | Status `not_used_by_this_prover`. | Keep the status until a trace shows a read. | No syscall trace. |
| Network services | Unknown | Observed. No socket-family imports in `nm -u`. Source: `main.rs` has no socket, TCP, or HTTP client. `libcurl` appeared in the dyld printout. | A network service could, in principle, affect a result if the process contacted one. | Not captured. | Do not claim the prover is offline until a privileged trace exists. | `dtruss` and `fs_usage` could not run. |
| Other processes | Unknown | Observed. Undefined symbols include `pthread_create` and do not include `posix_spawn` or `execve`. | Threads are inside the process. A spawned helper was not observed. | Not captured. | Leave unknown. | No process-tree trace. |
| Operating system build and architecture | Potentially relevant | Observed. Thin arm64 Mach-O. The formula requires macOS on arm64. The evidence record stores `platform.platform()` and `platform.machine()`. | Another OS build can change the shared cache while the prover digest stays the same. | The platform string is stored. The cache is not digested. | Record the OS product version, build, and dyld digest as environment facts with an explicit uncertainty. | A platform string is not a cache identity. This investigation used one machine. |
| Check name and timeout | Required | Observed. `check --help` offers only `check`, `--output`, and `--timeout`. The JSON `check` field was `boundary` for every completed sample. | A different timeout can change `inconclusive` versus a finished result. | Requested check and timeout are stored. The reported check is `reported_by_prover`. | Keep both. | The CLI has one check command. A future prover could add checks without ARCF noticing from the version string alone. |
| Reported `coverage.domains` | The static model list is captured. Run-specific coverage is Required and missing. | Observed, documented, and source. See section 6. | Treating the static list as the coverage of one run would reuse a result for a policy feature the run did not decide. | `reported_coverage` is stored. `actual_coverage` is `missing`, and that missing value blocks reuse. | Keep the split. Do not copy `reported_coverage` into `actual_coverage`. | The prover does not report a per-run coverage set. |
| Verification assumptions | Required | Documented limits exist. The result JSON has no assumptions field. See section 6. | A result is valid only under those limits. Omitting them would make two different environments look equivalent. | Provenance `missing`. Missing assumptions block reuse. | Leave the field missing until the prover reports it. A later copy of the documentation would be established text, and established text does not authorize reuse. | The full set of assumptions is not known. Absence of the field is not a proof that the set is empty. |
| Collector user and the ability to clear `UF_IMMUTABLE` | Required trust assumption | Documented in the collector text. Observed: the Cellar binary is not immutable. | The owner can replace snapshots and the prover copy. | The integrity record says the owner and root can clear the flag. | Keep the statement on every record. | This is a trust boundary, not a captured measurement of a second principal. |

This inventory is not a closed set. The untraced file and network questions are still open. Unknown and missing required dependencies continue to block positive reuse.

## 6. Verification coverage and assumptions

### What the prover prints

`openshell-prover check --help` lists one command. The options are the candidate path, `--boundary`, `--output text|json`, and `--timeout`. There is no coverage flag and no assumptions flag.

For the saved filesystem policies, JSON objects contained these keys: `schema_version`, `prover_version`, `check`, `coverage`, `result`, `exit_code`, `inputs`, `counterexample`, `reason_code`, `reason`. The key `assumptions` was absent. Text output for the within policy was:

```text
result: within_boundary
coverage: domains=filesystem,network_l4,network_rest,process,landlock
```

The domain list was the same for `within_boundary`, `exceeds_boundary`, `unsupported`, and `inconclusive`. The invalid-policy `error` result had `"coverage": null`. Unsupported behavior was explicit: `reason_code` `unresolved_filesystem_path` and a reason that mentions sandbox path resolution. The rule-limit result was explicit: `inconclusive`, `resource_limit`, `rules=1025`, `limit=1024`.

### What the source says the list means

In tag `v0.1.12`, `crates/openshell-prover/src/containment.rs` defines `CheckDomain` with five variants and one static slice:

```rust
static DOMAINS: &[CheckDomain] = &[
    CheckDomain::Filesystem,
    CheckDomain::NetworkL4,
    CheckDomain::NetworkRest,
    CheckDomain::Process,
    CheckDomain::Landlock,
];
```

The comment above `CheckCoverage` calls it "Modeled authority coverage attached to every completed or recoverably incomplete check." `check_coverage()` returns that static value. The CLI copies `coverage.domains` from that value in `coverage_json`. Input errors render `coverage: None`, which matches the observed `error` result.

The v0.1.12 prover page says the coverage line "lists the parts of a policy that the prover can check" and tells the reader to check that `coverage.domains` includes every part of the policy they rely on:

- https://docs.nvidia.com/openshell/v0.1.12/how-it-works/policies/prover.md
- https://github.com/ai-openshell/openshell/blob/v0.1.12/crates/openshell-prover-cli/README.md
- https://github.com/ai-openshell/openshell/blob/v0.1.12/crates/openshell-prover/README.md
- https://github.com/ai-openshell/openshell/blob/v0.1.12/crates/openshell-prover/src/containment.rs
- https://github.com/ai-openshell/openshell/blob/v0.1.12/crates/openshell-prover-cli/src/main.rs

ARCF already stores this list as `reported_coverage` and leaves `actual_coverage` missing. That split matches the source. The supported model and the coverage of one execution are different facts. This prover does not report the second fact.

### Assumptions

The v0.1.12 prover page, fetched during this investigation, is 253 lines and contains no occurrence of "assumption". The CLI README says a passing check "compares configuration under the documented assumptions" and does not list those assumptions in the result. The result JSON does not contain an assumptions field. Strings matching "assumption" inside the Mach-O are Z3 solver text, such as `:produce-unsat-assumptions`. They are not a policy-check assumption report.

The following limits are explicit in the v0.1.12 prover page or in the containment source. They are conditions on the meaning of a result. The prover did not emit them as an assumptions object:

- A passing result covers the modeled parts of the policy. It does not say the policy is safe for a task, and it does not say a running sandbox enforces it.
- GraphQL, MCP, WebSocket, and JSON-RPC are reported as unsupported rather than ignored.
- Filesystem comparison does not resolve a sandbox symlink or a working directory inside the image. Nested paths and workdir-dependent policies return `unsupported`.
- Process identity does not look up accounts in the image. A non-root UID change returns `unsupported`.
- Landlock comparison is the compatibility setting, not the kernel's enforcement.
- Hostnames are not resolved. Binary identity is considered both enforced and not enforced, because a runtime can turn enforcement off.
- Policies past the documented size limits return `inconclusive` with `resource_limit`.
- The CLI reads local files and does not apply policy or contact a gateway.

ARCF can store the prose of those limits only as text established from documentation. Established text is not execution-bound, and the current classifier does not let it authorize reuse. The execution-bound assumptions field remains missing. That absence is the correct record. It is not evidence that the assumption set is empty.

Environment-dependent assumptions that this investigation could not close: the effect of a shared-cache update, the files the process may open besides the two policies, and any network or helper process activity.

## 7. Experimental results

Experiments used the installed prover and disposable files under `/tmp`. They did not modify the Cellar binary, system libraries, `cases/`, or `collection/`.

### Experiment 1 — executable identity and linkage

Research question: What file does `openshell-prover` name, and which libraries does the Mach-O declare?

Hypothesis: The Homebrew name is a symlink to one arm64 executable, and `otool -L` lists its direct dynamic dependencies.

Setup: macOS 26.6.2, arm64, SIP enabled. Commands were run at Sat Dec 19 20:55:43 UTC 2026.

Commands and output:

```text
$ sw_vers
ProductName:		macOS
ProductVersion:		26.6.2
BuildVersion:		25G83

$ uname -a
Darwin Revants-MacBook-Pro.local 25.6.0 Darwin Kernel Version 25.6.0: Fri Jul 31 19:16:20 PDT 2026; root:xnu-12377.161.14~5/RELEASE_ARM64_T8142 arm64

$ python3 --version
Python 3.9.6

$ command -v openshell-prover
/opt/homebrew/bin/openshell-prover

$ ls -l "$(command -v openshell-prover)"
lrwxr-xr-x@ 1 revant  admin  47 Dec 16 11:48 /opt/homebrew/bin/openshell-prover -> ../Cellar/openshell/0.1.12/bin/openshell-prover

$ realpath "$(command -v openshell-prover)"
/opt/homebrew/Cellar/openshell/0.1.12/bin/openshell-prover

$ file /opt/homebrew/Cellar/openshell/0.1.12/bin/openshell-prover
/opt/homebrew/Cellar/openshell/0.1.12/bin/openshell-prover: Mach-O 64-bit executable arm64

$ shasum -a 256 /opt/homebrew/Cellar/openshell/0.1.12/bin/openshell-prover
c8028d3cfb6c93f2d3fd0422516208834896eedbda6c00eac17f1c030dd68c9b  /opt/homebrew/Cellar/openshell/0.1.12/bin/openshell-prover

$ stat -f 'inode=%i device=%d mode=%Mp%Lp flags=%f size=%z mtime=%Sm' /opt/homebrew/Cellar/openshell/0.1.12/bin/openshell-prover
inode=42784520 device=16777232 mode=0555 flags=0 size=20368432 mtime=Dec  8 12:11:15 2026

$ lipo -info /opt/homebrew/Cellar/openshell/0.1.12/bin/openshell-prover
Non-fat file: /opt/homebrew/Cellar/openshell/0.1.12/bin/openshell-prover is architecture: arm64

$ otool -L /opt/homebrew/Cellar/openshell/0.1.12/bin/openshell-prover
/opt/homebrew/Cellar/openshell/0.1.12/bin/openshell-prover:
	/usr/lib/libc++.1.dylib (compatibility version 1.0.0, current version 1700.255.0)
	/usr/lib/libiconv.2.dylib (compatibility version 7.0.0, current version 7.0.0)
	/usr/lib/libSystem.B.dylib (compatibility version 1.0.0, current version 1345.100.2)

$ otool -hv /opt/homebrew/Cellar/openshell/0.1.12/bin/openshell-prover
/opt/homebrew/Cellar/openshell/0.1.12/bin/openshell-prover:
Mach header
      magic  cputype cpusubtype  caps    filetype ncmds sizeofcmds      flags
MH_MAGIC_64    ARM64        ALL  0x00     EXECUTE    20       2192   NOUNDEFS DYLDLINK TWOLEVEL BINDS_TO_WEAK PIE MH_HAS_TLV_DESCRIPTORS
```

`otool -l` also showed `LC_LOAD_DYLINKER` name `/usr/lib/dyld` and the same three `LC_LOAD_DYLIB` commands. It did not show `LC_RPATH`.

```text
$ ls -ldO /usr/lib/libc++.1.dylib /usr/lib/libiconv.2.dylib /usr/lib/libSystem.B.dylib
ls: /usr/lib/libc++.1.dylib: No such file or directory
ls: /usr/lib/libiconv.2.dylib: No such file or directory
ls: /usr/lib/libSystem.B.dylib: No such file or directory

$ ls -ldO /usr/lib/dyld
-rwxr-xr-x  1 root  wheel  restricted,compressed 2562000 Aug 12 19:51 /usr/lib/dyld

$ shasum -a 256 /usr/lib/dyld
373fce2b3689c2113d5341a6bba735e9f970401ba64896c0a6379680192f1cdf  /usr/lib/dyld
```

The shared-cache directory `/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/` contains `dyld_shared_cache_arm64e` and several large companion files, dated Aug 12 19:51. Those files were listed and were not digested. A multi-gigabyte cache digest was not required to see that the three install names are cache residents rather than ordinary files.

```text
$ codesign -dvvv /opt/homebrew/Cellar/openshell/0.1.12/bin/openshell-prover
Executable=/opt/homebrew/Cellar/openshell/0.1.12/bin/openshell-prover
Identifier=openshell_prover-b71aa5d2ef50ebe1
Format=Mach-O thin (arm64)
CodeDirectory v=20400 size=158056 flags=0x20002(adhoc,linker-signed) hashes=4935+0 location=embedded
Hash type=sha256 size=32
CandidateCDHash sha256=87508776bc1ffd07c51a19b67a7c61617d9974ac
CandidateCDHashFull sha256=87508776bc1ffd07c51a19b67a7c61617d9974ac2d8054a364487e79920c6a3d
Hash choices=sha256
CMSDigest=87508776bc1ffd07c51a19b67a7c61617d9974ac2d8054a364487e79920c6a3d
CMSDigestType=2
CDHash=87508776bc1ffd07c51a19b67a7c61617d9974ac
Signature=adhoc
Info.plist=not bound
TeamIdentifier=not set
Sealed Resources=none
Internal requirements=none

$ openshell-prover --version
openshell-prover 0.1.12

$ openshell --version
openshell 0.1.12

$ csrutil status
System Integrity Protection status: enabled.

$ sudo -n true
sudo: a password is required
```

`openshell-prover --help` offers `check` and `help`. `openshell-prover check --help` offers `<CANDIDATE>`, `--boundary`, `--output text|json`, and `--timeout` with default `10s`.

Observation: one thin arm64 executable, three direct dynamic libraries, no separate Z3 library, libraries not present as files under `/usr/lib`, dyld present as a file, ad-hoc linker signature, SIP on.

Interpretation: the prover is dynamically linked and the direct libraries cannot be hashed by opening their install names. The executable digest identifies the current Cellar bytes.

Limitation: `otool -L` lists declared load commands. It does not list libraries dyld may load later, and it does not prove those load commands affect the SMT result.

### Experiment 2 — published archive

Research question: Is the Cellar file the published v0.1.12 prover artifact?

Hypothesis: the Homebrew resource SHA-256 matches the downloaded archive, and the archive member matches the Cellar file.

Commands and output:

```text
$ curl -fsSL -o /tmp/arcf-dep-research/openshell-prover-aarch64-apple-darwin.tar.gz \
    https://github.com/ai-openshell/openshell/releases/download/v0.1.12/openshell-prover-aarch64-apple-darwin.tar.gz
$ shasum -a 256 /tmp/arcf-dep-research/openshell-prover-aarch64-apple-darwin.tar.gz
3803eab0272f3613de84fd1b74b66fd3aa894cc07a05269ea7938318a7f2f50a  /tmp/arcf-dep-research/openshell-prover-aarch64-apple-darwin.tar.gz

$ tar -tzf /tmp/arcf-dep-research/openshell-prover-aarch64-apple-darwin.tar.gz
openshell-prover

$ tar -xOf /tmp/arcf-dep-research/openshell-prover-aarch64-apple-darwin.tar.gz openshell-prover | shasum -a 256
c8028d3cfb6c93f2d3fd0422516208834896eedbda6c00eac17f1c030dd68c9b  -
```

Observation: the archive digest equals the formula resource digest. The member digest equals the Cellar digest.

Interpretation: the installed prover is the published v0.1.12 aarch64 macOS artifact.

Limitation: equality at measurement time does not constrain a later replacement of the Cellar path.

### Experiment 3 — path replacement

Research question: Can the file executed by a resolved path differ from the file that was hashed?

Hypothesis: replacing the directory entry after `close` and before `exec` runs different bytes. Changing only a symlink after resolution does not.

Setup: two disposable shell scripts in `/tmp/arcf-toctou`. This did not touch `openshell-prover`.

Commands and output:

```text
$ printf '%s\n' '#!/bin/sh' 'echo executed-v1' > /tmp/arcf-toctou/v1
$ printf '%s\n' '#!/bin/sh' 'echo executed-v2' > /tmp/arcf-toctou/v2
$ chmod 755 /tmp/arcf-toctou/v1 /tmp/arcf-toctou/v2
$ ln -s /tmp/arcf-toctou/v1 /tmp/arcf-toctou/prover
```

Python then opened `os.path.realpath` of the symlink with `O_RDONLY | O_NOFOLLOW`, hashed the bytes, closed the descriptor, renamed `v2` onto `v1`, and executed the old resolved path:

```text
discovered /tmp/arcf-toctou/prover
symlink True /tmp/arcf-toctou/v1
resolved /private/tmp/arcf-toctou/v1
inode_before 43261465
hashed_digest 6b8b5954e1c696661e0a8d2dfe07f9dcce7fbf1638bbba36f9f9df7846639335
inode_after 43261466
exec_stdout executed-v2
executed_digest 4eee65d78477406abc9f432fcde5336aa15a5f61c97ab6c1403a49eed2cc0892
recorded_matches_executed False
after_symlink_swap_link /tmp/arcf-toctou/v2 symlink_realpath /private/tmp/arcf-toctou/v2
exec_old_resolved executed-v1
old_resolved_unchanged True
```

Observation: the executed script was v2. The recorded digest was v1. After the files were restored, pointing the symlink at v2 and executing the already resolved v1 path still ran v1.

Interpretation: ARCF's hash-then-exec-by-path sequence has a real replacement window. Resolving the symlink removes the symlink itself from that window. It does not remove replacement of the resolved file.

Limitation: the stand-in was a shell script, not the prover. The kernel behavior under test is path execution, which is the same mechanism `subprocess.run` uses for the Mach-O. The experiment does not show that a particular attacker can win the race against a 2-millisecond prover run. It shows that the recorded digest and the executed bytes are not the same object.

### Experiment 4 — libraries loaded during one check

Research question: Which shared libraries does dyld report for one boundary check?

Hypothesis: the three `otool -L` entries are loaded, and dyld may report more images from the shared cache.

Command:

```text
$ env -i LC_ALL=C DYLD_PRINT_LIBRARIES=1 \
    /opt/homebrew/Cellar/openshell/0.1.12/bin/openshell-prover check \
    cases/filesystem-boundary/read/candidate-within.yaml \
    --boundary cases/filesystem-boundary/read/boundary.yaml \
    --output json --timeout 10s
```

Stdout was the same `within_boundary` JSON as the quiet run. Stderr was 1,153 lines. The first loaded paths were:

```text
dyld[64195]: <078734A1-0BF3-3F88-86B2-5A68FAF7C8F2> /opt/homebrew/Cellar/openshell/0.1.12/bin/openshell-prover
dyld[64195]: <F0FD393C-15BC-3C75-A19D-897F7B225C78> /usr/lib/libc++.1.dylib
dyld[64195]: <F38A9C58-22AB-3798-BBAE-8DCD9CC0CE27> /usr/lib/libc++abi.dylib
dyld[64195]: <4FED5EE2-5D3E-35B1-A170-9859C4B683BB> /usr/lib/libSystem.B.dylib
dyld[64195]: <9CD7B1E1-3E47-339C-A193-2392E3E0ED23> /usr/lib/system/libcache.dylib
```

`/usr/lib/libiconv.2.dylib` was among the 600 unique paths that followed. The count was 600 unique `> /...` paths and 553 `move loaded to delayed` lines. The list included `libcurl.4.dylib`, Foundation, Security, Vision, and Metal. The full 1,153-line stderr is not copied here. The command above reproduces it. Copying every cache image into the report would treat a linker log as a dependency closure.

Observation: dyld reported the executable, the three direct libraries, `libc++abi`, and a large shared-cache closure for this one check.

Interpretation: ARCF can observe a dyld log by setting `DYLD_PRINT_LIBRARIES` for a child. That log is not a list of libraries whose code affected the containment result. The prover's undefined symbols, from `nm -u`, are 259 names. They include `open`, `read`, `fstat`, `stat`, `getcwd`, `opendir`, `getenv`, `pthread_create`, and C++ stream and locale symbols. They do not include `socket`, `connect`, `send`, `recv`, `getaddrinfo`, or `curl`.

Limitation: a dyld log from one execution does not prove which images would be loaded on another execution, and it does not prove that an image was called. `DYLD_PRINT_LIBRARIES` itself changes the environment of the run being observed.

### Experiment 5 — environment variables

Research question: Do selected environment variables change the JSON result of one within-boundary check?

Hypothesis: locale, home, and OpenShell gateway variables are unused by this check. `DYLD_INSERT_LIBRARIES` is consulted by dyld.

Command shape:

```text
$ env -i [assignments] /opt/homebrew/Cellar/openshell/0.1.12/bin/openshell-prover check \
    cases/filesystem-boundary/read/candidate-within.yaml \
    --boundary cases/filesystem-boundary/read/boundary.yaml \
    --output json --timeout 10s
```

The JSON compared below had `inputs` removed so the path strings would not hide a result change. Every successful run had this body:

```text
{"check": "boundary", "counterexample": null, "coverage": {"domains": ["filesystem", "network_l4", "network_rest", "process", "landlock"]}, "exit_code": 0, "prover_version": "0.1.12", "reason": null, "reason_code": null, "result": "within_boundary", "schema_version": 1}
```

| Assignment | Exit | Stdout SHA-256 | Stderr size |
|---|---|---|---|
| empty `env -i` | 0 | `ef41b9dcec2f2db813044714902d7d4df6bce30092c8547719c6774b9b9d50d2` | 0 |
| `LC_ALL=C` | 0 | same | 0 |
| `LC_ALL=C TZ=Pacific/Kiritimati` | 0 | same | 0 |
| `LC_ALL=C LANG=ja_JP.UTF-8` | 0 | same | 0 |
| `LC_ALL=C HOME=/tmp/arcf-no-such-home` | 0 | same | 0 |
| `LC_ALL=C OPENSHELL_GATEWAY_CONFIG=/tmp/does-not-exist.toml OPENSHELL_LOCAL_TLS_DIR=/tmp/no-tls` | 0 | same | 0 |
| parent environment plus `LC_ALL=C` | 0 | same | 0 |
| `LC_ALL=C DYLD_INSERT_LIBRARIES=/tmp/does-not-exist.dylib` | 134 | empty file, SHA-256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` | 842 bytes |

The failing stderr began:

```text
dyld[64222]: terminating because inserted dylib '/tmp/does-not-exist.dylib' could not be loaded
```

Observation: the seven non-dyld environments produced byte-identical stdout for this policy pair. The inserted-library variable stopped the process before a result.

Interpretation: dyld's environment can decide whether a verification result exists. The gateway variables in this set did not change this result. `getenv` is still an imported symbol, so some other variable could be read on another path.

Limitation: one candidate and one boundary. Identical output does not prove those variables are unused for every policy.

### Experiment 6 — coverage across results

Research question: Does `coverage` change with the result or the policy?

Hypothesis: the domain list is constant for completed checks, and an input error omits it.

Commands used the Cellar prover with `--output json --timeout 10s` and the saved policies under `cases/filesystem-boundary/`.

| Case | Files | Exit | Result | Coverage | `assumptions` key | Reason code |
|---|---|---|---|---|---|---|
| within | `read/candidate-within.yaml`, `read/boundary.yaml` | 0 | `within_boundary` | five domains | absent | null |
| exceeds | `read/candidate-exceeds.yaml`, `read/boundary.yaml` | 1 | `exceeds_boundary` | five domains | absent | null |
| unsupported | `nested-write/candidate.yaml`, `nested-write/boundary.yaml` | 3 | `unsupported` | five domains | absent | `unresolved_filesystem_path` |
| error | `error/candidate.yaml`, `read/boundary.yaml` | 2 | `error` | `null` | absent | `invalid_input` |
| limit | `rule-limit/candidate.yaml`, `read/boundary.yaml` | 3 | `inconclusive` | five domains | absent | `resource_limit` |

The five domains were `filesystem`, `network_l4`, `network_rest`, `process`, `landlock` in every non-error row. The unsupported reason was `filesystem write containment for '/tmp/cache' depends on sandbox path resolution; use matching paths in candidate and boundary`. The limit reason was `containment model exceeds resource limit (rules=1025, limit=1024)`. Stderr was empty for all five.

Text output for the within pair:

```text
result: within_boundary
coverage: domains=filesystem,network_l4,network_rest,process,landlock
```

Observation: coverage did not shrink to the filesystem rules in the within policy, and it did not grow or shrink for the unsupported and inconclusive results. The error result had no coverage object. No result carried assumptions.

Interpretation: the list reports the model, which matches the static `DOMAINS` array in the v0.1.12 source. Unsupported features are reported through `result` and `reason_code`. They are not reported by removing a domain from the list.

Limitation: five saved policies. A future prover version could change the array. This binary, on these inputs, did not.

### Experiment 7 — file, process, and network observation tools

Research question: Can this user account trace files, child processes, or network activity of one prover run?

Hypothesis: `dtruss` and `fs_usage` will be blocked by SIP or by the lack of root.

```text
$ dtruss -c /opt/homebrew/Cellar/openshell/0.1.12/bin/openshell-prover --version
dtrace: system integrity protection is on, some features will not be available
dtrace: failed to initialize dtrace: DTrace requires additional privileges

$ fs_usage -w -f filesys openshell-prover
'fs_usage' must be run as root...
```

`ldd`, `readelf`, and `strace` were not on `PATH`.

Observation: privileged syscall tracing was unavailable. The available evidence for file access is the CLI source and the undefined-symbol list.

`read_policy` in v0.1.12 `main.rs` checks `path.metadata()`, rejects a path that is not a regular file, opens it with `O_NONBLOCK`, checks the opened metadata again, and reads at most `MAX_POLICY_BYTES`. The comment says `O_NONBLOCK` stops a FIFO from hanging the CLI. It also says `O_NONBLOCK` has no effect on regular files. `std::env::temp_dir` appears only in the unit test `rejects_oversized_policy_before_parsing`. The production `check` function reads the two policy paths and calls `check_within_boundary_cancellable`. It does not open a gateway socket.

Interpretation: the source of the matching release describes two policy reads and no network client. The imported `open`, `stat`, `getcwd`, and `opendir` symbols mean other file operations are possible inside the statically linked code or in a library initializer. This investigation did not observe those calls.

Limitation: a source reading is not a trace of this process. One execution's file list would also not prove the file list of another execution. That limitation is why the untraced file set stays `unknown`.

### Experiment 8 — malformed evidence

Recorded in section 9. It was a Python call, not a prover run.

## 8. Architectural comparison

### Approach A — explicit dependency capture

Record the executable, the libraries, the configuration, and the environment as separate fields.

Security: each field can stay missing, and missing fields can block reuse. A captured digest still is not an authenticity proof after the process exits. The approach is only as strong as the binding between the field and the execution.

Trusted computing base: the host kernel, the collector user, dyld, the shared cache, and the prover bytes. That is already the collector's stated base, plus the cache that the collector does not hash.

Complexity: small if the only new binding is a copy of the prover into the snapshot directory. Large if every shared-cache image becomes a hashed dependency. The dyld log showed why the large version is the wrong next step.

Reproducibility: a later run can recompute the prover copy and the two policies. It cannot recompute a cache image that has no file path.

Portability: `UF_IMMUTABLE` and the shared-cache layout are macOS-specific. The field model itself can travel. OpenShell also publishes Linux archives, which would need their own loader story.

Performance: one extra copy of a 20 MB file per collection. The prover run observed here finished in about 2 milliseconds, so the copy would dominate.

Storage: about 20 MB per execution unless the copy is shared by digest. The policy snapshots are tens of bytes.

Remaining uncertainty: assumptions, run-specific coverage, untraced files, and the shared cache.

OpenShell compatibility: the prover stays an external program. ARCF does not link to it.

Fit for this stage: this is the smallest change that answers the executable-identity gap without a new system.

### Approach B — controlled verification environment

Run the prover in a pinned container, immutable image, or other sealed environment.

Security: an image digest names the image that was requested. It does not name the kernel, the mounted files, the environment, the container runtime, or a volume mounted over the prover path. A digest of a container image is not a digest of every dependency of the execution.

Trusted computing base: everything in approach A, plus the container runtime and its daemon. On this machine the OpenShell gateway uses Docker. The prover CLI does not. Adding Docker to the prover's base would enlarge the base.

Complexity: image builds, pinning, and a decision about whether the host cache is inside the image. That is a new subsystem.

Reproducibility: good when the image is complete and the runtime is pinned. Poor when the image still mounts host files or uses the host kernel's behavior.

Portability: OpenShell 0.1.12's Docker driver is a sandbox driver. The prover page says the CLI reads local files and does not need a gateway. A container is not required by OpenShell for this check.

Performance: image pull and process startup would dwarf the current prover runtime.

Storage: image layers are larger than the single prover binary.

Remaining uncertainty: kernel behavior, runtime configuration, environment, and any host mount. Coverage and assumptions are properties of the prover's result, not of the image digest. A sealed image would not create a coverage report the prover does not emit.

Fit for this stage: too much machinery for the uncertainty it would remove.

### Approach C — hybrid

Use a controlled environment for the loader and the operating system, and still record the verification inputs explicitly.

Security: this is the stronger end state, because the policy bytes, the check, the timeout, and the prover file remain explicit even if the image digest is coarse.

Trusted computing base: the image builder, the runtime, the kernel, and the collector. Smaller than an unpinned host only after the image actually contains the loader and the cache.

Complexity: the sum of A and B.

The other comparison points follow that sum. A hybrid does not make `coverage.domains` into run-specific coverage, and it does not invent assumptions.

Fit for this stage: the right direction after ARCF can say which host facts must be inside the image. That list is not closed yet.

### Recommendation

Use a narrow form of approach A. Copy the prover into the existing immutable snapshot directory, hash the copy, and execute the copy. Continue to record the child environment. Continue to mark direct shared-cache libraries as `known_not_captured` and transitive images as `unknown`. Continue to keep `actual_coverage` and `assumptions` missing.

Do not adopt a container in this milestone. An image digest would hide the same gaps behind a larger trusted base, and it would not supply the coverage and assumption facts the prover does not report.

## 9. Input validation correction

### Defect

`classify_request` computed the outcome before it checked that `evidence` was a `VerificationEvidence`.

Original code:

```python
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
```

Reproduction, before the correction, from the repository root:

```text
$ python3 - << 'PY'
from assurance.evidence import classify_request
cases=[None, {"parsed_outcome":"within_boundary"}, object(), "evidence"]
for case in cases:
    try:
        verdict=classify_request(case, object())
        print(type(case).__name__, "NO CRASH", verdict.status)
    except Exception as e:
        print(type(case).__name__, type(e).__name__, e)
PY
NoneType AttributeError 'NoneType' object has no attribute 'parsed_outcome'
dict AttributeError 'dict' object has no attribute 'parsed_outcome'
object AttributeError 'object' object has no attribute 'parsed_outcome'
str AttributeError 'str' object has no attribute 'parsed_outcome'
```

The defect is confirmed. An object that happens to have `parsed_outcome` did not crash, because the attribute read succeeded and the type check then returned unresolved. The crash is the missing attribute, which is the malformed case the review identified.

### Correction

The type check now comes first. The outcome is read only from a `VerificationEvidence`.

```python
if not isinstance(evidence, VerificationEvidence):
    return _verdict(
        "unresolved",
        "",
        "evidence record is not a collected execution",
        "",
        getattr(request, "source", ""),
        "missing",
    )
outcome = evidence.parsed_outcome if _plain_text(evidence.parsed_outcome) else ""
```

The verdict for a bad object is `unresolved`, with an empty outcome and the reason `evidence record is not a collected execution`. It is not `reusable`.

After the correction:

```text
NoneType unresolved  evidence record is not a collected execution
dict unresolved  evidence record is not a collected execution
object unresolved  evidence record is not a collected execution
str unresolved  evidence record is not a collected execution
```

### Regression test

`assurance/test_collect.py` adds `test_malformed_evidence_does_not_crash_or_authorize_reuse`. It passes `None`, a dict, a bare object, a string, and a `SimpleNamespace` that carries `parsed_outcome="within_boundary"` and `schema_version=1`. Each call must return `unresolved`, an empty outcome, and the reason above, and must not raise `AttributeError`, `TypeError`, or `ValueError`.

The test output is in section 11. The new test passed.

## 10. Proposed next implementation

Do not implement this section yet.

The smallest useful change is to bind the prover bytes that are executed.

Files:

- `assurance/collect.py` — copy the resolved prover into the snapshot directory, lock it with the existing flag, hash that copy, and pass the copy in `argv`.
- `assurance/test_collect.py` — a synthetic test that replaces the original path after the copy and checks that the recorded digest and the executed path stay on the copy.
- No change to `classify_request`'s reuse rule. A real prover record remains unresolved while actual coverage, assumptions, or a dependency status is missing.

Data:

- `prover_snapshot` path, beside the candidate and boundary snapshots.
- `prover_digest` equal to the SHA-256 of that snapshot.
- The existing integrity fields, applied to the prover copy: held descriptor, inode match, user-immutable flag, and the statement that the owner and root can clear the flag.
- No new library-hash table.
- No change that writes `reported_coverage` into `actual_coverage`.
- No synthesized assumptions object.

Security guarantees this would add:

- A principal who cannot clear `UF_IMMUTABLE` cannot replace the prover path between the hash and the exec, for the same reason that principal cannot replace the policy snapshots.
- The recorded digest is the digest of the file named in `argv`.

Security guarantees this would not add:

- Protection from the collector user or root.
- Authenticity of `evidence.json` after the process exits.
- Identity of the dyld shared cache.
- Run-specific coverage or a prover-reported assumption list.
- A `reusable` verdict for the installed prover.

Trusted computing base: the host kernel, the collector user, `/usr/lib/dyld`, the shared cache, and the copied prover bytes. OpenShell remains an external program.

Regression tests:

- The malformed-evidence test from section 9.
- A snapshot test where the source prover path changes after the copy and the recorded digest still matches the copy.
- The existing rule that missing actual coverage, missing assumptions, and `unknown` dependencies stay `unresolved`.
- Historical replay still reports no reusable row and does not modify `cases/`.

Success criteria:

- The digest in the evidence record matches the file named by `argv[0]`.
- Replacing the original Cellar path after the copy does not change that digest.
- A real collection of `read/candidate-within.yaml` is still `unresolved`, with actual coverage and assumptions missing.
- `python3 -m unittest assurance.test_replay assurance.test_validity assurance.test_collect` passes.
- `python3 -m assurance.replay` still reports 21 findings and `modified case files: 0`.

Remaining limitations: the owner can clear the flag; the shared cache is outside the copy; the prover still does not report run coverage or assumptions; a saved JSON file is still untrusted when reloaded.

## 11. Regression and repository status

### Tests

Command:

```sh
python3 -m unittest assurance.test_replay assurance.test_validity assurance.test_collect -v
```

The run printed one line per test, each ending in `ok`, including `test_malformed_evidence_does_not_crash_or_authorize_reuse`. Summary:

```text
Ran 80 tests in 0.050s

OK
```

Passed: 80. Failed: 0. Skipped: 0.

The previous collection review ran 79 tests. The difference is the one new regression test. The 63 historical tests in `test_replay` and `test_validity` still pass. Those tests, and the synthetic collection tests, do not invoke `openshell-prover`.

### Historical replay

Command:

```sh
python3 -m assurance.replay
```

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
FORMAL_RECORDS 19
REASONS
  324 missing candidate content, boundary content, assumptions, prover identity
  37 missing candidate content, boundary content, coverage, assumptions, prover identity
  24 missing sandbox id, policy generation
modified ()
```

Reusable: 0. Stale: 0. Unresolved: 385. These counts match the previous collection review.

`git diff -- cases/` produced no output. `cases/` is unchanged.

### Git status

`git status --short` after this report was added:

```text
 M assurance/replay.py
 M assurance/tracker.py
?? ARCF_Correctness_Patch_Review.md
?? ARCF_Final_Correctness_Review.md
?? ARCF_Formal_Evidence_Collection_Review.md
?? ARCF_Implementation_Review.md
?? ARCF_Provenance_Correctness_Review.md
?? ARCF_Verification_Dependency_Research.md
?? assurance/collect.py
?? assurance/evidence.py
?? assurance/test_collect.py
?? collection/
```

`git diff --stat` for tracked files:

```text
 assurance/replay.py  | 17 ++++++++++++-----
 assurance/tracker.py |  6 ++++--
 2 files changed, 16 insertions(+), 7 deletions(-)
```

Those two tracked diffs belong to the earlier evidence-collection work. This investigation did not edit them. `assurance/evidence.py` and `assurance/test_collect.py` are still untracked, so `git diff` does not show the input-validation correction. The correction is the reorder in `classify_request` and the new test. The complete current sources of those two files follow.

### Complete source of `assurance/evidence.py`

The file below is the current source, including the correction.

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

    if not isinstance(evidence, VerificationEvidence):
        return _verdict(
            "unresolved",
            "",
            "evidence record is not a collected execution",
            "",
            getattr(request, "source", ""),
            "missing",
        )
    outcome = evidence.parsed_outcome if _plain_text(evidence.parsed_outcome) else ""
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

### Complete source of `assurance/test_collect.py`

The file below is the current source, including the regression test.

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

    def test_malformed_evidence_does_not_crash_or_authorize_reuse(self):
        """Fails if a non-evidence object crashes classify_request or becomes reusable."""
        from types import SimpleNamespace

        cases = [
            None,
            {"parsed_outcome": "within_boundary"},
            object(),
            "evidence",
            SimpleNamespace(parsed_outcome="within_boundary", schema_version=1),
        ]
        for case in cases:
            try:
                verdict = classify_request(case, _request())
            except (AttributeError, TypeError, ValueError) as error:
                self.fail(f"classify_request raised {error!r} for {type(case).__name__}")
            self.assertEqual(verdict.status, "unresolved")
            self.assertNotEqual(verdict.status, "reusable")
            self.assertEqual(verdict.reason, "evidence record is not a collected execution")
            self.assertEqual(verdict.outcome, "")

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

## 12. Final research assessment

1. **Can ARCF identify the exact prover executable invoked?** Partially demonstrated. ARCF records the resolved path and the SHA-256 of the bytes it read before `exec`. The installed file matches the published v0.1.12 archive. The kernel executes the path after the descriptor is closed. Experiment 3 ran different bytes through that sequence. The post-exec inode check can notice a replacement that is still present. It does not make the hashed bytes the bytes that ran.

2. **Can ARCF identify relevant shared library dependencies?** Partially demonstrated. ARCF records the three `otool -L` install names as `known_not_captured` because those paths do not exist as files. This investigation also saw `/usr/lib/dyld`, a 600-path dyld log, and a 259-symbol undefined list with no socket or curl imports. The relevant subset of the dyld log is not established. Z3 is inside the executable, so it is not a separate shared library.

3. **Can ARCF identify relevant external file dependencies?** Partially demonstrated. The two policy snapshots are identified. The v0.1.12 CLI source reads those two paths and follows symlinks. `dtruss` and `fs_usage` could not list the other opens. `open`, `stat`, `getcwd`, and `opendir` are imported, so other files remain possible. The collector marks that set `unknown`.

4. **Can ARCF establish actual verification coverage?** Not demonstrated. The prover reports one static five-domain list for completed checks and `null` for the invalid-input error. The v0.1.12 source attaches that list to every completed check. ARCF stores it as reported coverage and leaves actual coverage missing. That missing value is the accurate record.

5. **Can ARCF establish relevant verification assumptions?** Not demonstrated. The result has no assumptions field. The v0.1.12 prover page does not use the word. The page and the containment source do state limits, including unresolved sandbox paths, unresolved workdirs, and no claim of runtime enforcement. Those limits were not emitted for the runs in experiment 6. ARCF keeps assumptions missing. An absent field is not an empty assumption set.

6. **Can ARCF establish sufficient environmental equivalence between two executions?** Not demonstrated. It can compare the two policy digests, the requested environment dictionary, the check name, and the timeout. It cannot show that the same prover bytes ran, that the shared cache was the same, or that the untraced file set was the same. Experiment 5 shows that several variables did not change one result. That is not equivalence of two environments.

7. **Is positive formal evidence reuse currently justified?** Not demonstrated. The baseline collection record fails the coverage, assumption, and dependency conditions. Reloaded JSON is untrusted. Historical replay has 0 reusable rows out of 385. A synthetic in-process object can still be classified `reusable` when every required field is present. The installed prover did not produce such a record.

8. **What is the smallest remaining engineering problem that prevents reliable formal evidence reuse?** The hashed prover path is not the file the kernel is required to execute. That is the smallest gap ARCF can close with the snapshot mechanism it already trusts. Closing it does not justify reuse. Actual coverage and assumptions are still unreported, the shared cache is still unmeasured, and unknown dependencies still have to block a positive result.
