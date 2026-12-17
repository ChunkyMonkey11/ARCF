# ARCF

Agent Runtime Conformance Framework. It checks whether a running agent sandbox enforces the policy that was declared for it.

OpenShell's policy prover checks the policy file. ARCF checks the running sandbox. A prover pass does not mean the sandbox enforces the file.

## What is here

One case, `cases/filesystem-boundary/`. The boundary allows reading `/usr` and `/etc`. Two candidates are checked against it, then each candidate was run in a Docker sandbox on OpenShell 0.1.12. A third pair uses a separate boundary that allows writing `/tmp`.

| File | What it grants | Prover | Sandbox |
|---|---|---|---|
| `read/candidate-within.yaml` | read `/usr` | `within_boundary`, exit 0 | `ls /usr` worked. Writing `/tmp/arcf-probe` was denied, exit 2. |
| `read/candidate-exceeds.yaml` | read `/usr`, write `/tmp` | `exceeds_boundary`, exit 1. Counterexample: `filesystem write /tmp`. | `ls /usr` worked. The `/tmp` write worked, and reading the file back returned `arcf`. |
| `nested-write/candidate.yaml` | write `/tmp/cache` | `unsupported`, exit 3. Reason code `unresolved_filesystem_path`. Compared with `nested-write/boundary.yaml`, which allows writing `/tmp`. | Not run. |
| `error/candidate.yaml` | a policy that does not parse | `error`, exit 2. Reason code `invalid_input`. Compared with `read/boundary.yaml`. | Not run. |
| `rule-limit/candidate.yaml` | 1025 network rules | `inconclusive`, exit 3. Reason code `resource_limit`. Compared with `read/boundary.yaml`, which has no network rules. The two files together contain 1025 rules, and the prover stops above 1024. | Not run. |

Both times the sandbox's effective policy matched the file it was given. No provider was attached.

## Where the results live

Each comparison keeps its own results. `prover-version.txt` at the case root says `openshell-prover 0.1.12`.

- `read/results/within.txt` and `read/results/exceeds.txt` are the prover's text results for the two path candidates that share `read/boundary.yaml`. The `.json` files are the same results in a stable form. The sandbox logs for both candidates are in that same folder: `runtime-read.txt`, `runtime-write.txt`, `runtime-environment.txt`, `runtime-logs.txt`, and `effective-policy.yaml` for the tighter policy, and `runtime-exceeds-read.txt`, `runtime-exceeds-write.txt`, `runtime-exceeds-check.txt`, `runtime-exceeds-environment.txt`, `runtime-exceeds-logs.txt`, and `effective-policy-exceeds.yaml` for the wider one.
- `nested-write/results/unsupported.txt` is the other path comparison. `error/results/error.txt` and `rule-limit/results/inconclusive.txt` are not path comparisons. Both of those checks use `read/boundary.yaml`. The error text is the prover's diagnostic, because that result has no `result:` line. Each of these has a `.json` file beside it.

Re-run the prover checks with:

```sh
cases/filesystem-boundary/run.sh
```

That script needs `openshell-prover` on the path. It does not start a sandbox.

## This machine

OpenShell 0.1.12 is installed with Homebrew. The local gateway uses the Docker driver in bridge mode, set in `~/.config/openshell/gateway.toml`. Version 0.1.13 does not ship the Docker driver.

## Not done yet

The case is grouped by comparison, as agreed in `agent.md`. The open choices are a network rule the prover can decide (`within_boundary` and `exceeds_boundary`), and a provider that adds permissions after the file is checked. The five prover results are saved. `inconclusive` here is the rule limit, not a solver timeout.
