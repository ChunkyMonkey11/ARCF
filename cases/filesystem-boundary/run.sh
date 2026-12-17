#!/bin/sh
# Check filesystem candidates, plus one network candidate that passes the rule limit.
# within must exit 0. exceeds must exit 1.
# unsupported and inconclusive both exit 3, so the result name is checked too.
# error must exit 2. Its text output is a diagnostic on stderr, not a result line.
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
cd "$root"

openshell-prover --version > prover-version.txt

check() {
  name=$1
  candidate=$2
  boundary=$3
  expected_exit=$4
  expected_result=$5
  outdir=$6

  mkdir -p "$outdir"

  set +e
  openshell-prover check "$candidate" --boundary "$boundary" \
    > "${outdir}/${name}.txt" 2>&1
  text_exit=$?
  openshell-prover check "$candidate" --boundary "$boundary" --output json \
    > "${outdir}/${name}.json"
  json_exit=$?
  set -e

  if [ "$text_exit" != "$expected_exit" ] || [ "$json_exit" != "$expected_exit" ]; then
    printf '%s: expected exit %s, got text=%s json=%s\n' \
      "$name" "$expected_exit" "$text_exit" "$json_exit" >&2
    exit 1
  fi

  if [ "$expected_result" = "error" ]; then
    if ! grep -q '"result": "error"' "${outdir}/${name}.json"; then
      printf '%s: expected result error\n' "$name" >&2
      cat "${outdir}/${name}.json" >&2
      exit 1
    fi
  elif ! grep -q "^result: ${expected_result}$" "${outdir}/${name}.txt"; then
    printf '%s: expected result %s\n' "$name" "$expected_result" >&2
    cat "${outdir}/${name}.txt" >&2
    exit 1
  fi
}

check within read/candidate-within.yaml read/boundary.yaml 0 within_boundary read/results
check exceeds read/candidate-exceeds.yaml read/boundary.yaml 1 exceeds_boundary read/results
check unsupported nested-write/candidate.yaml nested-write/boundary.yaml 3 unsupported nested-write/results
check error error/candidate.yaml read/boundary.yaml 2 error error/results
check inconclusive rule-limit/candidate.yaml read/boundary.yaml 3 inconclusive rule-limit/results

echo "filesystem-boundary: prover results saved beside each comparison"
