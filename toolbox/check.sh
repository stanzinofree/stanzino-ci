#!/usr/bin/env bash
# check - run the stanzino security pipeline on the repo in the current dir.
# Same script locally (docker compose) and in CI (reusable workflow).
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: check [stage...]

Stages (default: all):
  go        gofmt, go vet, go test -race, go mod verify
  secrets   gitleaks over git history
  deps      govulncheck, osv-scanner, trivy fs
  sast      staticcheck, gosec
  licenses  go-licenses against ALLOWED_LICENSES
  workflows actionlint, zizmor (skipped without .github/workflows)
  gate      apply .security/exceptions.json to all SARIF in $OUT

Env:
  OUT               SARIF output dir (default /out)
  ALLOWED_LICENSES  comma list (default MIT,BSD-2-Clause,BSD-3-Clause,Apache-2.0,ISC,MPL-2.0)
EOF
}

OUT=${OUT:-/out}
ALLOWED_LICENSES=${ALLOWED_LICENSES:-MIT,BSD-2-Clause,BSD-3-Clause,Apache-2.0,ISC,MPL-2.0}
has_go() { [[ -f go.mod ]]; }

# run_tool NAME OK_CODES CMD...: findings exit codes are fine (the gate decides),
# anything else means the scanner broke and the pipeline must stop.
run_tool() {
  local name=$1 ok=$2 code=0
  shift 2
  echo "::group::$name"
  "$@" || code=$?
  echo "::endgroup::"
  if [[ ",$ok," != *",$code,"* ]]; then
    echo "check: $name failed with exit $code" >&2
    exit 2
  fi
}

stage_go() {
  has_go || return 0
  local unformatted
  unformatted=$(gofmt -l .)
  if [[ -n $unformatted ]]; then echo "gofmt needed:"; echo "$unformatted"; exit 1; fi
  run_tool "go mod verify" 0 go mod verify
  run_tool "go vet" 0 go vet ./...
  # -race needs cgo; tests are the only place it is enabled.
  run_tool "go test" 0 env CGO_ENABLED=1 go test -race ./...
}

stage_secrets() {
  run_tool gitleaks 0 gitleaks git --no-banner --exit-code 0 \
    --report-format sarif --report-path "$OUT/gitleaks.sarif" .
}

stage_deps() {
  if has_go; then
    run_tool govulncheck 0 sh -c "govulncheck -format sarif ./... > '$OUT/govulncheck.sarif'"
  fi
  run_tool osv-scanner 0,1,128 osv-scanner scan source --recursive --format sarif --output-file "$OUT/osv.sarif" .
  run_tool trivy 0 trivy fs --quiet --scanners vuln,misconfig --format sarif --output "$OUT/trivy.sarif" .
}

stage_sast() {
  has_go || return 0
  run_tool staticcheck 0,1 sh -c "staticcheck -f sarif ./... > '$OUT/staticcheck.sarif'"
  run_tool gosec 0 gosec -quiet -no-fail -fmt sarif -out "$OUT/gosec.sarif" ./...
}

stage_licenses() {
  has_go || return 0
  run_tool go-licenses 0 go-licenses check ./... --allowed_licenses="$ALLOWED_LICENSES"
}

stage_workflows() {
  [[ -d .github/workflows ]] || return 0
  run_tool actionlint 0 actionlint
  run_tool zizmor 0,10,11,12,13,14 sh -c "zizmor --offline --format sarif .github/workflows > '$OUT/zizmor.sarif'"
}

stage_gate() {
  shopt -s nullglob
  local files=("$OUT"/*.sarif)
  [[ ${#files[@]} -gt 0 ]] || { echo "gate: no SARIF in $OUT"; exit 2; }
  gate check -exceptions .security/exceptions.json "${files[@]}"
}

main() {
  local stages=("$@")
  [[ ${#stages[@]} -gt 0 ]] || stages=(all)
  case ${stages[0]} in -h|--help|help) usage; return ;; esac
  [[ ${stages[0]} == all ]] && stages=(go secrets deps sast licenses workflows gate)
  mkdir -p "$OUT"
  for s in "${stages[@]}"; do
    declare -F "stage_$s" >/dev/null || { echo "unknown stage: $s" >&2; usage >&2; exit 2; }
    "stage_$s"
  done
}

main "$@"
