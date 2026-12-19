# stanzino-ci

Shared build and security pipeline for stanzino repos. One toolbox image,
one script (`check`), one exception gate: the same run locally and in CI.

## Run locally

```sh
TARGET=. docker compose build                              # once, and after toolbox changes
TARGET=../stanzino-security docker compose run --rm check  # all stages
TARGET=../stanzino-security docker compose run --rm check deps gate
```

SARIF results land in `<repo>/.security/out/` (gitignored).
Pre-commit hook (blocks direct commits on `main`, gofmt + gitleaks on staged files), per repo:

```sh
git config core.hooksPath ../stanzino-ci/hooks
```

## Stages

| Stage | Tools | Blocks on |
|---|---|---|
| `go` | gofmt, go mod verify, go vet, go test -race | any failure |
| `secrets` | gitleaks (git history) | gate |
| `deps` | govulncheck (reachability), trivy fs (GHSA/NVD, Dockerfile misconfig) | gate |
| `sast` | staticcheck, gosec | gate |
| `licenses` | go-licenses (`ALLOWED_LICENSES`) | any failure |
| `workflows` | actionlint, zizmor | actionlint failure, gate |
| `gate` | `gate check` over every SARIF | unexcepted warning/error, bad or expired exception, unreadable SARIF |

A scanner that crashes stops the run (exit 2): no output never means clean.

## Exceptions

Per repo, in `.security/exceptions.json`. Reason required, max 90 days, typos in
keys rejected. Unused exceptions are reported for removal.

```json
[{"tool": "gosec", "rule": "G304", "path": "cmd/ssec/main.go",
  "reason": "user-chosen file is the feature", "expires": "2027-03-15"}]
```

Audit every repo from the workspace root:
`go -C stanzino-ci run ./cmd/gate audit $PWD/*/.security/exceptions.json`.

## CI

- `toolbox.yml`: builds the image, runs this pipeline on itself, scans the image
  with trivy, publishes to GHCR with build provenance (main only, and only when
  image inputs change: one digest per real toolbox change), weekly rescan.
- `check.yml` (reusable): runs the pipeline on the caller, optional SARIF upload.
- `release-go.yml` (reusable): cross-builds one or more binaries (`binaries: name=./cmd/name …`), SHA256SUMS, SPDX SBOM, provenance
  attestation, GitHub release. Verify: `gh attestation verify <file> --repo <owner>/<repo>`.

Callers pin the workflow by commit SHA and the toolbox by digest.

## Supply chain

- Base images pinned by digest; Go tools via `go install @version` (checked by sum.golang.org).
- Go tool versions: read them from `https://proxy.golang.org/<module>/@latest`;
  GitHub "latest release" can lag (it did for govulncheck).
- Actions pinned by SHA; zizmor audits every workflow; Dependabot with a 7-day cooldown.
- Container runs non-root, read-only root fs, all capabilities dropped.
- DAST (katana, dalfox, nuclei, cariddi) comes with the first web target. cariddi
  is GPL-3.0: toolbox only, never linked into a product.
