# Security policy

## Reporting a vulnerability

Use GitHub private vulnerability reporting (Security tab → Report a vulnerability).
Do not open public issues for security problems. You will get an answer within 7 days.

## Supported versions

Only `main` and the toolbox image built from it. Consumers pin a commit SHA and an
image digest: upgrade to the latest to receive fixes.

## Scope

In scope:
- `cmd/gate`: exception handling that could let a finding through unnoticed
  (malformed exceptions accepted, expired ones honoured, unreadable SARIF treated as clean).
- `toolbox/check.sh`: a scanner failure that does not fail the run.
- Reusable workflows: permission escalation, script injection, credential exposure.
- The toolbox image: provenance, pinning, privileges of the running container.

Out of scope: vulnerabilities inside the bundled third-party scanners (report them
upstream), and findings those scanners produce on your own code.

## Verifying the toolbox

```sh
gh attestation verify oci://ghcr.io/stanzinofree/stanzino-toolbox@sha256:<digest> \
  --repo stanzinofree/stanzino-ci
```
