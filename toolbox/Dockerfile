# stanzino-ci toolbox: every scanner check.sh runs, pinned.
# Supply chain: base images pinned by digest; Go tools installed with
# `go install pkg@version`, verified by the Go checksum database (sum.golang.org).
# Bump: Dependabot (docker digests); Go tools by hand, version from
# https://proxy.golang.org/<module>/@latest (GitHub "latest release" can be stale).

ARG GO_IMAGE=golang:1.27-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f
ARG TRIVY_IMAGE=aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36
ARG ZIZMOR_IMAGE=ghcr.io/zizmorcore/zizmor:1.33.1@sha256:ecd3ffe6158de1322e05a044ed43749bee12b1dccb7e1a7859bc6ac4b2a1c516

FROM ${TRIVY_IMAGE} AS trivy
FROM ${ZIZMOR_IMAGE} AS zizmor

FROM ${GO_IMAGE} AS tools
ENV CGO_ENABLED=0 GOFLAGS=-trimpath GOBIN=/out
RUN go install github.com/zricethezav/gitleaks/v8@v8.30.1 \
 && go install golang.org/x/vuln/cmd/govulncheck@v1.11.0 \
 && go install honnef.co/go/tools/cmd/staticcheck@v0.8.2 \
 && go install github.com/securego/gosec/v2/cmd/gosec@v2.30.0 \
 && go install github.com/google/osv-scanner/v2/cmd/osv-scanner@v2.7.1 \
 && go install github.com/google/go-licenses/v2@v2.0.1 \
 && go install github.com/rhysd/actionlint/cmd/actionlint@v1.7.12 \
 && go install github.com/anchore/syft/cmd/syft@v1.57.2
WORKDIR /gate
COPY go.mod go.mod
COPY cmd/gate cmd/gate
RUN go build -o /out/gate ./cmd/gate

FROM ${GO_IMAGE}
COPY --from=tools /out/ /usr/local/bin/
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
COPY --from=zizmor /usr/bin/zizmor /usr/local/bin/zizmor
COPY toolbox/check.sh /usr/local/bin/check
# Non-root; caches live in the home dir so a named volume can persist them.
RUN useradd --create-home --uid 1000 tool \
 && mkdir -p /home/tool/.cache/tmp /out && chown -R tool /home/tool /out \
 && git config --system --add safe.directory '*'
USER tool
ENV GOCACHE=/home/tool/.cache/go-build GOMODCACHE=/home/tool/.cache/gomod \
    TRIVY_CACHE_DIR=/home/tool/.cache/trivy GOFLAGS=-mod=readonly \
    GOTMPDIR=/home/tool/.cache/tmp
WORKDIR /src
ENTRYPOINT ["check"]
CMD ["all"]
