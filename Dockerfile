# syntax=docker/dockerfile:1

# ---- Build stage ----
# Pinned to an exact Go patch + Alpine release (verified on Docker Hub
# 2026-12-30: golang:1.27-alpine == 1.27.5-alpine3.25). Bump
# deliberately; do not float on 1.27-alpine.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine3.25 AS build

ARG TARGETOS=linux
ARG TARGETARCH
ARG VERSION=0.1.0-dev

WORKDIR /src

# Download dependencies first so this layer is cached
# unless go.mod / go.sum change.
COPY go.mod go.sum* ./
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download

COPY . .

# Static, CGO-free single binary. Cross-compile for the target
# platform so multi-arch builds do not need QEMU for the Go build.
RUN --mount=type=cache,target=/root/.cache/go-build \
    --mount=type=cache,target=/go/pkg/mod \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build \
      -trimpath \
      -ldflags="-s -w -X main.version=$VERSION" \
      -o /out/yingshield \
      ./cmd/yingshield

# ---- Runtime stage ----
# Scratch: no shell, no package manager, nothing but the binary
# and CA certificates for outbound TLS.
# NOTE: no HEALTHCHECK is possible here -- scratch has no shell or
# wget/curl, and the binary has no healthcheck subcommand yet.
# Add one to cmd/yingshield, then:
#   HEALTHCHECK CMD ["/usr/local/bin/yingshield", "healthcheck"]
# Until then, probe the panel /healthz from the orchestrator.
FROM scratch

LABEL org.opencontainers.image.title="YingShield" \
      org.opencontainers.image.description="YingShield Community Edition WAF" \
      org.opencontainers.image.licenses="AGPL-3.0 AND Apache-2.0"

COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/yingshield /usr/local/bin/yingshield

# License texts and attribution notices ship inside the image, not
# just in the source repo: AGPL-3.0 (YingShield CE itself), the
# Apache-2.0 full text (OWASP CRS-derived rules; upstream CRS
# 4.32.0 ships no NOTICE file -- see THIRD_PARTY_NOTICES.md), and
# the third-party notices / credits that record attribution and
# what is merely referenced or still only a candidate.
# .dockerignore must keep these files in the build context.
COPY --from=build /src/LICENSE /usr/local/share/doc/yingshield/LICENSE
COPY --from=build /src/third_party/crs/LICENSE /usr/local/share/doc/yingshield/Apache-2.0.txt
COPY --from=build /src/THIRD_PARTY_NOTICES.md /usr/local/share/doc/yingshield/THIRD_PARTY_NOTICES.md
COPY --from=build /src/docs/CREDITS.md /usr/local/share/doc/yingshield/CREDITS.md

ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt

# Proxy and panel defaults (see internal/config). The panel binds
# loopback by default in config; publishing 8081 is an explicit
# operator choice and needs panel_listen changed in the config file.
EXPOSE 8080 8081

# Run as nobody:nogroup, never root. Binding 8080/8081 needs no
# privilege; if an operator configures ports <1024, grant
# CAP_NET_BIND_SERVICE instead of running as root.
USER 65534:65534

# Config: mount a config file and pass -config, e.g.
#   docker run -v ./yingshield.json:/etc/yingshield.json:ro \
#     yingshield -config /etc/yingshield.json
# Without it the binary starts on defaults with no protected zone.
ENTRYPOINT ["/usr/local/bin/yingshield"]
