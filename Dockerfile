# syntax=docker/dockerfile:1

# ---- Build stage ----
FROM golang:1.27-alpine AS build

WORKDIR /src

# Download dependencies first so this layer is cached
# unless go.mod / go.sum change.
COPY go.mod go.sum* ./
RUN go mod download

COPY . .

# Static, CGO-free single binary.
RUN CGO_ENABLED=0 GOOS=linux go build \
      -trimpath \
      -ldflags="-s -w" \
      -o /out/yingshield \
      ./cmd/yingshield

# ---- Runtime stage ----
# Scratch: no shell, no package manager, nothing but the binary
# and CA certificates for outbound TLS.
FROM scratch

COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/yingshield /usr/local/bin/yingshield

# Run as nobody:nogroup, never root.
USER 65534:65534

ENTRYPOINT ["/usr/local/bin/yingshield"]
