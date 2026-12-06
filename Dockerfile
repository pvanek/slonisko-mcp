# SPDX-FileCopyrightText: 2026 Petr Vanek
# SPDX-License-Identifier: GPL-3.0-or-later
#
# The server as one static binary on an empty image: no shell, no package
# manager, no libraries, a non-root user. It serves HTTP on port 8080; TLS is left
# to what stands in front. For stdio, run it with -i and
# -e SLONISKO_MCP_TRANSPORT=stdio.

# Alpine's musl links statically without complaint, and the SQL parser,
# being C, needs cgo.
FROM golang:1.26-alpine AS build
RUN apk add --no-cache build-base ca-certificates
WORKDIR /src

COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download

COPY cmd/ cmd/
COPY internal/ internal/
ARG VERSION=
# netgo and osusergo keep the resolver and user lookup in Go, so the binary
# needs no C library at run time. The build cache matters: compiling the
# PostgreSQL parser takes a while.
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=1 go build -trimpath -tags netgo,osusergo \
      -ldflags "-s -w -linkmode external -extldflags -static \
                -X github.com/pvanek/slonisko-mcp/internal/version.Version=${VERSION}" \
      -o /out/slonisko-mcp ./cmd/slonisko-mcp

# The binary needs only CA certificates, for TLS to the database. The user
# is numeric because scratch has no /etc/passwd, and osusergo means the
# binary never looks one up; 65532 is the usual unprivileged "nonroot".
FROM scratch
# Links the image on ghcr.io to the repository, and so to its source.
LABEL org.opencontainers.image.source=https://github.com/pvanek/slonisko-mcp
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /out/slonisko-mcp /slonisko-mcp
ENV SLONISKO_MCP_TRANSPORT=http \
    SLONISKO_MCP_LISTEN=0.0.0.0:8080
EXPOSE 8080
USER 65532:65532
ENTRYPOINT ["/slonisko-mcp"]
