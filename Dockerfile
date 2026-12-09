# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183

# Keep in sync with the toolchain in go.mod, otherwise the build downloads that toolchain.
# The build stage runs on the build host and cross-compiles, so no emulation is needed.
FROM --platform=$BUILDPLATFORM golang:1.27.5@sha256:6db9523eb7ed8157357b9730693b4f860d7b087b22b3beda68c31f222a90f3c4 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .

ARG VERSION=dev
ARG COMMIT_HASH=unknown
ARG TARGETOS
ARG TARGETARCH

# Same flags as the release binaries built with the Makefile.
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    GOOS="${TARGETOS}" GOARCH="${TARGETARCH}" \
    make compile VERSION="${VERSION}" COMMIT_HASH="${COMMIT_HASH}" OUTPUT=/out/approle-courier

# Static binary on distroless: no shell or package manager, runs as uid 65532.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/approle-courier /usr/local/bin/approle-courier
USER nonroot:nonroot
# 8080: API, 9090: Prometheus metrics.
EXPOSE 8080 9090
ENTRYPOINT ["/usr/local/bin/approle-courier"]
