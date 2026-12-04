# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM golang:alpine AS build

RUN apk add --no-cache ca-certificates

WORKDIR /src
ENV GOTOOLCHAIN=auto
COPY go.mod go.sum ./
RUN go mod download

COPY cmd ./cmd
COPY internal ./internal

ARG TARGETOS=linux
ARG TARGETARCH
ARG TARGETVARIANT
ARG VERSION=dev

RUN set -eux; \
    GOARM=""; \
    if [ "${TARGETARCH}" = "arm" ] && [ -n "${TARGETVARIANT}" ]; then \
      GOARM="${TARGETVARIANT#v}"; \
    fi; \
    CGO_ENABLED=0 GOOS="${TARGETOS}" GOARCH="${TARGETARCH}" GOARM="${GOARM}" \
      go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/natfwd ./cmd/natfwd

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/natfwd /usr/local/bin/natfwd
ENTRYPOINT ["/usr/local/bin/natfwd"]
CMD ["-h"]
