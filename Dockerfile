# Bun 1.5.0 (stable), pinned by digest so builds are reproducible. Refresh with:
#   docker pull oven/bun:1.5 && docker image inspect oven/bun:1.5 --format '{{index .RepoDigests 0}}'
FROM oven/bun:1.5@sha256:01967713f1169462f5d7a800801b3371a1061262bb44b9425a9049cee5d8eed8 AS webbuild
RUN apt-get update \
    && apt-get install -y --no-install-recommends nodejs \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src/frontend
COPY frontend/package.json frontend/bun.lock ./
RUN bun install --frozen-lockfile
COPY frontend/ ./
RUN bun run check && bun run build
# AOT guard: components must be compiled at build time; fail if the Svelte compiler leaked into the bundle.
RUN ! grep -rlE 'svelte/compiler|compileModule' /src/internal/webui/dist/assets

FROM golang:1.28rc1-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY migrations ./migrations
RUN mkdir -p /out/job-bin \
    && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/api ./cmd/api \
    && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/migrate ./cmd/migrate \
    && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/job-bin/resolver ./cmd/resolver \
    && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/job-bin/scanner ./cmd/scanner \
    && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/job-bin/grabber ./cmd/grabber \
    && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/job-bin/zgrab2 github.com/zmap/zgrab2/cmd/zgrab2

FROM alpine:3.23
RUN apk add --no-cache ca-certificates \
    && addgroup -S -g 65532 app \
    && adduser -S -D -H -u 65532 -G app app
WORKDIR /app
COPY --from=build /out/api /usr/local/bin/api
COPY --from=build /out/migrate /usr/local/bin/migrate
COPY --from=build /src/migrations /app/migrations
COPY --from=webbuild /src/internal/webui/dist /app/webui
COPY --from=build /out/job-bin /usr/local/libexec/cakrawala
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/api"]
