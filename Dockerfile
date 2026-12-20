FROM oven/bun:canary AS webbuild
RUN apt-get update \
    && apt-get install -y --no-install-recommends nodejs \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src/frontend
COPY frontend/package.json frontend/bun.lock ./
RUN bun install --frozen-lockfile
COPY frontend/ ./
RUN bun run check && bun run build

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
