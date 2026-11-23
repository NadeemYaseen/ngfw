# Gencore Central container image (CEN-01). Build from the repository root:
#   docker build -f central/Dockerfile -t gencore/central:dev .
# The web build holds the Central UI (central.html); it is embedded by the Go build below.
FROM docker.io/library/node:22-alpine AS web
WORKDIR /src/web
RUN npm install -g pnpm@11 >/dev/null
COPY web/package.json web/pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile
COPY web/ ./
RUN pnpm build

FROM docker.io/library/golang:1.27-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web /src/web/dist ./web/dist
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/gencore-central ./central/cmd/gencore-central
# Owned by the runtime user so a fresh named volume mounted here inherits writable ownership.
RUN mkdir -p /out/state/ca /out/state/release && chmod 700 /out/state/ca && chmod 750 /out/state/release

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/gencore-central /usr/bin/gencore-central
COPY --from=build --chown=65532:65532 /out/state /var/lib/gencore-central
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/usr/bin/gencore-central"]
CMD ["serve"]
