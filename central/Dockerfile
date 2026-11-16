# Gencore Central container image (CEN-01). Build from the repository root:
#   docker build -f central/Dockerfile -t gencore/central:dev .
FROM docker.io/library/golang:1.27-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/gencore-central ./central/cmd/gencore-central
# Owned by the runtime user so a fresh named volume mounted here inherits writable ownership.
RUN mkdir -p /out/state/ca && chmod 700 /out/state/ca

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/gencore-central /usr/bin/gencore-central
COPY --from=build --chown=65532:65532 /out/state /var/lib/gencore-central
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/usr/bin/gencore-central"]
CMD ["serve"]
