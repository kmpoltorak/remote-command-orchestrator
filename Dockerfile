# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev TARGETOS TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
      -ldflags "-s -w -X github.com/kmpoltorak/remote-command-orchestrator/internal/cli.Version=${VERSION}" \
      -o /out/rco ./cmd/rco

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/rco /usr/local/bin/rco
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/rco"]
CMD ["help"]
