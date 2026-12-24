# Build from the repository root:
#   docker build -f cloud/deploy/gcp-cloudrun/Dockerfile -t dblog-gcp .

FROM golang:1.26 AS builder

WORKDIR /src
COPY go.mod go.sum ./
COPY cloud/go.mod cloud/go.sum ./cloud/
RUN cd cloud && go mod download

COPY . .

ARG TARGETOS=linux
ARG TARGETARCH=amd64

RUN cd cloud && \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /out/dblog-gcp ./cmd/dblog-gcp

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/dblog-gcp /dblog-gcp
ENV PORT=8080
EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/dblog-gcp"]
