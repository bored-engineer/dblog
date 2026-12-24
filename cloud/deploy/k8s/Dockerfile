# Build from the repository root:
#   docker build -f cloud/deploy/k8s/Dockerfile -t dblog-daemon .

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
    go build -trimpath -ldflags="-s -w" -o /out/dblog-daemon ./cmd/dblog-daemon

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/dblog-daemon /dblog-daemon
ENV DBLOG_LISTEN_ADDR=:8080
EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/dblog-daemon"]
