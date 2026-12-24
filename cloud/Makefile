.PHONY: build test build-aws build-gcp build-azure build-daemon build-DiscoverFunction build-PollFunction build-IngestFunction

LAMBDA_FLAGS := -trimpath -tags lambda.norpc -ldflags="-s -w"
BIN_FLAGS    := -trimpath -ldflags="-s -w"

# AWS SAM Makefile build targets (invoked from cloud/deploy/aws-sam/template.yaml)
build-DiscoverFunction:
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build $(LAMBDA_FLAGS) -o $(ARTIFACTS_DIR)/bootstrap ./cmd/dblog-aws

build-PollFunction:
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build $(LAMBDA_FLAGS) -o $(ARTIFACTS_DIR)/bootstrap ./cmd/dblog-aws

build-IngestFunction:
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build $(LAMBDA_FLAGS) -o $(ARTIFACTS_DIR)/bootstrap ./cmd/dblog-aws

build-aws:
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build $(LAMBDA_FLAGS) -o bin/bootstrap ./cmd/dblog-aws

build-gcp:
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build $(BIN_FLAGS) -o bin/dblog-gcp ./cmd/dblog-gcp

build-azure:
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build $(BIN_FLAGS) -o bin/dblog-azure ./cmd/dblog-azure

build-daemon:
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build $(BIN_FLAGS) -o bin/dblog-daemon ./cmd/dblog-daemon

build: build-aws build-gcp build-azure build-daemon

test:
	go test -v ./...
