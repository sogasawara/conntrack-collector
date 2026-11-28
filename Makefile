.PHONY: build test clean

BIN_DIR=bin

build:
	mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 go build -ldflags="-s -w" -o $(BIN_DIR)/conntrack-collector ./cmd/collector
	CGO_ENABLED=0 go build -ldflags="-s -w" -o $(BIN_DIR)/conntrack-collector-web ./cmd/web
	CGO_ENABLED=0 go build -ldflags="-s -w" -o $(BIN_DIR)/flowctl ./cmd/flowctl

test:
	go test -v ./...

clean:
	rm -rf $(BIN_DIR)
