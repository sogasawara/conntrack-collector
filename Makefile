.PHONY: build test package clean

BIN_DIR=bin
DIST_DIR=dist
VERSION ?= $(shell git describe --tags --exact-match 2>/dev/null | sed 's/^v//' || echo 0.1.0)
NFPM ?= $(shell command -v nfpm 2>/dev/null || echo "go run github.com/goreleaser/nfpm/v2/cmd/nfpm@v2.49.0")
PKG_ARCHES ?= amd64 arm64

build:
	mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 go build -ldflags="-s -w" -o $(BIN_DIR)/conntrack-collector ./cmd/collector
	CGO_ENABLED=0 go build -ldflags="-s -w" -o $(BIN_DIR)/conntrack-collector-web ./cmd/web
	CGO_ENABLED=0 go build -ldflags="-s -w" -o $(BIN_DIR)/flowctl ./cmd/flowctl

test:
	go test -v ./...

package:
	mkdir -p $(DIST_DIR)
	chmod +x packaging/scripts/*.sh
	sed 's|/usr/local/bin/|/usr/bin/|g' deploy/conntrack-collector.service > $(DIST_DIR)/conntrack-collector.service
	sed 's|/usr/local/bin/|/usr/bin/|g' deploy/conntrack-collector-web.service > $(DIST_DIR)/conntrack-collector-web.service
	@set -e; for arch in $(PKG_ARCHES); do \
		echo "==> Building binaries and packages for $$arch (version $(VERSION))"; \
		CGO_ENABLED=0 GOOS=linux GOARCH=$$arch go build -ldflags="-s -w" -o $(DIST_DIR)/conntrack-collector-$$arch ./cmd/collector ; \
		CGO_ENABLED=0 GOOS=linux GOARCH=$$arch go build -ldflags="-s -w" -o $(DIST_DIR)/conntrack-collector-web-$$arch ./cmd/web ; \
		CGO_ENABLED=0 GOOS=linux GOARCH=$$arch go build -ldflags="-s -w" -o $(DIST_DIR)/flowctl-$$arch ./cmd/flowctl ; \
		for cfg in packaging/nfpm-collector.yaml packaging/nfpm-web.yaml packaging/nfpm-flowctl.yaml; do \
			out=$(DIST_DIR)/$$(basename $$cfg .yaml)-$$arch.yaml ; \
			sed -e "s|\$${ARCH}|$$arch|g" -e "s|\$${VERSION}|$(VERSION)|g" $$cfg > $$out ; \
			$(NFPM) package --config $$out --packager deb --target $(DIST_DIR)/ ; \
			$(NFPM) package --config $$out --packager rpm --target $(DIST_DIR)/ ; \
		done ; \
	done

clean:
	rm -rf $(BIN_DIR) $(DIST_DIR)
