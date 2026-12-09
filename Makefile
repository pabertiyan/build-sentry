VERSION ?= 0.1.0
BINARY := build-sentry
DIST_DIR ?= dist
LDFLAGS := -s -w -X main.version=$(VERSION)
TARGETS := linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64

.PHONY: build install release clean

build:
	CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o $(BINARY) .

install:
	CGO_ENABLED=0 go install -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" .

release:
	mkdir -p $(DIST_DIR)
	@set -e; for target in $(TARGETS); do \
		os=$${target%/*}; arch=$${target#*/}; ext=; \
		if [ "$$os" = windows ]; then ext=.exe; fi; \
		GOOS=$$os GOARCH=$$arch CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o "$(DIST_DIR)/$(BINARY)_$(VERSION)_$${os}_$${arch}$${ext}" .; \
	done

clean:
	rm -rf $(DIST_DIR) $(BINARY)
