BINARY := hardware-discovery
DIST   := dist

PLATFORMS := \
	linux/amd64 \
	linux/arm64 \
	darwin/arm64 \
	darwin/amd64 \
	windows/amd64 \
	windows/arm64

.PHONY: all test vet build build-all iso iso-arm64 iso-all clean

all: vet test build

test:
	go test -v -race ./...

vet:
	@for p in $(PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; \
		echo "vet $$os/$$arch"; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go vet ./... || exit 1; \
	done

build:
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $(BINARY) .

build-all:
	@mkdir -p $(DIST)
	@for p in $(PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; \
		ext=""; \
		if [ "$$os" = "windows" ]; then ext=".exe"; fi; \
		out="$(DIST)/$(BINARY)-$$os-$$arch$$ext"; \
		echo "build $$out"; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags="-s -w" -o "$$out" . || exit 1; \
	done

iso:
	@mkdir -p $(DIST)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o $(DIST)/$(BINARY)-linux-amd64 .
	docker build --platform=linux/amd64 \
		--build-arg BINARY=$(DIST)/$(BINARY)-linux-amd64 \
		--build-arg ISO_NAME=$(BINARY)-linux-amd64.iso \
		--output type=local,dest=$(DIST) -f iso/Dockerfile .

iso-arm64:
	@mkdir -p $(DIST)
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o $(DIST)/$(BINARY)-linux-arm64 .
	docker build --platform=linux/arm64 \
		--build-arg BINARY=$(DIST)/$(BINARY)-linux-arm64 \
		--build-arg ISO_NAME=$(BINARY)-linux-arm64.iso \
		--output type=local,dest=$(DIST) -f iso/Dockerfile .

iso-all: iso iso-arm64

clean:
	rm -rf $(DIST) $(BINARY) $(BINARY).exe
