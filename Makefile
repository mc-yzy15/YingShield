GO ?= go
BINARY := bin/yingshield
CMD := ./cmd/yingshield

.PHONY: build test vet fmt run clean

build:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags="-s -w" -o $(BINARY) $(CMD)

test:
	$(GO) test ./...

vet:
	$(GO) vet ./...

fmt:
	gofmt -w .

run:
	$(GO) run $(CMD) $(ARGS)

clean:
	rm -rf bin
