GO ?= go
BINARY := bin/yingshield
CMD := ./cmd/yingshield
VERSION ?= 0.1.0-dev
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build test race vet fmt fmt-check run clean

build:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags="$(LDFLAGS)" -o $(BINARY) $(CMD)

test:
	$(GO) test -count=1 ./...

# Race detector needs CGO + a C compiler; env.sh sets CGO_ENABLED=0,
# so force it on here.
race:
	CGO_ENABLED=1 $(GO) test -race -count=1 ./...

vet:
	$(GO) vet ./...

fmt:
	gofmt -w .

fmt-check:
	@unformatted="$$(gofmt -l .)"; \
	if [ -n "$$unformatted" ]; then \
		echo "not gofmt-formatted:"; echo "$$unformatted"; exit 1; \
	fi

run:
	$(GO) run $(CMD) $(ARGS)

clean:
	rm -rf bin
