# Always isolate CGO_CFLAGS from global system include paths (e.g. Homebrew LMDB 1.0)
# so github.com/PowerDNS/lmdb-go compiles against its vendored LMDB headers.
export CGO_CFLAGS := -O2 -g

.PHONY: build test clean

build:
	go build -o bin/ssh-manager ./cmd/ssh-manager

test:
	go test -race ./...

clean:
	rm -rf bin
