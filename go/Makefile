# Always isolate CGO_CFLAGS from global system include paths (e.g. Homebrew LMDB 1.0)
# so github.com/PowerDNS/lmdb-go compiles against its vendored LMDB headers.
export CGO_CFLAGS := -O2 -g

.PHONY: build test clean testrun-up testrun-diff testrun-reset testrun-destroy

build:
	go build -o bin/ssh-manager ./cmd/ssh-manager

test:
	go test -race ./...

clean:
	rm -rf bin

testrun-up:
	../sandbox/testrun-lima.sh up

testrun-diff:
	../sandbox/testrun-lima.sh diff

testrun-reset:
	../sandbox/testrun-lima.sh reset

testrun-destroy:
	../sandbox/testrun-lima.sh destroy
