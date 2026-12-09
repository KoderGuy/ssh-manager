# Always isolate CGO_CFLAGS from global system include paths (e.g. Homebrew LMDB 1.0)
# so github.com/PowerDNS/lmdb-go compiles against its vendored LMDB headers.
export CGO_CFLAGS := -O2 -g

.PHONY: build build-diag build-all test clean testrun-up testrun-diff testrun-reset testrun-destroy testrun-macos-up testrun-macos-diff testrun-macos-reset testrun-macos-destroy

build:
	go build -o bin/ssh-manager ./cmd/ssh-manager

build-diag:
	go build -o bin/ssh-manager-diag ./cmd/ssh-manager-diag

build-all: build build-diag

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

testrun-macos-up:
	../sandbox/testrun-macos.sh up

testrun-macos-diff:
	../sandbox/testrun-macos.sh diff

testrun-macos-reset:
	../sandbox/testrun-macos.sh reset

testrun-macos-destroy:
	../sandbox/testrun-macos.sh destroy
