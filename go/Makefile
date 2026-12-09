# Always isolate CGO_CFLAGS from global system include paths (e.g. Homebrew LMDB 1.0)
# so github.com/PowerDNS/lmdb-go compiles against its vendored LMDB headers.
export CGO_CFLAGS := -O2 -g

SEMVER_FILE := $(abspath ../.semver.state)
include ../tools/semver/semver.mk

VERSION_PKG := github.com/ssh-manager/ssh-manager/internal/version

.PHONY: build build-diag build-all _build-main _build-diag test clean testrun-up testrun-diff testrun-reset testrun-destroy testrun-macos-up testrun-macos-diff testrun-macos-reset testrun-macos-destroy

build: version-next-build _build-main

build-diag: version-next-build _build-diag

build-all: version-next-build _build-main _build-diag

_build-main:
	@VER=$$(sh "$(SEMVER_SH)" --file "$(SEMVER_FILE)" show --semver); \
	 BLD=$$(sh "$(SEMVER_SH)" --file "$(SEMVER_FILE)" show --build); \
	 echo "Building ssh-manager $$VER+$$BLD ..."; \
	 go build -ldflags "-X $(VERSION_PKG).SemVer=$$VER -X $(VERSION_PKG).Build=$$BLD" -o bin/ssh-manager ./cmd/ssh-manager

_build-diag:
	@VER=$$(sh "$(SEMVER_SH)" --file "$(SEMVER_FILE)" show --semver); \
	 BLD=$$(sh "$(SEMVER_SH)" --file "$(SEMVER_FILE)" show --build); \
	 echo "Building ssh-manager-diag $$VER+$$BLD ..."; \
	 go build -ldflags "-X $(VERSION_PKG).SemVer=$$VER -X $(VERSION_PKG).Build=$$BLD" -o bin/ssh-manager-diag ./cmd/ssh-manager-diag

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
