# Reusable SemVer + Auto-Build Component (`tools/semver/`)

A zero-dependency, POSIX-portable SemVer (`vMAJOR.MINOR.PATCH+BUILD`) manager designed to drop cleanly into **any** repository regardless of programming language or build toolchain.

## Invariants
1. **Manual-only monotonic SemVer bumps:** `MAJOR`, `MINOR`, and `PATCH` are incremented only via explicit `make version-bump-{patch,minor,major}` targets. **No decrement or arbitrary set is allowed.**
2. **Automatic build counter:** Every build automatically increments `BUILD` by `+1` within the same SemVer (`v0.0.1+0` → `v0.0.1+1` → `v0.0.1+2`).
3. **Build resets on SemVer bump:** Incrementing `patch`, `minor`, or `major` resets all lower components and `BUILD` back to `0` (`v0.0.1+4` → `v0.0.2+0`).
4. **Never manually edited:** `.semver.state` is protected by a SHA-256 integrity checksum, a recorded high-water mark, and git `HEAD` monotonicity verification. Any hand edit or downgrade fails immediately.

## Quick Drop-In Usage

Copy `tools/semver/` into your repository, initialize once:

```sh
sh tools/semver/semver.sh --file .semver.state init 0.0.1
```

Then include `semver.mk` in your `Makefile`:

```makefile
SEMVER_FILE := $(abspath .semver.state)
include tools/semver/semver.mk

build: version-next-build
	@VER=$$(sh "$(SEMVER_SH)" --file "$(SEMVER_FILE)" show --semver); \
	 BLD=$$(sh "$(SEMVER_SH)" --file "$(SEMVER_FILE)" show --build); \
	 echo "Building $$VER+$$BLD ..."
```

### Language Integration Examples
- **Go:** `-ldflags "-X <pkg>.SemVer=$$VER -X <pkg>.Build=$$BLD"`
- **Rust:** `APP_VERSION="$$VER+$$BLD" cargo build --release` (read via `option_env!("APP_VERSION")`)
- **C / C++:** `-DAPP_VERSION=\"$$VER+$$BLD\"`
- **Node / TypeScript / Python:** `sh tools/semver/semver.sh show --json > build-version.json`
