#!/bin/sh
# Standalone test suite for tools/semver/ (runs in an isolated temp dir with zero repo/Go deps).
set -eu

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd -P)
TMPDIR_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/semver-test.XXXXXX")
trap 'rm -rf "$TMPDIR_ROOT"' EXIT

# Copy ONLY tools/semver/ into a completely clean temp directory to prove portability.
cp -R "$SCRIPT_DIR" "$TMPDIR_ROOT/semver"
SH="$TMPDIR_ROOT/semver/semver.sh"
SF="$TMPDIR_ROOT/project/.semver.state"

assert_eq() {
	if [ "$1" != "$2" ]; then
		printf 'FAIL: %s: expected %q, got %q\n' "$3" "$1" "$2" >&2
		exit 1
	fi
}

assert_fail() {
	_desc="$1"
	shift
	if "$@" >/dev/null 2>&1; then
		printf 'FAIL: %s: expected non-zero exit but succeeded\n' "$_desc" >&2
		exit 1
	fi
}

# 1. Fresh init at v0.0.1+0
out=$(sh "$SH" --file "$SF" init 0.0.1)
assert_eq "v0.0.1+0" "$out" "init 0.0.1"
assert_eq "v0.0.1+0" "$(sh "$SH" --file "$SF" show --full)" "show --full"
assert_eq "v0.0.1"   "$(sh "$SH" --file "$SF" show --semver)" "show --semver"
assert_eq "0.0.1"    "$(sh "$SH" --file "$SF" show --raw)" "show --raw"
assert_eq "0"        "$(sh "$SH" --file "$SF" show --build)" "show --build"

# Re-init must fail
assert_fail "re-init refused" sh "$SH" --file "$SF" init 0.0.1

# 2. Automatic build increments within same SemVer
assert_eq "v0.0.1+1" "$(sh "$SH" --file "$SF" next-build)" "next-build 1"
assert_eq "v0.0.1+2" "$(sh "$SH" --file "$SF" next-build)" "next-build 2"

# 3. Manual patch/minor/major bumps reset build (and lower fields) to 0
assert_eq "v0.0.2+0" "$(sh "$SH" --file "$SF" bump patch)" "bump patch resets build"
assert_eq "v0.0.2+1" "$(sh "$SH" --file "$SF" next-build)" "next-build after patch"
assert_eq "v0.1.0+0" "$(sh "$SH" --file "$SF" bump minor)" "bump minor resets patch+build"
assert_eq "v0.1.0+1" "$(sh "$SH" --file "$SF" next-build)" "next-build after minor"
assert_eq "v1.0.0+0" "$(sh "$SH" --file "$SF" bump major)" "bump major resets minor+patch+build"

# 4. Forbidden commands / decrements rejected
assert_fail "decrement command rejected" sh "$SH" --file "$SF" decrement
assert_fail "set command rejected" sh "$SH" --file "$SF" set 0.0.1
assert_fail "invalid bump level rejected" sh "$SH" --file "$SF" bump -1

# 5. Tamper detection: manual edit to state file must fail verify/next-build/bump
cp "$SF" "${SF}.bak"
sed 's/^BUILD=0$/BUILD=99/' "$SF" > "${SF}.tampered"
mv "${SF}.tampered" "$SF"
assert_fail "manual edit fails verify" sh "$SH" --file "$SF" verify
assert_fail "manual edit fails next-build" sh "$SH" --file "$SF" next-build
assert_fail "manual edit fails bump" sh "$SH" --file "$SF" bump patch
mv "${SF}.bak" "$SF"
sh "$SH" --file "$SF" verify >/dev/null

# 6. Git HEAD monotonicity guard: replacing state file with an older valid commit must fail
if command -v git >/dev/null 2>&1; then
	GDIR="$TMPDIR_ROOT/gitproj"
	mkdir -p "$GDIR"
	git -C "$GDIR" init -q
	git -C "$GDIR" config user.email "test@example.com"
	git -C "$GDIR" config user.name "Test"
	GSF="$GDIR/.semver.state"
	sh "$SH" --file "$GSF" init 0.0.1 >/dev/null
	cp "$GSF" "$TMPDIR_ROOT/older.state"
	sh "$SH" --file "$GSF" bump patch >/dev/null
	git -C "$GDIR" add .semver.state
	git -C "$GDIR" commit -q -m "v0.0.2+0"
	# Attempt rollback to previously valid v0.0.1+0 file
	cp "$TMPDIR_ROOT/older.state" "$GSF"
	assert_fail "git HEAD downgrade rejected" sh "$SH" --file "$GSF" verify
	assert_fail "git HEAD downgrade blocks next-build" sh "$SH" --file "$GSF" next-build
fi

# 7. Makefile integration smoke test in isolated project
MDIR="$TMPDIR_ROOT/mkproj"
mkdir -p "$MDIR"
cat > "$MDIR/Makefile" <<EOF
SEMVER_FILE := $MDIR/.semver.state
include $TMPDIR_ROOT/semver/semver.mk
EOF
sh "$SH" --file "$MDIR/.semver.state" init 0.0.1 >/dev/null
assert_eq "v0.0.1+0" "$(make -s -C "$MDIR" version)" "make version"
assert_eq "v0.0.1+1" "$(make -s -C "$MDIR" version-next-build)" "make version-next-build"
assert_eq "v0.0.2+0" "$(make -s -C "$MDIR" version-bump-patch)" "make version-bump-patch"
assert_eq "v0.1.0+0" "$(make -s -C "$MDIR" version-bump-minor)" "make version-bump-minor"
assert_eq "v1.0.0+0" "$(make -s -C "$MDIR" version-bump-major)" "make version-bump-major"

printf 'PASS: tools/semver standalone & Makefile test suite passed\n'
