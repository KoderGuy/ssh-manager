#!/bin/sh
# tools/semver/semver.sh — Platform-agnostic, tamper-evident SemVer + auto-build manager.
#
# Rules enforced:
#   - SemVer (MAJOR.MINOR.PATCH) is ONLY incremented manually via:
#       bump patch | bump minor | bump major
#   - No decrement or arbitrary manual set is permitted.
#   - Incrementing any SemVer level resets lower levels and BUILD to 0.
#   - BUILD is automatically incremented (+1) on every build via: next-build
#   - The state file (.semver.state) must NEVER be manually edited; integrity is
#     enforced via SHA-256 checksum + high-water mark + git HEAD monotonicity check.
#
# Dependencies: POSIX sh, awk, and shasum or sha256sum (or openssl). Zero language deps.

set -eu

SCRIPT_NAME="semver.sh"
STATE_FILE="${SEMVER_FILE:-.semver.state}"
FORMAT_VERSION="1"

die() {
	printf '%s: error: %s\n' "$SCRIPT_NAME" "$*" >&2
	exit 1
}

usage() {
	cat >&2 <<'EOF'
Usage: semver.sh [--file <path>] <command> [args]

Commands:
  init [MAJOR.MINOR.PATCH]   Initialize a new state file (default: 0.0.1, build 0)
  show [--full|--semver|--build|--raw|--json]
                             Verify and display the current version (default: --full)
  verify                     Verify state file integrity and monotonicity
  next-build                 Atomically increment build number (+1) for current SemVer
  bump <patch|minor|major>   Manually increment SemVer level and reset build to 0

Environment:
  SEMVER_FILE                Path to managed state file (default: .semver.state)
EOF
}

sha256_str() {
	if command -v sha256sum >/dev/null 2>&1; then
		printf '%s' "$1" | sha256sum | awk '{print $1}'
	elif command -v shasum >/dev/null 2>&1; then
		printf '%s' "$1" | shasum -a 256 | awk '{print $1}'
	elif command -v openssl >/dev/null 2>&1; then
		printf '%s' "$1" | openssl dgst -sha256 | awk '{print $NF}'
	else
		die "no SHA-256 tool found (need sha256sum, shasum, or openssl)"
	fi
}

is_uint() {
	case "$1" in
		''|*[!0-9]*) return 1 ;;
		*) return 0 ;;
	esac
}

# Compare two version tuples (M1 m1 p1 b1) vs (M2 m2 p2 b2).
# Outputs: -1 if v1 < v2, 0 if equal, 1 if v1 > v2.
cmp_ver() {
	awk -v a1="$1" -v a2="$2" -v a3="$3" -v a4="$4" \
	    -v b1="$5" -v b2="$6" -v b3="$7" -v b4="$8" '
	BEGIN {
		if (a1+0 != b1+0) { print (a1+0 < b1+0) ? -1 : 1; exit }
		if (a2+0 != b2+0) { print (a2+0 < b2+0) ? -1 : 1; exit }
		if (a3+0 != b3+0) { print (a3+0 < b3+0) ? -1 : 1; exit }
		if (a4+0 != b4+0) { print (a4+0 < b4+0) ? -1 : 1; exit }
		print 0
	}'
}

parse_tuple_str() {
	# Parses "M.m.p+b" into space-separated "M m p b" or returns 1.
	_s="$1"
	case "$_s" in
		*.*.*+*) ;;
		*) return 1 ;;
	esac
	_ver="${_s%%+*}"
	_bld="${_s#*+}"
	_maj="${_ver%%.*}"
	_rest="${_ver#*.}"
	_min="${_rest%%.*}"
	_pat="${_rest#*.}"
	case "$_pat" in *.*) return 1 ;; esac
	is_uint "$_maj" || return 1
	is_uint "$_min" || return 1
	is_uint "$_pat" || return 1
	is_uint "$_bld" || return 1
	printf '%s %s %s %s\n' "$_maj" "$_min" "$_pat" "$_bld"
}

compute_checksum() {
	_payload="FORMAT=${FORMAT_VERSION}|MAJOR=$1|MINOR=$2|PATCH=$3|BUILD=$4|HIGH_WATER=$5"
	sha256_str "$_payload"
}

# Parse a state file into global variables:
#   S_FORMAT, S_MAJOR, S_MINOR, S_PATCH, S_BUILD, S_HIGH_WATER, S_CHECKSUM
parse_state_content() {
	S_FORMAT=""
	S_MAJOR=""
	S_MINOR=""
	S_PATCH=""
	S_BUILD=""
	S_HIGH_WATER=""
	S_CHECKSUM=""

	_unknown=0
	while IFS= read -r _line || [ -n "$_line" ]; do
		# Strip trailing CR if present
		_line=$(printf '%s' "$_line" | tr -d '\r')
		case "$_line" in
			''|'#'*) continue ;;
			FORMAT=*)     S_FORMAT="${_line#FORMAT=}" ;;
			MAJOR=*)      S_MAJOR="${_line#MAJOR=}" ;;
			MINOR=*)      S_MINOR="${_line#MINOR=}" ;;
			PATCH=*)      S_PATCH="${_line#PATCH=}" ;;
			BUILD=*)      S_BUILD="${_line#BUILD=}" ;;
			HIGH_WATER=*) S_HIGH_WATER="${_line#HIGH_WATER=}" ;;
			CHECKSUM=*)   S_CHECKSUM="${_line#CHECKSUM=}" ;;
			*)            _unknown=1 ;;
		esac
	done

	if [ "$_unknown" -ne 0 ]; then
		return 2
	fi
	if [ "$S_FORMAT" != "$FORMAT_VERSION" ]; then
		return 3
	fi
	is_uint "$S_MAJOR" && is_uint "$S_MINOR" && is_uint "$S_PATCH" && is_uint "$S_BUILD" || return 4
	[ -n "$S_HIGH_WATER" ] && [ -n "$S_CHECKSUM" ] || return 5
	return 0
}

verify_git_monotonicity() {
	_file="$1"
	_cur_maj="$2"
	_cur_min="$3"
	_cur_pat="$4"
	_cur_bld="$5"

	command -v git >/dev/null 2>&1 || return 0
	_dir=$(dirname "$_file")
	_base=$(basename "$_file")
	_abs_dir=$(cd "$_dir" 2>/dev/null && pwd -P) || return 0
	_git_top=$(git -C "$_abs_dir" rev-parse --show-toplevel 2>/dev/null) || return 0
	_git_top=$(cd "$_git_top" 2>/dev/null && pwd -P) || return 0

	case "${_abs_dir}/${_base}" in
		"${_git_top}/"*)
			_rel="${_abs_dir}/${_base}"
			_rel="${_rel#"${_git_top}/"}"
			;;
		*)
			return 0
			;;
	esac

	_head_content=$(git -C "$_git_top" show "HEAD:${_rel}" 2>/dev/null) || return 0
	# Parse HEAD content in a subshell to avoid clobbering globals.
	_head_tuple=$(printf '%s\n' "$_head_content" | awk -F= '
		/^MAJOR=/ {M=$2}
		/^MINOR=/ {m=$2}
		/^PATCH=/ {p=$2}
		/^BUILD=/ {b=$2}
		END { if (M!="" && m!="" && p!="" && b!="") printf "%s %s %s %s\n", M, m, p, b }
	')
	[ -n "$_head_tuple" ] || return 0

	set -- $_head_tuple
	_h_maj="$1"; _h_min="$2"; _h_pat="$3"; _h_bld="$4"
	_cmp=$(cmp_ver "$_cur_maj" "$_cur_min" "$_cur_pat" "$_cur_bld" "$_h_maj" "$_h_min" "$_h_pat" "$_h_bld")
	if [ "$_cmp" -lt 0 ]; then
		die "monotonicity violation: ${_file} (v${_cur_maj}.${_cur_min}.${_cur_pat}+${_cur_bld}) is lower than git HEAD (v${_h_maj}.${_h_min}.${_h_pat}+${_h_bld}); decrements are forbidden"
	fi
}

load_and_verify() {
	[ -f "$STATE_FILE" ] || die "state file not found: $STATE_FILE (run '$SCRIPT_NAME init' first)"

	parse_state_content < "$STATE_FILE" || die "corrupted or manually modified state file: $STATE_FILE (do not edit manually)"

	_expected=$(compute_checksum "$S_MAJOR" "$S_MINOR" "$S_PATCH" "$S_BUILD" "$S_HIGH_WATER")
	if [ "$S_CHECKSUM" != "$_expected" ]; then
		die "integrity check failed on $STATE_FILE (checksum mismatch — manual edits are forbidden)"
	fi

	_hw_tuple=$(parse_tuple_str "$S_HIGH_WATER") || die "invalid HIGH_WATER in $STATE_FILE"
	set -- $_hw_tuple
	_hw_cmp=$(cmp_ver "$S_MAJOR" "$S_MINOR" "$S_PATCH" "$S_BUILD" "$1" "$2" "$3" "$4")
	if [ "$_hw_cmp" -lt 0 ]; then
		die "monotonicity violation: version v${S_MAJOR}.${S_MINOR}.${S_PATCH}+${S_BUILD} is below HIGH_WATER v${S_HIGH_WATER}"
	fi

	verify_git_monotonicity "$STATE_FILE" "$S_MAJOR" "$S_MINOR" "$S_PATCH" "$S_BUILD"
}

write_state_atomic() {
	_maj="$1"
	_min="$2"
	_pat="$3"
	_bld="$4"
	_hw="${_maj}.${_min}.${_pat}+${_bld}"
	_sum=$(compute_checksum "$_maj" "$_min" "$_pat" "$_bld" "$_hw")

	_dir=$(dirname "$STATE_FILE")
	mkdir -p "$_dir"
	_tmp="${STATE_FILE}.tmp.$$"
	cat > "$_tmp" <<EOF
# DO NOT EDIT MANUALLY — managed exclusively by tools/semver/semver.sh
# Manual edits break CHECKSUM verification and are rejected by the build system.
FORMAT=${FORMAT_VERSION}
MAJOR=${_maj}
MINOR=${_min}
PATCH=${_pat}
BUILD=${_bld}
HIGH_WATER=${_hw}
CHECKSUM=${_sum}
EOF
	mv -f "$_tmp" "$STATE_FILE"
}

cmd_init() {
	if [ -f "$STATE_FILE" ]; then
		die "state file already exists: $STATE_FILE (re-initializing could decrement version)"
	fi
	_start="${1:-0.0.1}"
	_start="${_start#v}"
	_tuple=$(parse_tuple_str "${_start}+0") || die "invalid initial SemVer '$_start' (expected MAJOR.MINOR.PATCH, e.g. 0.0.1)"
	set -- $_tuple
	write_state_atomic "$1" "$2" "$3" 0
	printf 'v%s.%s.%s+0\n' "$1" "$2" "$3"
}

cmd_show() {
	load_and_verify
	_mode="${1:---full}"
	case "$_mode" in
		--full)
			printf 'v%s.%s.%s+%s\n' "$S_MAJOR" "$S_MINOR" "$S_PATCH" "$S_BUILD"
			;;
		--semver)
			printf 'v%s.%s.%s\n' "$S_MAJOR" "$S_MINOR" "$S_PATCH"
			;;
		--raw)
			printf '%s.%s.%s\n' "$S_MAJOR" "$S_MINOR" "$S_PATCH"
			;;
		--build)
			printf '%s\n' "$S_BUILD"
			;;
		--json)
			printf '{"semver":"v%s.%s.%s","major":%s,"minor":%s,"patch":%s,"build":%s,"full":"v%s.%s.%s+%s"}\n' \
				"$S_MAJOR" "$S_MINOR" "$S_PATCH" "$S_MAJOR" "$S_MINOR" "$S_PATCH" "$S_BUILD" \
				"$S_MAJOR" "$S_MINOR" "$S_PATCH" "$S_BUILD"
			;;
		*)
			die "unknown show flag '$_mode' (expected --full, --semver, --raw, --build, or --json)"
			;;
	esac
}

cmd_next_build() {
	load_and_verify
	_next_bld=$(awk -v b="$S_BUILD" 'BEGIN { print b + 1 }')
	write_state_atomic "$S_MAJOR" "$S_MINOR" "$S_PATCH" "$_next_bld"
	printf 'v%s.%s.%s+%s\n' "$S_MAJOR" "$S_MINOR" "$S_PATCH" "$_next_bld"
}

cmd_bump() {
	[ $# -eq 1 ] || die "bump requires exactly one argument: patch, minor, or major"
	_level="$1"
	load_and_verify
	case "$_level" in
		patch)
			_maj="$S_MAJOR"
			_min="$S_MINOR"
			_pat=$(awk -v p="$S_PATCH" 'BEGIN { print p + 1 }')
			;;
		minor)
			_maj="$S_MAJOR"
			_min=$(awk -v m="$S_MINOR" 'BEGIN { print m + 1 }')
			_pat=0
			;;
		major)
			_maj=$(awk -v M="$S_MAJOR" 'BEGIN { print M + 1 }')
			_min=0
			_pat=0
			;;
		*)
			die "invalid bump level '$_level' (only monotonic increments 'patch', 'minor', or 'major' are allowed)"
			;;
	esac
	write_state_atomic "$_maj" "$_min" "$_pat" 0
	printf 'v%s.%s.%s+0\n' "$_maj" "$_min" "$_pat"
}

# Parse global options
while [ $# -gt 0 ]; do
	case "$1" in
		--file)
			[ $# -ge 2 ] || die "--file requires a path"
			STATE_FILE="$2"
			shift 2
			;;
		--file=*)
			STATE_FILE="${1#--file=}"
			shift
			;;
		-h|--help|help)
			usage
			exit 0
			;;
		*)
			break
			;;
	esac
done

[ $# -ge 1 ] || { usage; exit 2; }
CMD="$1"
shift

case "$CMD" in
	init)
		cmd_init "$@"
		;;
	show)
		cmd_show "$@"
		;;
	verify)
		load_and_verify
		printf 'OK: v%s.%s.%s+%s (%s)\n' "$S_MAJOR" "$S_MINOR" "$S_PATCH" "$S_BUILD" "$STATE_FILE"
		;;
	next-build)
		[ $# -eq 0 ] || die "next-build takes no arguments"
		cmd_next_build
		;;
	bump)
		cmd_bump "$@"
		;;
	*)
		die "unknown or forbidden command '$CMD' (decrements and manual sets are not permitted)"
		;;
esac
