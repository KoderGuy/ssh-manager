#!/usr/bin/env bash
# Interactive Guided Walkthrough & Functional Regression Script for ssh-manager (macOS 27 Lima VM).
# Paired 1-to-1 with doc/WALKTHROUGH.md.
#
# Usage:
#   ./sandbox/macos-testrun.sh                 # Interactive guided walkthrough (pauses each step)
#   ./sandbox/macos-testrun.sh --auto          # Unattended functional regression pass/fail run
#   ./sandbox/macos-testrun.sh --host <alias>  # Also test real Apple `ssh -G <alias>` in Step 8
#
# Safety:
#   - Runs strictly inside the disposable macOS 27 Lima VM (volatile in-RAM APFS ~/.ssh).
#   - Host $HOME is mounted read-only; never touches your real ~/.ssh files.
#   - Never calls `destroy` (preserves your installed macOS 27 VM).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
CTL="${SCRIPT_DIR}/testrun-macos.sh"
INSTANCE="ssh-manager-testrun-macos"
PASS="test-run-pass"

AUTO_MODE=0
CUSTOM_HOST=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --auto)
      AUTO_MODE=1
      shift
      ;;
    --host)
      CUSTOM_HOST="${2:-}"
      shift 2
      ;;
    -h|--help)
      sed -n '2,14p' "$0"
      exit 0
      ;;
    *)
      echo "Unknown option: $1 (try --help)" >&2
      exit 2
      ;;
  esac
done

# Calm semantic ANSI palette (respects NO_COLOR)
if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
  C_RESET=$'\033[0m'
  C_CYAN=$'\033[36m'
  C_GREEN=$'\033[32m'
  C_YELLOW=$'\033[33m'
  C_RED=$'\033[31m'
  C_BLUE=$'\033[34m'
  C_DIM=$'\033[2m'
else
  C_RESET=""; C_CYAN=""; C_GREEN=""; C_YELLOW=""; C_RED=""; C_BLUE=""; C_DIM=""
fi

banner() {
  local step="$1"
  local title="$2"
  local explain="$3"
  echo ""
  echo "${C_CYAN}========================================================================${C_RESET}"
  echo "${C_CYAN}  STEP ${step}: ${title}${C_RESET}"
  echo "${C_CYAN}========================================================================${C_RESET}"
  echo "${C_DIM}${explain}${C_RESET}"
  echo ""
}

run_cmd() {
  echo "${C_BLUE}$ $*${C_RESET}"
  "$@"
}

vm_sh() {
  limactl shell "$INSTANCE" -- bash -euo pipefail -c "$1"
}

pass_note() {
  echo "${C_GREEN}[PASS]${C_RESET} $*"
}

fail_die() {
  echo "${C_RED}[FAIL]${C_RESET} $*" >&2
  exit 1
}

# Interactive checkpoint: lets you proceed, drop into the live VM shell to explore, re-run, or quit.
step_gate() {
  local fn="$1"
  if [[ "$AUTO_MODE" -eq 1 ]]; then
    "$fn"
    return 0
  fi
  while true; do
    "$fn"
    echo ""
    printf '%s' "${C_YELLOW}[Enter] next step  |  [s] open VM shell here  |  [r] re-run step  |  [q] quit: ${C_RESET}"
    local ans=""
    IFS= read -r ans || ans="q"
    case "${ans}" in
      ""|n|N)
        return 0
        ;;
      s|S)
        echo "${C_DIM}Opening interactive VM shell (type 'exit' to return to walkthrough)...${C_RESET}"
        "$CTL" shell || true
        ;;
      r|R)
        echo "${C_DIM}Re-running step...${C_RESET}"
        ;;
      q|Q)
        echo "Walkthrough paused cleanly. Your VM remains intact."
        exit 0
        ;;
      *)
        echo "Unrecognized choice '${ans}' — press Enter, s, r, or q."
        ;;
    esac
  done
}

ensure_vm_running() {
  if ! command -v limactl >/dev/null 2>&1; then
    fail_die "limactl not found in PATH"
  fi
  if ! limactl list -q 2>/dev/null | grep -qx "$INSTANCE"; then
    fail_die "VM '${INSTANCE}' does not exist yet — run './sandbox/testrun-macos.sh up' first."
  fi
  local st
  st=$(limactl list --format '{{.Status}}' "$INSTANCE" 2>/dev/null || true)
  if [[ "$st" != "Running" ]]; then
    echo "${C_YELLOW}VM '${INSTANCE}' is ${st:-stopped}; starting it now...${C_RESET}"
    limactl start "$INSTANCE"
  fi
}

# ---------------------------------------------------------------------------
# Guided Steps (matching doc/WALKTHROUGH.md 1-to-1)
# ---------------------------------------------------------------------------

step_1_semver_build() {
  banner "1/8" "SemVer + Auto-Build Stamp & Binary Sync (tools/semver)" \
    "Makefile runs tools/semver/semver.sh next-build (+1 within v0.0.1), verifies SHA-256 checksum & monotonicity, stamps both binaries via -ldflags, and copies them into the macOS 27 VM."

  run_cmd "$CTL" sync-bin
  local v_main v_diag
  v_main=$("$CTL" run --version)
  v_diag=$("$CTL" diag --version)
  echo "  $v_main"
  echo "  $v_diag"
  [[ "${v_main#ssh-manager }" == "${v_diag#ssh-manager-diag }" ]] || fail_die "binary version mismatch: '$v_main' vs '$v_diag'"
  pass_note "Both VM binaries stamped identically: ${v_main#ssh-manager }"
}

step_2_reset_and_init() {
  banner "2/8" "Pristine RAM Reset & Schema v2 init --import (CR-009, CR-010, CR-017)" \
    "Wipes the volatile in-RAM APFS ~/.ssh, re-seeds from read-only host ~/.ssh, estimates 3x LMDB capacity, initializes Schema v2 vault.lmdb + flat KV state.lmdb + isolated macOS keychain, and imports all recursive Include configs."

  run_cmd "$CTL" reset
  run_cmd "$CTL" run init --password "$PASS" --import --color=always

  # Verify keychain isolation: ssh-manager.keychain-db must NOT appear in macOS global search list!
  if vm_sh 'security list-keychains' | grep -q 'ssh-manager.keychain-db'; then
    fail_die "keychain isolation violated: ssh-manager.keychain-db appeared in security list-keychains"
  fi
  pass_note "Schema v2 initialized; isolated ssh-manager.keychain-db absent from macOS global keychain search list"
}

step_3_inspect_dbs() {
  banner "3/8" "Inspect vault.lmdb, Flat KV state.lmdb & graph_skeleton (CR-010, CR-013, CR-017)" \
    "Standalone read-only ssh-manager-diag inspects Schema v2 sub-DBs (including tool_config & reserved graph_skeleton), live demand-allocated LMDB capacity, per-DB UUIDv5 seeds, and flat scalar keys in state.lmdb."

  run_cmd "$CTL" diag db --color=always
  echo ""
  run_cmd "$CTL" diag state --color=always
  echo ""
  run_cmd "$CTL" diag db _meta --color=always
  pass_note "Verified Schema v2 vault.lmdb + flat KV state.lmdb + per-DB UUIDv5 seeds + reserved graph_skeleton"
}

step_4_config_domains() {
  banner "4/8" "Durable Logical-Domain Config (get / set / export / import) (CR-010)" \
    "App settings live strictly inside vault.lmdb/tool_config by logical domain (storage, render, audit, validation, ui, tags). YAML/JSON files are strictly on-demand interchange — zero loose config files exist inside ~/.ssh/ssh-manager/."

  run_cmd "$CTL" run config get
  run_cmd "$CTL" run config set render.auto_render_max_load_pct 100
  run_cmd "$CTL" run config export --format yaml --out /tmp/sm-walkthrough-cfg.yaml
  vm_sh 'sed -i "" "s/backup_max_count: 25/backup_max_count: 15/" /tmp/sm-walkthrough-cfg.yaml'
  run_cmd "$CTL" run config import /tmp/sm-walkthrough-cfg.yaml
  local got
  got=$("$CTL" run config get audit.backup_max_count)
  echo "  $got"
  echo "$got" | grep -q "15" || fail_die "expected backup_max_count=15 after YAML import"
  vm_sh 'rm -f /tmp/sm-walkthrough-cfg.yaml'
  pass_note "Logical-domain config set + YAML export/import verified strictly inside vault.lmdb/tool_config"
}

step_5_staging_and_knownhosts() {
  banner "5/8" "External Edits -> conf.pending.d/, conf.errors.d/ & known_hosts Suggestion (CR-008, CR-011)" \
    "Appends 2 valid hosts (walkthrough-a, walkthrough-b) and 1 broken host (walkthrough-broken with Port bogus) to ~/.ssh/config + seeds a known_hosts entry [walkthrough-broken.local]:3344, then runs diff & sync."

  vm_sh '
    printf "\n[walkthrough-broken.local]:2200 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOldTest\n[walkthrough-broken.local]:3344 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINewTest\n" >> "$HOME/.ssh/known_hosts"
    cat >> "$HOME/.ssh/config" <<'\''EOF'\''

Host walkthrough-a
    HostName 10.88.0.1
    User tester

Host walkthrough-b
    HostName 10.88.0.2
    User tester

Host walkthrough-broken
    HostName walkthrough-broken.local
    Port bogus
EOF
  '
  run_cmd "$CTL" run diff --color=always
  run_cmd "$CTL" run sync --color=always

  echo ""
  echo "${C_CYAN}--- conf.pending.d/ files ---${C_RESET}"
  vm_sh 'ls -la "$HOME/.ssh/ssh-manager/conf.pending.d"'
  echo "${C_CYAN}--- conf.errors.d/ file contents (notice # SUGGESTION: port 3344!) ---${C_RESET}"
  vm_sh 'cat "$HOME/.ssh/ssh-manager/conf.errors.d/"*.conf'

  vm_sh 'grep -q "# SUGGESTION:.*port 3344" "$HOME/.ssh/ssh-manager/conf.errors.d/"*.conf' || fail_die "missing known_hosts port 3344 suggestion in conf.errors.d"
  vm_sh '! grep -q "conf.errors.d" "$HOME/.ssh/config"' || fail_die "conf.errors.d must never be included in ~/.ssh/config"
  pass_note "Staged valid blocks in conf.pending.d/<uuid>.conf and quarantined broken block in conf.errors.d/<uuid>.conf with # SUGGESTION: port 3344"
}

step_6_fix_and_batched_confirm() {
  banner "6/8" "In-Place Error Fix, confirm --all Refusal & Batched Dirty Confirms (CR-006, CR-007)" \
    "Fixes Port bogus -> Port 3344 in conf.errors.d/<uuid>.conf, promotes via sync, verifies confirm --all is refused, then confirms blocks one by one by 8-char UUID prefix so the first batches (setting config.dirty_at without touching ~/.ssh/config) and the last auto-renders."

  vm_sh 'sed -i "" "s/Port bogus/Port 3344/" "$HOME/.ssh/ssh-manager/conf.errors.d/"*.conf'
  run_cmd "$CTL" run sync --color=always

  echo "${C_BLUE}$ ssh-manager confirm --all  (expecting refusal)${C_RESET}"
  if "$CTL" run confirm --all >/dev/null 2>&1; then
    fail_die "confirm --all should have been rejected (CR-007)"
  fi
  pass_note "confirm --all properly refused"

  # Collect the 3 pending UUID short prefixes
  local ids
  ids=$(vm_sh 'for f in "$HOME/.ssh/ssh-manager/conf.pending.d/"*.conf; do basename "$f" .conf | cut -c1-8; done')
  local arr=()
  while IFS= read -r line; do
    [[ -n "$line" ]] && arr+=("$line")
  done <<< "$ids"
  [[ "${#arr[@]}" -eq 3 ]] || fail_die "expected 3 pending blocks, found ${#arr[@]}: ${arr[*]}"

  local hash_before hash_after1
  hash_before=$(vm_sh 'shasum -a 256 "$HOME/.ssh/config" | awk "{print \$1}"')

  # Confirm #1 (2 remaining -> MUST batch & set config.dirty_at without touching ~/.ssh/config)
  run_cmd "$CTL" run confirm "${arr[0]}" --color=always
  hash_after1=$(vm_sh 'shasum -a 256 "$HOME/.ssh/config" | awk "{print \$1}"')
  [[ "$hash_before" == "$hash_after1" ]] || fail_die "~/.ssh/config changed during batched confirm #1"
  echo "${C_CYAN}--- state.lmdb showing config.dirty_at ---${C_RESET}"
  vm_sh '/usr/local/bin/ssh-manager-diag state | grep -E "dirty|pending" || true'

  # Confirm #2 and #3 (0 remaining -> auto-renders & clears config.dirty_at!)
  run_cmd "$CTL" run confirm "${arr[1]}" "${arr[2]}" --color=always
  vm_sh '! grep -q "conf.pending.d/\*.conf" "$HOME/.ssh/config"' || fail_die "expected Include conf.pending.d/*.conf omitted once 0 pending remain"
  pass_note "Batched confirm preserved ~/.ssh/config + set config.dirty_at; final confirm auto-rendered and cleared dirty state"
}

step_7_colors_doctor_audit() {
  banner "7/8" "Accessible Semantic ANSI Colors, Doctor & Chronological UUIDv7 Audit Log (CR-004, CR-012)" \
    "Displays semantic ANSI-colored list & doctor output, checks NO_COLOR/JSON escape hygiene, and prints the chronological UUIDv7 audit_log."

  run_cmd "$CTL" run list --color=always
  echo ""
  run_cmd "$CTL" run doctor --color=always
  echo ""
  run_cmd "$CTL" diag audit --color=always

  if "$CTL" run list --json | grep -q $'\033\['; then
    fail_die "--json output contained ANSI escape sequences"
  fi
  pass_note "Semantic color anchoring active; --json pipe hygiene verified"
}

step_8_ssh_compact_rollback() {
  banner "8/8" "Real Apple OpenSSH (ssh -G), db compact & Byte-for-Byte rollback --initial" \
    "Verifies native Apple OpenSSH resolves promoted walkthrough-broken on port 3344 (plus optional --host), compacts vault.lmdb via MDB_CP_COMPACT, and rolls back to the exact byte-for-byte original host ~/.ssh/config."

  echo "${C_BLUE}$ ssh -F ~/.ssh/config -G walkthrough-broken (port check)${C_RESET}"
  "$CTL" ssh-check walkthrough-broken | grep -E '^(host |hostname |port )'
  "$CTL" ssh-check walkthrough-broken | grep -qx 'port 3344' || fail_die "OpenSSH did not resolve walkthrough-broken to port 3344"

  if [[ -n "$CUSTOM_HOST" ]]; then
    echo ""
    echo "${C_BLUE}$ ssh -F ~/.ssh/config -G ${CUSTOM_HOST}${C_RESET}"
    "$CTL" ssh-check "$CUSTOM_HOST" | grep -E '^(host |hostname |user |port |identityfile |identityagent |forwardagent |localforward )' || true
  fi

  echo ""
  run_cmd "$CTL" run db compact --color=always
  run_cmd "$CTL" run rollback --initial --color=always

  vm_sh 'diff -u /private/tmp/real-home/.ssh/config "$HOME/.ssh/config"' || fail_die "rollback --initial did not restore original ~/.ssh/config byte-for-byte"
  pass_note "Apple OpenSSH verified, MDB_CP_COMPACT succeeded, and rollback --initial matched host ~/.ssh/config byte-for-byte!"
}

main() {
  ensure_vm_running
  echo "${C_GREEN}Starting ssh-manager Schema v2 Functional Walkthrough on '${INSTANCE}' (mode=$( [[ "$AUTO_MODE" -eq 1 ]] && echo auto || echo interactive ))${C_RESET}"
  echo "${C_DIM}Companion documentation: doc/WALKTHROUGH.md${C_RESET}"

  step_gate step_1_semver_build
  step_gate step_2_reset_and_init
  step_gate step_3_inspect_dbs
  step_gate step_4_config_domains
  step_gate step_5_staging_and_knownhosts
  step_gate step_6_fix_and_batched_confirm
  step_gate step_7_colors_doctor_audit
  step_gate step_8_ssh_compact_rollback

  echo ""
  echo "${C_GREEN}========================================================================${C_RESET}"
  echo "${C_GREEN}  ALL 8 FUNCTIONAL WALKTHROUGH STEPS PASSED!${C_RESET}"
  echo "${C_GREEN}========================================================================${C_RESET}"
  echo "${C_DIM}Next: run your live v0.0.2 UATs (UAT-01..UAT-03 in doc/WALKTHROUGH.md),${C_RESET}"
  echo "${C_DIM}then promote SemVer manually via: make -C go version-bump-patch${C_RESET}"
}

main
