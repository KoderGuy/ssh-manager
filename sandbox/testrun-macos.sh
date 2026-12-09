#!/usr/bin/env bash
# Disposable macOS 27 Lima test-run controller for ssh-manager (Apple Silicon).
#
# Runs the exact unmodified darwin/arm64 ssh-manager binary inside a macOS 27 Lima VM where:
#   - Host $HOME and repo are mounted STRICTLY READ-ONLY (/tmp/real-home, /tmp/real-src)
#   - Guest $HOME is literally /Users/<you> (exact macOS paths, Apple OpenSSH, real macOS Keychain)
#   - Guest ~/.ssh is backed by a volatile 256 MiB in-RAM APFS disk seeded from host ~/.ssh
#     (excluding host ssh-manager/ DB & keychain so test runs start completely clean)
#   - All writes stay in volatile VM RAM and disappear cleanly on `reset` or `destroy`

set -euo pipefail

INSTANCE="ssh-manager-testrun-macos"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
TEMPLATE="${SCRIPT_DIR}/lima-testrun-macos.yaml"
HOST_BIN="${REPO_DIR}/go/bin/ssh-manager"

usage() {
  cat <<EOF
Usage: $(basename "$0") <command> [args...]

Commands:
  up                 Build darwin/arm64 binary on host and create/start the macOS 27 sandbox VM
  sync-bin           Rebuild darwin/arm64 binary on host and copy it into the running VM
  run <args...>      Run unmodified 'ssh-manager <args...>' inside the macOS 27 sandbox VM
  diag <args...>     Run standalone 'ssh-manager-diag <args...>' inside the macOS 27 VM
  ssh-check <host>   Run native Apple 'ssh -F ~/.ssh/config -G <host>' inside the macOS 27 VM
  shell              Open an interactive shell inside the macOS 27 sandbox VM
  diff               Show files in RAM-backed ~/.ssh + unified diff vs. untouched host ~/.ssh/config
  reset              Detach & wipe the RAM APFS disk and re-seed pristine ~/.ssh (~1s)
  status             Show VM status, mounts, macOS version, and ssh-manager doctor
  destroy            Stop and delete the macOS 27 sandbox VM (wipes all ephemeral state)
EOF
}

require_lima() {
  if ! command -v limactl >/dev/null 2>&1; then
    echo "error: limactl not found in PATH (install via: brew install lima)" >&2
    exit 1
  fi
}

vm_exists() {
  limactl list -q 2>/dev/null | grep -qx "$INSTANCE"
}

build_host_binary() {
  echo "Building unmodified darwin/arm64 binaries (ssh-manager + ssh-manager-diag) on host..."
  make -C "${REPO_DIR}/go" build-all
  if [[ ! -x "$HOST_BIN" ]]; then
    echo "error: expected compiled binary at ${HOST_BIN}" >&2
    exit 1
  fi
}

cmd_up() {
  require_lima
  if [[ "$REPO_DIR" == "$HOME" || "$REPO_DIR" == "$HOME/"* ]]; then
    echo "error: repo dir ($REPO_DIR) is inside \$HOME; Lima forbids overlapping mounts." >&2
    exit 1
  fi

  build_host_binary

  if vm_exists; then
    echo "Starting existing macOS 27 Lima sandbox '${INSTANCE}'..."
    limactl start "$INSTANCE"
    echo "Refreshing volatile RAM ~/.ssh and updating darwin/arm64 binary..."
    limactl shell --workdir / "$INSTANCE" -- /usr/local/bin/ssh-manager-setup-macos-sandbox.sh
  else
    echo "Creating macOS 27 Lima sandbox '${INSTANCE}' (host \$HOME mounted READ-ONLY)..."
    echo "Note: First-time creation downloads & installs Apple's macOS 27 IPSW (~15 GB, ~10-15 min)."
    limactl start --yes --name="$INSTANCE" \
      --set ".param.RepoDir=\"${REPO_DIR}\"" \
      --set ".param.HostHome=\"${HOME}\"" \
      "$TEMPLATE"
  fi

  echo ""
  echo "macOS 27 sandbox '${INSTANCE}' is ready."
  echo "  Host \$HOME is strictly read-only (/private/tmp/real-home)."
  echo "  Guest ~/.ssh is a volatile 256 MiB in-RAM APFS volume (real Apple OpenSSH + real isolated macOS Keychain)."
  echo "  Try: $(basename "$0") run init --password test-run-pass --import"
  echo "       $(basename "$0") run list"
  echo "       $(basename "$0") diff"
}

cmd_sync_bin() {
  require_lima
  build_host_binary
  limactl shell --workdir / "$INSTANCE" -- bash -euo pipefail -c '
    SUDO_ASKPASS=/usr/local/bin/lima-sudo-askpass.sh sudo -A cp /private/tmp/real-src/go/bin/ssh-manager /usr/local/bin/ssh-manager
    SUDO_ASKPASS=/usr/local/bin/lima-sudo-askpass.sh sudo -A chmod 0755 /usr/local/bin/ssh-manager
    if [[ -x /private/tmp/real-src/go/bin/ssh-manager-diag ]]; then
      SUDO_ASKPASS=/usr/local/bin/lima-sudo-askpass.sh sudo -A cp /private/tmp/real-src/go/bin/ssh-manager-diag /usr/local/bin/ssh-manager-diag
      SUDO_ASKPASS=/usr/local/bin/lima-sudo-askpass.sh sudo -A chmod 0755 /usr/local/bin/ssh-manager-diag
    fi
  '
  echo "Updated /usr/local/bin/ssh-manager and /usr/local/bin/ssh-manager-diag inside '${INSTANCE}'."
}

cmd_diag() {
  require_lima
  limactl shell "$INSTANCE" -- /usr/local/bin/ssh-manager-diag "$@"
}

cmd_run() {
  require_lima
  if [[ $# -eq 0 ]]; then
    echo "error: specify ssh-manager arguments (e.g., run init --password test-run-pass --import)" >&2
    exit 2
  fi
  limactl shell "$INSTANCE" -- /usr/local/bin/ssh-manager "$@"
}

cmd_ssh_check() {
  require_lima
  local host="${1:?specify host alias to test with ssh -G}"
  limactl shell "$INSTANCE" -- bash -c 'ssh -F "$HOME/.ssh/config" -G "$1"' _ "$host"
}

cmd_shell() {
  require_lima
  limactl shell "$INSTANCE"
}

cmd_diff() {
  require_lima
  limactl shell --workdir / "$INSTANCE" -- bash -euo pipefail -c '
    echo "=== Volatile RAM ~/.ssh/ssh-manager contents ==="
    find "$HOME/.ssh/ssh-manager" -maxdepth 3 -ls 2>/dev/null || echo "(not initialized yet)"
    echo ""
    echo "=== Unified diff: /private/tmp/real-home/.ssh/config (host RO) vs ~/.ssh/config (RAM sandbox) ==="
    if [[ -f /private/tmp/real-home/.ssh/config && -f "$HOME/.ssh/config" ]]; then
      diff -u /private/tmp/real-home/.ssh/config "$HOME/.ssh/config" || true
    else
      echo "(config file not present in both locations)"
    fi
    if [[ -f "$HOME/.ssh/ssh-manager-review.conf" ]]; then
      echo ""
      echo "=== Generated ~/.ssh/ssh-manager-review.conf ==="
      cat "$HOME/.ssh/ssh-manager-review.conf"
    fi
  '
}

cmd_reset() {
  require_lima
  echo "Resetting volatile RAM ~/.ssh inside '${INSTANCE}'..."
  limactl shell --workdir / "$INSTANCE" -- /usr/local/bin/ssh-manager doctor --reset-writer >/dev/null 2>&1 || true
  limactl shell --workdir / "$INSTANCE" -- /usr/local/bin/ssh-manager-setup-macos-sandbox.sh
  echo "Sandbox reset to pristine RAM copy of read-only host ~/.ssh."
}

cmd_status() {
  require_lima
  limactl list "$INSTANCE" || true
  if vm_exists; then
    limactl shell --workdir / "$INSTANCE" -- bash -c '
      echo "Guest HOME: $HOME"
      echo "macOS: $(sw_vers -productName) $(sw_vers -productVersion) ($(uname -m))"
      echo "Mounts:"
      mount | grep -E "real-home|real-src|/.ssh " || true
      echo ""
      /usr/local/bin/ssh-manager doctor || true
    '
  fi
}

cmd_destroy() {
  require_lima
  if vm_exists; then
    echo "Destroying macOS 27 Lima sandbox '${INSTANCE}'..."
    limactl delete -f "$INSTANCE"
    echo "Destroyed '${INSTANCE}'."
  else
    echo "Sandbox '${INSTANCE}' does not exist."
  fi
}

subcmd="${1:-}"
shift || true

case "$subcmd" in
  up)        cmd_up "$@" ;;
  sync-bin)  cmd_sync_bin "$@" ;;
  run)       cmd_run "$@" ;;
  diag)      cmd_diag "$@" ;;
  ssh-check) cmd_ssh_check "$@" ;;
  shell)     cmd_shell "$@" ;;
  diff)      cmd_diff "$@" ;;
  reset)     cmd_reset "$@" ;;
  status)    cmd_status "$@" ;;
  destroy)   cmd_destroy "$@" ;;
  -h|--help|"") usage ;;
  *)
    echo "error: unknown command '$subcmd'" >&2
    usage >&2
    exit 2
    ;;
esac
