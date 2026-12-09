#!/usr/bin/env bash
# Disposable Debian 13 Lima OverlayFS test-run controller for ssh-manager.
#
# Runs the exact unmodified ssh-manager binary inside a Debian 13 Lima VM where:
#   - Guest $HOME is literally identical to host $HOME (e.g. /Users/<you> on macOS)
#   - Host $HOME and repo are mounted STRICTLY READ-ONLY (/mnt/real-home, /mnt/real-src)
#   - All readable host files are exposed through empty in-RAM tmpfs OverlayFS layers
#   - ~/.ssh/ssh-manager (LMDB, backups, run) lives on an empty native in-RAM tmpfs layer
#   - All writes stay in volatile RAM and disappear cleanly on `reset` or `destroy`

set -euo pipefail

INSTANCE="ssh-manager-testrun"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
TEMPLATE="${SCRIPT_DIR}/lima-testrun.yaml"

usage() {
  cat <<EOF
Usage: $(basename "$0") <command> [args...]

Commands:
  up                 Create (if needed) and start the Debian 13 OverlayFS sandbox VM
  rebuild            Rebuild /usr/local/bin/ssh-manager inside the VM from host repo
  run <args...>      Run unmodified 'ssh-manager <args...>' inside the sandbox VM
  diag <args...>     Run standalone 'ssh-manager-diag <args...>' inside the sandbox VM
  ssh-check <host>   Run 'ssh -F ~/.ssh/config -G <host>' inside the sandbox VM
  shell              Open an interactive shell inside the sandbox VM
  diff               Show empty-layer OverlayFS writes in RAM + unified diff vs. host ~/.ssh/config
  reset              Wipe RAM upper layers + test LMDB and remount pristine empty OverlayFS (~1s)
  status             Show VM status, mounts, and literal HOME verification
  destroy            Stop and delete the sandbox VM (wipes all ephemeral state)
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

cmd_up() {
  require_lima
  if [[ "$REPO_DIR" == "$HOME" || "$REPO_DIR" == "$HOME/"* ]]; then
    echo "error: repo dir ($REPO_DIR) is inside \$HOME; Lima forbids overlapping mounts." >&2
    echo "Clone outside \$HOME or adjust mounts in ${TEMPLATE}." >&2
    exit 1
  fi

  if vm_exists; then
    echo "Starting existing Debian 13 Lima sandbox '${INSTANCE}'..."
    limactl start "$INSTANCE"
    echo "Refreshing empty RAM OverlayFS layers and rebuilding ssh-manager..."
    limactl shell --workdir / "$INSTANCE" -- sudo /usr/local/sbin/ssh-manager-setup-overlay "$(whoami)" "$REPO_DIR"
    limactl shell --workdir / "$INSTANCE" -- sudo /usr/local/sbin/ssh-manager-build-local "$REPO_DIR"
  else
    echo "Creating Debian 13 OverlayFS sandbox '${INSTANCE}' (literal \$HOME=${HOME}, host mounts READ-ONLY)..."
    limactl start --yes --name="$INSTANCE" \
      --set ".param.RepoDir=\"${REPO_DIR}\"" \
      --set ".param.HostHome=\"${HOME}\"" \
      "$TEMPLATE"
  fi
  echo ""
  echo "Debian 13 sandbox '${INSTANCE}' is ready."
  echo "  Guest \$HOME == ${HOME} (OverlayFS over RO /mnt/real-home)"
  echo "  Guest repo  == ${REPO_DIR} (OverlayFS over RO /mnt/real-src)"
  echo "  Try: $(basename "$0") run init --import"
  echo "       $(basename "$0") run list"
  echo "       $(basename "$0") diff"
}

cmd_rebuild() {
  require_lima
  limactl shell --workdir / "$INSTANCE" -- sudo /usr/local/sbin/ssh-manager-build-local "$REPO_DIR"
  echo "Rebuilt /usr/local/bin/ssh-manager inside '${INSTANCE}'."
}

cmd_run() {
  require_lima
  if [[ $# -eq 0 ]]; then
    echo "error: specify ssh-manager arguments (e.g., run init --import)" >&2
    exit 2
  fi
  limactl shell "$INSTANCE" -- env SSH_MANAGER_IGNORE_MACOS_OPTS=1 /usr/local/bin/ssh-manager "$@"
}

cmd_diag() {
  require_lima
  limactl shell "$INSTANCE" -- /usr/local/bin/ssh-manager-diag "$@"
}

cmd_ssh_check() {
  require_lima
  local host="${1:?specify host alias to test with ssh -G}"
  limactl shell "$INSTANCE" -- bash -c 'ssh -o IgnoreUnknown=UseKeychain -F "$HOME/.ssh/config" -G "$1"' _ "$host"
}

cmd_shell() {
  require_lima
  limactl shell "$INSTANCE"
}

cmd_diff() {
  require_lima
  limactl shell --workdir / "$INSTANCE" -- bash -euo pipefail -c '
    echo "=== OverlayFS $HOME upper layer (writes isolated in RAM) ==="
    find /run/ssh-manager-overlay/home-upper -maxdepth 5 -ls 2>/dev/null || true
    echo ""
    echo "=== Isolated LMDB & backups (/run/ssh-manager-overlay/lmdb) ==="
    find /run/ssh-manager-overlay/lmdb -maxdepth 3 -ls 2>/dev/null || true
    echo ""
    echo "=== Unified diff: /mnt/real-home/.ssh/config (host RO) vs ~/.ssh/config (sandbox) ==="
    if [[ -f /mnt/real-home/.ssh/config && -f "$HOME/.ssh/config" ]]; then
      diff -u /mnt/real-home/.ssh/config "$HOME/.ssh/config" || true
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
  echo "Resetting RAM OverlayFS layers and test LMDB inside '${INSTANCE}'..."
  limactl shell --workdir / "$INSTANCE" -- /usr/local/bin/ssh-manager doctor --reset-writer >/dev/null 2>&1 || true
  limactl shell --workdir / "$INSTANCE" -- sudo /usr/local/sbin/ssh-manager-setup-overlay "$(whoami)" "$REPO_DIR"
  echo "Sandbox reset to pristine empty OverlayFS layers."
}

cmd_status() {
  require_lima
  limactl list "$INSTANCE" || true
  if vm_exists; then
    limactl shell --workdir / "$INSTANCE" -- bash -c '
      echo "Guest HOME: $HOME"
      echo "OS: $(grep PRETTY_NAME /etc/os-release | cut -d= -f2-)"
      echo "Mounts:"
      mount | grep -E "real-home|real-src|overlay|ssh-manager" || true
      echo ""
      /usr/local/bin/ssh-manager doctor || true
    '
  fi
}

cmd_destroy() {
  require_lima
  if vm_exists; then
    echo "Destroying Debian 13 Lima sandbox '${INSTANCE}' (all ephemeral RAM state discarded)..."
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
  rebuild)   cmd_rebuild "$@" ;;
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
