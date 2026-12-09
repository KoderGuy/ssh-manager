# SSH Manager — Hands-On Interactive Walkthrough & Functional Test Guide (Schema v2 / `v0.0.1+`)

This guide pairs 1-to-1 with the executable script [sandbox/macos-testrun.sh](../sandbox/macos-testrun.sh).
Running the script steps through every Schema v2 capability inside your **disposable macOS 27 Lima VM** (`ssh-manager-testrun-macos`), where:
- Your real host `$HOME` is mounted **strictly read-only** (`/private/tmp/real-home`).
- Guest `~/.ssh` runs on a **volatile 256 MiB in-RAM APFS volume** (wiped cleanly on every `reset`).
- Every command uses the **exact unmodified `darwin/arm64` binaries**, real **Apple OpenSSH**, and a real **isolated macOS keychain** (`~/.ssh/ssh-manager/ssh-manager.keychain-db`, never touching `login.keychain-db`).

## How to Run
```zsh
# Interactive guided walkthrough (pauses after each step; press 's' anytime to drop into the VM shell)
./sandbox/macos-testrun.sh

# Unattended functional regression mode (runs all steps with pass/fail checks, zero prompts)
./sandbox/macos-testrun.sh --auto

# Pass a specific host alias from your config to test real Apple `ssh -G <host>` in Step 8
./sandbox/macos-testrun.sh --host github.com
```

---

## Step-by-Step Reference

### Step 1 — Build & SemVer Stamp (`tools/semver/`)
- **What runs:** `./sandbox/testrun-macos.sh sync-bin`, `ssh-manager --version`, `ssh-manager-diag --version`.
- **Under the hood:** `go/Makefile` includes [tools/semver/semver.mk](../tools/semver/semver.mk), which verifies `.semver.state`'s SHA-256 checksum and monotonicity, increments `BUILD` by `+1` within `v0.0.1`, and stamps both binaries identically via Go `-ldflags`.
- **What to verify:** Both binaries print the exact same `v0.0.1+<build>` string.

### Step 2 — Pristine RAM Reset & Schema v2 `init --import` (`CR-009`, `CR-010`, `CR-017`)
- **What runs:** `./sandbox/testrun-macos.sh reset`, then `ssh-manager init --password test-run-pass --import`.
- **Under the hood:**
  1. Measures `~/.ssh/config` + recursive `Include` files to estimate initial `vault.lmdb` capacity at **3×** expected storage (demand-allocated on APFS).
  2. Creates `~/.ssh/ssh-manager/vault.lmdb` (**Schema v2**, per-sub-DB UUIDv5 namespace seeds `seed/*`, `tool_config` defaults, reserved `graph_skeleton` & `tags` sub-DBs) and dedicated flat KV `~/.ssh/ssh-manager/state.lmdb`.
  3. Creates isolated `ssh-manager.keychain-db` (never added to macOS `security list-keychains`).
  4. Recursively imports all `Host`/`Match`/`Include` blocks, assigns permanent never-recycled **UUIDv5** IDs, captures the immutable baseline under `backups/initial/`, validates with `ssh -F -G`, and renders `~/.ssh/config`.
- **What to verify:** Notice any `WILDCARD_SHADOWED_DIRECTIVE` (`CR-003`) or `SHADOWED_DIRECTIVE` (`CR-002`) warnings emitted non-destructively, and verify `security list-keychains` inside the VM does **not** list `ssh-manager.keychain-db`.

### Step 3 — Inspect `vault.lmdb`, Flat KV `state.lmdb` & `graph_skeleton` (`CR-010`, `CR-013`, `CR-017`)
- **What runs:** `ssh-manager-diag db`, `ssh-manager-diag state`, `ssh-manager-diag db _meta`.
- **Under the hood:** Standalone read-only (`MDB_RDONLY`) diagnostic binary inspects both LMDB environments without spawning a writer.
- **What to verify:**
  - `vault.lmdb` shows Schema v2, live capacity (`used / mapsize`, demand-allocated `on_disk`), and all 9 sub-DBs including `tool_config` and `graph_skeleton`.
  - `_meta` holds `schema_version = 2`, `vault_root_uuid`, and `seed/<subdb>` UUIDv5 namespaces.
  - `state.lmdb` holds only flat scalar keys (`writer.*`, `staging.*`, `storage.*`).

### Step 4 — Durable Logical-Domain Config (`config get/set/export/import`) (`CR-010`)
- **What runs:** `ssh-manager config get`, `config set render.auto_render_max_load_pct 60`, `config export --format yaml`, `config import`.
- **Under the hood:** Durable app settings live strictly inside `vault.lmdb/tool_config` organized by logical domains (`storage`, `render`, `audit`, `validation`, `ui`, `tags`). YAML/JSON files are strictly on-demand interchange — zero loose config files exist inside `~/.ssh/ssh-manager/`.

### Step 5 — External Edits → `conf.pending.d/`, `conf.errors.d/` & `known_hosts` Suggestion (`CR-008`, `CR-011`)
- **What runs:** Appends two valid external hosts (`walkthrough-app-a`, `walkthrough-app-b`) and one broken host (`walkthrough-broken` with `Port bogus`, paired with a fixture `[walkthrough-broken.local]:3344` line in `~/.ssh/known_hosts`) directly to `~/.ssh/config`, then runs `ssh-manager diff` and `ssh-manager sync`.
- **Under the hood:**
  - Valid external hosts move into individual `~/.ssh/ssh-manager/conf.pending.d/<uuid>.conf` files (UUID-only filenames, `0600`) included via `Include .../conf.pending.d/*.conf` at the top of `~/.ssh/config`.
  - Broken host moves into `~/.ssh/ssh-manager/conf.errors.d/<uuid>.conf` (**never included** in `~/.ssh/config`), fully commented out with `# TIMESTAMP:`, `# BLOCK_UUID:`, `# CODE:`, `# ERROR:`, `# SOURCE:`, `# OPENSSH_OUTPUT:`, and **`# SUGGESTION: known_hosts ... port 3344`**!

### Step 6 — In-Place Error Fix, `confirm --all` Refusal & Batched Dirty-Flag Confirms (`CR-006`, `CR-007`, `CR-008`)
- **What runs:**
  1. Fixes `Port bogus` → `Port 3344` directly inside `conf.errors.d/<uuid>.conf` and runs `ssh-manager sync` → promotes to `conf.pending.d/<uuid>.conf` and removes the error file.
  2. Runs `ssh-manager confirm --all` → **verified rejected** (`CONFIRM_ALL_DISABLED`).
  3. Confirms block 1 of 3 using its **8-char UUID short prefix** → batched in LMDB, sets `config.dirty_at` in `state.lmdb`, and leaves `~/.ssh/config` **untouched**.
  4. Confirms remaining pending blocks → 0 pending remain → runs full cross-block validation + safety guards → auto-renders into `~/.ssh/config`, empties `conf.pending.d/`, omits the `Include` line, and clears `config.dirty_at`.

### Step 7 — Accessible Semantic ANSI Colors, `doctor` & Chronological UUIDv7 `audit_log` (`CR-004`, `CR-012`)
- **What runs:** `ssh-manager list --color=always`, `ssh-manager doctor --color=always`, `ssh-manager-diag audit`.
- **Under the hood:** Verifies calm semantic color anchoring (green/yellow/red/cyan/blue), automatic stripping on `--json`/`NO_COLOR`/pipes, healthy `doctor` telemetry, and strictly chronological **UUIDv7** `audit_log` entries bounded by `domain/audit`.

### Step 8 — Real Apple OpenSSH Validation (`ssh -G`), `db compact` & Byte-for-Byte `rollback --initial`
- **What runs:** `ssh -F ~/.ssh/config -G walkthrough-broken` (and your optional `--host <alias>`), `ssh-manager db compact`, `ssh-manager rollback --initial`, and `diff -u /private/tmp/real-home/.ssh/config ~/.ssh/config`.
- **What to verify:** Native Apple OpenSSH resolves promoted hosts cleanly (`port 3344`), `db compact` (`MDB_CP_COMPACT`) succeeds with zero data loss, and `rollback --initial` restores your exact original `~/.ssh/config` byte-for-byte (empty diff).

---

## Live `v0.0.2` Release Gate (Manual Interactive UATs)
After the walkthrough passes, validate these 3 live network tests inside the VM (`./sandbox/testrun-macos.sh shell`) before promoting `v0.0.1` → `v0.0.2`:
1. **UAT-01:** `ssh <host>` interactive terminal sessions across two `IdentityFile`-only remotes, an OpenSSH `ssh-agent` remote, and a 1Password `IdentityAgent` remote.
2. **UAT-02:** Configure a managed `LocalForward <local_port> 127.0.0.1:3306` tunnel block in `ssh-manager`, connect via `ssh <tunnel-host>`, and reach your firewalled remote MariaDB server from a local MariaDB client.
3. **UAT-03:** Multi-hop `ForwardAgent` (`ssh <remote-1>` → `ssh <remote-2>`) using keys loaded in both OpenSSH `ssh-agent` and 1Password `IdentityAgent`.

When satisfied, bump the SemVer manually:
```zsh
make -C go version-bump-patch   # v0.0.1+<N> -> v0.0.2+0
```
