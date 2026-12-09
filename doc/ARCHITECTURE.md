# SSH Manager — Architecture & Phased Specification

This document captures the agreed architecture, security model, and four-phase implementation roadmap derived from [IDEA_VISION.md](./IDEA_VISION.md).

---

## 1. Core Principles

1. **Minimal attack surface:** No permanently open write daemon. Reads hit LMDB directly (`MDB_RDONLY`); writes run through an ephemeral, per-owner authenticated writer that auto-terminates after 5 seconds of inactivity and cleans up its socket and keychain secret.
2. **Defense-in-depth for credentials:** Keys stored in LMDB are encrypted under hardware/OS-sealed root keys, non-exportable by policy (and optionally hardware-resident in Secure Enclave / FIDO2), and zeroized from RAM immediately after signing.
3. **Zero key/hint files on disk (Phase 3):** Once the custom `ssh-agent` is active, no private keys or `.pub` files are written to disk. Per-host authentication and forwarding use opaque Unix socket paths.
4. **Safe `~/.ssh/config` ownership:** Never clobber external tools (VS Code Remote-SSH, OrbStack, Colima, 1Password) or broken manual edits. Always diff against the last rendered snapshot, validate with OpenSSH itself (`ssh -F <tmp> -G`), and route external/invalid changes through a staging & quarantine review file.
5. **Single Go binary, zero separate API server:** Both CLI commands and the Electron GUI dispatch structured requests through the same Go command handlers (the GUI over NDJSON stdio).
6. **Strict keystore isolation:** `ssh-manager` only ever creates, reads, and writes its own dedicated keystore/keychain (`ssh-manager.keychain-db` or its own signed access group on macOS; dedicated `pass` store, Secret Service collection, `keyutils` namespace, TPM handle, or scoped Vault mount on Linux)—never touching the user's general Login/iCloud/System keychains or other apps' credentials.

---

## 2. Target Platforms & Repository Layout

- **Targets:** macOS Apple Silicon (`darwin/arm64`) first, followed by Linux (`linux/arm64`, `linux/amd64`).
- **Workspace layout:**
  - `go/` — Single Go binary (`ssh-manager`) + standalone read-only diagnostic binary (`ssh-manager-diag`).
  - `tools/semver/` — Reusable, platform-agnostic POSIX Makefile SemVer + auto-build-number manager (`vMAJOR.MINOR.PATCH+BUILD`).
  - `sandbox/` — Disposable macOS 27 (APFS RAM disk) and Debian 13 (OverlayFS) Lima test-run sandboxes.
  - `gui/` — Single-process TypeScript Electron UI (Milestone / Phase 4).
  - `doc/` — Vision, architecture, and change request specifications.

---

## 3. Phased Build Roadmap

### Phase 1: Core CLI, LMDB Store & OpenSSH Config Engine
**Goal:** Bring `~/.ssh/config` cleanly under `ssh-manager` management while leaving existing keyfiles and OpenSSH authentication intact.
- Go module + single-binary CLI + unified command dispatcher (ready for stdio JSON mode).
- Per-user LMDB store (`~/.ssh/ssh-manager/vault.lmdb`) with direct `MDB_RDONLY` reads and the 3-state ephemeral authenticated writer (`NO_WRITER` → `ASSUMING_WRITER` → `HAS_WRITER`, 5s idle exit, `flock` crash recovery).
- Recursive OpenSSH config importer starting at `~/.ssh/config` and following all `Include` directives (preserving `Host`/`Match` order, wildcards, comments, and non-SSH annotations such as 1Password config comments).
- Interactive and unattended conflict resolution strategies.
- Diff → validate (`ssh -F <tmp> -G`) → render pipeline with `~/.ssh/ssh-manager-review.conf` staging (`pending_confirmation`), delimited commented-out quarantine blocks for invalid/conflicting configs, `ssh-manager confirm`, and atomic writes with backups.

### Phase 2: Encrypted Vault, Pluggable Seals & macOS Keychain Integration
**Goal:** Secure credentials and sensitive config metadata inside LMDB using per-sub-DB encryption keys wrapped by an OS/hardware-backed master wrapping key, with working macOS SSH keychain/agent integration.
- **Per-sub-DB envelope encryption hierarchy:**
  - Each LMDB sub-database (`config_nodes`, `config_snapshots`, `identities`, `host_bindings`, `tags`, `audit_log`) gets its own independent 256-bit **Data Encryption Key (`DEK_<subdb>`)**.
  - Records are encrypted with AEAD (XChaCha20-Poly1305 / AES-256-GCM) binding `(subdb_name || record_key || schema_version)` as Associated Data (AAD) to prevent cross-record or cross-DB ciphertext swapping.
  - All per-sub-DB DEKs are wrapped by a **Master Key Encryption Key (`KEK`)** (supporting distinct security tiers—e.g., a standard tier for `config_nodes` and a stricter biometric/hardware-gated tier for `identities`) and stored as wrapped envelopes in `_meta`.
  - **Least-privilege reads & reader sessions:** Read commands only unwrap the specific sub-DB DEK(s) they need (e.g., `list` never unwraps `DEK_identities`). Phase 1 introduces a `RecordCodec` + `StoreClient` seam so Phase 2 can either decrypt directly in `MDB_RDONLY` readers or route decryption through an ephemeral reader/unseal session (or signed Secure Enclave helper) to avoid repeated Touch ID/passphrase prompts without keeping a long-running daemon.
- Keyfile import & deduplication (linking shared keys across connections, passphrase decryption on import, memory zeroization, non-exportable policy).
- Pluggable `Seal` interface for the Master KEK (strictly isolated—**never reads from or writes to** the user's general macOS Login/iCloud/System keychains or general Linux password stores):
  - **macOS (unsigned/dev & file-based):** Dedicated isolated `ssh-manager.keychain-db` (explicit `kSecUseKeychain` / `kSecMatchSearchList` restricted solely to this keychain, with configurable idle/sleep auto-lock) + Touch ID prompt gate (`LAContext`).
  - **macOS (signed hardware tier):** Drop-in signed macOS Secure Enclave helper (`.app`) scoped strictly to `ssh-manager`'s own `keychain-access-groups` entitlement — exposing a local **`SealService` RPC interface** (`Seal`, `Unseal`, `SignHardwareKey`, `AuthorizeBiometric`) over Unix socket / `vsock` so only a tiny ~200-line Swift helper needs Apple signing entitlements (upgrading seals only re-wraps the tiny KEK/DEK envelopes, never rewriting LMDB data). Inside Linux containers/VMs, the same RPC interface supports either a deterministic mock `SealService` for automated testing or host-bridged signing.
  - **Linux:** Isolated dedicated backends—dedicated `pass` store (`PASSWORD_STORE_DIR`), dedicated Secret Service collection (never `login`), Linux kernel `keyutils` keyring, TPM 2.0 sealed key handle, or scoped external Vault service (e.g., HashiCorp Vault / OpenBao).
  - **Cross-platform hardware:** FIDO2 / WebAuthn CTAP2 `hmac-secret` hardware seal (no Apple signing required).
  - **Fallback:** Argon2id passphrase seal.
- Initial macOS keychain/OpenSSH agent integration.
- Config-only encrypted backups (hosts, topology, tags, settings — zero private keys).

### Phase 3: Custom `ssh-agent` & On-Demand Key Migration
**Goal:** Replace filesystem `IdentityFile` references with a least-privilege custom `ssh-agent` and provide safe, verified migration from legacy/shared keys to non-exportable vault keys.
- Lightweight per-user `ssh-agent` daemon opening LMDB strictly **`MDB_RDONLY`** (zero permanent write handles).
- Zero `.pub` or private key files on disk:
  - Opaque per-host auth socket: `IdentityAgent ~/.ssh/ssh-manager/s/<auth-uuid>.sock` (exposes only that host's auth key(s), eliminating "Too many authentication failures").
  - Separate opaque least-privilege forwarding socket (OpenSSH 8.9+): `ForwardAgent ~/.ssh/ssh-manager/s/<fwd-uuid>.sock` (exposes only keys explicitly allowed to forward to that host; graceful single-socket fallback on OpenSSH < 8.9).
- Peer-PID inspection (`LOCAL_PEERCRED`/`LOCAL_PEERPID` on macOS, `SO_PEERCRED` on Linux) + OpenSSH `session-bind@openssh.com` for Touch ID / OS approval prompts clearly showing the requesting process, target host, and whether the request is **forwarded**.
- Coexistence with external `IdentityAgent`s (e.g., 1Password) and native hardware keys (Secure Enclave P-256, FIDO2 `sk-ssh-ed25519@openssh.com`).
- On-demand key replacement/migration (`ssh-manager key replace`):
  1. Generate a fresh non-exportable key in the vault (or hardware key).
  2. Connect using the existing key/agent and install the new public key in remote `~/.ssh/authorized_keys`.
  3. **Verify end-to-end SSH login** using the new key through our custom `ssh-agent`.
  4. Only after verification succeeds: retire/remove the old key on the remote (unless `--keep-old` is set or other active hosts still require it), rebind the connection to the custom `ssh-agent` socket, and re-render `~/.ssh/config`.
  5. Detect non-shell remotes (GitHub, GitLab, network appliances) and present guided manual migration steps instead of attempting remote file edits.

### Phase 4: Electron GUI (TypeScript)
**Goal:** Single-process desktop visualizer and management UI built directly on top of the Go CLI.
- No HTTP/REST API server: Electron spawns `ssh-manager stdio` (or per-action CLI calls) and exchanges structured NDJSON objects routed straight into the Go CLI command dispatcher.
- Interactive graph view of hosts, `ProxyJump` hops, identities, and agents.
- Visual indicators for: conflicting directives, quarantined/pending config edits, weak credentials (DSA, RSA < 3072, SHA-1 signatures), overused/shared keys, and user-defined tags for organization and bulk actions.

---

## 4. Storage Layout & Ephemeral Authenticated Writer

### 4.1 Per-User Paths & Permissions
- **Vault directory:** `~/.ssh/ssh-manager/` (`0700`, verified owner == `os.Getuid()`, not a symlink)
  - `vault.lmdb/` (`data.mdb` + `lock.mdb`, `0600` — Schema v2 durable store, 3× initial size estimate, online `SetMapSize` growth, `MDB_CP_COMPACT`)
  - `state.lmdb/` (`data.mdb` + `lock.mdb`, `0600` — dedicated flat key-value high-churn runtime state DB; wipe/rebuild-safe without touching `vault.lmdb`)
  - `conf.pending.d/` (`0700` — per-block `<uuid>.conf` for valid `pending_confirmation` blocks, included via `Include .../conf.pending.d/*.conf` when non-empty)
  - `conf.errors.d/` (`0700` — per-block `<uuid>.conf` for quarantined blocks, **never** included in `~/.ssh/config`, fully commented out with structured debug headers)
  - `ssh-manager.keychain-db` (`0600` on macOS — dedicated isolated keychain)
  - `run/writer.lock` (`0600` — OS `flock` anchor)
  - `backups/` (`0700` — timestamped backups pruned per `domain/audit.backup_max_count`, plus `backups/initial/` immutable first-import baseline that is never pruned)
  - `s/` (`0700` — Phase 3 opaque `ssh-agent` sockets)
- **Ephemeral writer socket directory (verified `0700`, owned by user, non-symlink):**
  - macOS: `$TMPDIR/sm-<uid>/` (falling back to `~/.ssh/ssh-manager/r/` if path length would approach the 104-byte `sun_path` limit).
  - Linux: `$XDG_RUNTIME_DIR/sm/` (RAM-backed `tmpfs`, auto-wiped on reboot), falling back to `~/.ssh/ssh-manager/r/`.
  - Socket file: `<uuid>.sock`, created atomically under `umask(0177)` (`0600`).

### 4.2 LMDB Named Databases (Schema v2 `vault.lmdb` + Separate `state.lmdb`)
| Sub-DB / DB | Contents |
| :--- | :--- |
| `state.lmdb` *(separate DB)* | Flat scalar key-value runtime state (`writer.*`, `config.dirty_*`, `staging.*`, `storage.*`); high-churn, wipe/rebuild-safe |
| `_meta` | `schema_version` (`2`), `vault_root_uuid`, per-sub-DB `seed/<subdb>` UUIDv5 namespaces, Phase 2 seal metadata |
| `tool_config` | Durable logical-domain app configuration (`domain/storage`, `domain/render`, `domain/audit`, `domain/validation`, `domain/ui`, `domain/tags`) updated via `ssh-manager config` |
| `config_nodes` | Ordered AST nodes keyed by permanent seeded UUIDv5 (`retired/<uuid>` guards prevent recycling), source provenance, status, and uniform `TagSet` |
| `config_snapshots` | Canonical last-rendered snapshots (`last_rendered_main`, `last_rendered_pending`, `last_rendered_errors`) plus immutable `initial_import` baseline |
| `identities` | Imported/generated key metadata, public keys, encrypted/wrapped private key blobs (Phase 2+), non-exportable policy, uniform `TagSet` |
| `host_bindings` | Mapping of host entries to `IdentityFile`, `IdentityAgent`, `ForwardAgent`, `ProxyJump`, and uniform `TagSet` |
| `tags` | Reserved for future reverse-index lookups (`kw/...`, `path/...`) with Schema v2 namespace seed |
| `graph_skeleton` | Reserved cross-domain UUID graph index (`32B <src_uuid><dst_uuid>` directed-edge keys + optional lightweight metadata; usage defined in Phase 2+) |
| `audit_log` | Chronological UUIDv7-keyed local audit trail with configurable FIFO retention (`max_entries`, `max_age`, `max_bytes`) |

### 4.3 Read Path & Phase 2 Encryption Seam
- **Phase 1:** Any read-only command (`list`, `inspect`, `graph`, `diff`) opens LMDB with `MDB_RDONLY` and reads directly via a `StoreClient` + `RecordCodec(subDB, key)` interface (plaintext pass-through in Phase 1).
- **Phase 2+:** `RecordCodec` switches to per-sub-DB AEAD (`DEK_<subdb>` wrapped by the sealed Master `KEK`, with `subdb || key` AAD). Readers only unwrap the specific sub-DB DEK(s) required for the command (never touching `DEK_identities` for config reads), and can either decrypt directly on `MDB_RDONLY` or use a short-lived ephemeral reader/unseal session (or signed Secure Enclave helper) when interactive/hardware unseal is enabled so rapid CLI or GUI queries don't trigger repeated Touch ID prompts.
- **Phase 3 `ssh-agent`:** Opens LMDB strictly `MDB_RDONLY` and unwraps `identities` only on authorized signing requests.

### 4.4 Write Path: 3-State Ephemeral Owner Protocol
Each new writer owner creates its own short-lived shared key in the OS keychain—**never rotating a key during an in-flight write**:

```
  NO_WRITER ──(acquire flock)──▶ ASSUMING_WRITER ──(keychain + bind/listen)──▶ HAS_WRITER
      ▲                                                                            │
      └──────────────(5s idle: close sock, delete keychain item, release flock)────┘
```

1. **State `NO_WRITER`:** No writer is active.
2. **Becoming the writer (`NO_WRITER` → `ASSUMING_WRITER` → `HAS_WRITER`):**
   - A CLI process needing a write attempts non-blocking `flock(LOCK_EX | LOCK_NB)` on `writer.lock`.
   - On acquisition, it spawns a detached ephemeral writer helper (`ssh-manager __writer`) transferring ownership of the lock (so the foreground CLI returns to the user's shell immediately once its write commits, rather than blocking for 5 seconds).
   - The writer runs any crash cleanup (see §4.5), then commits `_meta/writer` as:
     - `state: "ASSUMING_WRITER"`, `owner_id: <uuid>`, `pid`, `started_at`.
   - The writer generates:
     - Fresh 256-bit `K_owner` stored in the OS keychain under `keychain_item = "ssh-manager.ipc.<owner_id>"` (`ThisDeviceOnly` / local-only, never cloud-synced).
     - Fresh 256-bit `session_nonce` and randomized socket path `<runtime_dir>/<socket-uuid>.sock` (`0600`).
   - The writer binds and begins `listen()`ing on the socket, then commits `_meta/writer` as:
     - `state: "HAS_WRITER"`, `owner_id`, `pid`, `started_at`, `keychain_item`, and `encrypted_payload = AEAD_Encrypt(K_owner, {socket_path, session_nonce, owner_id})`.
3. **Joining an active writer (concurrent requester):**
   - `flock(LOCK_EX | LOCK_NB)` returns `EWOULDBLOCK`.
   - Requester opens LMDB `MDB_RDONLY` and reads `_meta/writer`:
     - If `ASSUMING_WRITER`: poll/backoff briefly (up to 500ms) waiting for `HAS_WRITER`.
     - If `HAS_WRITER`: read `keychain_item`, fetch `K_owner` from the OS keychain, AEAD-decrypt `encrypted_payload` to obtain `socket_path` and `session_nonce`.
   - Connect to `socket_path` (2s timeout).
   - **Mutual authentication:**
     - Writer checks kernel peer credentials (`LOCAL_PEERCRED` / `SO_PEERCRED`: `peer.UID == os.Getuid()`).
     - Client and writer complete an HMAC challenge-response derived from `HKDF(K_owner, session_nonce)` before any write payload is accepted.
   - Requester sends the structured write request; writer commits inside an LMDB write transaction, returns confirmation, and resets its 5-second idle timer.
4. **Clean shutdown (5 seconds idle with zero in-flight writes):**
   - Stop accepting new connections; drain any active write.
   - Commit `_meta/writer` = `NO_WRITER` in LMDB.
   - Delete `keychain_item` from the OS keychain.
   - Unlink `<socket-uuid>.sock`.
   - Release `flock` and exit.

### 4.5 Crash Detection & Safe Reset Conditions
Kernel `flock` is automatically released by the OS on `SIGKILL`, OOM, or power loss—making it a race-free liveness oracle:

| Observed State | Diagnosis | Action |
| :--- | :--- | :--- |
| `flock(LOCK_EX \| LOCK_NB)` **succeeds** AND `_meta/writer` is `ASSUMING_WRITER` or `HAS_WRITER` | Previous writer crashed without cleanup (100% certain) | **Automatic recovery (while holding `flock`):** attempt to decrypt & unlink old socket (only if verified inside our `0700` runtime dir); delete stale `keychain_item` from OS keychain; sweep orphaned `*.sock` files in runtime dir; run `mdb_reader_check()` to clear stale LMDB reader slots; log recovery event to `audit_log`; transition to `ASSUMING_WRITER` for the new owner. |
| `flock` **succeeds** AND `keychain_item` is missing or decryption fails | Crashed writer whose keychain item was already removed/lost | Same automatic recovery: sweep runtime dir, run `mdb_reader_check()`, overwrite `_meta/writer` as `ASSUMING_WRITER`. |
| `flock` is **held** AND state is `ASSUMING_WRITER` for < 500ms | New writer is mid-boot | Wait with exponential backoff up to 500ms, then re-read `_meta/writer`. |
| `flock` is **held** AND (`ASSUMING_WRITER` > 2s OR socket unreachable / handshake timeout > 5s) | Live writer is **hung/frozen** | Fail closed with diagnostic error; user can run `ssh-manager doctor --reset-writer`, which verifies `pid` is an `ssh-manager __writer` process owned by current UID, sends `SIGTERM`, waits for `flock` release, and executes normal recovery. |
| `flock` is **held** AND `HAS_WRITER` cannot be decrypted (keychain mismatch) | Keychain item missing/altered while writer is alive | Fail closed; surface `ssh-manager doctor --reset-writer`. |

*(Platform note for Phase 1 IPC Key Store: strictly isolated—on macOS uses a dedicated `ssh-manager.keychain-db` opened via explicit `kSecUseKeychain`/`kSecMatchSearchList` and **never** touches Login/iCloud/System keychains; on Linux uses a dedicated kernel `keyutils` keyring or isolated Secret Service collection / dedicated `pass` store, with a `0600` ephemeral runtime-dir fallback only on headless Linux without a keyring.)*

---

## 5. OpenSSH Config Engine & Quarantine Render Loop (Phase 1)

### 5.1 Lossless Parsing & Recursive Import
- **Immutable initial backup:** On the very first `init`/`import` (whenever no baseline copy exists yet in the tool), captures a complete, untouched copy of `~/.ssh/config` and every recursively resolved `Include` file (with original relative paths, permissions, and SHA-256 hashes) both inside LMDB (`config_snapshots/initial_import`) and as a `0700`/`0600` backup snapshot under `~/.ssh/ssh-manager/backups/initial/`—never overwritten by subsequent imports or renders, so the original pre-tool setup can always be inspected or restored.
- Starts at `~/.ssh/config` and recursively expands `Include` globs (respecting relative paths anchored to `~/.ssh/` and preserving whether an `Include` appeared globally vs. inside a `Host`/`Match` block).
- Preserves **exact evaluation order** (OpenSSH first-match-wins semantics), wildcard patterns (`*`, `?`, `!negation`), `Match` criteria, inline comments, and non-SSH comment blocks/annotations required by third-party tools (e.g., 1Password SSH Agent blocks).
- Detects conflicts (e.g., duplicate exact `Host` aliases, shadowed options, contradictory `IdentityAgent`/`IdentitiesOnly` settings, missing `Include` targets) and supports both interactive resolution and unattended strategies (`--on-conflict=keep-first|keep-last|quarantine|abort`).

### 5.2 Diff, Validation, Staging & Quarantine Workflow
Before rendering `~/.ssh/config`, `ssh-manager` executes a safe reconciliation pipeline:

1. **Snapshot diff:** Compare on-disk `~/.ssh/config` and `~/.ssh/ssh-manager-review.conf` against `config_snapshots` in LMDB.
2. **Parse external changes:** Extract any newly added or modified blocks (from external tools like VS Code, OrbStack, Colima, or manual edits—including user edits inside previous quarantine blocks).
3. **Two-tier validation:**
   - **Go semantic & conflict validator:** syntax, duplicate/shadowed hosts, invalid directives, weak-crypto flags.
   - **OpenSSH ground-truth check:** render to a temporary file and invoke `ssh -F <temp-config> -G <host>` to confirm the system's OpenSSH binary accepts the configuration with zero errors.
4. **Route reconciled entries:**
   - **Valid unconfirmed external edits** → stored in LMDB as `pending_confirmation` and rendered into `~/.ssh/ssh-manager-review.conf` (included via `Include ~/.ssh/ssh-manager-review.conf` near the top of `~/.ssh/config`, above any `Host *` catch-all) so external tools keep working immediately. Running `ssh-manager confirm [<id>|--all]` promotes them into the main `~/.ssh/config` on the next render.
   - **Invalid or conflicting edits** → stored in LMDB as `quarantined` and rendered into `~/.ssh/ssh-manager-review.conf` inside delimited, **commented-out** blocks:
     ```sshconfig
     # >>> ssh-manager:quarantine:<id>
     # ERROR: <clear diagnostic / conflict description>
     # Host broken-box
     #     Port not-a-number
     # <<< ssh-manager:quarantine:<id>
     ```
     If the user edits the block inside `~/.ssh/ssh-manager-review.conf` (whether they uncomment it or edit inside the `#` markers), the next `sync`/`render` re-parses and re-validates it—promoting it if fixed, or re-rendering it commented out with an updated `# ERROR:` message if still invalid.
5. **Atomic render:** Create a timestamped backup in `~/.ssh/ssh-manager/backups/`, validate the full rendered output via OpenSSH, write to a temp file (`0600`) in `~/.ssh/`, `fsync`, and atomically `rename()` into place, then update `config_snapshots` in LMDB.

---

## 6. CLI & Electron Stdio Dispatch Contract

All operations pass through one Go command router:
- **CLI mode:** `ssh-manager <command> [flags] [args]`
- **Stdio mode (for Electron GUI & scripting):** `ssh-manager stdio` reads newline-delimited JSON requests (`{"id": "...", "command": ["host", "list"], "flags": {"json": true}, "args": []}`) from `stdin` and emits structured JSON responses (`{"id": "...", "ok": true, "data": ...}`) on `stdout`.
- Both modes share identical validation, read-direct / ephemeral-writer routing, and error types—no secondary API layer is required.

---

## 7. True-to-Life Disposable Test-Run Sandboxes (`sandbox/`)

To validate `ssh-manager` against a real `~/.ssh/config` (and all its `Include`d files and keys) with **zero parameter variance, zero path conversion, and kernel-enforced host safety**, we maintain native-OS Lima sandboxes for both platforms:

### 7.1 macOS 27 Sandbox (`sandbox/lima-testrun-macos.yaml` + `sandbox/testrun-macos.sh`)
- Uses **Lima 2.1+ macOS 27** (`template:_images/macos-27`, Apple `vz`) on Apple Silicon.
- Runs the **exact unmodified `darwin/arm64` `ssh-manager` binary** built on the host, exercising real Apple OpenSSH (`UseKeychain yes`), real `LOCAL_PEERCRED`, and real isolated macOS `~/.ssh/ssh-manager/ssh-manager.keychain-db` via `/usr/bin/security`.
- Mounts host `$HOME` and the repo strictly **read-only (`writable: false`)** at `/private/tmp/real-home` and `/private/tmp/real-src`.
- Guest `$HOME` is literally `/Users/<you>`. Guest `~/.ssh` is backed by a **volatile 256 MiB in-RAM APFS disk** seeded from read-only `/private/tmp/real-home/.ssh` (excluding host `ssh-manager/` DB/keychain so each test starts clean, while preserving Lima's SSH `authorized_keys`), with read-only symlinks for external config dirs (`~/.orbstack`, `~/.colima`, `~/.lima`, `~/.rd`). Resettable in ~1s via `./sandbox/testrun-macos.sh reset`, destroyed cleanly via `destroy`.

### 7.2 Debian 13 Linux OverlayFS Sandbox (`sandbox/lima-testrun.yaml` + `sandbox/testrun-lima.sh`)
- Uses **Lima** on **Debian 13** (`template:_images/debian-13`) for Linux test-runs.
- Sets Lima's `user.home` to the **literal host `$HOME` path** and overlays the repo at its exact host path—zero symlinks, zero path conversions, zero parameter variance.
- Mounts host `$HOME` and the repo strictly **read-only (`writable: false`)** at `/mnt/real-home` and `/mnt/real-src`, exposing them solely through **empty in-RAM `tmpfs` OverlayFS layers** (`home-upper`, `src-upper`). Lima's VM SSH key is stored in `/etc/lima-authorized-keys/%u` via `sshd_config.d` so overlaying `$HOME` never breaks `limactl shell` or pollutes `upperdir`.
- Bind-mounts guest `~/.ssh/ssh-manager` onto an empty native VM `tmpfs` layer so LMDB's writable `mmap`/`flock` avoids `overlayfs` copy-up issues and never sees host production LMDB files.
- Runs the **exact unmodified `linux` `ssh-manager` binary** compiled inside the VM, inspectable via `./sandbox/testrun-lima.sh diff`, resettable in ~1s via `reset`, and destroyed via `destroy`.

