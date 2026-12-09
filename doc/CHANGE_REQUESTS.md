# SSH Manager — Change Requests & Walkthrough Feedback

Tracked during hands-on walkthroughs without interrupting evaluation. Items here will be triaged into Phase 1 follow-ups (v0.1.x) or folded into Phase 2–4 plans.

| ID | Area | Target Phase | Status | Summary |
| :--- | :--- | :--- | :--- | :--- |
| **CR-001** | Schema / LMDB / GUI | Phase 1.1 (schema + CLI) & Phase 4 (GUI) | Captured | Universal two-form tagging (`tags.keywords` unordered `#hashtags` + `tags.hierarchy` ordered positional path) on all LMDB objects, with optional auto-seeding from `Include` file structure |
| **CR-002** | Config Validator / Agent | Phase 1.1 (lint) & Phase 3 (agent) | Captured | Keep `SHADOWED_DIRECTIVE` non-destructive (third-party tools like 1Password may read shadowed `HostName`s); add optional interactive cleanup/suppression and Phase 3 multi-endpoint key binding |
| **CR-003** | Config Validator / GUI Graph | Phase 1.1 (validator) & Phase 4 (GUI) | Captured | Cross-block wildcard shadowing detection: flag when an earlier wildcard `Host` block (e.g., `Host nas*` setting `Port 22`) shadows directives in a more specific `Host` block below it (e.g., `Host nas2` setting `Port 3344`), and surface as conflict edges in the GUI graph |
| **CR-004** | CLI / Accessibility / GUI | Phase 1.1 (CLI + diag) & Phase 4 (GUI) | Captured | Built-in semantic ANSI color coding & calm visual anchoring in CLI/diag output (respecting `--color=auto|always|never` and `NO_COLOR`), plus accessible high-contrast / reduced-motion design in the Phase 4 Electron GUI |
| **CR-005** | Dev Tooling / Spin-off Project | Next Project (Standalone) | Captured | Formalize the Lima OverlayFS / macOS APFS RAM-disk test-run sandbox + live terminal-sharing workflow into a reusable, minimal-config drop-in testing & debugging framework for any project |
| **CR-006** | Engine / Confirm / Render | Phase 1.1 (dirty timestamp + batching + full revalidate) & Phase 3 (agent/credential-in-use guards) | Captured | Batch `confirm` updates in LMDB using a timestamp dirty flag (`_meta/config_dirty_at`); auto-render only when 0 pending reviews remain AND safety guards pass (no active auth-agent session, no modified credentials in use, load < configurable threshold e.g. 50%); check dirty timestamp on startup of any CLI instance and prompt user once configurable expiry passes |
| **CR-007** | CLI / Confirm Safety | Phase 1.1 | Captured | Disable/remove `confirm --all` so users must explicitly review and confirm individual pending blocks by ID rather than rubber-stamping bulk changes |
| **CR-008** | Staging / Quarantine Layout | Phase 1.1 | Captured | Replace single `ssh-manager-review.conf` with per-block files in `~/.ssh/ssh-manager/conf.pending.d/` (included by `~/.ssh/config`) and `~/.ssh/ssh-manager/conf.errors.d/` (never included; fully commented out with debug-log-style diagnostic comments); enforce strict LMDB-only invariant for all tool config & state-machine metadata |
| **CR-009** | Object IDs / Schema | Phase 1.1 & Phase 2–3 | Captured | Per-DB seed UUID namespaces generated at `init`; **UUIDv5** (default) for non-temporal objects, **UUIDv7** strictly for temporally-ordered data (`audit_log`, snapshots); opaque UUID-only references everywhere (zero hints for keys/identities/files); permanent, never-recycled IDs |
| **CR-010** | LMDB Storage Isolation | Phase 1.1 | Captured | Separate high-churn runtime state (`writer`, `config_dirty_at`, `last_checked_at`) from durable tool configuration (`tool_config`, `schema_version`, seal envelopes) so frequent state mutations cannot risk corrupting durable config data |
| **CR-011** | Diagnostics / `known_hosts` | Phase 1.1 (Nice-to-have) | Captured | When an invalid `Port` error is detected, scan `~/.ssh/known_hosts` (bottom-to-top) for matching `[host]:port` / `host` entries and emit a `# SUGGESTION:` with the most recent known port in error diagnostics and `conf.errors.d/<uuid>.conf` |
| **CR-012** | Audit Log / Storage Retention | Phase 1.1 | Captured | Configurable retention caps for `audit_log` (`audit_max_entries`, `audit_max_age`, `audit_max_bytes`) with FIFO pruning of oldest UUIDv7 keys during writes so LMDB can never grow unbounded (plus optional timestamped backup retention while never pruning `backups/initial/`) |
| **CR-013** | Graph Skeleton DB / Cascading GC | Phase 2–4 (Explore Later) | Captured | Dedicated UUID-only `graph_skeleton` DB with uniform directed rows (`<src_uuid><dst_uuid> -> [optional meta]`; bidirectional = both directions) for sequential scan + concurrent goroutine hydration, exact cascading GC (expiring subject-referenced `audit_log` entries before max TTL), shared-key ref-counting, and Phase 4 GUI graph rendering |
| **CR-014** | CLI / Tag-Scoped SSH Wrapper | Phase 3 | Captured | `ssh-manager ssh` wrapper command that filters hosts and exposed `ssh-agent` keys by `tags.hierarchy` / `tags.keywords`, launches OpenSSH with a minimal scoped config/agent socket containing only matching connections & keys, and cleans up on exit |
| **CR-015** | Hardware Vault / Spin-off Project | Future Project (Standalone) + Phase 2/3 `SealService` seam | Captured | Custom hardware key vault (e.g., `nRF54LM20` / `JCOP4` / SE + external zero-trust flash, MagSafe puck or wearable) with opaque rotating multi-algorithm Master KEK wrapping, per-transaction ephemeral PQ transport, TinyML tiered panic/canary mode, and dual-parent black-box "Vault Family" kinship seeding & disarming |
| **CR-016** | Build / Versioning (Reusable) | Phase 1.1 (Commit 1) & Any Repo | Captured | Reusable, platform-agnostic Makefile SemVer + auto-build-number component (`tools/semver/`, starting at `v0.0.1+<build>`): manual-only monotonic `major`/`minor`/`patch` bumps (no decrement, build resets to `0`), automatic `+1` build increment on each build, integrity/tamper protection against manual edits |
| **CR-017** | LMDB Storage Sizing & Growth | Phase 1.1 (Schema v2) | Captured | Estimate initial LMDB `mapsize` during `init` at `3×` expected config footprint (sparse/demand-allocated on disk), track live utilization in `state.lmdb`, auto-expand via `SetMapSize` at `>=75%` or `MDB_MAP_FULL` with transparent `MDB_MAP_RESIZED` reader recovery, and support `db compact` (`MDB_CP_COMPACT`) |

---

## Detailed Notes

### CR-001 — Universal Two-Form Tagging System (`keywords` + `hierarchy`)
- **Motivation:** Leverage LMDB's evolving schema so every managed object (`config_nodes`, `identities`, `host_bindings`, agents) supports both freeform keyword search and structured hierarchical organization (e.g., separating `personal` / `business` / `<client>` / `<project>` / `quarantined` connections, primarily for the Phase 4 Electron GUI and CLI filtering/tree views).
- **Schema Design:**
  - Replace flat `tags []string` with a two-subkey structure on every LMDB object:
    ```json
    "tags": {
      "keywords": ["#prod", "#1password", "#needs-rotation"],
      "hierarchy": ["business", "client-acme", "linode"]
    }
    ```
  - `keywords` (`#`-prefixed): unordered, deduplicated set for keyword search and bulk actions (case-insensitive normalized lookup).
  - `hierarchy` (alphanumeric, no `#`): ordered list where index `[0, 1, 2, ...]` defines primary structural organization (folder/tree levels).
- **LMDB Reverse Index (`tags` sub-DB):**
  - `kw/<#keyword>/<obj_type>/<obj_id>` → fast keyword lookup.
  - `path/<seg0>/<seg1>/.../<obj_type>/<obj_id>` → fast prefix-range tree/group queries.
- **Import Auto-Seeding (Optional):**
  - Because recursive `import` inspects included files (`Include ~/dev.local/.linode/config`, `~/.orbstack/ssh/config`, etc.) and preserves `SourceFile` provenance, `import` can optionally seed `tags.hierarchy` from included file/folder structure (and tag quarantined items `#quarantined`).
- **Non-Blocking / Zero-Constraint Principle:** Tags are strictly optional, flexible, and advisory—missing, empty, or arbitrary tags must **never** cause errors, block imports/renders/SSH operations, or impose rigid schema rules. They can be completely ignored without consequence and simply add search/grouping/GUI value when used.
- **Rendering:** Tags stay strictly in LMDB (not emitted as comments in `~/.ssh/config`).

### CR-002 — Non-Destructive `SHADOWED_DIRECTIVE` & Multi-Endpoint Agent Binding
- **Observation:** Real `~/.ssh/config` had a shadowed `HostName` (DNS + IP in the same `Host` block) where OpenSSH ignores the second line, but third-party tools like 1Password SSH Agent can match keys across both.
- **Requirements:**
  - Never auto-delete shadowed directives; keep them as non-destructive warnings with optional interactive cleanup or per-block warning suppression.
  - In Phase 3's custom `ssh-agent`, support binding one logical key/socket across multiple aliases/hostnames/IPs for the same server.

### CR-003 — Cross-Block Wildcard Shadowing Detection
- **Observation:** In a real `~/.ssh/config`, `Host nas*` (`Port 22`) appeared above `Host nas2` (`Port 3344`), `Host nas.koderguy.local` (`Port 2233`), and `Host nas.seatools` (`Port 2222`), silently overriding their ports under OpenSSH's first-match-wins evaluation.
- **Requirements:**
  - Extend `sshconfig.ValidateBlocks` to match every specific `Host` alias against all preceding `Host` wildcard/negation patterns (using OpenSSH pattern matching rules) and emit a `WILDCARD_SHADOWED_DIRECTIVE` warning identifying both the shadowing wildcard block/line and the shadowed directive/line.
  - Surface these cross-block shadowing relationships as warning/conflict edges in the Phase 4 Electron GUI graph (and offer optional block reordering / remediation in CLI & GUI).

### CR-004 — Semantic Color Coding & Visual Accessibility (CLI + Diag + GUI)
- **Motivation:** Monochrome walls of terminal text are difficult to read comfortably with visual processing / neurological vision damage where characters can feel animated or swim together. Clear color anchoring and structured spacing dramatically improve legibility.
- **Requirements:**
  - Add built-in, consistent semantic ANSI color coding across `ssh-manager` and `ssh-manager-diag` when writing to a TTY (auto-disabled when piped or with `--json`/`NO_COLOR`, overridable via `--color=auto|always|never`):
    - Status badges: `[active]` / `[OK]` (green), `[pending_confirmation]` / `[warning]` (yellow), `[quarantined]` / `[FAIL]` / `# ERROR:` (red).
    - Structural anchors: `Host`/`Match` headers & section titles (cyan), block IDs & labels (dim/blue), marker fences `# >>>` / `# <<<` (magenta), subtle alternating/spaced columns in `list` and `db`.
  - Carry this forward into the Phase 4 Electron GUI with calm, high-contrast color coding, generous line spacing, and zero unnecessary animations (`prefers-reduced-motion` friendly).

### CR-005 — Spin-Off Project: Drop-In Overlay/RAM-Disk Sandbox & Live Debug Framework
- **Goal:** Extract and generalize the Lima sandbox workflow built here into a standalone reusable tool/package—similar in spirit to a **BSD jail** for safe isolated testing, but effortless to use and checked directly into any project's git repo with minimal declarative configuration (target OS, build command, binaries to sync, paths to isolate).
- **Core Capabilities:**
  - **Zero-risk literal-path sandboxes:**
    - Linux guests (Debian/Alpine): hypervisor read-only host mounts + empty in-RAM `tmpfs` `overlayfs` layers with literal `user.home` path parity and native `tmpfs` exclusions for mmap/DB dirs (e.g., LMDB/SQLite).
    - macOS guests (Apple Silicon `vz`): hypervisor read-only host mounts + volatile in-RAM APFS volumes + read-only `$HOME` symlinks for real macOS API/Keychain/OpenSSH testing.
  - **Unified lifecycle commands:** `up`, `sync-bin`/`rebuild`, `run`, `shell`, `diff`, `reset` (~1s RAM wipe), `status`, `destroy`.
  - **Built-in AI-assisted debugging & accessibility:** One-command live flushed transcript sharing (`script -q -F` or equivalent) plus opt-in calm semantic terminal colorization so a developer and coding agent can walk through live interactive sessions together safely.

### CR-006 — Timestamped Dirty Flag, Batched Confirmations & Guarded Auto-Render
- **Motivation:** Avoid redundant full re-parses and config renders while confirming multiple pending review items one by one, ensure full cross-block organic validation on every render, and never silently rewrite `~/.ssh/config` during active SSH auth-agent usage, in-use credential edits, or high system load—without requiring a permanent background daemon.
- **State Design (`_meta/config_dirty`):**
  - Store a timestamped dirty record in LMDB whenever config state changes without rendering:
    - `dirty_at` (RFC3339 timestamp of the *first* unrendered change; cleared to `null` on each successful render)
    - `last_checked_at` (timestamp of the last guard evaluation, enforcing a configurable debounce cooldown)
    - `has_credential_changes` (bool) and `affected_identities` (list of modified key/agent IDs)
  - Configurable tool settings: `auto_render_max_load_pct` (default `50`), `dirty_prompt_expiry` (e.g., `1h` / configurable duration), `dirty_check_debounce` (e.g., `30s`–`60s` minimum cooldown between startup guard checks so bursty CLI loops never waste CPU/RAM).
- **Confirm & Render Lifecycle:**
  - `confirm <id>` updates the object in LMDB (`pending_confirmation` → `active`) and sets `dirty_at` (if not already set). While other `pending_confirmation` items remain, it does **not** automatically re-render; the user may run `ssh-manager render` manually at any time.
  - Once `confirm` leaves **0 pending items**, it triggers full organic validation (`ValidateBlocks` across the entire merged config + `ssh -F -G`) and renders (subject to the safety guards below).
- **Zero-Daemon Startup Check & Safety Guards:**
  - Every `ssh-manager` instance checks `_meta/config_dirty` during startup (no long-running daemon required in Phase 1–2; Phase 3 agent/GUI can also observe the same state).
  - Auto-render is **blocked** if ANY of the following hold:
    1. The tool is actively serving as an SSH auth agent for a live session (Phase 3+).
    2. `has_credential_changes` is true and any affected credential is currently in use in an active terminal SSH session.
    3. Current system load exceeds `auto_render_max_load_pct` (default 50% of logical cores).
    4. Pending review items remain open.
  - **Expiry Prompt:** If `now - dirty_at > dirty_prompt_expiry`, prompt the user interactively to approve rendering now (or surface a banner in GUI/non-interactive output).

### CR-007 — Disable `confirm --all`
- **Motivation:** Bulk `--all` confirmation encourages rubber-stamping and defeats the purpose of staging external SSH config changes for human review.
- **Requirement:** Remove/disable `--all` on `ssh-manager confirm` so each pending config item must be confirmed explicitly by ID (e.g., `ssh-manager confirm <id>`).

### CR-008 — Separate `conf.pending.d/` & `conf.errors.d/` + Strict LMDB-Only State Invariant
- **Motivation:** Isolating pending and broken configs into individual per-block files makes review, targeted editing, and error safety much cleaner than a single combined `ssh-manager-review.conf`.
- **Requirements:**
  - `~/.ssh/ssh-manager/conf.pending.d/<uuid>.conf` (`0700`/`0600`): one file per valid `pending_confirmation` block (UUID only—no hostname in filename), actively included via `Include ~/.ssh/ssh-manager/conf.pending.d/*.conf` at the top of `~/.ssh/config` (omitted when empty).
  - `~/.ssh/ssh-manager/conf.errors.d/<uuid>.conf` (`0700`/`0600`): **never included** in `~/.ssh/config`. One file per broken/conflicting block (UUID only), **fully commented out** (`# Host ...`) with structured debug-log-style comments (`# TIMESTAMP:`, `# CODE:`, `# ERROR:`, `# SOURCE:`, `# OPENSSH_OUTPUT:`) to help diagnose and fix the block in place.
  - **Strict LMDB-Only State Invariant:** All tool configuration, settings, state-machine metadata, snapshots, and tags live strictly inside `vault.lmdb` (never loose JSON/YAML config files on disk). Only managed OpenSSH rendered files (and runtime lock/keychain/backups) exist outside `vault.lmdb`.

### CR-009 — Per-DB Seeded UUIDv5 / UUIDv7 Object Identifiers & Opaque References
- **Motivation:** Eliminate sequential `blk-0001` counter limits and renumbering drift, ensure zero information leakage (no filenames or key IDs hinting at host/purpose), and guarantee immutable historical traceability.
- **Requirements:**
  - **Per-DB Namespace Seeds (generated during `init`):** When each LMDB sub-DB is created at `init`, generate and persist a dedicated seed UUID derived from the DB name (scoped to the vault). Every object ID inside that sub-DB uses its DB's seed UUID as its namespace.
  - **UUIDv5 (default for all non-temporal objects):** Used for `config_nodes`, `identities`, `host_bindings`, `tags`, and pending/error staging files (`<uuid>.conf`).
  - **UUIDv7 (strictly for temporally-ordered data):** Used *only* where chronological ordering is required (e.g., `audit_log` entries, timestamped snapshots/backups) so LMDB's B-tree naturally sorts entries in time order.
  - **Opaque UUID-Only References:** Except for OpenSSH `Host`/`Match` patterns themselves, all internal objects—especially imported/generated SSH keys, credentials, identities, bindings, and Phase 3 agent sockets—are referenced exclusively by UUID so nothing leaks hints linking credentials to where they are used.
  - **Permanent & Never Recycled:** Assigned UUIDs are permanent and never reused even after an object/key is deleted or retired.
  - **CLI Ergonomics:** Support Git-style unique short-prefix matching (e.g., `ssh-manager confirm 7f3a9c`) so UUIDs stay effortless to work with on the command line.

### CR-010 — Separate Durable Tool Config DB from High-Churn Runtime State DB
- **Motivation:** Tool configuration values are long-lived and rarely mutated, whereas runtime state (`writer` ownership transitions, `config_dirty_at`, `last_checked_at`) mutates frequently. Keeping them separated minimizes blast radius and corruption risk to durable configuration.
- **Requirements:**
  - Isolate durable tool settings (`tool_config`: load threshold, dirty expiry, debounce interval, conflict defaults, seal metadata) from ephemeral/high-churn state (`runtime_state`: writer lock metadata, dirty timestamps, debounce checkpoints).
  - *(Open detail to confirm: separate named sub-DBs inside `vault.lmdb` vs. separate physical `state.lmdb` file alongside `vault.lmdb` so `state.lmdb` can even be wiped/rebuilt independently without touching `vault.lmdb`.)*

### CR-011 — `known_hosts` Port Suggestion on Invalid `Port` Errors
- **Motivation:** When a `Host` block has a typo/invalid `Port` (e.g., `Port bogus` or out-of-range), OpenSSH's `~/.ssh/known_hosts` often already contains the exact port previously used for that `HostName` or IP (`[host]:port` for non-22, bare `host` for port 22).
- **Requirements:**
  - Read-only scan of `~/.ssh/known_hosts` (and any block-configured `UserKnownHostsFile`) from bottom to top (most recently appended first) matching the block's `HostName` or exact `Host` alias.
  - Surface the matched port strictly as an advisory `# SUGGESTION:` in CLI diagnostics and inside `conf.errors.d/<uuid>.conf` debug headers (never auto-rewriting silently).
  - Handle `HashKnownHosts yes` (`|1|...`) entries gracefully (check port 22 HMAC match if hashed; note when non-22 ports cannot be recovered from hashed lines).

### CR-012 — Configurable `audit_log` Retention & Size Limits
- **Motivation:** Prevent the LMDB `audit_log` sub-DB from growing unbounded over months/years of automated or frequent usage (and avoid ever hitting LMDB `mapsize`).
- **Requirements:**
  - Configurable settings stored in `tool_config`:
    - `audit_max_entries` (e.g., default `5000`)
    - `audit_max_age` (e.g., default `90d`)
    - `audit_max_bytes` (e.g., default `10 MiB` hard cap)
  - Because `audit_log` uses **UUIDv7** keys (CR-009), FIFO pruning simply walks from `lmdb.First` (oldest entries) inside write transactions—fast and zero extra background work.
  - Optionally apply a matching `backup_max_count` cap (e.g., default `25`) to timestamped render backups under `~/.ssh/ssh-manager/backups/`, **strictly preserving** the immutable `backups/initial/` baseline forever.
  - Note: TTL/max-age acts as the **maximum** lifetime for a log entry; once **CR-013** is implemented, log entries can also expire early when the subject UUID they reference is deleted.

### CR-013 — Cross-Domain UUID Graph Skeleton DB & Cascading Pruning (Explore Later)
- **Motivation:** Maintain an exact, lightweight relational skeleton across all LMDB domains using only opaque UUIDs (`CR-009`), enabling exact cascading cleanup when subjects are deleted, safe ref-counting for shared credentials, and direct backing for the Phase 4 Electron graph UI.
- **Design Concept:**
  - Dedicated sub-DB (`graph_skeleton`) using one uniform, ultra-simple row layout:
    - **Key:** `<src_uuid><dst_uuid>` (e.g., 32-byte binary pair or `src:dst`) representing a single directed edge `src -> dst`.
    - **Bidirectional edges:** Represented simply by writing both `(src, dst)` and `(dst, src)` rows.
    - **Value:** Optional lightweight metadata appended after the pair (e.g., `edge_type`, timestamps, flags)—zero sensitive payloads (no hostnames, usernames, or key material).
  - Links objects across all domains: `config_node` ↔ `host_binding` ↔ `identity` ↔ `agent` ↔ `tag` ↔ `audit_log` (subject references) ↔ `ProxyJump` targets.
  - **Concurrent Reconstruction & k-Hop Subgraph Queries:** Rebuilding the full graph is a single fast sequential LMDB cursor scan over `graph_skeleton` followed by concurrent Go goroutines (`MDB_RDONLY` views) hydrating each UUID; or start from any single UUID (`SetRange(uuid)` prefix seek) and traverse outward by **hop distance `k`** (e.g., 1-hop = every host using a compromised key, 2-hop = downstream `ProxyJump` targets and agents) without loading the entire graph.
  - **Exact Cascading GC / Pruning:** Deleting a subject UUID prefix-scans its `<src_uuid>*` edges (and matching reverse rows) to cleanly prune orphaned dependent records (bindings, tag links, and subject-referenced `audit_log` entries before their max TTL) while preserving shared objects (e.g., deduplicated SSH keys) that still have incoming edges from other active hosts.
  - **Phase 4 GUI Synergy:** Directly powers the Electron graph visualizer without runtime cross-table joins.

### CR-014 — Tag-Scoped SSH Launcher (`ssh-manager ssh`)
- **Motivation:** Let users invoke `ssh` through `ssh-manager` scoped to a specific project/client/tag slice (e.g., `ssh-manager ssh --path business/linode --tag #prod mad1`)—the managed evolution of manually running `ssh -F ~/dev.local/.linode/config`—so both visible host configurations and exposed SSH keys are strictly restricted to the requested tag domain.
- **Requirements:**
  - Filter candidate `config_nodes` and linked `identities` via `tags.hierarchy` and `tags.keywords` (`CR-001`) + `graph_skeleton` (`CR-013`).
  - Pass an ephemeral minimal OpenSSH config (`-F`) containing only the matching host/wildcard blocks, paired in Phase 3 with an ephemeral scoped `ssh-agent` socket exposing only the keys permitted by those tags.
  - Transparently forward all standard `ssh` CLI flags, arguments, exit codes, and interactive TTY I/O, cleaning up ephemeral artifacts immediately on exit.

### CR-015 — Spin-Off Project: Opaque Hardware Key Vault & "Vault Family" Kinship Protocol
- **Goal:** Design a standalone portable hardware security vault (slim MagSafe iPhone attachment, USB-C puck, or NFC wearable pairing a hardened Secure Element / PSA Level 3 MCU such as `nRF54LM20` or `MCU + NXP SE050` / `JCOP4` with zero-trust external flash) that integrates cleanly with `ssh-manager` via the Phase 2/3 `SealService` RPC boundary.
- **Core Hardware & Cryptographic Architecture:**
  - **Large Multi-Algorithm Master KEK Pool:** Store 20–256+ non-exportable Master KEKs across diverse cipher families (e.g., AES-256-GCM-SIV, XChaCha20-Poly1305, SHA-3/KMAC) inside tamper-resistant silicon, with zero external slot identifiers on stored blobs.
  - **On-Vault Crypto & Oblivious Re-Wrapping:** External wrapped data/signing key blobs (stored in `vault.lmdb` or external QSPI flash) embed vault-private routing context + AAD (UUID, algorithm, permitted operation). On every signing/crypto call, the vault unwraps the key strictly in internal chip RAM, executes the operation, wipes chip RAM, and returns `(result, newly_rewrapped_blob)` wrapped under a fresh randomly selected Master KEK (with crash-safe rollback/window tolerance if the host disconnects before committing the rotated blob).
  - **Per-Transaction Ephemeral Post-Quantum Transport:** Secure host ↔ vault RPC transport using fresh per-transaction ephemeral hybrid PQ keypairs (`X25519 + ML-KEM-768/1024`) paired with pinned static vault identity authentication (hybrid PQ-Noise) so every transaction has forward secrecy and MITM protection.
  - **TinyML Anomaly Detection & Tiered Panic / Canary Mode:** Run a small signed/frozen anomaly detector in the Non-Secure TrustZone world watching usage cadence, probe errors, and physical/proximity context. Suspicious anomalies trigger tiered step-up friction or **Canary / Duress mode** (locking real Master KEKs and returning decoy/canary responses that alert on server contact), while irreversible Master KEK zeroization remains reserved strictly for deterministic silicon tamper sensors or hard PIN-retry limits.
  - **"Vault Family" Dual-Parent Black-Box Kinship & "DNA of Trust" Protocol:**
    - **Dual-Parent Genesis (No Single-Parent Cloning):** Seeding a Child chip requires **two cryptographically unrelated Parents (Parent A + Parent B)**. Inside the hardware black box (host never sees seed bytes), each Parent independently contributes its own entropy share ($S_A$, $S_B$) and co-signs a **Dual-Lineage Kinship Certificate** (signed with **hybrid Post-Quantum `ML-DSA` + `Ed25519`** or hash-based **`SLH-DSA`** so a future quantum computer cannot forge kinship or `DISARM` tokens from a captured Parent public key) bound to the Child's hardware identity; the Child derives its keys from `HKDF(S_A || S_B || child_local_TRNG)` (or `HKDF(S_A || S_B || child_id)` for 2-of-2 recoverable Master KEKs). Neither Parent alone can clone a Child, forge kinship, or recover a lost Child's keys.
    - **Per-Child Mutated Encoding (Sibling Isolation):** Each seeding mutates the key derivation and internal blob/wire encoding uniquely for that specific `(Parent A, Parent B, Child_i)` triad (`codec_seed_i`). Only the Child and its two Parents can reverse or reconstruct that encoding—even **Siblings from the exact same two Parents** cannot decode each other's blobs, inspect each other's wire framing, or impersonate each other to the Parents.
    - **Kinship-Only Panic Disarming:** Panicked/locked family chips cannot be disarmed by the host OS—only via mutually authenticated physical challenge-response + signed one-time `DISARM` tokens from both Parents (or a configured $M$-of-$N$ family quorum), balancing strict zero-single-point-of-failure security with zero-lockout recovery.
    - **Lineage ("DNA of Trust") Superpowers:** Enables precision blast-radius quarantine across descendants of a suspect ancestor (mirroring **CR-013's `graph_skeleton`**), offline zero-CA mutual trust between never-met family chips, inherited scoped permissions by parent pairing, and generational "hybrid vigor" upgrades (pairing older silicon with newer PQC silicon for seamless hardware migration).
- **`ssh-manager` Phase 2/3 Seam:** Keep the `SealService` contract and LMDB `identities` schema versioned and opaque (`(wrapped_blob, payload) -> (result, optional_rotated_blob)`) so Apple Secure Enclave, TPM 2.0, FIDO2 keys, and this custom hardware vault are interchangeable backends.

### CR-016 — Reusable Platform-Agnostic Makefile SemVer & Auto-Build-Number (`tools/semver/`)
- **Goal:** Provide a zero-dependency, POSIX-portable SemVer + build-number manager (`vMAJOR.MINOR.PATCH+BUILD`, starting at `v0.0.1`, `build=0`) that drops cleanly into any project regardless of programming language.
- **Rules:**
  - `major`, `minor`, and `patch` are manually triggered via `Makefile` targets (`version-bump-patch`, `version-bump-minor`, `version-bump-major`); **no decrement allowed**.
  - Incrementing any SemVer component resets lower SemVer components and `build` to `0`.
  - Every `Makefile` build automatically increments `build` by `+1` within the same SemVer.
  - Managed state file (`.semver.state`) is **never manually edited** — guarded by an integrity SHA-256 checksum and monotonic verification against git history.

### CR-017 — Dynamic 3× LMDB Capacity Estimation, Online Growth & Compaction
- **Goal:** Right-size LMDB environments during `init` (`3×` expected footprint of imported SSH configs + indexes/snapshots, page-aligned with a minimum floor) while preserving sparse/on-demand physical disk allocation (`data.mdb` only allocates written pages).
- **Online Growth & Compaction:**
  - Record live `mapsize`, `used_bytes`, and `utilization_pct` in `state.lmdb` and surface in `doctor` / `ssh-manager-diag db`.
  - Automatically grow `mapsize` (`2×`, capped by `domain/storage.max_mapsize_bytes`) when utilization reaches `resize_threshold_pct` (`75%`) or a write hits `MDB_MAP_FULL`; `MDB_RDONLY` readers transparently recover from `MDB_MAP_RESIZED` via `env.SetMapSize(0)`.
  - Provide `ssh-manager db compact` using `MDB_CP_COMPACT` with atomic verified swap.

---

## `v0.0.2` Release Gate — User Real-World Acceptance Objectives
Before manually promoting `v0.0.1` → `v0.0.2`, verify the complete rendered `~/.ssh/config` (merging all `Include`d files) against live remotes:
1. **UAT-01:** Interactive `ssh <host>` terminal sessions succeed across two remotes using **`IdentityFile` only**, **OpenSSH `ssh-agent`**, and **1Password `IdentityAgent`**.
2. **UAT-02:** A managed SSH tunnel (`LocalForward`) configured in `ssh-manager`'s rendered config forwards a local port to a firewalled remote's `localhost:3306`, allowing a local MariaDB client to connect.
3. **UAT-03:** Multi-hop **`ForwardAgent`** works cleanly from remote A to remote B using keys loaded in **both** OpenSSH `ssh-agent` and 1Password `IdentityAgent`.
