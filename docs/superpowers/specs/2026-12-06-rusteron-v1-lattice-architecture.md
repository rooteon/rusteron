# `rusteron v1.0` — Proof-Carrying Reality Lattice Architecture (Atlas 4-Critic Hardened)

**Date:** 2026-12-06  
**Repository:** `/home/null/Documents/rusteron`  
**Status:** Hardened Architecture Spec — Audited by Atlas `correctness-critic`, `security-critic`, `code-quality-critic`, and `integration-critic` (all CRITICAL/HIGH findings resolved below)

---

## 1. Architectural Shift (From `v0.3.2` Tool to `v1.0` Universal Substrate)

In `v0.3.2`, `rusteron` acts as a driver calling an oracle (`agy`/`cmd`) and relying on `git` for history. **`rusteron v1.0` inverts the dependency arrow** so *any* intelligence (`agy`, Claude, Codex, `atlas-orchestrator`, CI, humans) plugs *into* `rusteron`:

- `rusteron` becomes a standalone **Proof-Carrying Reality Lattice** (zero `.git/` requirement, zero new Cargo crates) built around **one immutable content-addressed object (`StateNode`)**, **one shared Transition Gate (`gate::commit_transition`)**, and **four universal operations (`open`, `crystallize`, `discard`, `log`/`revert`/`verify`)**.
- Existing `rusteron relax` continues to run its multi-step/parallel/tunneling loop (`field::run_relaxation_with_initial`) cleanly and delegates final commit + receipt persistence to the **exact same `gate::commit_transition`** used by `crystallize` (zero duplicated collapse gates, 100% compatibility with all 46 existing tests!).

---

## 2. Hard Invariants & Resolved Adversarial Threats

Every threat surfaced by the 4 isolated Atlas critics (`C1–C5`, `H1–H6`, `SEC-01–SEC-10`, `Q1–Q11`, `S1–S8`) is closed by contract:

1. **Honest Proof Semantics (`Equilibrium Receipt`):** `StateNode` is a tamper-evident, content-addressed `blake3` receipt whose truth is **independently replayable** via `rusteron verify [id]`.
2. **Single Reversible `StoredDiff` (No 4× Duplication, Binary-Safe, Zero New Crates):** `StateNode` stores ONE canonical `delta: StoredDiff` (sorted unique relative UTF-8 paths; `StoredBytes::Utf8(String) | StoredBytes::Hex(String)` with a ~20-LOC internal hex codec; Unix `mode: Option<u32>` preserved on `Added`/`Modified`/`Deleted`). `inverse` (`Δ⁻¹`) is derived deterministically in memory via `WorkspaceDiff::invert()`.
3. **Single Source of Truth for Ruler Freeze (`world::law_hash`):**
   - `WalkBuilder` in `src/world.rs` sets `.ignore(false)` and `.parents(false)` (closing `.ignore` and parent-directory drift between `W` and `~/.cache/rusteron/...`) and always force-includes `rusteron.toml` (even if gitignored).
   - `[field] protect = [...]` uses **normalized path-component prefixes** (`"tests/"`, `"specs/"`). `RusteronConfig::validate()` rejects `""`, leading `/`, `..`, `\`, NUL, and glob metacharacters (`*`, `?`, `[`, `{`) so patterns like `"tests/**"` can never silently fail open!
   - `world::law_hash(root, protect)` hashes domain-tagged, length-delimited records for: (a) `rusteron.toml` (rejecting symlinks), (b) `.gitignore` files in non-ignored directories (so `.pytest_cache/.gitignore` never false-trips), and (c) all tracked files matching `matches_protected_prefix` (rejecting symlinks). `field::has_protected_tampering` delegates directly to `world::law_hash` (deleting duplicate directory walkers).
4. **Strict ID, Path, Symlink & Secret Security:**
   - `StateNode` IDs (`HEAD`, `parent`, CLI `[id]`) MUST match `^[0-9a-f]{64}$` (or unique hex prefix `>= 8` chars resolved only inside `objects/`).
   - Session IDs are CSPRNG-generated (`/dev/urandom`, 16 bytes -> 32 lowercase hex chars) and strictly validated against `^[0-9a-f]{16,64}$`. Session paths are ALWAYS derived as `sessions_root.join(&validated_id)` (never trusting `branch_dir` from `session.json`), and `session.workspace` must match canonical active `ws`.
   - `validate_stored_diff(diff, allow_law_files)` runs unconditionally on `StateNode` load AND inside `apply_diff_atomic`: rejects empty/absolute/`..`/NUL/duplicate paths, rejects `.git`/`.rusteron`, rejects `rusteron.toml`/`.gitignore`/`protect` unless `allow_law_files`, rejects ignored paths, and rejects symlink creation/modification/deletion.
   - `apply_diff_atomic` checks `ensure_no_symlink_in_path` on `Added`, `Modified`, **AND `Deleted`**, uses `OpenOptions::new().write(true).create_new(true)` with a unique nonce (no predictable `pid` temp file), runs `Deleted` deepest-first (pruning newly emptied parent dirs) **before** `Added`/`Modified` (eliminating `EISDIR` on file↔dir swaps!), and performs **All-or-Nothing transactional rollback** (restoring pre-mutation bytes + permissions + pruning created dirs on mid-batch I/O failure).
   - `.rusteron/` is created with mode `0700` (`objects/*.json` mode `0600`) and automatically contains `.rusteron/.gitignore` (`*\n`) so `git add -A` never commits lattice receipts; persisting a `StateNode` whose `delta` contains secret patterns (`oracle::redact_secrets` / `.env*` / `*.pem` / `*.key`) fails closed unless `--allow-secret-receipt` is explicitly passed.
   - `evaluate_tension_isolated` clears inherited secret env vars (`env_clear()`, forwarding only safe allowlist `PATH`, `HOME`, `CARGO_HOME`, `RUSTUP_HOME`, `TMPDIR`, `LANG`, `USER`) and redacts `stdout_tail`/`stderr_tail`.
5. **Transactional Locking & Zero Split-Brain (`LOCK`):**
   - Exclusive `flock` on `.rusteron/lattice/LOCK` guards the commit critical section (`re-verify merkle_hash(W) == base_hash` & `HEAD == expected_parent` → write `objects/<id>.json.tmp` → `apply_diff_atomic(W)` → rename `objects/<id>.json.tmp` → atomic `HEAD.tmp -> HEAD`). If `apply_diff_atomic` fails, remove `.tmp`; if `HEAD` rename fails after `W` mutated, roll back `W` with `Δ⁻¹` and remove `.tmp`.
   - `crystallize` acquires an exclusive `flock` on `session.lock`, snapshots `work/` into a disposable CoW probe before computing `world_after`, `Δ`, and running `evaluate_tension_isolated` on the probe (so `work/` stays unpolluted across dry-runs/declines and `world_after` is always computed **before** `T`!).
6. **Pre-Exec Human Gate for `--amend-law`:**
   - If `H(I') != H(I)` without `--amend-law`, reject immediately (exit `1`).
   - With `--amend-law`: resolve `mode = collapse_override.unwrap_or(cfg.field.collapse)` FIRST and **refuse `CollapseMode::Auto`** (exit `2`, whether from CLI or `rusteron.toml`). Display the exact law diff and require interactive `[y/N]` confirmation (for `Ask`) **BEFORE** executing `W'/rusteron.toml`'s invariants (preventing pre-confirmation RCE!), and enforce `W`'s `cfg.tension` (forbidding sandbox downgrade in `W'/rusteron.toml`).

---

## 3. Core Data Contracts (Frozen Signatures for `atlas-weave`)

### 3.1 `src/collapse.rs`
- Keep `apply_diff_atomic(target, diff, expected_base_hash, current_hash_fn)` 4-arg signature unchanged for all existing callers; add `pub fn apply_diff_atomic_with_hook(...)` for transactional rollback testing.
- `FileChange` preserves `mode: Option<u32>` on Unix (`Added`, `Modified`, `Deleted`); reject deleted symlinks in `compute_diff`.
- `pub fn WorkspaceDiff::invert(&self) -> WorkspaceDiff`
- `#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)] pub struct StoredDiff { pub changes: Vec<StoredChange>, pub changed_lines: usize }` (UTF-8 or internal hex `StoredBytes`, zero new crates).
- `pub fn validate_stored_diff(diff: &WorkspaceDiff, allow_law_files: bool, protect: &[String]) -> Result<()>`

### 3.2 `src/world.rs`
- `pub fn normalize_protect_pattern(pat: &str) -> Result<PathBuf>`
- `pub fn matches_protected_prefix(rel: &Path, pat: &str) -> bool` (component-wise `Path::starts_with`)
- `pub fn law_hash(root: &Path, protect: &[String]) -> Result<String>` (domain-tagged `blake3` over `rusteron.toml`, non-ignored `.gitignore`s, and tracked protected files; rejects symlinks on `rusteron.toml` / `.gitignore` / protected paths).

### 3.3 `src/lattice.rs` *(new — pure receipt store, zero `cow`/`tension` exec coupling)*
```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TransitionKind { Relax, Partial, Intent, AmendLaw }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Actor { Agy, Cmd, External, Human }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateNodeDraft {
    pub schema_version: u32,                    // 1
    pub parent: Option<String>,
    pub kind: TransitionKind,
    pub actor: Actor,
    pub world_before: String,
    pub world_after: String,
    pub law_before: String,
    pub law_after: String,
    pub energy_before: u64,
    pub energy_after: u64,
    pub failing_before: Vec<(String, String)>,  // sorted (name, run)
    pub failing_after: Vec<(String, String)>,   // sorted (name, run)
    pub passed_preserved: bool,
    pub isolation: TensionIsolation,            // derives PartialEq, Eq
    pub delta: StoredDiff,
    pub timestamp_ms: u128,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateNode {
    pub id: String,                             // blake3(canonical_bytes(&draft))
    #[serde(flatten)]
    pub draft: StateNodeDraft,
}
```
- `StateNode::canonical_bytes(draft: &StateNodeDraft) -> Vec<u8>` (explicit length-prefixed binary preimage fed into `blake3::Hasher`, never dependent on JSON whitespace).
- `LatticeStore`: `open(ws)`, `lock_exclusive()`, `head()`, `stage_node(&draft)`, `finalize_node(&id)`, `abort_staged(&id)`, `set_head(Option<&str>)`, `load(&id_or_prefix)`, `log(limit)`, `verify_integrity(&node)` (checks `id` format, `canonical_bytes` hash, cycle protection, and `validate_stored_diff`).

### 3.4 `src/cow.rs` & `src/session.rs` *(new)*
- `src/cow.rs`: expose `pub fn resolve_cache_subdir(source: &Path, subdir: &str) -> Result<PathBuf>` (uses `0700` non-symlink dir validation on fallback), `pub fn clone_tree_cow(src: &Path, dst: &Path) -> Result<()>` (skips `.rusteron` and refuses symlinks escaping `canonical_source`).
- `src/session.rs`: `SessionManifest { schema_version: 1, id, workspace, base_hash, law_hash, initial_energy, initial_failing: Vec<(String, String)>, created_ms }`; operations `open`, `load`, `list`, `discard`, `gc(max_age_secs)` (reaps via non-blocking `flock` + TTL or missing workspace, never dead `open` PID!).

### 3.5 `src/gate.rs` *(new — unified Transition Gate shared by `crystallize`, `relax`, `revert`, `verify`)*
- `commit_transition(...)`: acquires `.rusteron/lattice/LOCK`, enforces `validate_collapse_mode` + `amend_law` + secret check + `merkle_hash(W) == base_hash`, stages `StateNode`, executes transactional `apply_diff_atomic(W)`, atomically finalizes `objects/<id>.json` and `HEAD` (with full rollback on `HEAD` failure).
- `crystallize_session(...)`: accepts `(T' < T && passed_preserved)` OR `(T_0 == 0 && T' == 0 && !delta.is_empty() && passed_preserved)` (forbidding `--collapse auto` when `!strict_decrease` or `--amend-law`); evaluates `T'` inside a disposable CoW clone of `work/`; preserves session on `--collapse never` or `[N]` decline, removes session only on committed collapse.
- `revert_head(...)`: targets `HEAD` (or explicit `id == HEAD`), verifies `StateNode` integrity and `merkle_hash(W) == node.world_after`, requires `--amend-law` + non-`auto` if `law_before != law_after`, applies `delta.invert()` transactionally under `LOCK`, and sets `HEAD = node.parent` (deleting `HEAD` if `None`).
- `verify_node(...)`: verifies `StateNode` integrity + contiguous chain from `HEAD` (or direct match if `W == node.world_after` or `W == node.world_before`), reconstructs `W_before` and `W_after` in disposable CoW clones, verifies `merkle_hash` and `law_hash` **before** running `T`, replays `T(W_before)` and `T(W_after)` in separate CoW clones under `node.isolation`, and confirms `energy_before`, `energy_after`, and `passed_preserved`.

---

## 4. File-Disjoint Module Plan (`atlas-weave` Ready)

| Wave | Module(s) | Ownership |
|---:|---|---|
| **0 (Pre-seed)** | `src/lib.rs`, `src/tension.rs` | Export `pub mod lattice; pub mod session; pub mod gate;`; derive `PartialEq, Eq` on `TensionIsolation` + `env_clear()` safe allowlist + redact tails |
| **1 (Parallel)** | `src/collapse.rs` | Transactional rollback `apply_diff_atomic`, `Deleted` symlink guard & deepest-first ordering, Unix `mode` preservation, `WorkspaceDiff::invert`, `StoredDiff` (internal hex codec), `validate_stored_diff` |
| **1 (Parallel)** | `src/world.rs`, `src/config.rs` | `WalkBuilder` `.ignore(false)`/`.parents(false)`, force-include `rusteron.toml`, `normalize_protect_pattern`, `matches_protected_prefix`, `law_hash`; `FieldConfig.protect` + validation |
| **1 (Parallel)** | `src/cow.rs` | `resolve_cache_subdir` (`0700` check), `pub fn clone_tree_cow` (skip `.rusteron`, reject escaping symlinks) |
| **2 (Parallel)** | `src/lattice.rs` | `StateNodeDraft`, `StateNode`, `canonical_bytes`, `LatticeStore` (`LOCK`, `stage`/`finalize`/`abort`, `HEAD`, `log`, `verify_integrity`, `.rusteron/.gitignore`) |
| **2 (Parallel)** | `src/session.rs` | `SessionManifest`, CSPRNG IDs, `session.lock`, `open`, `load`, `list`, `discard`, `gc` |
| **2 (Parallel)** | `src/field.rs` | Add `pub protect: Vec<String>` (`#[derive(Default)]`) to `FieldParams`; replace `has_protected_tampering` with `world::law_hash`; return winning `world_after`/`failing_after` for `gate::commit_transition` |
| **3 (Root)** | `src/gate.rs`, `src/main.rs` | Unified `commit_transition`, `crystallize_session`, `revert_head`, `verify_node`; CLI commands (`open [--json]`, `sessions`, `crystallize`, `discard`, `gc`, `log`, `revert`, `verify`) + `relax` wired to `commit_transition` |

---

## 5. CLI & Exit-Code Contract

```text
rusteron open [--json]                                 # Prints id & W' path (JSON or key=value lines)
rusteron sessions                                      # Lists active open superpositions for workspace
rusteron crystallize <id> [--collapse ask|auto|never]  # Gate: H(I) + Pareto + T -> StateNode -> W
                          [--amend-law]                # Human law change (pre-exec [y/N], forbids auto)
                          [--actor external|human]
                          [--allow-secret-receipt]
rusteron discard <id>                                  # Destroys superposition without touching W
rusteron gc [--max-age-secs 86400]                     # Reaps stale/orphaned unlocked sessions
rusteron log [--limit 20]                              # Prints proven StateNode chain from HEAD
rusteron revert [id] [--amend-law] [--collapse ask|never]
rusteron verify [id]                                   # Cryptographic + isolated CoW T replay proof
```

**Exit codes (consistent across all commands):**
- `0`: Equilibrium / crystallized / reverted / verified / listed cleanly.
- `1`: Gate rejected (`T` not reduced, Pareto regression, `H(I)` tamper, empty `Δ`, user declined `[N]`, or `verify` mismatch).
- `2`: Usage/config error, missing/invalid ID or session, dirty workspace (`merkle_hash` mismatch), forbidden `--collapse auto`, secret-receipt block, or `Landlock`/`unshare` isolation failure.

---

## 6. Hard Acceptance Proofs (All Must Pass Alongside 46 Existing Tests)

1. **Zero Regression:** All 46 existing tests pass unchanged; `cargo clippy --all-targets -- -D warnings` clean; zero new Cargo crates.
2. **All-or-Nothing Collapse:** Simulated I/O failure on file #2 of a 2-file diff restores file #1's exact bytes and Unix mode; `HEAD` and `objects/` stay clean.
3. **Unitarity (`revert`):** In a repo with NO `.git/`, `open → edit (incl. binary + executable mode) → crystallize → revert` restores `merkle_hash(W)` and file permissions identically.
4. **Ruler Freeze (`protect = ["tests/"]`):** Editing `tests/a.rs` fails both `relax` and `crystallize` even at `T' = 0`; `protect = ["tests/**"]` fails config validation (exit `2`, never fails open); `--amend-law --collapse auto` fails exit `2`.
5. **External Agnosticism & Replay Verification:** Pure shell edit in `$W_PRIME` → `crystallize` → `log` → `verify` passes; tampering `objects/<id>.json` fails `verify` with exit `1`.
6. **Security Proofs:** Session/node ID path traversal (`../../x`) rejected (exit `2`); crafted `StoredDiff` with `/abs`, `..`, `.git/hooks`, or existing symlink rejected; plaintext secret in `delta` fails closed unless `--allow-secret-receipt`.
