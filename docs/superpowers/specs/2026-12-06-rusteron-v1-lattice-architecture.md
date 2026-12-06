# `rusteron v1.0` — Proof-Carrying Reality Lattice Architecture (Subtractive $\delta S = 0$ Spec)

**Date:** 2026-12-06  
**Repository:** `/home/null/Documents/rusteron`  
**Status:** Round-3 Convergence Hardening (0 CRITICAL across all 4 Atlas critics; closing final 7 HIGH seam/correctness/security items toward 0 CRITICAL / 0 HIGH)

---

## 1. Essence (One Substance, Zero Bloat, Zero New Crates)

`rusteron v1.0` inverts the dependency arrow so *any* intelligence (`agy`, Claude, Codex, `atlas-orchestrator`, CI, humans) plugs *into* `rusteron` — with zero `.git/` requirement and zero new Cargo crates:

- **One immutable object (`StateNode`)** stored directly under `<workspace>/.rusteron/{HEAD, LOCK, objects/<id>.json, .gitignore}` (`0700` dir, `0600` files, `.rusteron/.gitignore` = `*\n`).
- **One diff representation (`WorkspaceDiff` / `FileChange`)** — directly `Serialize`/`Deserialize`, reversible via `WorkspaceDiff::invert()` (true involution including Unix file modes!). No parallel `StoredDiff` AST.
- **One evaluation law (`probe := W ⊕ Δ`)** — `crystallize`, `relax`, and `verify` ALL reconstruct `probe` as a fresh CoW clone of `W` patched with `Δ` before evaluating `T(probe)`. This eliminates gitignored split-reality, `work/` pollution, multi-step `Tension` side-effect leaks, and untrusted session caches in one primitive.
- **One commit gate (`gate::commit_transition`)** shared by `crystallize` and `relax`.

*(Honest scope note: `open` / `mode = "direct"` provide cooperative scratchpad isolation; full capability separation — `Network ∩ Exec = ∅` — is guaranteed strictly by `mode = "patch"` + `[tension] offline = true, sandbox = true`.)*

---

## 2. Core Laws & Frozen Contracts

### 2.1 `src/world.rs` & `src/config.rs` (Single Source of Truth for `W` and `H(I)`)
- **Shared `WalkBuilder` helper:** unconditionally prunes `.git` and `.rusteron`; sets `.hidden(false)`, `.git_ignore(true)`, `.git_global(false)`, `.git_exclude(false)`, `.ignore(false)`, `.parents(false)`, `.require_git(false)`.
- **`list_tracked_files(root)`:** uses the shared walker AND always force-includes `rusteron.toml` if present on disk (even if gitignored). Rejects non-UTF-8 relative paths explicitly.
- **`merkle_hash(root)`:** deterministic `blake3` over sorted `list_tracked_files(root)` using fixed-width `u64` little-endian length-prefixing for every field (`len(rel)||rel||tag||mode||len(payload)||payload`, where `tag = b'F'` + Unix `mode & 0o777` for regular files and `tag = b'L'` + `read_link` target for symlinks) — ensuring `chmod +x` changes `merkle_hash(W)` and eliminating NUL-delimiter structural collisions.
- **`FieldConfig.protect: Vec<PathBuf>`** (deserialized from `Vec<String>` in `rusteron.toml`, validated via `normalize_protect_pattern`):
  - `pub fn normalize_protect_pattern(pat: &str) -> Result<PathBuf>`: strips trailing `/` only; requires at least one `Component::Normal` and **rejects** `""`, `.` / `./`, leading `/`, `..`, `\`, NUL, and glob metacharacters (`*`, `?`, `[`, `{`).
  - `pub fn matches_protected_prefix(rel: &Path, protect: &[PathBuf]) -> bool`: component-wise `rel.starts_with(p)`.
- **`pub fn law_hash(root: &Path, protect: &[PathBuf]) -> Result<String>`:** domain-tagged, length-delimited `blake3` over raw bytes (no TOML parse!):
  1. `b"TOML"`: `rusteron.toml` (`MISSING` tag if absent so unit tests without `rusteron.toml` pass; `Err` if symlink!).
  2. `b"IGN"`: every `.gitignore` found by the shared walker (pruning `.git` & `.rusteron` and ignoring gitignored cache dirs like `.pytest_cache/`; `Err` if symlink!).
  3. `b"PROT"`: every path in `list_tracked_files(root)` matching `matches_protected_prefix` (`Err` if symlink!).

### 2.2 `src/collapse.rs` (Single Reversible `WorkspaceDiff` + Transactional Collapse)
- **`FileChange`** (directly `Serialize`/`Deserialize` using a ~20-LOC internal UTF-8-or-hex `#[serde(with = "bytes_codec")]`, zero new crates):
  - `Added { path: PathBuf, bytes: Vec<u8>, mode: Option<u32> }`
  - `Modified { path: PathBuf, old_bytes: Vec<u8>, new_bytes: Vec<u8>, old_mode: Option<u32>, new_mode: Option<u32> }`
  - `Deleted { path: PathBuf, bytes: Vec<u8>, mode: Option<u32> }`
- **`compute_diff(base, candidate, filter_files)`:**
  - Rejects added, modified, **and deleted** symlinks.
  - Emits `Modified` whenever `old_bytes != new_bytes || old_mode != new_mode`.
  - For `(in_base = true, in_cand = false)`: inspect `fs::symlink_metadata(&candidate.join(&rel))` — emit `Deleted` on `ErrorKind::NotFound` OR `Ok(m) if m.is_dir()` (so replacing tracked file `foo` with dir `foo/bar.txt` properly emits `Deleted("foo")`), `bail!` on symlink, and skip only when `m.is_file()` (kept file newly gitignored via `--amend-law`).
- **`WorkspaceDiff::invert(&self) -> WorkspaceDiff`:** exact involution (`Added <-> Deleted` preserving `mode`; `Modified` swaps `(old_bytes, new_bytes)` and `(old_mode, new_mode)`).
- **`pub fn validate_diff(diff: &WorkspaceDiff, allow_law_files: bool, protect: &[PathBuf]) -> Result<()>`** (100% stateless — zero `root: &Path`, zero historical `.gitignore` paradox; same component rules also enforced in `validate_patch_path`):
  - Requires non-empty relative valid-UTF-8 paths with **every** component strictly `Component::Normal` (rejecting empty, absolute, `..`, `.` / `./` `Component::CurDir`, `Prefix`, `\`, NUL), rejects duplicate paths, and always rejects `.git` and `.rusteron`.
  - Unless `allow_law_files`, rejects `rusteron.toml`, any `.gitignore`, and any path matching `matches_protected_prefix(rel, protect)`.
- **Transactional `apply_diff_atomic`:**
  - Keeps the existing 4-arg public signature `apply_diff_atomic(target, diff, expected_base_hash, current_hash_fn)` (delegating with `allow_law_files = false, protect = &[]`) and adds `pub fn apply_diff_atomic_checked(target, diff, expected_base_hash, allow_law_files, protect, current_hash_fn)` (test fault-injection hook stays private inside `mod tests`, never exported).
  - Calls `validate_diff` and `ensure_no_symlink_in_path` on `Added`, `Modified`, **and `Deleted`**.
  - Executes `Deleted` deepest-first (pruning newly emptied parent dirs up to `target`) **before** `Added`/`Modified` (eliminating `EISDIR` on file↔dir swaps).
  - Writes temp files via `OpenOptions::new().write(true).create_new(true)` with `pid + atomic_counter` nonce; applies `mode` on `Added` and `Modified`.
  - **All-or-Nothing Rollback:** records pre-mutation descriptors (`Existed { bytes, perms }` vs `Absent`, plus `created_dirs`) in memory; on any mid-batch I/O error, reverses `Added`/created dirs and restores `Modified`/`Deleted` via temp-file + `set_permissions` + `rename` (attaching any rollback error to the returned `Err`).

### 2.3 `src/tension.rs` & `src/oracle.rs` (Safe Env Hygiene, Symlink Guard & Monotonic Isolation)
- Strip secret-shaped env vars (`*_KEY`, `*_SECRET`, `*_TOKEN`, `*_PASSWORD`, `*_PASS`, `*_CREDENTIAL*`, `*_AUTH*`, `AWS_*`, `OPENAI_*`, `ANTHROPIC_*`, `GEMINI_*`, `GITHUB_*`, `GH_*`) **before** setting `TMPDIR` (preserving `LC_ALL`, `LD_LIBRARY_PATH`, `VIRTUAL_ENV`, `NODE_PATH`, `GOPATH`, `NIX_*`, etc., so all real toolchains work seamlessly).
- Redact `stdout_tail` and `stderr_tail` via `oracle::redact_secrets`.
- `TensionIsolation::join(&self, other: &Self) -> Self` (`offline: self.offline || other.offline`, `sandbox: self.sandbox || other.sandbox`).
- In `src/oracle.rs`: skip symlinks (`fs::symlink_metadata(&full)?.file_type().is_symlink()`) inside `build_patch_projection` so external symlinks are never dereferenced to a networked patch oracle, and match optional whitespace around `=`/`:` (`KEY = val`) in `redact_secrets`.

### 2.4 `src/cow.rs` (Single Cache Dir Helper + Safe Pure-Rust CoW)
- `pub fn resolve_cache_dir(source: &Path, subdir: &str) -> Result<PathBuf>` (keeps `resolve_cache_root` delegating to `"runs"` and private `_with_base` for unit tests): prefers same-`st_dev` `${XDG_CACHE_HOME:-$HOME/.cache}/rusteron/<subdir>`; fallback uses `std::env::temp_dir().join(format!("rusteron-{uid}")).join(subdir)` created `0700` and verified `uid == getuid() && !is_symlink` (zero multi-user `/tmp` DoS!).
- `pub fn clone_tree_cow(src: &Path, dst: &Path) -> Result<()>`: skips `.rusteron` entries and copies symlinks **non-dereferencing** via `symlink_metadata`/`read_link`/`unix::fs::symlink` (preserving compatibility with `tests/v031_closure_proof.rs` and Python `.venv/` / Nix workspaces!).

### 2.5 `src/lattice.rs` *(new — pure receipt store, zero `cow`/`tension` execution)*
```rust
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateNode {
    pub schema_version: u32,                    // 1
    pub id: String,                             // blake3(canonical_bytes(self))
    pub parent: Option<String>,                 // previous HEAD iff HEAD.world_after == world_before (else None = new epoch)
    pub world_before: String,                   // merkle_hash(W_before)
    pub world_after: String,                    // merkle_hash(W_after)
    pub law_before: String,                     // law_hash(W_before, protect_before)
    pub law_after: String,                      // law_hash(W_after, protect_after)
    pub energy_before: u64,
    pub energy_after: u64,
    pub failing_before: Vec<(String, String)>,  // sorted (name, run)
    pub failing_after: Vec<(String, String)>,   // sorted (name, run)
    pub delta: WorkspaceDiff,                   // single reversible Δ; Δ⁻¹ = delta.invert()
    pub timestamp_ms: u128,
}
```
- `StateNode::canonical_bytes(&self) -> Vec<u8>`: deterministic length-prefixed binary preimage of all fields except `id` (immune to JSON whitespace/key ordering).
- `StateNode::seal(mut self) -> Self` computes `self.id`.
- `StateNode::passed_preserved(&self) -> bool`: `failing_after.iter().all(|f| failing_before.contains(f))` (derived, never forged!).
- `LatticeStore::open(ws)` ensures `.rusteron/` (`0700`), `.rusteron/objects/` (`0700`), and `.rusteron/.gitignore` (`*\n`), rejecting symlinks along `.rusteron/*`.
- `lock_exclusive(&self) -> Result<File>` uses Rust std `File::lock()` on `.rusteron/LOCK` (zero new crates!).
- `head()`, `set_head(Option<&str>)` (atomic temp+rename, unlinks `HEAD` on `None`), `write_object(&StateNode)` (`0600` atomic temp+rename), `remove_object(&id)`, `load(&id_or_prefix)` (validates `^[0-9a-f]{64}$` or unique hex prefix `>= 8` chars, verifies `node.id == filename_id` and `blake3(canonical_bytes) == node.id` and `validate_diff(&node.delta, node.law_before != node.law_after, &[])`), `log(limit)` (cycle-safe visited set).

### 2.6 `src/session.rs` *(new — minimal cooperative CoW session lease)*
- `SessionManifest { schema_version: 1, id: String, workspace: PathBuf, base_hash: String, law_hash: String, created_ms: u128 }` (no spoofable `initial_energy`, `initial_failing`, `branch_dir`, or dead-on-arrival `pid`!).
- Session ID: 16 bytes from `/dev/urandom` -> 32 lowercase hex chars; validated against `^[0-9a-f]{16,64}$`. Path always derived as `resolve_cache_dir(ws, "sessions")?.join(&id)`; `work_dir = session_dir.join("work")`; verifies `session.workspace == fs::canonicalize(ws)`.
- `open(ws)` clones `W -> work/` first, then computes `base_hash` and `law_hash` **from `work/`** (consistent snapshot!).
- `list(ws)`, `load(ws, id)`, `lock_session(&session_dir)` (`File::lock()` on `session.lock`), `discard(ws, id)`, `gc(ws, max_age_secs)` (scans both XDG and temp fallback roots for `sessions/` AND `runs/`, reaping unlocked entries via `File::try_lock()` whose workspace is missing or age exceeds `max_age_secs`).

### 2.7 `src/field.rs` (Unified `law_hash` + Strict `W ⊕ Δ` Probe)
- `FieldParams` gains `#[derive(Default)]` and `pub protect: Vec<PathBuf>` (5 unit tests updated with `..Default::default()`, and `src/main.rs` updated in Wave 0 to keep Wave 2 isolated builds green!).
- `has_protected_tampering(base, candidate, protect)` compares `world::law_hash(base, protect) != world::law_hash(candidate, protect)` (returning `true` on `Err` — fail-closed, deleting `collect_gitignore_map`).
- **Strict `probe := W ⊕ Δ` evaluation:** after `oracle.relax` succeeds and `has_protected_tampering` is false, compute `diff_from_ws = compute_diff(workspace, branch.path(), filter_files)` (rejecting empty `diff_from_ws` on ALL modes, including non-tunneling steps!). Then reconstruct `clean_branch := cow.spawn(workspace, ...)` patched with `diff_from_ws` via `apply_diff_atomic_checked`, evaluate `T` on a disposable clone of `clean_branch` (so neither gitignored oracle edits nor Step-`k` `Tension` side-effects can ever spoof `T` or leak into Step-`k+1`!), and carry `clean_branch` forward to Step `k+1`.
- `RelaxOutcome::Converged` and `RelaxOutcome::Stalled` return `failing_after: Vec<(String, String)>` (tracking `best_failing` alongside `best_energy`/`best_diff` for `Stalled`) so `main.rs` feeds directly into `gate::commit_transition` with guaranteed `W ⊕ Δ` consistency.

### 2.8 `src/gate.rs` *(new — ONE Transition Gate for `crystallize`, `relax`, `revert`, `verify`)*
- **Typed Gate Outcomes:** `crystallize_session`, `revert_head`, and `verify_node` return `Result<GateOutcome>` (or `Result<std::process::ExitCode>`) separating gate rejection / tamper / mismatch / declined `[N]` (**exit `1`**) from usage / config / invalid ID / dirty workspace / isolation `Err` (**exit `2`**), so `main.rs` never maps exit-`1` outcomes into exit `2`.
- **`pub fn commit_transition(...) -> Result<StateNode>`:**
  - Called by both `crystallize` and `relax` **after** any interactive `[y/N]` prompt (never holds `LOCK` during `stdin`!).
  - Enforces `law_before == law_after || allow_amend_law`, `(!has_regression_on_shared_invariants) && (energy_after < energy_before || (energy_before == 0 && energy_after == 0) || law_changed)`, `!delta.is_empty()`, and `validate_collapse_mode(mode, strict_decrease && !law_changed)`.
  - Acquires `.rusteron/LOCK`, verifies `merkle_hash(W) == base_hash`, determines `parent = head if head.world_after == base_hash else None` (clean new epoch after out-of-band edits!).
  - Executes `apply_diff_atomic_checked(W, &delta, ...)`, computes `world_after = merkle_hash(W)`, seals `StateNode`, writes `objects/<id>.json` (`0600`), updates `HEAD` atomically — on object/HEAD write error, rolls back `W` via `delta.invert()` and removes any written object file!
- **`pub fn crystallize_session(...) -> Result<ExitCode>`:**
  - Locks `session.lock`, verifies `merkle_hash(ws) == session.base_hash`.
  - Computes `Δ = compute_diff(ws, &work_dir, list_tracked_files)` (rejects empty `Δ` with exit `1`).
  - Checks `law_changed = (law_before != law_after)` using `ws/rusteron.toml` (`law_before`) and `work_dir/rusteron.toml` (`law_after`). Without `--amend-law`, rejects `law_changed` (exit `1`).
  - Resolves `mode = collapse_override.unwrap_or(cfg.field.collapse)`. Rejects `Auto` whenever `law_changed || amend_law` (exit `2`).
  - **Pre-Exec Gate for modified `rusteron.toml`:** if `Δ` modifies `rusteron.toml`, refuses non-interactive `--collapse never` (exit `2` — zero pre-confirmation RCE!), shows full `rusteron.toml` diff, and requires `[y/N]` to authorize running `T(probe)` (and floors `probe`'s `[tension]` with `W`'s `cfg.tension.join(&probe_cfg.tension)` so `W'` can never downgrade isolation!).
  - **Unified `W ⊕ Δ` Evaluation:** measures `T_before` on a clean CoW clone of `W` (`probe_before`), and measures `T_after` on `probe_after := clone_tree_cow(W)` patched with `Δ`!
  - Acceptance predicate: `(!has_regression_on_shared_invariants) && (T_after < T_before || (T_before == 0 && T_after == 0) || law_changed)` with `validate_collapse_mode(mode, T_after < T_before && !law_changed)`.
  - For `--collapse never`: prints diff + tension summary, keeps session open, returns exit `0`. For `Ask`: **always** displays `render_unified_diff(&Δ)` + `T_before -> T_after` and prompts `[y/N]` before calling `commit_transition` (Pre-Exec only authorized executing `T(probe)`, never collapsing arbitrary non-`rusteron.toml` changes!). On `y`/`Auto`, calls `commit_transition` and removes session!
- **`pub fn revert_head(...) -> Result<ExitCode>`:**
  - Defaults collapse mode to `Ask` (never inherits `Auto` from `rusteron.toml`; rejects `Auto` with exit `2`).
  - Loads `HEAD` (requires target `id == HEAD` if `[id]` given), runs `verify_integrity`, verifies `merkle_hash(ws) == node.world_after`. Requires `--amend-law` if `node.law_before != node.law_after`.
  - Prints inverse diff `Δ⁻¹`: for `Never` returns exit `0` cleanly; for `Ask` prompts `[y/N]` before acquiring `LOCK` (returning exit `1` if declined!).
  - Under `LOCK`: applies `node.delta.invert()` via `apply_diff_atomic_checked`, atomically sets `HEAD = node.parent` (rolling back `W` if `set_head` fails!), and returns exit `0`.
- **`pub fn verify_node(...) -> Result<ExitCode>`:**
  - Loads `HEAD` (exit `2` if no `HEAD` and no `[id]`), requires target `id` to be reachable in `HEAD`'s contiguous parent chain (`cur.world_before == prev.world_after`), verifies `merkle_hash(ws) == HEAD.world_after` (exit `2` if workspace dirty).
  - Walks backward from `HEAD` inside a disposable CoW clone applying `delta.invert()` and verifying each intermediate `merkle_hash` to reconstruct `W_after` and `W_before` (verifying `world_before`, `world_after`, `law_before`, `law_after`, and transition legality: non-empty `delta`, `passed_preserved` for non-`AmendLaw`, `energy_after < energy_before` when `energy_before > 0` and non-`AmendLaw`).
  - Replays `T(W_before)` and `T(W_after)` in separate disposable CoW clones using each tree's own `rusteron.toml` floored with `active_cfg.tension.join(&probe_cfg.tension)` — **requiring `offline && sandbox` unless `--allow-unsafe-replay` is passed** (closing untrusted-repo replay RCE!).
  - Asserts replayed `energy_before`, `energy_after`, `failing_before`, and `failing_after` match the receipt identically (returns `Ok(ExitCode::from(1))` on any mismatch or tampering; `Err` -> exit `2` on invalid ID / dirty workspace / missing isolation).

---

## 3. Compile-Safe `atlas-weave` Wave DAG (100% File-Disjoint)

| Wave | Files Owned | Deliverable |
|---:|---|---|
| **0 (Foundation)** | `src/lib.rs`, `src/world.rs`, `src/config.rs`, `src/tension.rs`, `src/oracle.rs`, plus compiling placeholders `src/lattice.rs`, `src/session.rs`, `src/gate.rs` and `..Default::default()` / `, ..` forward-compat in `src/main.rs` | `WalkBuilder` `.ignore(false)`/`.parents(false)`, length-prefixed `merkle_hash` with Unix mode, `normalize_protect_pattern`, `matches_protected_prefix`, `law_hash`; `FieldConfig.protect`; `TensionIsolation::join` + secret env-var scrub + tail redaction; `oracle.rs` symlink skip + whitespace `=`/`:` redaction; compiling placeholders & `main.rs` compat |
| **1 (Parallel)** | `src/collapse.rs` | `FileChange` with `mode` (`old_mode`/`new_mode` on `Modified`), internal hex/UTF-8 serde codec, `WorkspaceDiff::invert()`, `validate_diff` & `validate_patch_path` strict `Component::Normal`, `compute_diff` `symlink_metadata` file->dir swap, `Deleted` symlink guard & deepest-first ordering, All-or-Nothing transactional rollback |
| **1 (Parallel)** | `src/cow.rs` | `resolve_cache_dir` (`rusteron-{uid}` `0700` fallback), `pub fn clone_tree_cow` (skips `.rusteron`, copies symlinks non-dereferencing) |
| **2 (Parallel)** | `src/lattice.rs` | `StateNode`, `canonical_bytes`, `seal`, `passed_preserved`, `LatticeStore` (`.rusteron/{HEAD,LOCK,objects/,.gitignore}`, `0700`/`0600`, `load`, `log`, `verify_integrity`) |
| **2 (Parallel)** | `src/session.rs` | `SessionManifest`, CSPRNG 32-hex IDs, `session.lock`, `open`, `load`, `list`, `discard`, `gc` (both XDG & temp roots, `sessions/` & `runs/`) |
| **2 (Parallel)** | `src/field.rs` | `FieldParams { protect, ..Default }`, `has_protected_tampering -> world::law_hash`, strict `W ⊕ Δ` CoW branch probe + non-empty `Δ` check, `failing_after` in `RelaxOutcome` |
| **3 (Root)** | `src/gate.rs`, `src/main.rs` | `commit_transition`, `crystallize_session`, `revert_head`, `verify_node` (all returning `Result<ExitCode>`); CLI (`open [--json]`, `sessions`, `crystallize`, `discard`, `gc`, `log`, `revert`, `verify`) + `relax` wired to `commit_transition` |

---

## 4. CLI & Exit-Code Contract

```text
rusteron open [--json]
rusteron sessions
rusteron crystallize <id> [--collapse ask|auto|never] [--amend-law]
rusteron discard <id>
rusteron gc [--max-age-secs 86400]
rusteron log [--limit 20]
rusteron revert [id] [--amend-law] [--collapse ask|never]
rusteron verify [id] [--allow-unsafe-replay]
```

**Exit codes:** `0` = success/verified/equilibrium; `1` = gate rejected (`T`, Pareto, `H(I)` tamper, empty `Δ`, declined `[N]`, `verify` mismatch/tamper); `2` = invalid usage/config/ID, dirty workspace, forbidden `Auto`/non-interactive law-amend, or isolation failure.

---

## 5. Acceptance Proofs (All Must Pass Alongside 46 Existing Tests)

1. **Zero Regression & Self-Hosting:** All 46 existing tests pass unchanged; `cargo clippy --all-targets -- -D warnings` clean; zero new crates; `rusteron status` passes on `/home/null/Documents/rusteron`.
2. **All-or-Nothing Rollback:** OS write failure on file #2 of a 2-file diff restores file #1's exact bytes and Unix mode; `HEAD` and `objects/` stay clean.
3. **Unitarity (`revert`):** In a repo with NO `.git/`, `open → edit (binary + chmod +x) → crystallize → revert` restores exact `merkle_hash(W)` and file permissions.
4. **Ruler Freeze (`protect = ["tests/"]`):** Editing `tests/a.rs` fails both `relax` and `crystallize` even at `T' = 0`; `protect = ["tests/**"]` and `protect = ["./tests/"]` fail config validation (exit `2`); `--amend-law --collapse auto` and `--amend-law --collapse never` (when `rusteron.toml` changed) fail exit `2`.
5. **Unified `W ⊕ Δ` & Replay Verification:** Editing a gitignored file in `$W_PRIME` cannot spoof `T' = 0`; pure shell edit → `crystallize` → `log` → `verify` passes; tampering `objects/<id>.json` fails `verify` with exit `1`.
6. **Security Proofs:** Session/node ID traversal (`../../x`) rejected (exit `2`); crafted `WorkspaceDiff` with `/abs`, `..`, `.git/hooks`, or existing symlink rejected; `verify` refuses unsandboxed replay without `--allow-unsafe-replay`.
