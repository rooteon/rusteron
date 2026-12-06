# `rusteron v1.0` — Proof-Carrying Reality Lattice Architecture (Subtractive $\delta S = 0$ Spec)

**Date:** 2026-12-06  
**Repository:** `/home/null/Documents/rusteron`  
**Status:** Round-5 Final Convergence Spec (closing all Round-4 HIGH, MEDIUM, and LOW findings across all 4 isolated Atlas critics)

---

## 1. Essence (One Substance, Zero Bloat, Zero New Crates)

`rusteron v1.0` inverts the dependency arrow so *any* intelligence (`agy`, Claude, Codex, `atlas-orchestrator`, CI, humans) plugs *into* `rusteron` — with zero `.git/` requirement and zero new Cargo crates:

- **One immutable object (`StateNode`)** stored directly under `<workspace>/.rusteron/{HEAD, LOCK, objects/<id>.json, .gitignore}` (`0700` dir, `0600` files, `.rusteron/.gitignore` = `*\n`).
- **One diff representation (`WorkspaceDiff` / `FileChange`)** — directly `Serialize`/`Deserialize`, reversible via `WorkspaceDiff::invert()` (true involution including Unix file modes `& 0o777`). No parallel `StoredDiff` AST.
- **One universal CoW probe law (`probe := W` or `W ⊕ Δ`)** — **zero live-`W` invariant execution anywhere in `rusteron`**: `status`, `watch`, `hook-stop`, `relax`, `crystallize`, and `verify` ALL evaluate `T` exclusively inside a disposable CoW clone (which skips `.rusteron/`), and `relax`/`crystallize`/`verify` reconstruct `probe := W ⊕ Δ` from `W` + `Δ`. This eliminates live-`W`/`.rusteron/` tampering, gitignored split-reality, `work/` pollution, multi-step `Tension` side-effect leaks, and untrusted session caches in one primitive.
- **One commit gate (`gate::commit_transition`)** and **one regression predicate (`gate::has_shared_regression`)** shared identically by `crystallize`, `relax`, and `verify`.

*(Honest trust-boundary note: `open` / `mode = "direct"` provide cooperative scratchpad isolation; full capability separation — `Network ∩ Exec = ∅` — is guaranteed strictly by `mode = "patch"` + `[tension] offline = true, sandbox = true`. Note also that `rusteron hook-stop` runs configured invariants automatically on turn end for workspaces containing `rusteron.toml`, so users should enable `[tension] offline = true, sandbox = true` — emitted by default by `rusteron init` on Linux — or only open trusted repos with active hooks; existing `tests/receptor_proof.rs` contracts are preserved.)*

---

## 2. Core Laws & Frozen Contracts

### 2.1 `src/world.rs` & `src/config.rs` (Single Source of Truth for `W` and `H(I)`)
- **Ownership in `src/world.rs`:** owns the shared walker, `list_tracked_files`, `merkle_hash`, `normalize_protect_pattern`, `matches_protected_prefix`, and `law_hash` (called by `src/config.rs` and other modules).
- **Shared `WalkBuilder` helper (`src/world.rs`):** unconditionally prunes `.git` and `.rusteron`; sets `.hidden(false)`, `.git_ignore(true)`, `.git_global(false)`, `.git_exclude(false)`, `.ignore(false)`, `.parents(false)`, `.require_git(false)`.
- **`list_tracked_files(root: &Path) -> Result<Vec<PathBuf>>`:** collects paths into a sorted `BTreeSet<PathBuf>` via the shared walker AND:
  1. Force-includes `rusteron.toml` whenever `fs::symlink_metadata(root.join("rusteron.toml"))` is `Ok(m)` with `m.is_file() || m.file_type().is_symlink()` (catches dangling symlinks, ignores directories, never skipped by `.gitignore`).
  2. For `root` and every non-ignored directory `dir` visited by the walker, inspects `dir.join(".gitignore")` directly via `fs::symlink_metadata` and force-includes it when `m.is_file() || m.file_type().is_symlink()` — ensuring allowlist `.gitignore` files (e.g. `*\n!src/` or listing `.gitignore`) are NEVER skipped by `WalkBuilder`.
  3. Rejects non-UTF-8 relative paths explicitly.
- **`merkle_hash(root: &Path) -> Result<String>`:** deterministic `blake3` over sorted `list_tracked_files(root)` using fixed-width little-endian length-prefixing for every field: `(rel.len() as u64).to_le_bytes() || rel_utf8_bytes || tag_u8 || mode_u32_le || (payload.len() as u64).to_le_bytes() || payload`, where regular files use `tag = b'F'`, `mode = unix_mode & 0o777` (0 on non-Unix), `payload = file_bytes`, and symlinks use `tag = b'L'`, `mode = 0u32`, `payload = read_link_target_bytes` — ensuring `chmod +x` changes `merkle_hash(W)` and eliminating NUL-delimiter structural collisions.
- **`FieldConfig.protect: Vec<PathBuf>`** (in `src/config.rs`, deserialized from `Vec<String>` in `rusteron.toml`, validated via `world::normalize_protect_pattern`):
  - `pub fn normalize_protect_pattern(pat: &str) -> Result<PathBuf>`: strips trailing `/` only; splits raw string on `/` and rejects empty string, empty segments (`//`), `.`, `..`, `\`, NUL, and glob metacharacters (`*`, `?`, `[`, `{`); additionally verifies every `Path::components()` item is strictly `Component::Normal` (so `""`, `"."`, `"./tests/"`, `"tests/."`, `"tests/./a"`, `"/abs"`, `"../x"`, `"tests/**"` all fail).
  - `pub fn matches_protected_prefix(rel: &Path, protect: &[PathBuf]) -> bool`: component-wise `rel.starts_with(p)`.
- **`pub fn law_hash(root: &Path, protect: &[PathBuf]) -> Result<String>` (`src/world.rs`):** domain-tagged, sorted (`BTreeSet`), `u64` LE length-delimited `blake3` over raw bytes (no TOML parse!):
  1. `b"TOML"`: `rusteron.toml` (`MISSING` tag if `NotFound` so unit tests without `rusteron.toml` pass; `Err` if symlink or directory).
  2. `b"IGN"`: every `.gitignore` found by inspecting `root` and every non-ignored directory visited by the shared walker directly via `fs::symlink_metadata` (never skipped by allowlist `*`, sorted into `BTreeSet`; `Err` if any is a symlink).
  3. `b"PROT"`: every path in `list_tracked_files(root)` matching `matches_protected_prefix` (sorted; `Err` if symlink), hashing `(len_u64_le || rel || (mode & 0o777)_u32_le || len_u64_le || bytes)` so `chmod` on a protected script is also caught as `law_changed` (exit `1`).
- **`src/config.rs` hardening:**
  - `RusteronConfig::load(ws)` checks `fs::symlink_metadata(ws.join("rusteron.toml"))` and rejects symlinks before reading.
  - `generate_starter_config(ws)` emits `[tension]\noffline = true\nsandbox = true` when `cfg!(target_os = "linux")`.

### 2.2 `src/collapse.rs` (Single Reversible `WorkspaceDiff` + Transactional Collapse)
- **`FileChange`** (directly `Serialize`/`Deserialize` using a ~20-LOC internal tagged serde codec `#[serde(rename_all = "snake_case")] enum EncodedBytes { Utf8(String), Hex(String) }` -> `{"utf8":"..."}` / `{"hex":"..."}`, unambiguous for any UTF-8 content including strings starting with `"hex:"`, zero new crates):
  - `Added { path: PathBuf, bytes: Vec<u8>, mode: Option<u32> }`
  - `Modified { path: PathBuf, old_bytes: Vec<u8>, new_bytes: Vec<u8>, old_mode: Option<u32>, new_mode: Option<u32> }`
  - `Deleted { path: PathBuf, bytes: Vec<u8>, mode: Option<u32> }`
- **`compute_diff(base, candidate, filter_files)`:**
  - Masks all captured regular-file Unix modes with `& 0o777`.
  - Rejects added, modified, **and deleted** symlinks.
  - Emits `Modified` whenever `old_bytes != new_bytes || old_mode != new_mode`.
  - For `(in_base = true, in_cand = false)`:
    1. First check `fs::symlink_metadata(&base.join(&rel))`: `bail!` if symlink (rejects deleted symlinks).
    2. Call `ensure_no_symlink_in_path(candidate, &rel)?` (rejects any symlinked ancestor directory in `candidate`).
    3. Inspect `fs::symlink_metadata(&candidate.join(&rel))`: emit `Deleted` on `Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory)` (handles BOTH normal deletion and `dir -> file` swaps where `lstat` returns `ENOTDIR`!) OR `Ok(m) if m.is_dir()` (handles `file -> dir` swaps!); `bail!` on symlink or other error; skip ONLY on `Ok(m) if m.is_file()` (kept file newly gitignored via `--amend-law`).
- **`WorkspaceDiff::invert(&self) -> WorkspaceDiff`:** exact involution (`Added <-> Deleted` preserving `mode`; `Modified` swaps `(old_bytes, new_bytes)` and `(old_mode, new_mode)`).
- **`pub fn validate_diff(diff: &WorkspaceDiff, allow_law_files: bool, protect: &[PathBuf]) -> Result<()>`** (100% stateless — zero `root: &Path`, zero historical `.gitignore` paradox; same path rules also enforced in `validate_patch_path`):
  - Requires non-empty relative valid-UTF-8 paths with no empty `/`-split segments, `.`, `..`, `\`, or NUL and **every** `Path::components()` item strictly `Component::Normal`; rejects duplicate paths; always rejects `.git` and `.rusteron`; rejects any `mode` with `m > 0o777` (blocking setuid/setgid/sticky bits).
  - Unless `allow_law_files`, rejects `rusteron.toml`, any `.gitignore`, and any path matching `matches_protected_prefix(rel, protect)`.
- **Transactional `apply_diff_atomic`:**
  - Keeps the existing 4-arg public signature `apply_diff_atomic(target, diff, expected_base_hash, current_hash_fn)` (delegating with `allow_law_files = false, protect = &[]`) and adds `pub fn apply_diff_atomic_checked(target, diff, expected_base_hash, allow_law_files, protect, current_hash_fn)` (test fault-injection hook stays private inside `mod tests`, never exported).
  - Calls `validate_diff` and `ensure_no_symlink_in_path` on `Added`, `Modified`, **and `Deleted`**.
  - Executes `Deleted` deepest-first (pruning newly emptied parent dirs up to `target`) **before** `Added`/`Modified` (eliminating `EISDIR` on bidirectional `file <-> dir` swaps).
  - Writes temp files via `OpenOptions::new().write(true).create_new(true)` with `pid + atomic_counter` nonce; applies `mode & 0o777` on `Added` and `Modified`.
  - **All-or-Nothing Rollback:** records pre-mutation descriptors (`Existed { bytes, perms }` vs `Absent`, plus `created_dirs`) in memory; on any mid-batch I/O error, reverses `Added`/created dirs and restores `Modified`/`Deleted` (calling `fs::create_dir_all(parent)` before restoring pruned `Deleted` parents, then temp-file + `set_permissions` + `rename`, attaching any rollback error to the returned `Err`).

### 2.3 `src/tension.rs` & `src/oracle.rs` (Safe Env Hygiene, Symlink Guard & Secret Redaction)
- **In `src/tension.rs`:**
  - Strip secret-shaped env vars (`*_KEY`, `*_SECRET`, `*_TOKEN`, `*_PASSWORD`, `*_PASS`, `*_CREDENTIAL*`, `*_AUTH*`, `AWS_*`, `OPENAI_*`, `ANTHROPIC_*`, `GEMINI_*`, `GITHUB_*`, `GH_*`) **before** setting `TMPDIR` (preserving `LC_ALL`, `LD_LIBRARY_PATH`, `VIRTUAL_ENV`, `NODE_PATH`, `GOPATH`, `NIX_*`, etc.).
  - Before using `dir.join(".rusteron-tmp")`, inspect `fs::symlink_metadata`: `bail!` if it exists as a symlink or non-directory.
  - Redact `stdout_tail` and `stderr_tail` via `oracle::redact_secrets`.
  - `TensionIsolation::join(&self, other: &Self) -> Self` (`offline: self.offline || other.offline`, `sandbox: self.sandbox || other.sandbox`).
- **In `src/oracle.rs`:**
  - In `build_patch_projection` (preserving infallible `-> Projection` signature): `let Ok(meta) = fs::symlink_metadata(&full) else { continue; }; if meta.file_type().is_symlink() { continue; }` so external symlinks are never dereferenced to a networked patch oracle.
  - In `redact_secrets(input: &str) -> String`:
    - Redact PEM & PGP private key blocks (`-----BEGIN ` + `PRIVATE KEY` through `-----END ` + `PRIVATE KEY`).
    - Tokenize quoted/unquoted keys (`"api_key"`, `'api_key'`, `apiKey`, `privateKey`, `accessKey`, `x-api-key`, `*SECRET*`, `*TOKEN*`, `*PASSWORD*`, `*PASSWD*`, `*CREDENTIAL*`, `*AUTH*`, word-bounded `PASS`/`KEY`) with arbitrary `[ \t]*[:=][ \t]*` delimiters, AND redact indented/block YAML continuation lines (`|`, `>`, or nested map lines) following a matched secret key.
    - Redact case-insensitive `Bearer <val>` / `Basic <val>`, URL userinfo `://user:pass@`, and modern SaaS/PAT token prefixes (`AKIA`, `AIza`, `ghp_`, `gho_`, `ghu_`, `ghs_`, `github_pat_`, `glpat-`, `xoxb-`, `xoxp-`, `sk_live_`, `sk_test_`, `sk-ant-`, `sk-proj-`; never bare `sk-` which collides with `task-`/`disk-`).
  - In `PatchCmdOracle` & `AgyPatchOracle`:
    - Scrub non-LLM ambient secrets (`AWS_*`, `GITHUB_*`, `GH_*`, `*_PASSWORD`, `*_PASS`, `*_CREDENTIAL*`, `DATABASE_URL`) while keeping LLM provider API keys needed by the oracle CLI.
    - Create `empty_dir` via `DirBuilderExt::mode(0o700)` (`create_dir`, NOT `create_dir_all`, with `pid + atomic_counter + 8 random hex bytes from /dev/urandom` inside `temp_dir()`) for race-free `0700` isolation.
    - In `AgyPatchOracle::build_command_args`, strip `--disable-slash-commands`, `--mode` together with its following argument value (any value, not just `accept-edits`), and any `--mode=*` token.

### 2.4 `src/cow.rs` (Single Validated Cache Helper + Per-Branch Locks + Safe Pure-Rust CoW)
- **Single UID helper (zero new crates, Rust 2024 compliant):** `#[cfg(unix)] fn current_uid() -> u32 { unsafe extern "C" { fn getuid() -> u32; } unsafe { getuid() } }` (non-Unix returns `0`).
- **Delete redundant `resolve_cache_root` wrapper**; expose two unified helpers:
  - `pub fn resolve_cache_dir(source: &Path, subdir: &str) -> Result<PathBuf>` (plus private `_with_base` for unit tests): ignores non-absolute `XDG_CACHE_HOME`; prefers same-`st_dev` `${XDG_CACHE_HOME:-$HOME/.cache}/rusteron/<subdir>` (`0700`); fallback uses `std::env::temp_dir().join(format!("rusteron-{}", current_uid())).join(subdir)` created `0700` and verified via `symlink_metadata` that `!is_symlink && uid == current_uid() && (mode & 0o077) == 0`.
  - `pub fn all_cache_roots(subdir: &str) -> Result<Vec<PathBuf>>`: returns all existing, validated (`!is_symlink`, owner/mode checked on temp fallback) XDG and temp fallback directories for `subdir` (single source of truth for `session::gc`).
- **`pub fn clone_tree_cow(src: &Path, dst: &Path) -> Result<()>`:** skips `.rusteron` entries and copies symlinks **non-dereferencing** via `symlink_metadata`/`read_link`/`unix::fs::symlink` (preserving compatibility with `tests/v031_closure_proof.rs` and Python `.venv/` / Nix workspaces).
- **Per-branch lock in `create_superposition`:** acquires an exclusive `File::lock()` on sibling `<run_dir>/<label>.lock` **before** calling `clone_tree_cow(&canonical_source, &branch_dir)` and holds `_lock: File` + `lock_path: PathBuf` inside `SuperpositionGuard`. On `Drop`, removes `branch_dir`, unlinks `lock_path` (safe on Unix while fd is open), then prunes empty `<run_id>` and `<short_hash>` parent dirs up to `runs_root` (guaranteeing `count_dirs_in(runs_root) == 0` after completion and zero live-run deletion by concurrent `gc`).

### 2.5 `src/lattice.rs` *(new — pure receipt store, typed tamper-vs-lookup errors)*
```rust
#[derive(Debug)]
pub enum LatticeError {
    InvalidId(String),
    NotFound(String),
    Tampered(String),
    Io(anyhow::Error),
} // impl Display + std::error::Error (zero new crates)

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
- `StateNode::canonical_bytes(&self) -> Vec<u8>`: deterministic fixed-width LE binary preimage of all fields except `id` (`u32` LE `schema_version`; `u8` tag + optional `u64` LE len + UTF-8 for `parent`; `u64` LE len + UTF-8 for hashes and each `(name, run)`; `u64` LE energies and vec lengths; `u8` variant tag + `u64` LE len + bytes + `u8`/`u32` LE `Option<u32>` modes for each `FileChange`; `u128` LE `timestamp_ms`) — immune to JSON formatting/key order.
- `StateNode::seal(mut self) -> Self` computes `self.id`.
- `StateNode::passed_preserved(&self) -> bool`: `failing_after.iter().all(|f| failing_before.contains(f))` (derived, never forged).
- `LatticeStore::open(ws)` ensures `.rusteron/` (`0700`), `.rusteron/objects/` (`0700`), and `.rusteron/.gitignore` (`*\n`), rejecting symlinks along `.rusteron/*`.
- `lock_exclusive(&self) -> Result<File>` uses Rust std `File::lock()` on `.rusteron/LOCK`.
- `head(&self) -> Result<Option<String>, LatticeError>`: returns `Ok(None)` when absent; validates exact `^[0-9a-f]{64}$` (returning `Err(LatticeError::Tampered(..))` if corrupt).
- `set_head(&self, id: Option<&str>) -> Result<()>` (atomic `0600` temp+rename; unlinks `HEAD` on `None`), `write_object(&self, node: &StateNode) -> Result<()>` (`0600` atomic temp+rename), `remove_object(&self, id: &str) -> Result<()>`.
- `load(&self, id_or_prefix: &str) -> Result<StateNode, LatticeError>`:
  - Invalid hex syntax / prefix `< 8` chars / ambiguous prefix -> `Err(LatticeError::InvalidId(..))`.
  - No matching object -> `Err(LatticeError::NotFound(..))`.
  - Corrupt JSON, `schema_version != 1`, `node.id != filename_id`, `blake3(canonical_bytes) != node.id`, `node.delta.is_empty()`, or `validate_diff(&node.delta, node.law_before != node.law_after, &[])` failure -> `Err(LatticeError::Tampered(..))`.
- `log(&self, limit: usize) -> Result<Vec<StateNode>, LatticeError>` (cycle-safe `HashSet<String>` visited guard).

### 2.6 `src/session.rs` *(new — minimal cooperative CoW session lease)*
- `SessionManifest { schema_version: u32 /* 1 */, id: String, workspace: PathBuf, base_hash: String, created_ms: u128 }` (zero dead `law_hash`, zero spoofable `initial_energy`/`initial_failing`/`branch_dir`/`pid`).
- Session ID: 16 bytes from `/dev/urandom` -> 32 lowercase hex chars; validated against `^[0-9a-f]{16,64}$`. Path always derived as `cow::resolve_cache_dir(ws, "sessions")?.join(&id)`; `work_dir = session_dir.join("work")`; verifies `session.workspace == fs::canonicalize(ws)`.
- `open(ws: &Path) -> Result<(SessionManifest, PathBuf)>`: creates `session_dir` (`0700`), immediately acquires `File::lock()` on `session.lock` **before** cloning `W -> work/` (preventing concurrent `gc` from deleting a half-open session), computes `base_hash = merkle_hash(&work_dir)?` from `work/`, atomically writes `manifest.json` (`0600`), releases lock, and returns `(manifest, work_dir)`.
- `list(ws: &Path) -> Result<Vec<(SessionManifest, PathBuf)>>`, `load(ws: &Path, id: &str) -> Result<(SessionManifest, PathBuf)>`, `lock_session(session_dir: &Path) -> Result<File>`, `discard(ws: &Path, id: &str) -> Result<()>`.
- `gc(max_age_secs: u64) -> Result<usize>` (global sweep using `cow::all_cache_roots("sessions")?` and `cow::all_cache_roots("runs")?`; inspects every entry with `symlink_metadata` and skips symlinks):
  - Under `sessions/<id>`: tries `File::try_lock()` on `session.lock` (if held -> skip); reaps if `manifest.workspace` does not exist OR age `>= max_age_secs` (or corrupt/orphaned dir aged `>= max_age_secs`).
  - Under `runs/<short_hash>/<run_id>`: for each `<label>` dir with sibling `<label>.lock`, tries `File::try_lock()` on `<label>.lock` (if held -> skip); if `mtime` age `>= max_age_secs`, removes `<label>` and `<label>.lock`, then prunes empty `<run_id>` and `<short_hash>` parents.

### 2.7 `src/field.rs` (Unified `law_hash` + Strict `W ⊕ Δ` Probe)
- `FieldParams` gains `#[derive(Default)]` and `pub protect: Vec<PathBuf>` (**added in Wave 0** alongside updating the 5 unit tests in `src/field.rs` and `src/main.rs:302` so Wave 0–3 all compile with zero warnings!).
- `RelaxOutcome::Stalled` gains `best_failing: Vec<(String, String)>` (initialized to sorted `initial_failing`; **added in Wave 0** with `, ..` in `src/main.rs:359`). `RelaxOutcome::Converged` keeps its existing fields unchanged (`failing_after` is always empty by invariant!).
- `has_protected_tampering(base, candidate, protect)` compares `world::law_hash(base, protect) != world::law_hash(candidate, protect)` (returning `true` on `Err` — fail-closed, deleting `collect_gitignore_map`).
- **Strict `probe := W ⊕ Δ` evaluation:** after `oracle.relax` succeeds and `has_protected_tampering` is false, compute `diff_from_ws = compute_diff(workspace, branch.path(), filter_files)` (rejecting empty `diff_from_ws` on ALL modes, including non-tunneling steps). Reconstruct `clean_branch := cow.spawn(workspace, ...)` patched with `diff_from_ws` via `apply_diff_atomic_checked` (`allow_law_files = false`, `&params.protect`), evaluate `T` on a disposable clone of `clean_branch` (so neither gitignored oracle edits nor Step-`k` `Tension` side-effects can ever spoof `T` or leak into Step-`k+1`), track sorted `best_failing` alongside `best_energy`/`best_diff`, and carry `clean_branch` forward to Step `k+1`.

### 2.8 `src/gate.rs` *(new — ONE Probe Helper, ONE Predicate, ONE Transition Gate)*
```rust
pub struct TransitionProposal<'a> {
    pub workspace: &'a Path,
    pub base_hash: &'a str,
    pub law_before: &'a str,
    pub law_after: &'a str,
    pub allow_amend_law: bool,
    pub protect_before: &'a [PathBuf],
    pub invariants_before: &'a [(String, String)],
    pub energy_before: u64,
    pub energy_after: u64,
    pub failing_before: &'a [(String, String)],
    pub failing_after: &'a [(String, String)],
    pub delta: &'a WorkspaceDiff,
    pub mode: CollapseMode,
}

pub fn evaluate_in_probe(
    ws: &Path,
    invariants: &[InvariantSpec],
    timeout: Duration,
    isolation: &TensionIsolation,
) -> Result<TensionReport>;

pub fn has_shared_regression(
    invariants_before: &[(String, String)],
    failing_before: &[(String, String)],
    failing_after: &[(String, String)],
) -> bool; // failing_after.iter().any(|f| invariants_before.contains(f) && !failing_before.contains(f))

pub fn commit_transition(proposal: &TransitionProposal<'_>) -> Result<StateNode>;
pub fn crystallize_session(
    ws: &Path,
    id: &str,
    collapse_override: Option<CollapseMode>,
    amend_law: bool,
) -> Result<ExitCode>;
pub fn revert_head(
    ws: &Path,
    target_id: Option<&str>,
    amend_law: bool,
    collapse: CollapseMode,
) -> Result<ExitCode>;
pub fn verify_node(
    ws: &Path,
    target_id: Option<&str>,
    allow_unsafe_replay: bool,
) -> Result<ExitCode>;
```
- **`evaluate_in_probe`:** spawns a disposable `cow::create_superposition` clone of `ws` (which skips `.rusteron/`), evaluates `evaluate_tension_isolated(probe.path(), ...)`, and drops `SuperpositionGuard` before returning — called by `status`, `watch`, `hook-stop`, and `relax`'s `T_0`, guaranteeing zero live-`W` or `.rusteron/` execution anywhere in `rusteron`.
- **`commit_transition(proposal)`:**
  - Called by both `crystallize` and `relax` **after** any interactive `[y/N]` prompt (never holds `.rusteron/LOCK` during `stdin`).
  - Enforces: `!delta.is_empty()`, `law_changed => allow_amend_law`, `!(mode == CollapseMode::Auto && (law_changed || allow_amend_law))`, `!has_shared_regression(invariants_before, failing_before, failing_after)`, `(energy_after < energy_before || (energy_before == 0 && energy_after == 0) || law_changed)`, and `validate_collapse_mode(mode, energy_after < energy_before && !law_changed)` (where `law_changed = law_before != law_after`).
  - Acquires `.rusteron/LOCK`, verifies `merkle_hash(W) == base_hash`, sets `parent = head if head.world_after == base_hash else None` (clean new epoch after out-of-band edits).
  - Applies `apply_diff_atomic_checked(W, delta, base_hash, allow_amend_law, protect_before, merkle_hash)`, computes `world_after = merkle_hash(W)`, seals `StateNode`, writes `objects/<id>.json` (`0600`), updates `HEAD` atomically — on object/HEAD write error, rolls back `W` via `delta.invert()` and removes any written object file.
- **`crystallize_session(ws, id, collapse_override, amend_law)`:**
  - Loads `cfg_before = RusteronConfig::load(ws)?` (rejects symlinked/missing `rusteron.toml`, exit `2`), locks `session.lock`, verifies `merkle_hash(ws) == session.base_hash` (exit `2` if dirty).
  - Computes `Δ = compute_diff(ws, &work_dir, list_tracked_files)` (rejects empty `Δ` -> `Ok(ExitCode::from(1))`).
  - Checks if `Δ` deletes `rusteron.toml` -> `Err` (exit `2`). Parses `cfg_after = RusteronConfig::load(&work_dir)?` (pure symlink-safe TOML parse, zero exec).
  - Computes `law_before = law_hash(ws, &cfg_before.field.protect)?`, `law_after = law_hash(&work_dir, &cfg_after.field.protect)?`, `law_changed = law_before != law_after`. If `law_changed && !amend_law` -> `Ok(ExitCode::from(1))`.
  - Resolves `mode = collapse_override.unwrap_or(cfg_before.field.collapse)`. Rejects `Auto` whenever `law_changed || amend_law` (`Err` -> exit `2`).
  - **Pre-Exec Gate for `rusteron.toml` changes (`Added | Modified`):** refuses `mode == CollapseMode::Never` (whether from CLI or `rusteron.toml`, exit `2` — zero pre-confirmation RCE), prints full `rusteron.toml` diff, and requires `[y/N]` (`Ok(ExitCode::from(1))` if declined) BEFORE running `T(probe_after)`.
  - **Unified `W ⊕ Δ` Evaluation:** measures `T_before` via `evaluate_in_probe(ws, &cfg_before.invariant, ...)` and `T_after` on `probe_after := clone_tree_cow(ws)` patched with `Δ` via `apply_diff_atomic_checked` (`allow_amend_law`, `&cfg_before.field.protect`) using `cfg_after` floored with `cfg_before.tension.join(&cfg_after.tension)`.
  - Acceptance predicate: if `has_shared_regression(&inv_before, &failing_before, &failing_after) || !(energy_after < energy_before || (energy_before == 0 && energy_after == 0) || law_changed)` -> `Ok(ExitCode::from(1))`. Checks `validate_collapse_mode(mode, energy_after < energy_before && !law_changed)` (`Err` -> exit `2`).
  - For `CollapseMode::Never`: prints diff + tension summary, keeps session open, returns `Ok(ExitCode::from(0))`. For `CollapseMode::Ask`: **always** prints `render_unified_diff(&Δ)` + `T_before -> T_after` and prompts `[y/N]` (`Ok(ExitCode::from(1))` if declined). On `y`/`Auto`, calls `commit_transition(&proposal)?` and deletes session directory.
- **`revert_head(ws, target_id, amend_law, collapse)`:**
  - Defaults `collapse` to `Ask` (never inherits `Auto` from `rusteron.toml`; rejects `Auto` with `Err` -> exit `2`).
  - Loads `HEAD` (`LatticeError::Tampered` -> `Ok(ExitCode::from(1))`; no `HEAD` / `InvalidId` / `NotFound` / `target_id != HEAD` -> `Err` -> exit `2`). Verifies `merkle_hash(ws) == node.world_after` (exit `2` if dirty). Requires `amend_law` if `node.law_before != node.law_after` (exit `1` if missing).
  - Prints inverse diff `Δ⁻¹`: for `Never` returns `Ok(ExitCode::from(0))`; for `Ask` prompts `[y/N]` before acquiring `LOCK` (`Ok(ExitCode::from(1))` if declined).
  - Under `.rusteron/LOCK`: immediately re-verifies `store.head()? == Some(node.id)` (aborting `Err` -> exit `2` if `HEAD` changed during prompt), loads `protect_after` from `ws/rusteron.toml` (or `&[]` if absent), applies `node.delta.invert()` via `apply_diff_atomic_checked(ws, &inv, &node.world_after, node.law_before != node.law_after, &protect_after, merkle_hash)`, atomically sets `HEAD = node.parent` (rolling back `W` if `set_head` fails), and returns `Ok(ExitCode::from(0))`.
- **`verify_node(ws, target_id, allow_unsafe_replay)`:**
  - Maps `LatticeError::Tampered` -> `Ok(ExitCode::from(1))`; `InvalidId | NotFound | Io` -> `Err` (exit `2`).
  - Unconditionally requires `HEAD` (`Err` -> exit `2` if absent) and `merkle_hash(ws) == HEAD.world_after` (`Err` -> exit `2` if dirty).
  - Walks backward from `HEAD` to `target_id.unwrap_or(HEAD)` inside a disposable CoW clone `cur_tree` using a `visited: HashSet<String>` cycle guard (cycle or broken `cur.world_before != prev.world_after` -> `Ok(ExitCode::from(1))`; unreachable `target_id` -> `Err` -> exit `2`).
  - At each step, verifies `merkle_hash(cur_tree) == cur.world_after`, clones `cur_tree` as `W_after` when `cur.id == target`, applies `cur.delta.invert()` via `apply_diff_atomic_checked` (`cur.law_before != cur.law_after`, `&cur_after_protect`), and verifies `merkle_hash(cur_tree) == cur.world_before`.
  - For the target node `(W_before, W_after)`: loads `cfg_after = RusteronConfig::load(&w_after)` (missing/invalid -> tamper exit `1`) and `cfg_before` (if `w_before/rusteron.toml` exists; if absent, `protect_before = []`, `inv_before = []`, expected `T_before = 0`).
  - Verifies (any failure -> `Ok(ExitCode::from(1))`): `validate_diff(&cur.delta, cur.law_before != cur.law_after, &protect_before)`, `!cur.delta.is_empty()`, `law_before`, `law_after`, `!has_shared_regression(&inv_before, &cur.failing_before, &cur.failing_after)`, and `(cur.law_before != cur.law_after || cur.energy_after < cur.energy_before || (cur.energy_before == 0 && cur.energy_after == 0))`.
  - Computes floored isolation configs (`active_cfg.tension.join(&cfg_before.tension)` when `cfg_before` exists, and `active_cfg.tension.join(&cfg_after.tension)`), **pre-checks** `offline && sandbox` on **both** BEFORE executing either replay unless `allow_unsafe_replay` (`Err` -> exit `2`), replays `T(W_before)` and `T(W_after)` in separate disposable CoW clones, and asserts exact match on `energy_before`, `energy_after`, `failing_before`, and `failing_after` (mismatch -> `Ok(ExitCode::from(1))`, match -> `Ok(ExitCode::from(0))`).

---

## 3. Compile-Safe `atlas-weave` Wave DAG (100% File-Disjoint)

Every wave compiles cleanly under `cargo test` AND `cargo clippy --all-targets -- -D warnings`:

| Wave | Files Owned | Deliverable |
|---:|---|---|
| **0 (Foundation)** | `src/lib.rs`, `src/world.rs`, `src/config.rs`, `src/tension.rs`, `src/oracle.rs`, `src/field.rs` *(struct/enum signature compat only)*, `src/main.rs` *(compat only)*, plus compiling placeholders `src/lattice.rs`, `src/session.rs`, `src/gate.rs` | `world.rs` (`WalkBuilder` `.ignore(false)`/`.parents(false)`, force-include `rusteron.toml` + non-ignored-dir `.gitignore`, `u64`/`u32` LE `merkle_hash`, `normalize_protect_pattern`, `matches_protected_prefix`, sorted `law_hash` w/ `mode & 0o777`); `config.rs` (`FieldConfig.protect`, symlink-safe `load`, Linux-isolated starter config); `tension.rs` (`TensionIsolation::join`, secret env scrub, `.rusteron-tmp` symlink guard, tail redaction); `oracle.rs` (infallible symlink skip, upgraded `redact_secrets`, non-LLM env scrub, atomic `0700` `empty_dir`, `--mode` arg filter); `field.rs` (`FieldParams` `#[derive(Default)]` + `protect`, `RelaxOutcome::Stalled { best_failing }`, 5 unit test initializers) + `main.rs` (`protect` & `, ..` compat); compiling placeholders |
| **1 (Parallel)** | `src/collapse.rs` | `FileChange` (`mode` `& 0o777`, `old_mode`/`new_mode`), unambiguous tagged `bytes_codec`, `WorkspaceDiff::invert()`, stateless `validate_diff` (`mode <= 0o777`, strict `Component::Normal`) & `validate_patch_path`, `compute_diff` (`base` symlink + ancestor symlink + `NotFound \| NotADirectory` + `is_dir` swaps), deepest-first `Deleted` + All-or-Nothing rollback with `create_dir_all` |
| **1 (Parallel)** | `src/cow.rs` | `current_uid()`, `resolve_cache_dir` (`0700`, `uid`/`mode & 0o077 == 0`, absolute `XDG_CACHE_HOME`), `all_cache_roots`, `pub fn clone_tree_cow` (skips `.rusteron`, copies symlinks non-dereferencing), per-branch `<label>.lock` held in `SuperpositionGuard` and unlinked on `Drop` |
| **2 (Parallel)** | `src/lattice.rs` | `LatticeError`, `StateNode`, fixed-width LE `canonical_bytes`, `seal`, `passed_preserved`, `LatticeStore` (`.rusteron/{HEAD,LOCK,objects/,.gitignore}`, `0700`/`0600`, typed `head`/`load`/`log` with cycle guard) |
| **2 (Parallel)** | `src/session.rs` | `SessionManifest` (no dead `law_hash`), CSPRNG 32-hex IDs, `session.lock` held across `open` clone+manifest, `load`, `list`, `discard`, global `gc(max_age_secs)` over `cow::all_cache_roots` for `sessions/` & locked `runs/` |
| **2 (Parallel)** | `src/field.rs` | `has_protected_tampering -> world::law_hash`, strict `W ⊕ Δ` CoW branch probe + non-empty `Δ` check, sorted `best_failing` tracking in `RelaxOutcome::Stalled` (zero public struct/enum signature changes -> untouched `src/main.rs` stays green) |
| **3 (Root)** | `src/gate.rs`, `src/main.rs` | `TransitionProposal`, `evaluate_in_probe`, `has_shared_regression`, `commit_transition`, `crystallize_session`, `revert_head`, `verify_node`; CLI (`open [--json]`, `sessions`, `crystallize`, `discard`, `gc`, `log`, `revert`, `verify`); `status`/`watch`/`hook-stop`/`relax` wired to `evaluate_in_probe`; `relax` wired to `commit_transition` (cloning `initial.failing`); `Commands::Init` `symlink_metadata` + `create_new(true)` |

---

## 4. CLI, Output Schemas & Exit-Code Contract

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

- **Output schemas:**
  - `rusteron open --json`: `{"id":"<32-hex>","workspace":"<abs>","work_dir":"<abs>","base_hash":"<64-hex>"}` (text mode prints `id` and `work_dir`).
  - `rusteron sessions`: `<id>\t<base_hash_12>\t<work_dir>\t<created_ms>` per session (or `(no active sessions)`).
  - `rusteron log [--limit N]`: `<id_12>\tE:<before>-><after>\tlaw:<same|amended>\t<timestamp_ms>` per node.
- **Exit codes:** `0` = success/verified/equilibrium; `1` = gate rejected (`T`, shared-invariant regression, `H(I)` tamper, empty `Δ`, declined `[N]`, `verify` / `revert` tamper or mismatch); `2` = invalid usage/config/ID, missing `HEAD`, dirty workspace, forbidden `Auto`/non-interactive law-amend, or isolation failure.

---

## 5. Acceptance Proofs (All Must Pass Alongside 46 Existing Tests)

1. **Zero Regression & Self-Hosting:** All 46 existing tests pass unchanged; `cargo clippy --all-targets -- -D warnings` clean; zero new crates; `rusteron status` passes on `/home/null/Documents/rusteron` without writing live `W` or `.rusteron/`.
2. **All-or-Nothing Rollback & Bidirectional Swaps:** OS write failure on file #2 of a 2-file diff restores file #1's exact bytes and Unix mode (and re-creates pruned dirs for rolled-back deletes); `file <-> dir` swaps (both `file -> dir/sub` and `dir/sub -> file`) diff, apply, and revert cleanly.
3. **Unitarity (`revert`):** In a repo with NO `.git/`, `open -> edit (binary + chmod +x) -> crystallize -> revert` restores exact `merkle_hash(W)` and file permissions.
4. **Ruler Freeze (`protect = ["tests/"]` & allowlist `.gitignore`):** Editing `tests/a.rs` or rewriting an allowlist `.gitignore` (`*\n!evil.rs`) fails both `relax` and `crystallize` even at `T' = 0`; `protect = ["tests/**"]` and `protect = ["./tests/"]` fail config validation (exit `2`); `--amend-law --collapse auto` and `--amend-law --collapse never` (when `rusteron.toml` changed) fail exit `2`.
5. **Unified `W ⊕ Δ` & Replay Verification:** Editing a gitignored file in `$W_PRIME` cannot spoof `T' = 0`; pure shell edit -> `crystallize` -> `log` -> `verify` passes; tampering `objects/<id>.json` or forging a receipt violating `protect` fails `verify` with exit `1`.
6. **Security Proofs:** Session/node ID traversal (`../../x`) rejected (exit `2`); crafted `WorkspaceDiff` with `/abs`, `..`, `.git/hooks`, setuid `0o4755`, or existing symlink rejected; `verify` refuses unsandboxed replay without `--allow-unsafe-replay`; `status`/`hook-stop` cannot mutate live `W` or `.rusteron/`.
