# `rusteron v1.0` — Proof-Carrying Reality Lattice Architecture (Subtractive $\delta S = 0$ Spec)

**Date:** 2026-12-06  
**Repository:** `/home/null/Documents/rusteron`  
**Status:** Round-7 Zero-Defect Convergence Spec (closing the final 1 HIGH item plus every MEDIUM and LOW item from Round 6 across all 4 isolated Atlas critics)

---

## 1. Essence (One Substance, Zero Bloat, Zero New Crates)

`rusteron v1.0` inverts the dependency arrow so *any* intelligence (`agy`, Claude, Codex, `atlas-orchestrator`, CI, humans) plugs *into* `rusteron` — with zero `.git/` requirement and zero new Cargo crates:

- **One immutable object (`StateNode`)** stored directly under `<workspace>/.rusteron/{HEAD, LOCK, objects/<id>.json, .gitignore}` (`0700` dir, `0600` files, `.rusteron/.gitignore` = `*\n`).
- **One diff representation (`WorkspaceDiff` / `FileChange`)** — directly `Serialize`/`Deserialize`, reversible via `WorkspaceDiff::invert()` (true involution including Unix file modes `& 0o777`). No parallel `StoredDiff` AST.
- **One universal CoW probe law (`probe := W` or `W ⊕ Δ`)** — **zero live-`W` invariant execution anywhere in `rusteron`** (CLI or library): `status`, `watch`, `hook-stop`, `field::run_relaxation`, `relax`, `crystallize`, and `verify` ALL evaluate `T` exclusively inside a disposable CoW clone (which skips `.rusteron/`), and `relax`/`crystallize`/`verify` reconstruct `probe := W ⊕ Δ` from `W` + `Δ`. This eliminates live-`W`/`.rusteron/` tampering, gitignored split-reality, `work/` pollution, multi-step `Tension` side-effect leaks, and untrusted session caches in one primitive.
- **One commit gate (`gate::commit_transition`)** and **one regression predicate (`gate::has_shared_regression`)** shared identically by `crystallize`, `relax`, and `verify`.

*(Honest trust-boundary note: `open` / `mode = "direct"` provide cooperative scratchpad isolation; full capability separation — `Network ∩ Exec = ∅` — is guaranteed strictly by `mode = "patch"` + `[tension] offline = true, sandbox = true`. Note also that `rusteron hook-stop` runs configured invariants automatically on turn end for workspaces containing `rusteron.toml`, so users should enable `[tension] offline = true, sandbox = true` — emitted by default by `rusteron init` on Linux — or only open trusted repos with active hooks; existing `tests/receptor_proof.rs` contracts are preserved.)*

---

## 2. Core Laws & Frozen Contracts

### 2.1 `src/world.rs` & `src/config.rs` (Single Source of Truth for `W` and `H(I)`)
- **Ownership in `src/world.rs`:** owns the shared walker, `list_tracked_files`, `merkle_hash`, `normalize_protect_pattern`, `matches_protected_prefix`, and `law_hash` (called by `src/config.rs` and other modules).
- **Shared `WalkBuilder` helper (`src/world.rs`):** unconditionally prunes `.git` and `.rusteron`; sets `.hidden(false)`, `.git_ignore(true)`, `.git_global(false)`, `.git_exclude(false)`, `.ignore(false)`, `.parents(false)`, `.require_git(false)`.
- **`pub fn list_tracked_files(root: &Path) -> Result<BTreeSet<PathBuf>>`:** collects paths into a sorted `BTreeSet<PathBuf>` via the shared walker AND:
  1. Force-includes `rusteron.toml` whenever `fs::symlink_metadata(root.join("rusteron.toml"))` is `Ok(m)` with `m.is_file() || m.file_type().is_symlink()` (catches dangling symlinks, ignores directories, never skipped by `.gitignore`).
  2. For `root` and every non-ignored directory `dir` visited by the walker, inspects `dir.join(".gitignore")` directly via `fs::symlink_metadata` and force-includes it when `m.is_file() || m.file_type().is_symlink()` — ensuring allowlist `.gitignore` files (e.g. `*\n!src/` or listing `.gitignore`) are NEVER skipped by `WalkBuilder`.
  3. Rejects non-UTF-8 relative paths explicitly.
- **`merkle_hash(root: &Path) -> Result<String>`:** deterministic `blake3` over sorted `list_tracked_files(root)` using fixed-width little-endian length-prefixing for every field: `(rel.len() as u64).to_le_bytes() || rel_utf8_bytes || tag_u8 || mode_u32_le || (payload.len() as u64).to_le_bytes() || payload`, explicitly requiring `meta.is_file()` for `tag = b'F'` (`mode = unix_mode & 0o777`, 0 on non-Unix, `payload = file_bytes`) and `meta.file_type().is_symlink()` for `tag = b'L'` (`mode = 0u32`, `payload = read_link_target_bytes`), failing closed on FIFOs/sockets/devices — ensuring `chmod +x` changes `merkle_hash(W)` and eliminating NUL-delimiter structural collisions.
- **`FieldConfig.protect: Vec<PathBuf>`** (in `src/config.rs`, deserialized from `Vec<String>` in `rusteron.toml`, validated via `world::normalize_protect_pattern`):
  - `pub fn normalize_protect_pattern(pat: &str) -> Result<PathBuf>`: strips trailing `/` only; splits raw string on `/` and rejects empty string, empty segments (`//`), `.`, `..`, `\`, NUL, and glob metacharacters (`*`, `?`, `[`, `{`); additionally verifies every `Path::components()` item is strictly `Component::Normal` (so `""`, `"."`, `"./tests/"`, `"tests/."`, `"tests/./a"`, `"/abs"`, `"../x"`, `"tests/**"` all fail).
  - `pub fn matches_protected_prefix(rel: &Path, protect: &[PathBuf]) -> bool`: component-wise `rel.starts_with(p)`.
- **`pub fn law_hash(root: &Path, protect: &[PathBuf]) -> Result<String>` (`src/world.rs`):** domain-tagged, sorted (`BTreeSet`), `u64` LE length-delimited `blake3` over raw bytes (no TOML parse!). Every regular-file entry across **all three domains** hashes `(len_u64_le || rel || (mode & 0o777)_u32_le || len_u64_le || bytes)` (so `chmod` on `rusteron.toml`, `.gitignore`, OR any protected file is caught symmetrically as `law_changed`!) and requires `fs::symlink_metadata(&p)?.is_file()` (failing closed on symlinks, directories, FIFOs, sockets, or devices):
  1. `b"TOML"`: `rusteron.toml` (`MISSING` tag if `ErrorKind::NotFound` so unit tests without `rusteron.toml` pass; `Err` if non-regular file).
  2. `b"IGN"`: every `.gitignore` found by inspecting `root` and every non-ignored directory visited by the shared walker directly via `fs::symlink_metadata` (never skipped by allowlist `*`, sorted into `BTreeSet`; `Err` if any is non-regular).
  3. `b"PROT"`: every path in `list_tracked_files(root)` matching `matches_protected_prefix` (sorted; `Err` if non-regular).
- **`src/config.rs` hardening:**
  - `RusteronConfig::load(ws)` checks `fs::symlink_metadata(ws.join("rusteron.toml"))` and requires `meta.is_file()` before reading (rejects symlinks, directories, FIFOs, sockets, devices).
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
- **`render_unified_diff(&WorkspaceDiff) -> String`:** emits Unix mode headers (`old mode` / `new mode` / `new file mode` / `deleted file mode`) whenever `mode` is present or changed, and omits `"Binary files differ"` when `old_bytes == new_bytes` (so mode-only transitions such as `chmod +x rusteron.toml` render clearly at human gates).
- **Transactional `apply_diff_atomic`:**
  - Keeps the existing 4-arg public signature `apply_diff_atomic(target, diff, expected_base_hash, current_hash_fn)` (delegating with `allow_law_files = false, protect = &[]`) and adds `pub fn apply_diff_atomic_checked(target, diff, expected_base_hash, allow_law_files, protect, current_hash_fn)` (test fault-injection hook stays private inside `mod tests`, never exported).
  - Calls `validate_diff` and `ensure_no_symlink_in_path` on `Added`, `Modified`, **and `Deleted`**.
  - Executes `Deleted` deepest-first (pruning newly emptied parent dirs up to `target`) **before** `Added`/`Modified` (eliminating `EISDIR` on bidirectional `file <-> dir` swaps).
  - Writes temp files via `OpenOptions::new().write(true).create_new(true)` (with Unix `OpenOptionsExt::mode(0o600)` at creation time!) using a `pid + atomic_counter` nonce; applies `mode & 0o777` via `set_permissions` before `rename` on `Added` and `Modified`.
  - **All-or-Nothing Rollback:** before mutating each destination, verifies `fs::symlink_metadata(&dest)` is absent or `m.is_file()` (failing closed on existing FIFOs/sockets/devices/symlinks) and records pre-mutation descriptors (`Existed { bytes, perms }` vs `Absent`, plus `created_dirs`) in memory; on any mid-batch I/O error, reverses `Added`/created dirs and restores `Modified`/`Deleted` (calling `fs::create_dir_all(parent)` before restoring pruned `Deleted` parents, then temp-file + `set_permissions` + `rename`, attaching any rollback error to the returned `Err`).

### 2.3 `src/tension.rs` & `src/oracle.rs` (Safe Env Hygiene, Symlink/FIFO Guard & Secret Redaction)
- **In `src/tension.rs`:**
  - Strip secret-shaped env vars (`*_KEY`, `*_SECRET*`, `*_TOKEN*`, `*_PASSWORD*`, `*_PASS`, `*_CREDENTIAL*`, `*_AUTH*`, `DATABASE_URL`, `AWS_*`, `GITHUB_*`, `GH_*`, plus all LLM provider prefixes `OPENAI_*`, `ANTHROPIC_*`, `CLAUDE_*`, `GEMINI_*`, `GOOGLE_API_KEY`, `GOOGLE_GENAI_*`, `OPENROUTER_*`, `VERTEX_*`, `AZURE_OPENAI_*`, `AGY_*`, `ANTIGRAVITY_*`, `MISTRAL_*`, `GROQ_*`, `DEEPSEEK_*`) **before** setting `TMPDIR` (preserving `LC_ALL`, `LD_LIBRARY_PATH`, `VIRTUAL_ENV`, `NODE_PATH`, `GOPATH`, `NIX_*`, etc.).
  - Before using `dir.join(".rusteron-tmp")`, inspect `fs::symlink_metadata`: `bail!` if it exists as a symlink or non-directory.
  - Redact `stdout_tail` and `stderr_tail` via `oracle::redact_secrets`.
  - `TensionIsolation::join(&self, other: &Self) -> Self` (`offline: self.offline || other.offline`, `sandbox: self.sandbox || other.sandbox`).
- **In `src/oracle.rs`:**
  - In `build_patch_projection` (preserving infallible `-> Projection` signature): `let Ok(meta) = fs::symlink_metadata(&full) else { continue; }; if !meta.is_file() { continue; }` so external symlinks, FIFOs, sockets, and devices are never dereferenced or opened for a networked patch oracle.
  - In `redact_secrets(input: &str) -> String`:
    - Redact PEM & PGP private key blocks (`-----BEGIN ` + `PRIVATE KEY` through `-----END ` + `PRIVATE KEY`).
    - Tokenize quoted/unquoted keys (`"api_key"`, `'api_key'`, `apiKey`, `privateKey`, `accessKey`, `x-api-key`, `*SECRET*`, `*TOKEN*`, `*PASSWORD*`, `*PASSWD*`, `*CREDENTIAL*`, `*AUTH*`, word-bounded `PASS`/`KEY`) with arbitrary `[ \t]*[:=][ \t]*` delimiters, AND redact indented/block YAML continuation lines (`|`, `>`, or nested map lines) following a matched secret key.
    - Redact case-insensitive `Bearer <val>` / `Basic <val>`, URL userinfo `://user:pass@`, and modern SaaS/PAT token prefixes (`AKIA`, `AIza`, `ghp_`, `gho_`, `ghu_`, `ghs_`, `github_pat_`, `glpat-`, `xoxb-`, `xoxp-`, `sk_live_`, `sk_test_`, `sk-ant-`, `sk-proj-`; never bare `sk-` which collides with `task-`/`disk-`).
  - In `PatchCmdOracle` & `AgyPatchOracle` (sharing private `scrub_oracle_env` and `create_empty_oracle_dir` helpers):
    - Scrub ALL secret-shaped ambient env vars (`*_KEY`, `*_SECRET*`, `*_TOKEN*`, `*_PASSWORD*`, `*_PASS`, `*_CREDENTIAL*`, `*_AUTH*`, `AWS_*`, `GITHUB_*`, `GH_*`, `DATABASE_URL`) EXCEPT an explicit allowlist of LLM provider env prefixes (`OPENAI_*`, `ANTHROPIC_*`, `CLAUDE_*`, `GEMINI_*`, `GOOGLE_API_KEY`, `GOOGLE_GENAI_*`, `OPENROUTER_*`, `VERTEX_*`, `AZURE_OPENAI_*`, `AGY_*`, `ANTIGRAVITY_*`, `MISTRAL_*`, `GROQ_*`, `DEEPSEEK_*`).
    - Create `empty_dir` via `DirBuilderExt::mode(0o700)` (`create_dir`, NOT `create_dir_all`, with `pid + atomic_counter + 8 random hex bytes from /dev/urandom` inside `temp_dir()`) for race-free `0700` isolation.
    - In `AgyPatchOracle::build_command_args`, strip `--disable-slash-commands`, `--mode` together with its following argument value (any value, not just `accept-edits`), and any `--mode=*` token.

### 2.4 `src/cow.rs` (Single Validated Cache Helper + Per-Branch Locks + Safe Pure-Rust CoW)
- **Single UID helper (zero new crates, Rust 2024 compliant):** `#[cfg(unix)] fn current_uid() -> u32 { unsafe extern "C" { fn getuid() -> u32; } unsafe { getuid() } }` (non-Unix returns `0`).
- **Monotonic run-ID generator:** `pub fn next_run_id() -> String` producing `run-{pid}-{millis}-{seq}` using a process-global `AtomicU64` sequence counter (zero sub-millisecond collisions across concurrent threads/calls in `evaluate_in_probe`, `relax`, `crystallize`, and `verify_node`).
- **Delete redundant `resolve_cache_root` wrapper**; expose two unified helpers:
  - `pub fn resolve_cache_dir(source: &Path, subdir: &str) -> Result<PathBuf>` (plus private `_with_base` for unit tests): enforces `base.is_absolute()` on **both** `XDG_CACHE_HOME` and `HOME/.cache` (rejecting empty or relative `HOME`/`XDG_CACHE_HOME`); creates missing path components (`<base>` / `rusteron` or `rusteron-<uid>`, then `<subdir>`) sequentially via `DirBuilderExt::mode(0o700)` (handling `AlreadyExists` + verifying `symlink_metadata`, falling back to `temp_dir()` if XDG base is unwritable or on a different `st_dev`); skips any candidate where `canonical_candidate.starts_with(&canonical_source)` (preventing self-recursive CoW cloning when `ws` is `$HOME`, `/tmp`, or an ancestor of `XDG_CACHE_HOME` — failing closed if no cache root outside `canonical_source` exists); verifies `!is_symlink` on XDG `<subdir>` and `!is_symlink && uid == current_uid() && (mode & 0o077) == 0` on temp fallback `rusteron-{uid}` and `<subdir>`.
  - `pub fn all_cache_roots(subdir: &str) -> Result<Vec<PathBuf>>`: returns all existing, validated (`!is_symlink`, owner/mode checked on temp fallback, `base.is_absolute()` enforced on XDG/HOME) XDG and temp fallback directories for `subdir` (single source of truth for `session::gc`).
- **`pub fn clone_tree_cow(src: &Path, dst: &Path) -> Result<()>`:** skips `.rusteron` entries and copies symlinks **non-dereferencing** via `symlink_metadata`/`read_link`/`unix::fs::symlink` (preserving compatibility with `tests/v031_closure_proof.rs` and Python `.venv/` / Nix workspaces).
- **Per-branch lock in `create_superposition`:** verifies sibling `<run_dir>/<label>.lock` is absent or regular file via `symlink_metadata` (and verifies `file.metadata()?.is_file()` after opening inside the `0700` dir), acquires an exclusive `File::lock()` **before** calling `clone_tree_cow(&canonical_source, &branch_dir)` and holds `_lock: File` + `lock_path: PathBuf` inside `SuperpositionGuard`. On `Drop`, removes `branch_dir`, unlinks `lock_path` (safe on Unix while fd is open), then prunes empty `<run_id>` and `<short_hash>` parent dirs up to `runs_root` (guaranteeing `count_dirs_in(runs_root) == 0` after completion and zero live-run deletion by concurrent `gc`).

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
- `StateNode::canonical_bytes(&self) -> Vec<u8>`: deterministic fixed-width LE binary preimage of **all** fields except `id`: `u32` LE `schema_version`; `u8` tag + optional `u64` LE len + UTF-8 for `parent`; `u64` LE len + UTF-8 for hashes and each `(name, run)`; `u64` LE energies and vec lengths; `u64` LE `delta.changed_lines`; for each `FileChange`: `u8` variant tag + `u64` LE len + UTF-8 `path` + `u64` LE len + content bytes + `u8`/`u32` LE `Option<u32>` modes; `u128` LE `timestamp_ms` — immune to JSON formatting/key order.
- `StateNode::seal(mut self) -> Self` computes `self.id`.
- `LatticeStore::open(ws)` ensures `.rusteron/` (`0700`), `.rusteron/objects/` (`0700`), and `.rusteron/.gitignore` (`*\n`), rejecting symlinks along `.rusteron/*` and requiring `meta.is_file()` before reading `.gitignore`, `HEAD`, or `objects/<id>.json` (called only by `commit_transition`).
- `LatticeStore::open_existing(ws) -> Result<Option<Self>, LatticeError>` returns `Ok(None)` without creating `.rusteron/` when absent (rejects symlinks if present) — used by read-only `log`, `verify`, and `revert`.
- `lock_exclusive(&self) -> Result<File>` verifies `.rusteron/LOCK` is absent or regular file via `symlink_metadata` (and `file.metadata()?.is_file()` post-open inside `0700` `.rusteron/`) and acquires Rust std `File::lock()`.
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
- `open(ws: &Path) -> Result<(SessionManifest, PathBuf)>`: creates `session_dir` (`0700`), verifies `session.lock` is absent/regular and immediately acquires `File::lock()` on `session.lock` **before** cloning `W -> work/` (preventing concurrent `gc` from deleting a half-open session), computes `base_hash = merkle_hash(&work_dir)?` from `work/`, atomically writes `manifest.json` (`0600`), releases lock, and returns `(manifest, work_dir)`.
- `list(ws: &Path) -> Result<Vec<(SessionManifest, PathBuf)>>`, `load(ws: &Path, id: &str) -> Result<(SessionManifest, PathBuf)>` (requiring `meta.is_file()` on `manifest.json`), `lock_session(session_dir: &Path) -> Result<File>` (verifying absent/regular file via `symlink_metadata` & post-open `is_file()`), `remove_locked(session_dir: &Path, lock: File) -> Result<()>` (removes `work/` + `manifest.json`, unlinks `session.lock`, drops `lock`, removes `session_dir` — shared by `discard` and `crystallize_session`, eliminating `flock` self-deadlock!), `discard(ws: &Path, id: &str) -> Result<()>` (locks then calls `remove_locked`).
- `gc(max_age_secs: u64) -> Result<usize>` (global sweep using `cow::all_cache_roots("sessions")?` and `cow::all_cache_roots("runs")?`; inspects every entry with `symlink_metadata` and skips symlinks):
  - Under `sessions/<id>`: tries `File::try_lock()` on `session.lock` (if held -> skip); reaps if `manifest.workspace` does not exist OR age `>= max_age_secs` (for lockless/corrupt dirs missing `session.lock`, requires grace period `age >= max_age_secs.max(5)` so concurrent `session::open` cannot race with `gc --max-age-secs 0`).
  - Under `runs/<short_hash>/<run_id>`: for each `<label>` dir with sibling `<label>.lock`, tries `File::try_lock()` on `<label>.lock` (if held -> skip); if `mtime` age `>= max_age_secs`, removes `<label>` and `<label>.lock`, then prunes empty `<run_id>` and `<short_hash>` parents.

### 2.7 `src/field.rs` (Unified `law_hash` + Universal CoW `T_0` + Strict `W ⊕ Δ` Probe)
- `FieldParams` gains `#[derive(Default)]` and `pub protect: Vec<PathBuf>` (**added in Wave 0** alongside updating the 5 unit tests in `src/field.rs` and `src/main.rs:302` so Wave 0–3 all compile with zero warnings!).
- `RelaxOutcome::Stalled` gains `best_failing: Vec<(String, String)>` (initialized to sorted `initial_failing`; **added in Wave 0** with `, ..` in `src/main.rs:359`). `RelaxOutcome::Converged` keeps its existing fields unchanged (`failing_after` is always empty by invariant!).
- `run_relaxation` evaluates `initial_tension` inside `let t0 = cow.spawn(workspace, "step-0-initial")?; let initial_tension = tension.evaluate(t0.path())?; drop(t0);` so even direct library callers execute zero invariants on live `W`.
- `has_protected_tampering(base, candidate, protect)` compares `world::law_hash(base, protect) != world::law_hash(candidate, protect)` (returning `true` on `Err` — fail-closed; deletes both `collect_gitignore_map` and now-dead `pub const PROTECTED_FILES`).
- **Strict `probe := W ⊕ Δ` evaluation (deadlock-free labels):** after `oracle.relax` succeeds and `has_protected_tampering` is false, compute `diff_from_ws = compute_diff(workspace, branch.path(), filter_files)` (rejecting empty `diff_from_ws` on ALL modes, including non-tunneling steps), then **`drop(branch)`**. Spawn `clean_branch := cow.spawn(workspace, &format!("{label}-clean"))?`, compute `clean_base_hash = world::merkle_hash(clean_branch.path())?`, patch via `apply_diff_atomic_checked(clean_branch.path(), &diff_from_ws, &clean_base_hash, false, &params.protect, world::merkle_hash)`, evaluate `T` on a disposable clone `eval_clone := cow.spawn(clean_branch.path(), &format!("{label}-eval"))?` (dropped immediately after `tension.evaluate`), track sorted `best_failing` alongside `best_energy`/`best_diff`, and carry `clean_branch` forward to Step `k+1`.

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
- **`evaluate_in_probe`:** spawns a disposable `cow::create_superposition` clone of `ws` using `cow::next_run_id()` (which skips `.rusteron/`), evaluates `evaluate_tension_isolated(probe.path(), ...)`, and drops `SuperpositionGuard` before returning — called by `status`, `watch`, `hook-stop`, and `relax`'s `T_0`, guaranteeing zero live-`W` or `.rusteron/` execution anywhere in `rusteron`.
- **`commit_transition(proposal)`:**
  - Called by both `crystallize` and `relax` **after** any interactive `[y/N]` prompt (never holds `.rusteron/LOCK` during `stdin`).
  - Enforces: `proposal.mode != CollapseMode::Never` (`bail!` for direct library callers), `!delta.is_empty()`, `law_changed => allow_amend_law`, `!(mode == CollapseMode::Auto && (law_changed || allow_amend_law))`, `!has_shared_regression(invariants_before, failing_before, failing_after)`, `(energy_after < energy_before || (energy_before == 0 && energy_after == 0) || law_changed)`, and `validate_collapse_mode(mode, energy_after < energy_before && !law_changed)` (where `law_changed = law_before != law_after`).
  - Clones and sorts `failing_before` and `failing_after` into canonical sorted `Vec<(String, String)>` order before constructing and sealing `StateNode` (guaranteeing deterministic order regardless of `rusteron.toml` invariant declaration order!).
  - Opens `.rusteron/` via `LatticeStore::open(W)`, acquires `.rusteron/LOCK`, verifies `merkle_hash(W) == base_hash`, sets `parent = head if head.world_after == base_hash else None` (clean new epoch after out-of-band edits).
  - Applies `apply_diff_atomic_checked(W, delta, base_hash, allow_amend_law, protect_before, merkle_hash)`, computes `world_after = merkle_hash(W)`, seals `StateNode`, writes `objects/<id>.json` (`0600`), updates `HEAD` atomically — on object/HEAD write error, rolls back `W` via `delta.invert()` and removes any written object file.
- **`crystallize_session(ws, id, collapse_override, amend_law)`:**
  - Loads `cfg_before = RusteronConfig::load(ws)?` (rejects symlinked/missing/non-file `rusteron.toml`, exit `2`), locks `session.lock`, verifies `merkle_hash(ws) == session.base_hash` (exit `2` if dirty).
  - Computes `Δ = compute_diff(ws, &work_dir, list_tracked_files)` (rejects empty `Δ` -> `Ok(ExitCode::from(1))`).
  - Checks if `Δ` deletes `rusteron.toml` -> `Err` (exit `2`). Parses `cfg_after = RusteronConfig::load(&work_dir)?` (pure regular-file TOML parse, zero exec).
  - Computes `law_before = law_hash(ws, &cfg_before.field.protect)?`, `law_after = law_hash(&work_dir, &cfg_after.field.protect)?`, `law_changed = law_before != law_after`. If `law_changed && !amend_law` -> `Ok(ExitCode::from(1))`.
  - Resolves `mode = collapse_override.unwrap_or(cfg_before.field.collapse)`. Rejects `Auto` whenever `law_changed || amend_law` (`Err` -> exit `2`).
  - **Pre-Exec Gate for `rusteron.toml` changes (`Added | Modified`):** refuses `mode == CollapseMode::Never` (whether from CLI or `rusteron.toml`, exit `2` — zero pre-confirmation RCE), prints full `rusteron.toml` diff, and requires `[y/N]` (`Ok(ExitCode::from(1))` if declined) BEFORE running `T(probe_after)`.
  - **Unified `W ⊕ Δ` Evaluation:** measures `T_before` via `evaluate_in_probe(ws, &cfg_before.invariant, ...)` and `T_after` on `probe_after := cow::create_superposition(ws, &base_hash, &cow::next_run_id(), "probe-after")` patched with `Δ` via `apply_diff_atomic_checked` (`allow_amend_law`, `&cfg_before.field.protect`) using `cfg_after` floored with `cfg_before.tension.join(&cfg_after.tension)`.
  - Acceptance predicate: if `has_shared_regression(&inv_before, &failing_before, &failing_after) || !(energy_after < energy_before || (energy_before == 0 && energy_after == 0) || law_changed)` -> `Ok(ExitCode::from(1))`. Checks `validate_collapse_mode(mode, energy_after < energy_before && !law_changed)` (`Err` -> exit `2`).
  - For `CollapseMode::Never`: prints diff + tension summary, keeps session open, returns `Ok(ExitCode::from(0))`. For `CollapseMode::Ask`: **always** prints `render_unified_diff(&Δ)` + `T_before -> T_after` and prompts `[y/N]` (`Ok(ExitCode::from(1))` if declined). On `y`/`Auto`, calls `commit_transition(&proposal)?` and removes session via `session::remove_locked(&session_dir, session_lock)?` (zero self-deadlock).
- **`revert_head(ws, target_id, amend_law, collapse)`:**
  - Defaults `collapse` to `Ask` (never inherits `Auto` from `rusteron.toml`; rejects `Auto` with `Err` -> exit `2`).
  - Opens store via `LatticeStore::open_existing(ws)` (`Ok(None)` -> `Err` exit `2`). Loads `HEAD` (`LatticeError::Tampered` -> `Ok(ExitCode::from(1))`; no `HEAD` / `InvalidId` / `NotFound` -> `Err` exit `2`). When `target_id` is `Some(raw_id)`, resolves `resolved_id = store.load(raw_id)?.id` FIRST (supporting `<id_12>` prefixes from `rusteron log`; `Tampered` -> exit `1`, `InvalidId | NotFound | Io` -> `Err` exit `2`) and requires `resolved_id == head_id` (else `Err` exit `2`). Verifies `merkle_hash(ws) == node.world_after` (exit `2` if dirty). Requires `amend_law` if `node.law_before != node.law_after` (exit `1` if missing).
  - **Post-image / tracked-file / `protect` verification (run BEFORE prompting AND re-verified under `.rusteron/LOCK`):** inspects `ws/rusteron.toml` via `fs::symlink_metadata` (only `ErrorKind::NotFound` -> `&[]`, else `RusteronConfig::load(ws)?.field.protect`), verifies `validate_diff(&node.delta, node.law_before != node.law_after, &protect_after)` (failure -> `Ok(ExitCode::from(1))` tamper), and using `tracked = list_tracked_files(ws)?` verifies that every `Added`/`Modified` path in `node.delta` is in `tracked` and matches exact on-disk regular-file bytes & Unix `mode & 0o777`, and for every `Deleted` path calls `ensure_no_symlink_in_path(ws, path)?` and verifies it is NOT in `tracked` and `ws.join(path)` is absent (`NotFound`/`NotADirectory`) or a directory (`is_dir()`, never an existing gitignored regular file or symlink) — any mismatch returns `Ok(ExitCode::from(1))` (tamper), blocking fabricated diff hunks and gitignored `.env` clobbering.
  - Prints inverse diff `Δ⁻¹`: for `Never` returns `Ok(ExitCode::from(0))`; for `Ask` prompts `[y/N]` before acquiring `LOCK` (`Ok(ExitCode::from(1))` if declined).
  - Under `.rusteron/LOCK`: immediately re-verifies `store.head()? == Some(node.id)` (aborting `Err` -> exit `2` if `HEAD` changed during prompt), re-runs the post-image/tracked-file/`protect` check, applies `node.delta.invert()` via `apply_diff_atomic_checked(ws, &inv, &node.world_after, node.law_before != node.law_after, &protect_after, merkle_hash)`, atomically sets `HEAD = node.parent` (rolling back `W` if `set_head` fails), and returns `Ok(ExitCode::from(0))`.
- **`verify_node(ws, target_id, allow_unsafe_replay)`:**
  - Opens store via `LatticeStore::open_existing(ws)` (`Ok(None)` -> `Err` exit `2`). Maps `LatticeError::Tampered` -> `Ok(ExitCode::from(1))`; `InvalidId | NotFound | Io` -> `Err` (exit `2`).
  - Unconditionally requires `HEAD` (`Err` -> exit `2` if absent) and `merkle_hash(ws) == HEAD.world_after` (`Err` -> exit `2` if dirty). When `target_id` is `Some(raw_id)`, resolves `target_hash = store.load(raw_id)?.id` FIRST (supporting `<id_12>` prefixes from `rusteron log`; `Tampered` -> exit `1`, `InvalidId | NotFound | Io` -> `Err` exit `2`); otherwise `target_hash = head_id`.
  - Walks backward from `HEAD` to `target_hash` using a single `run_id = cow::next_run_id()` and distinct branch labels (`walk`, `step-{n}-after`, `replay-before`, `replay-after`), tracking `visited: HashSet<String>` and `expected_world_after: Option<String>` (initially `None`):
    - If `!visited.insert(cur.id.clone())` or `expected_world_after.as_deref().is_some_and(|exp| exp != cur.world_after)` -> `Ok(ExitCode::from(1))` (tamper).
    - If `target_hash` is not reached before `cur.parent.is_none()` -> `Err` (unreachable `target_id`, exit `2`).
    - At each step `n` (mapping ALL reconstruction, config, `merkle_hash`, `law_hash`, `validate_diff`/`apply_diff_atomic_checked`, and `compute_diff` failures in this step to **`Ok(ExitCode::from(1))`** tamper!):
      1. Assert `merkle_hash(cur_tree) == cur.world_after`.
      2. Spawn disposable clone `step_after` (`step-{n}-after`) from `cur_tree`.
      3. Inspect `cur_tree/rusteron.toml` via `fs::symlink_metadata`: `ErrorKind::NotFound` -> `cur_after_protect = []`; otherwise `RusteronConfig::load(cur_tree)?.field.protect` (non-regular/invalid -> tamper exit `1`). Assert `law_hash(step_after, &cur_after_protect) == cur.law_after`.
      4. Apply `cur.delta.invert()` to `cur_tree` via `apply_diff_atomic_checked(cur_tree, &inv, &cur.world_after, cur.law_before != cur.law_after, &cur_after_protect, merkle_hash)`.
      5. Inspect `cur_tree/rusteron.toml` via `fs::symlink_metadata` for `cur_before_protect` (`ErrorKind::NotFound` -> `[]`, else `RusteronConfig::load(cur_tree)?.field.protect`). Assert `merkle_hash(cur_tree) == cur.world_before`, `law_hash(cur_tree, &cur_before_protect) == cur.law_before`, `validate_diff(&cur.delta, cur.law_before != cur.law_after, &cur_before_protect)`, AND **unitarity forward-image check** `compute_diff(cur_tree, step_after, list_tracked_files)?.changes == cur.delta.changes` (proving zero gitignored smuggling, law integrity on every intermediate node, and exact pre/post-image fidelity!).
      6. Update `expected_world_after = Some(cur.world_before.clone())`; if `cur.id == target_hash`, retain `(cur_tree as w_before, step_after as w_after)` and break; else drop `step_after` and load `cur.parent`.
  - For target `(w_before, w_after)`: load `cfg_after = RusteronConfig::load(&w_after)` (missing/non-regular/invalid -> tamper exit `1`), and inspect `w_before/rusteron.toml` via `fs::symlink_metadata` (`ErrorKind::NotFound` -> absent: `protect_before = []`, `inv_before = []`, expected `T_before = 0`, `failing_before = []`; otherwise `RusteronConfig::load(&w_before)` with non-regular/invalid -> tamper exit `1`).
  - Verify (any failure -> `Ok(ExitCode::from(1))`): `!target.delta.is_empty()`, `!has_shared_regression(&inv_before, &target.failing_before, &target.failing_after)`, and `(target.law_before != target.law_after || target.energy_after < target.energy_before || (target.energy_before == 0 && target.energy_after == 0))`.
  - Compute floored isolation configs (`active_cfg.tension.join(&cfg_before.tension)` when `cfg_before` exists, and `active_cfg.tension.join(&cfg_after.tension)`), **pre-check** `offline && sandbox` on **both** BEFORE executing either replay unless `allow_unsafe_replay` (`Err` -> exit `2`), replay `T(w_before)` (if `cfg_before` exists) and `T(w_after)` in separate disposable CoW clones (`replay-before`, `replay-after`), **sort** replayed `failing_before` and `failing_after` into canonical `(name, run)` order, and assert exact match on `energy_before`, `energy_after`, `failing_before`, and `failing_after` (mismatch -> `Ok(ExitCode::from(1))`, match -> `Ok(ExitCode::from(0))`).

---

## 3. Compile-Safe `atlas-weave` Wave DAG (100% File-Disjoint)

Every wave compiles cleanly under `cargo test` AND `cargo clippy --all-targets -- -D warnings`:

| Wave | Files Owned | Deliverable |
|---:|---|---|
| **0 (Foundation)** | `src/lib.rs`, `src/world.rs`, `src/config.rs`, `src/tension.rs`, `src/oracle.rs`, `src/field.rs` *(struct/enum signature compat only)*, `src/main.rs` *(compat only)*, plus compiling placeholders `src/lattice.rs`, `src/session.rs`, `src/gate.rs` | `world.rs` (`WalkBuilder` `.ignore(false)`/`.parents(false)`, `list_tracked_files -> Result<BTreeSet<PathBuf>>` force-including `rusteron.toml` + non-ignored-dir `.gitignore`, `u64`/`u32` LE `merkle_hash`, `normalize_protect_pattern`, `matches_protected_prefix`, sorted `law_hash` w/ `mode & 0o777` + `is_file()` across `TOML`/`IGN`/`PROT`); `config.rs` (`FieldConfig.protect`, regular-file `load`, Linux-isolated starter config); `tension.rs` (`TensionIsolation::join`, secret env scrub, `.rusteron-tmp` symlink guard, tail redaction); `oracle.rs` (`!meta.is_file()` skip, upgraded `redact_secrets`, allowlisted LLM env scrub, atomic `0700` `empty_dir`, `--mode` arg filter); `field.rs` (`FieldParams` `#[derive(Default)]` + `protect`, `RelaxOutcome::Stalled { best_failing }`, 5 unit test initializers) + `main.rs` (`protect` & `, ..` compat); compiling placeholders |
| **1 (Parallel)** | `src/collapse.rs` | `FileChange` (`mode` `& 0o777`, `old_mode`/`new_mode`), unambiguous tagged `bytes_codec`, `WorkspaceDiff::invert()`, stateless `validate_diff` (`mode <= 0o777`, strict `Component::Normal`) & `validate_patch_path`, `compute_diff` (`base` symlink + ancestor symlink + `NotFound \| NotADirectory` + `is_dir` swaps), deepest-first `Deleted` + All-or-Nothing rollback with `create_dir_all` |
| **1 (Parallel)** | `src/cow.rs` | `current_uid()`, `next_run_id()`, `resolve_cache_dir` (atomic `0700`, `uid`/`mode & 0o077 == 0`, `base.is_absolute()` on both `XDG_CACHE_HOME` & `HOME/.cache`), `all_cache_roots`, `pub fn clone_tree_cow` (skips `.rusteron`, copies symlinks non-dereferencing), per-branch `<label>.lock` held in `SuperpositionGuard` and unlinked on `Drop` |
| **2 (Parallel)** | `src/lattice.rs` | `LatticeError`, `StateNode`, fixed-width LE `canonical_bytes` (incl. `path` & `changed_lines`), `seal`, `LatticeStore` (`open`, `open_existing`, `.rusteron/{HEAD,LOCK,objects/,.gitignore}`, `0700`/`0600`, typed `head`/`load`/`log` with cycle guard) |
| **2 (Parallel)** | `src/session.rs` | `SessionManifest` (no dead `law_hash`), CSPRNG 32-hex IDs, `session.lock` held across `open` clone+manifest, `load`, `list`, `remove_locked`, `discard`, global `gc(max_age_secs)` over `cow::all_cache_roots` for `sessions/` & locked `runs/` |
| **2 (Parallel)** | `src/field.rs` | CoW `T_0` in `run_relaxation`, `has_protected_tampering -> world::law_hash` (deleting `collect_gitignore_map` & `PROTECTED_FILES`), strict `W ⊕ Δ` CoW branch probe (`drop(branch)` + `-clean`/`-eval` labels) + non-empty `Δ` check, sorted `best_failing` tracking in `RelaxOutcome::Stalled` (zero public struct/enum signature changes -> untouched `src/main.rs` stays green) |
| **3 (Root)** | `src/gate.rs`, `src/main.rs` | `TransitionProposal`, `evaluate_in_probe`, `has_shared_regression`, `commit_transition`, `crystallize_session`, `revert_head` (w/ post-image/tracked check), `verify_node` (w/ `expected_world_after` + `compute_diff` unitarity + exit-1 tamper mapping); CLI (`open [--json]`, `sessions`, `crystallize`, `discard`, `gc`, `log`, `revert`, `verify`); `status`/`watch`/`hook-stop`/`relax` wired to `evaluate_in_probe`; `relax` wired to `commit_transition` (cloning `initial.failing`); `Commands::Init` `symlink_metadata` + `create_new(true)` |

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
  - `rusteron log [--limit N]`: `<id_12>\tE:<before>-><after>\tlaw:<same|amended>\t<timestamp_ms>` per node (or `(no lattice history)` without creating `.rusteron/`).
- **Exit codes:** `0` = success/verified/equilibrium; `1` = gate rejected (`T`, shared-invariant regression, `H(I)` tamper, empty `Δ`, declined `[N]`, `verify` / `revert` tamper or mismatch); `2` = invalid usage/config/ID, missing `HEAD`, unreachable `target_id`, dirty workspace, forbidden `Auto`/non-interactive law-amend, or isolation failure.

---

## 5. Acceptance Proofs (All Must Pass Alongside 46 Existing Tests)

1. **Zero Regression & Self-Hosting:** All 46 existing tests pass unchanged; `cargo clippy --all-targets -- -D warnings` clean; zero new crates; `rusteron status` passes on `/home/null/Documents/rusteron` without writing live `W` or `.rusteron/`.
2. **All-or-Nothing Rollback & Bidirectional Swaps:** OS write failure on file #2 of a 2-file diff restores file #1's exact bytes and Unix mode (and re-creates pruned dirs for rolled-back deletes); `file <-> dir` swaps (both `file -> dir/sub` and `dir/sub -> file`) diff, apply, and revert cleanly.
3. **Unitarity (`revert`):** In a repo with NO `.git/`, `open -> edit (binary + chmod +x) -> crystallize -> revert` restores exact `merkle_hash(W)` and file permissions; `revert` rejects forged diffs touching gitignored files or mismatched post-images (exit `1`).
4. **Ruler Freeze (`protect = ["tests/"]` & allowlist `.gitignore`):** Editing `tests/a.rs`, `chmod +x rusteron.toml`, or rewriting an allowlist `.gitignore` (`*\n!evil.rs`) fails both `relax` and `crystallize` even at `T' = 0`; `protect = ["tests/**"]` and `protect = ["./tests/"]` fail config validation (exit `2`); `--amend-law --collapse auto` and `--amend-law --collapse never` (when `rusteron.toml` changed) fail exit `2`.
5. **Unified `W ⊕ Δ` & Replay Verification:** Editing a gitignored file in `$W_PRIME` cannot spoof `T' = 0`; pure shell edit -> `crystallize` -> `log` -> `verify` passes (including multi-node `N1 -> N2` chains); tampering `objects/<id>.json`, smuggling gitignored files into `delta`, or forging a receipt violating `protect` fails `verify` with exit `1`.
6. **Security Proofs:** Session/node ID traversal (`../../x`) rejected (exit `2`); crafted `WorkspaceDiff` with `/abs`, `..`, `.git/hooks`, setuid `0o4755`, or existing symlink rejected; `verify` refuses unsandboxed replay without `--allow-unsafe-replay`; `status`/`hook-stop` cannot mutate live `W` or `.rusteron/`.
