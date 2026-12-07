# `rusteron` Equilibrium Kernel — Reverse-Time Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build `rusteron` — a minimal, stateless Rust Equilibrium Field Kernel (`W`, `I`, `T(W, I)`, CoW `relax -> collapse`) — constructed in **reverse time** (from the final black-box equilibrium proof backwards to `main.rs`) so every module and type exists strictly as the weakest precondition of the next layer.

**Architecture:** Six focused Rust modules (`collapse`, `field`, `oracle`, `tension`+`cow`, `world`+`config`, `watch`+`main`) orchestrated around three primitives: a `.gitignore`-filtered `blake3` Merkle world `W` + immutable invariants `I`, a deterministic Tension vector `T(W, I)`, and a same-filesystem CoW superposition loop (`W'_0 -> W'_k`) gated by strict Lyapunov decrease before a single atomic collapse into `W`.

**Tech Stack:** Rust 1.100.1 (edition 2024), `clap`, `serde`, `serde_json`, `toml`, `blake3`, `ignore`, `similar`, `notify`, `anyhow`, `thiserror`, `tempfile` (dev).

**Spec:** [2026-12-06-rusteron-equilibrium-kernel-design.md](file:///home/null/Documents/rusteron/docs/superpowers/specs/2026-12-06-rusteron-equilibrium-kernel-design.md)

## Global Constraints

- Rust edition 2024, `rustc 1.100.1` / `cargo 1.100.1`; single binary crate (`rusteron`).
- Zero conversation history or prior failed-attempt transcripts may ever enter `Projection` or `Oracle::relax`.
- Ephemeral superposition directories live under `${XDG_CACHE_HOME:-$HOME/.cache}/rusteron/runs/<ws_hash>/<run_id>/` when `st_dev` matches `W` (enabling zero-copy Btrfs reflinks), falling back to `std::env::temp_dir()/rusteron/...` on cross-device.
- `T(W', I)` ALWAYS evaluates the immutable `I` loaded from `W/rusteron.toml` and rejects any branch that modifies or deletes `rusteron.toml` or `.gitignore`.
- `Δ = diff(W, W_cur)` and `merkle_hash(W)` use the exact same `.gitignore`-filtered, non-`.git/` file set (build artifacts like `target/` never enter `Δ`).
- Collapse aborts if `merkle_hash(W) != base_hash` (concurrent edit protection).
- `--collapse=auto` is forbidden when `T` did not strictly decrease (e.g., `T: 0 -> 0` CLI `--intent` runs).
- Exit codes: `0` (Equilibrium or intent collapsed), `1` (tension remains or user declined), `2` (config/runtime error).

## Review Focus

1. **Concurrent workspace mutation during `relax`:** If a file in `W` changes while `Oracle::relax` is running in `W'`, collapse must detect `merkle_hash(W) != base_hash` and abort without overwriting `W` (pinned in Task 2).
2. **Symlinks & binary files in `W`:** Non-UTF-8/binary files and relative symlinks must hash and collapse cleanly without panicking on UTF-8 diff formatting (pinned in Task 2 & Task 6).
3. **Subprocess hang / timeout cleanup:** An invariant or oracle command that sleeps past `timeout_secs` must be killed cleanly (returning failure / non-zero energy) and never deadlock `relax` (pinned in Task 4 & Task 5).
4. **Reward-hacking via `rusteron.toml` or `.gitignore`:** An oracle that weakens `rusteron.toml` or adds failing files to `.gitignore` inside `W'` must be rejected even if `T'` appears lower (pinned in Task 1 & Task 3).
5. **File deletion & nested new directories in `Δ`:** Collapsing `Δ` must create missing parent directories for added files and remove deleted files (cleaning empty dirs if needed) without leaving stale files in `W` (pinned in Task 2).

---

## File Structure (Reverse-Time Construction Order)

| Order | File(s) | Responsibility |
|---:|---|---|
| **1 (End)** | `Cargo.toml`, `src/lib.rs`, `tests/equilibrium_proof.rs` | Crate manifest, typed module boundary stubs, and final black-box equilibrium proof (written first, RED until Task 6). |
| **2** | `src/collapse.rs` | Filtered `WorkspaceDiff` (`Δ`), unified diff rendering, concurrent-hash guard, atomic apply to `W`, `CollapseMode` policy. |
| **3** | `src/field.rs` | Chained multi-step superposition loop (`max_steps`), parallel branch execution (`std::thread::scope`), tamper guard, Lyapunov selection, `T_0 == 0` `--intent` single-step rule. |
| **4** | `src/oracle.rs` | Stateless `Projection` builder (bounded tree + intents + 4KB failing tails), `Oracle` trait, `CmdOracle`, `AgyOracle`. |
| **5** | `src/tension.rs`, `src/cow.rs` | Immutable invariant runner with timeout + 4KB tails (`Tension`), same-`st_dev` Btrfs reflink CoW clone + cross-device fallback + RAII `Superposition` drop guard. |
| **6 (Start)** | `src/world.rs`, `src/config.rs`, `src/watch.rs`, `src/main.rs` | `.gitignore`-aware `blake3` Merkle hash, `rusteron.toml` config + validation, foreground file watcher, and CLI (`init`, `status`, `relax`, `watch`) wiring everything so Task 1 turns GREEN. |

---

### Task 1 (Step 6 — The End): Crate Scaffold & Black-Box Equilibrium Proof

**Files:**
- Create: `Cargo.toml`
- Create: `src/lib.rs`
- Create: `src/main.rs` (minimal stub `fn main() { std::process::exit(2); }`)
- Test: `tests/equilibrium_proof.rs`

**Interfaces:**
- Produces: Binary `rusteron` CLI contract (`status`, `relax --collapse ... --oracle ... --intent ... --parallel ...`, `init`) verified end-to-end by `tests/equilibrium_proof.rs`.

- [ ] **Step 1: Create `Cargo.toml`, `src/lib.rs`, and stub `src/main.rs`**
  - `Cargo.toml`: `name = "rusteron"`, `version = "0.1.0"`, `edition = "2024"`, dependencies: `anyhow`, `blake3`, `clap` (`derive`), `ignore`, `notify`, `serde` (`derive`), `serde_json`, `similar`, `thiserror`, `toml`; dev-dependencies: `tempfile`.
  - `src/lib.rs`: declare public module shells (`pub mod config; pub mod world; pub mod cow; pub mod tension; pub mod oracle; pub mod field; pub mod collapse; pub mod watch;`) once each task creates its file (initially empty `src/lib.rs`).

- [ ] **Step 2: Write the final black-box equilibrium proof in `tests/equilibrium_proof.rs`**
  Write 5 integration tests invoking the compiled `rusteron` binary (`env!("CARGO_BIN_EXE_rusteron")`) against temporary workspaces using `kind = "cmd"` deterministic mock oracles:
  1. `proof_converges_broken_workspace_to_equilibrium`: workspace has failing check (`T = 10`), mock oracle fixes file in `W'`, `rusteron relax --collapse auto` exits `0`, `rusteron status` exits `0`, target file is updated, and zero superposition dirs remain under `XDG_CACHE_HOME/rusteron/runs/`.
  2. `proof_rejects_reward_hacking_of_rusteron_toml`: mock oracle rewrites `rusteron.toml` to `run = "true"` instead of fixing code; `rusteron relax --collapse auto` exits `1`, `W/rusteron.toml` and `W` files are byte-for-byte unchanged.
  3. `proof_crashing_oracle_leaves_world_untouched`: mock oracle exits `1` after writing garbage; `rusteron relax --collapse auto` exits `1` and `W` is untouched.
  4. `proof_intent_on_equilibrium_forbids_auto_collapse`: workspace starts at `T = 0`, `rusteron relax --intent "add comment" --collapse auto` exits `2` (refused), while `--collapse never` exits `0` and prints a non-empty unified diff without mutating `W`.
  5. `proof_dry_run_chains_multi_step_without_mutating_world`: workspace requires 2 steps (`T: 20 -> 10 -> 0`), `rusteron relax --collapse never` exits `0`, reports `20 -> 0`, and leaves `W` completely untouched.

- [ ] **Step 3: Run `cargo test --test equilibrium_proof` to verify RED**
  Run: `cargo test --test equilibrium_proof`
  Expected: Compiles cleanly and FAILS (all 5 tests fail because `main.rs` is a stub returning exit code `2`).

- [ ] **Step 4: Commit**
  ```bash
  git add Cargo.toml Cargo.lock src/lib.rs src/main.rs tests/equilibrium_proof.rs
  git commit -m "test: establish final black-box equilibrium proof (reverse-time step 6)"
  ```

---

### Task 2 (Step 5): Collapse Gate (`src/collapse.rs`)

**Files:**
- Create: `src/collapse.rs`
- Modify: `src/lib.rs` (export `pub mod collapse;`)

**Interfaces:**
- Consumes: `crate::world::list_tracked_files(root: &Path) -> Result<BTreeSet<PathBuf>>`, `crate::world::merkle_hash(root: &Path) -> Result<String>` (temporary stub or trait/fn in `world.rs` filled in Task 6 — to keep `cargo test --lib` compiling at every step, put minimal `world::list_tracked_files` + `world::merkle_hash` signatures in `src/world.rs` or pass file-list helper in unit tests; cleanest in Rust is defining `FileChange` & `WorkspaceDiff` directly on `Path` + `ignore` walk, or injecting `merkle_hash` closure).
- Produces:
  - `pub enum CollapseMode { Ask, Auto, Never }`
  - `pub enum FileChange { Added(PathBuf, Vec<u8>), Modified(PathBuf, Vec<u8>, Vec<u8>), Deleted(PathBuf, Vec<u8>) }`
  - `pub struct WorkspaceDiff { pub changes: Vec<FileChange>, pub changed_lines: usize }`
  - `pub fn compute_diff(base: &Path, candidate: &Path, filter_files: impl Fn(&Path) -> Result<BTreeSet<PathBuf>>) -> Result<WorkspaceDiff>`
  - `pub fn render_unified_diff(diff: &WorkspaceDiff) -> String` (handles binary files cleanly as `Binary files differ`)
  - `pub fn validate_collapse_mode(mode: CollapseMode, strict_decrease: bool) -> Result<()>` (rejects `Auto` when `!strict_decrease`)
  - `pub fn apply_diff_atomic(target: &Path, diff: &WorkspaceDiff, expected_base_hash: &str, current_hash_fn: impl Fn(&Path) -> Result<String>) -> Result<()>`

- [ ] **Step 1: Write failing unit tests in `src/collapse.rs`**
  - `test_diff_added_modified_deleted_and_binary`: verifies `Added`, `Modified`, `Deleted`, nested directory creation, binary file diff rendering without panic, and `changed_lines` count.
  - `test_apply_diff_aborts_on_concurrent_modification`: `current_hash_fn` returns a different hash than `expected_base_hash` → returns error and leaves `target` untouched.
  - `test_auto_collapse_rejected_without_strict_decrease`: `validate_collapse_mode(CollapseMode::Auto, false)` returns `Err`.
  - `test_apply_diff_creates_nested_dirs_and_removes_deleted`: verifies atomic temp-file-then-rename write and file removal.

- [ ] **Step 2: Run unit tests to verify they fail**
  Run: `cargo test --lib collapse`
  Expected: FAIL (unimplemented).

- [ ] **Step 3: Implement `src/collapse.rs`**
  Use `similar::TextDiff::from_lines` for UTF-8 files (falling back to `"Binary file changed\n"` when `std::str::from_utf8` fails). Write modified/added files via sibling temp file + `std::fs::rename` for atomicity.

- [ ] **Step 4: Run `cargo test --lib collapse` to verify PASS**
  Run: `cargo test --lib collapse`
  Expected: PASS (4/4).

- [ ] **Step 5: Commit**
  ```bash
  git add src/collapse.rs src/lib.rs
  git commit -m "feat(collapse): implement atomic diff collapse gate and concurrent-edit guard"
  ```

---

### Task 3 (Step 4): Lyapunov Convergence Field (`src/field.rs`)

**Files:**
- Create: `src/field.rs`
- Modify: `src/lib.rs` (export `pub mod field;`)

**Interfaces:**
- Consumes: `crate::collapse::{WorkspaceDiff, compute_diff}` and trait abstractions for `TensionEvaluator`, `SuperpositionFactory`, and `OracleRunner` (so `field.rs` is 100% unit-testable in isolation AND dictates the exact traits that Tasks 4 & 5 must implement!).
- Produces:
  - `pub struct FieldParams { pub max_steps: usize, pub parallel: usize, pub cli_intent: Option<String> }`
  - `pub enum RelaxOutcome { AlreadyEquilibrium { energy: u64 }, Converged { initial_energy: u64, final_energy: u64, steps: usize, diff: WorkspaceDiff, strict_decrease: bool }, Stalled { initial_energy: u64, best_energy: u64, steps: usize, diff: Option<WorkspaceDiff> } }`
  - `pub fn run_relaxation<C, T, O>(workspace: &Path, params: &FieldParams, cow: &C, tension: &T, oracle: &O, filter_files: &impl Fn(&Path) -> Result<BTreeSet<PathBuf>>) -> Result<RelaxOutcome>`

- [ ] **Step 1: Write failing unit tests in `src/field.rs` using in-memory mock `cow`/`tension`/`oracle`**
  - `test_already_equilibrium_exits_without_calling_oracle`: `T_0 == 0` and `cli_intent == None` → `AlreadyEquilibrium`, 0 oracle calls.
  - `test_chains_multi_step_and_stops_at_zero`: `T: 20 -> 10 -> 0` in 2 steps → `Converged { steps: 2, strict_decrease: true }`.
  - `test_rejects_tampered_rusteron_toml_and_gitignore`: branch achieves `T = 0` by editing `rusteron.toml` or `.gitignore` → branch rejected, outcome is `Stalled`.
  - `test_parallel_picks_lowest_energy_then_smallest_diff`: 3 parallel branches (`T=10`, `T=0` with 50 lines, `T=0` with 3 lines) → picks `T=0` with 3 lines.
  - `test_cli_intent_at_zero_runs_exactly_one_step_with_strict_decrease_false`: `T_0 == 0` + `cli_intent = Some(...)` → runs 1 step, requires non-empty diff + `T' == 0`, returns `Converged { strict_decrease: false }`.

- [ ] **Step 2: Run `cargo test --lib field` to verify FAIL**
  Run: `cargo test --lib field`
  Expected: FAIL.

- [ ] **Step 3: Implement `src/field.rs`**
  Use `std::thread::scope` for parallel branches (`1..=params.parallel`), check tamper guard (`rusteron.toml` and `.gitignore` byte-equality against `workspace`), apply Lyapunov selection, and chain `W_cur` across steps while dropping losing branches immediately.

- [ ] **Step 4: Run `cargo test --lib field` to verify PASS**
  Run: `cargo test --lib field`
  Expected: PASS (5/5).

- [ ] **Step 5: Commit**
  ```bash
  git add src/field.rs src/lib.rs
  git commit -m "feat(field): implement chained Lyapunov convergence loop and tamper guard"
  ```

---

### Task 4 (Step 3): Stateless Oracle & Projection (`src/oracle.rs`)

**Files:**
- Create: `src/oracle.rs`
- Modify: `src/lib.rs` (export `pub mod oracle;`)

**Interfaces:**
- Consumes: `crate::field::OracleRunner`, `crate::tension::TensionReport` (or shared `Projection` struct).
- Produces:
  - `pub struct Projection { pub workspace_files: Vec<String>, pub intents: Vec<String>, pub failing_invariants: Vec<FailingInvariant>, pub energy: u64 }`
  - `pub fn build_projection(files: &[PathBuf], intents: &[String], failing: Vec<FailingInvariant>, energy: u64) -> Projection` (caps file list to 200 entries and tails to 4096 bytes)
  - `pub fn render_prompt(proj: &Projection) -> String`
  - `pub struct CmdOracle { pub command: String, pub timeout: Duration }`
  - `pub struct AgyOracle { pub binary: String, pub args: Vec<String>, pub timeout: Duration }`

- [ ] **Step 1: Write failing unit tests in `src/oracle.rs`**
  - `test_cmd_oracle_receives_projection_json_on_stdin_and_mutates_branch`: runs a `sh -c` command that parses stdin JSON and writes a file in `W'`.
  - `test_cmd_oracle_kills_timed_out_process`: runs `sleep 10` with `timeout = 200ms` → returns timeout error in <1s without hanging.
  - `test_agy_oracle_builds_expected_args_with_print_timeout`: verifies `agy -p <prompt> --print-timeout <N>s --mode accept-edits --disable-slash-commands`.
  - `test_projection_bounds_files_and_tails`: verifies 500 files capped to 200 and 10KB stderr truncated to last 4096 bytes.

- [ ] **Step 2: Run `cargo test --lib oracle` to verify FAIL**
  Run: `cargo test --lib oracle`
  Expected: FAIL.

- [ ] **Step 3: Implement `src/oracle.rs`**
  Implement `CmdOracle` and `AgyOracle` with polling/wait timeout + `child.kill()` cleanup so hung subprocesses never leak.

- [ ] **Step 4: Run `cargo test --lib oracle` to verify PASS**
  Run: `cargo test --lib oracle`
  Expected: PASS (4/4).

- [ ] **Step 5: Commit**
  ```bash
  git add src/oracle.rs src/lib.rs
  git commit -m "feat(oracle): implement stateless projection, cmd oracle, and agy adapter"
  ```

---

### Task 5 (Step 2): Tension Evaluator & Btrfs CoW Superposition (`src/tension.rs`, `src/cow.rs`)

**Files:**
- Create: `src/tension.rs`
- Create: `src/cow.rs`
- Modify: `src/lib.rs` (export `pub mod tension; pub mod cow;`)

**Interfaces:**
- Consumes: `crate::field::{TensionEvaluator, SuperpositionFactory}`
- Produces:
  - `src/tension.rs`: `InvariantSpec`, `InvariantResult`, `TensionReport`, `evaluate_tension(dir: &Path, invariants: &[InvariantSpec], timeout: Duration) -> Result<TensionReport>`
  - `src/cow.rs`: `SuperpositionGuard` (implements `Drop` to remove its directory), `create_superposition(source: &Path, run_id: &str, label: &str) -> Result<SuperpositionGuard>`, `resolve_cache_root(source: &Path) -> PathBuf` (selects `${XDG_CACHE_HOME:-$HOME/.cache}/rusteron/runs` when `st_dev` matches `source`, else `std::env::temp_dir()/rusteron/runs`).

- [ ] **Step 1: Write failing unit tests in `src/tension.rs` and `src/cow.rs`**
  - `tension::test_evaluates_passing_and_failing_weights`: 2 invariants (weight 10 pass, weight 7 fail) → `energy == 7`, captures bounded `stderr_tail`.
  - `tension::test_timeout_counts_as_failure`: `sleep 10` with `timeout = 200ms` → `passed == false`, contributes `weight` to `energy`.
  - `cow::test_superposition_isolates_writes_and_cleans_up_on_drop`: creates superposition of temp dir, mutates file inside `W'`, asserts `W` unchanged, drops guard, asserts `W'` directory is deleted.
  - `cow::test_same_dev_prefers_xdg_cache_root`: verifies `resolve_cache_root` picks `XDG_CACHE_HOME` when on same `st_dev` as `source`.

- [ ] **Step 2: Run `cargo test --lib tension` and `cargo test --lib cow` to verify FAIL**
  Run: `cargo test --lib tension && cargo test --lib cow`
  Expected: FAIL.

- [ ] **Step 3: Implement `src/tension.rs` and `src/cow.rs`**
  In `src/cow.rs`, use `std::os::unix::fs::MetadataExt::dev()` to check `st_dev` affinity, and invoke `cp -a --reflink=auto` (copying workspace contents cleanly on Linux Btrfs with instant zero-copy reflinks, falling back to `cp -a` / recursive copy if `--reflink=auto` is unsupported).

- [ ] **Step 4: Run `cargo test --lib tension && cargo test --lib cow` to verify PASS**
  Run: `cargo test --lib tension && cargo test --lib cow`
  Expected: PASS (4/4).

- [ ] **Step 5: Commit**
  ```bash
  git add src/tension.rs src/cow.rs src/lib.rs
  git commit -m "feat(core): implement tension evaluator and Btrfs CoW superposition guard"
  ```

---

### Task 6 (Step 1 + Step 0 — The Beginning): World Merkle Hash, Config, Watch & CLI (`src/world.rs`, `src/config.rs`, `src/watch.rs`, `src/main.rs`)

**Files:**
- Create: `src/world.rs`
- Create: `src/config.rs`
- Create: `src/watch.rs`
- Modify: `src/lib.rs` (export `pub mod world; pub mod config; pub mod watch;`)
- Modify: `src/main.rs` (full `clap` CLI wiring `init`, `status`, `relax`, `watch` + exact exit codes `0`/`1`/`2`)

**Interfaces:**
- Consumes: All modules from Tasks 2–5 (`collapse`, `field`, `oracle`, `tension`, `cow`).
- Produces: Complete `rusteron` binary satisfying every assertion in Task 1's `tests/equilibrium_proof.rs`.

- [ ] **Step 1: Write failing unit tests in `src/world.rs` and `src/config.rs`**
  - `world::test_merkle_hash_deterministic_and_respects_gitignore`: verifies ignored files (`target/`) and `.git/` do not change hash; modifying a tracked file or binary file changes hash.
  - `config::test_parses_valid_rusteron_toml_and_defaults`: verifies default `oracle.args = ["--mode", "accept-edits", "--disable-slash-commands"]`, `max_steps = 5`, `parallel = 1`, `collapse = "ask"`.
  - `config::test_rejects_invalid_parallel_or_unknown_oracle`: verifies `parallel = 0` or unknown `oracle.kind` returns config error.

- [ ] **Step 2: Implement `src/world.rs`, `src/config.rs`, `src/watch.rs`, and `src/main.rs`**
  - `src/world.rs`: `ignore::WalkBuilder` (`.gitignore`-aware, skipping `.git/`), sorted relative paths hashed with `blake3` (path + NUL + file bytes; symlink target bytes for symlinks).
  - `src/config.rs`: `RusteronConfig` matching `rusteron.toml` schema + `generate_starter_config(root: &Path)` auto-detecting `Cargo.toml`, `package.json`, or `pyproject.toml`.
  - `src/watch.rs`: `notify::recommended_watcher` debounced foreground loop triggering `relax` whenever `T(W, I) > 0`.
  - `src/main.rs`: `clap` subcommands (`init`, `status`, `relax`, `watch`) with exact exit codes (`0`, `1`, `2`).

- [ ] **Step 3: Run the ENTIRE test suite — watch Task 1's `tests/equilibrium_proof.rs` turn GREEN!**
  Run: `cargo test`
  Expected: ALL unit tests AND all 5 black-box tests in `tests/equilibrium_proof.rs` PASS!

- [ ] **Step 4: Commit**
  ```bash
  git add src/world.rs src/config.rs src/watch.rs src/main.rs src/lib.rs
  git commit -m "feat(cli): wire world hash, config, watch, and CLI — equilibrium proof green"
  ```
