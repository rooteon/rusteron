# `rusteron v1.0` — Proof-Carrying Reality Lattice Architecture

**Date:** 2026-12-06  
**Repository:** `/home/null/Documents/rusteron`  
**Status:** Architecture Spec (Ready for `atlas` / `atlas-weave` implementation)

---

## 1. Architectural Shift (From `v0.3.2` Tool to `v1.0` Universal Substrate)

In `v0.3.2`, `rusteron` is a self-contained equilibrium driver that *calls* an oracle (`agy`/`cmd`) and assumes `git` owns history. That creates two subtle upward dependencies: `rusteron` knows about `agy`'s CLI flags, and every Collapse overwrites `W` irreversibly without preserving `W_before` or guaranteeing multi-file all-or-nothing atomicity.

**`rusteron v1.0` inverts the dependency arrow.** Nothing sits beneath `rusteron`; *every* intelligence (`agy`, Claude, Codex, `atlas-orchestrator`, CI, humans) plugs *into* `rusteron`:

- `rusteron` becomes a **Proof-Carrying Reality Lattice** — a standalone, zero-dependency substrate (works with or without `.git/`) built on **one immutable content-addressed object (`StateNode`)** and **four universal operations (`open`, `crystallize`, `discard`, `revert`/`verify`/`log`)**.
- Existing `rusteron relax` becomes a thin composition (`open → Oracle → crystallize`) rather than a separate engine.
- Zero new crates required (`blake3`, `serde`, `serde_json`, `ignore`, `reflink-copy`, `landlock` are already in `Cargo.toml`).

---

## 2. Adversarial Self-Challenge (5 Threats & Architectural Defenses)

| # | Threat | Failure Mode If Ignored | Architectural Defense in `v1.0` |
|---|---|---|---|
| **1** | **Proof-Forgery Illusion** | Calling a local `blake3` hash an "unforgeable ZK proof" is dishonest on an untrusted local host. | Call it a **Content-Addressed Equilibrium Receipt (`StateNode`)** whose truth is **re-verifiable by replay** (`rusteron verify <id>` reconstructs `W_before` → applies `Δ` inside CoW → re-runs `T` under `Landlock`/`offline` → confirms `T_after` and `world_after`). |
| **2** | **Storage Bloat & Fighting `.git/`** | Storing full repo snapshots per step explodes disk and conflicts with `.git/`. | Store ONLY immutable JSON `StateNode` receipts containing `.gitignore`-filtered forward `Δ` + inverse `Δ⁻¹` in `.rusteron/lattice/objects/<id>.json` + `HEAD` pointer (few KB per transition; `.rusteron/` is already excluded by `world::list_tracked_files`). |
| **3** | **Ruler-Freeze Deadlock** | Freezing `tests/` forever makes legitimate test additions impossible; leaving `tests/` unprotected lets oracles delete tests to achieve `T = 0`. | Compute language-agnostic **Law Hash `H(I)`** over `rusteron.toml` + `.gitignore` + optional `[field] protect = ["tests/**"]` glob/prefix paths. Fixed-law transitions require `H(I') == H(I)`; explicit human `--amend-law` (forbids `--collapse auto`) records a visible `law_before != law_after` edge in the Lattice. |
| **4** | **Orphaned External Superpositions** | External agents (`rusteron open`) crashing before `crystallize`/`discard` leak CoW directories in `~/.cache/rusteron/runs/`. | Store a tiny lease manifest (`session.json`: `id`, `workspace`, `base_hash`, `law_hash`, `pid`, `created_at`) per open superposition; provide `rusteron gc` and `rusteron sessions` to inspect/reap stale leases. |
| **5** | **Half-Torn Multi-File Collapse** | Writing 5 files sequentially and failing on file #3 (`ENOSPC` / permissions) leaves `W` corrupted in a state that never existed in `W` or `W'`. | Upgrade `apply_diff_atomic` to **All-or-Nothing Transactional Collapse**: capture in-memory rollback entries (`Δ⁻¹`) before mutating; if any file write/delete fails mid-batch, roll back all prior writes in reverse order before returning `Err`. |

---

## 3. Core Data Model (Single Substance)

### 3.1 Law Hash `H(I)` (`src/world.rs`)
- Computed deterministically with `blake3` over:
  1. `rusteron.toml` bytes
  2. All `.gitignore` files in `W` (sorted relative paths, non-symlink)
  3. All tracked files matching `[field] protect = [...]` path prefixes (e.g., `"tests/"`, `"specs/"`)
- Language-agnostic: protects test suites in Rust, Python, Go, TS, C++, or SQL with zero AST parsers.

### 3.2 Immutable `StateNode` (`src/lattice.rs`)
Stored under `<workspace>/.rusteron/lattice/objects/<id>.json` (atomic temp-file + rename) with `<workspace>/.rusteron/lattice/HEAD` holding the latest `id`:

```rust
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateNode {
    pub id: String,                     // blake3 of canonical payload (excluding `id`)
    pub parent: Option<String>,         // previous HEAD StateNode id
    pub world_before: String,           // blake3 merkle_hash(W_before)
    pub world_after: String,            // blake3 merkle_hash(W_after)
    pub law_before: String,             // H(I_before)
    pub law_after: String,              // H(I_after)
    pub energy_before: u64,
    pub energy_after: u64,
    pub passed_preserved: bool,         // Passed(W_before) ⊆ Passed(W_after)
    pub isolation: TensionIsolation,    // { offline, sandbox }
    pub actor: String,                  // "agy" | "cmd" | "external" | "human"
    pub delta: StoredDiff,              // Δ  (W_before -> W_after)
    pub inverse: StoredDiff,            // Δ⁻¹ (W_after -> W_before)
    pub timestamp_ms: u128,
}
```

### 3.3 External Superposition Lease (`src/session.rs`)
Stored under `${XDG_CACHE_HOME:-$HOME/.cache}/rusteron/sessions/<id>/`:
- `session.json`: `{ id, workspace, branch_dir, base_hash, law_hash, initial_energy, initial_failing, created_ms }`
- `work/`: the pure-Rust `reflink-copy` CoW clone `W'` (zero extra disk on Btrfs/APFS/ReFS!)
- `open` creates `work/` + `session.json` and measures `T_0` inside a separate ephemeral CoW probe (so `work/` starts clean and live `W` is untouched).
- `crystallize <id>` verifies `H(I') == H(I)` (unless `--amend-law` + non-`auto`), computes `Δ` and `Δ⁻¹` BEFORE `Tension`, runs `evaluate_tension_isolated` under `Landlock` + `unshare -rn`, verifies Pareto + `T' < T`, writes `StateNode` to `.rusteron/lattice/`, applies `Δ` to `W` with All-or-Nothing transactional rollback, updates `HEAD`, and removes the session!
- `discard <id>` deletes the session and `work/` cleanly.

---

## 4. Module Boundaries (File-Disjoint for `atlas-weave` Execution)

| Module | Ownership | Scope |
|---|---|---|
| `src/collapse.rs` | All-or-Nothing transactional `apply_diff_atomic` + `WorkspaceDiff::invert()` (`Δ → Δ⁻¹`) + `StoredDiff` serde codec | Pure diff & atomic apply; zero lattice/session knowledge |
| `src/world.rs` | `law_hash(root, protected_prefixes)` + `matches_protected_prefix` | Pure `blake3` world & law hashing |
| `src/lattice.rs` *(new)* | `StateNode`, `LatticeStore` (`append`, `head`, `load`, `log`, `verify_integrity`), atomic `HEAD` update | Content-addressed immutable receipt store under `.rusteron/lattice/` |
| `src/session.rs` *(new)* | `SuperpositionSession` (`open`, `load`, `list`, `discard`, `gc`) | External CoW session lease lifecycle |
| `src/field.rs` | Enforce `protected_prefixes` in `has_protected_tampering` (zero-parser ruler freeze) | Lyapunov + Pareto convergence loop |
| `src/config.rs` | Add `#[serde(default)] pub protect: Vec<String>` to `FieldConfig` (100% backward compatible!) | Config parsing & validation |
| `src/main.rs` | Wire new universal commands (`open`, `crystallize`, `discard`, `sessions`, `gc`, `log`, `revert`, `verify`) + persist `StateNode` on `relax` collapse | CLI surface & exit codes (`0`/`1`/`2`) |

---

## 5. Universal CLI Surface (`v1.0`)

```text
# Universal Reality-Gate Primitives (for ANY agent, CI, or human)
rusteron open                                          # Creates CoW session -> prints id & W' path
rusteron sessions                                      # Lists active open superpositions
rusteron crystallize <id> [--collapse ask|auto|never]  # Verifies H(I) + Pareto + T'<T -> StateNode -> W
                          [--amend-law]                # Explicit human law change (forbids --collapse auto)
rusteron discard <id>                                  # Destroys superposition without touching W
rusteron gc                                            # Reaps stale/orphaned superposition sessions

# Proof-Carrying Lattice Operations (zero .git dependency)
rusteron log [--limit N]                               # Shows proven StateNode chain from HEAD
rusteron revert [id]                                   # Applies inverse Δ⁻¹ atomically to W (Unitarity!)
rusteron verify [id]                                   # Re-hashes StateNode & replays T in CoW to verify proof

# Existing Self-Driving & Receptor Commands (unchanged, now backed by Lattice!)
rusteron init | status | relax | watch | hook-stop
```

---

## 6. Hard Invariants (Must Hold Across Every `atlas` Verification Lens)

1. **Zero Regression of `v0.3.2`:** All 46 existing tests MUST stay 100% green without breaking existing `rusteron.toml` configs.
2. **All-or-Nothing Collapse:** A simulated mid-collapse I/O failure on file #2 of a 2-file diff MUST restore file #1 to its exact pre-collapse bytes.
3. **Unitarity (`revert`):** `W --(crystallize Δ)--> W' --(revert Δ⁻¹)--> W` MUST yield `merkle_hash(W_reverted) == merkle_hash(W_initial)` (even in a workspace with NO `.git/`!).
4. **Ruler Freeze (`protect`):** With `protect = ["tests/"]`, an oracle modifying any file under `tests/` MUST be rejected even if `T' == 0`; with explicit `--amend-law --collapse ask`, the `StateNode` records `law_before != law_after`.
5. **External Agnosticism:** A shell command (`printf 'OK\n' > "$W_PRIME/value.txt"`) with ZERO knowledge of `agy` MUST be able to `open → edit → crystallize → log → verify → revert` end-to-end.
6. **Zero New Crates & Zero Clippy Warnings:** `cargo clippy --all-targets -- -D warnings` clean; zero dependencies added to `Cargo.toml`.
