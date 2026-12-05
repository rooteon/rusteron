# `rusteron` — Equilibrium Field Kernel Design

**Date:** 2026-12-06  
**Repository:** `/home/null/Documents/rusteron`  
**Language / Toolchain:** Rust (`rustc 1.100.1`, `cargo 1.100.1`)

---

## 1. Intent & Why

Modern coding agent CLIs (such as `antigravity-cli`, with 1,543 open issues) couple six orthogonal concerns inside one stateful, time-ordered chat loop: TUI rendering, append-only conversation history, permission pre-checks, tool/MCP RPC plumbing, process sandboxing, and LLM control flow. Because every seam between those named boundaries leaks (compaction amnesia, runaway loops, permission deadlocks, TUI flicker, corrupted sessions, vendor lock-in), patching individual bugs never converges.

**`rusteron` inverts the architecture.** Instead of a chat-driven agent mutating a workspace over time, `rusteron` is a minimal **Equilibrium Field Kernel** for any workspace:

- A workspace has a **World State `W`** (content-addressed files) and a set of **Living Invariants `I`** (declarative checks + natural-language intents stored right in the repo).
- A deterministic **Tension Function `T(W, I)`** measures the exact distance between `W` and `I`.
- Whenever `T(W, I) > 0`, `rusteron` spawns a zero-copy **Copy-on-Write (CoW) superposition `W'`**, invokes a **stateless, interchangeable Oracle** (`relax(W, T) -> Δ`), re-evaluates `T(W', I)`, and **only allows a state transition (Collapse) when energy strictly decreases** (`T(W', I) < T(W, I)` — Lyapunov stability).

Nothing touches real workspace files until a verified, energy-reducing delta is ready to collapse.

---

## 2. Goals, Non-Goals & Anti-Goals

### Goals
1. **Stateless Oracle Calls:** Every `relax()` invocation receives a freshly projected, bounded snapshot of `(relevant files, failing invariants, current tension)` — zero append-only chat tape, zero compaction.
2. **Zero-Damage Superposition Execution:** All candidate mutations run inside an isolated CoW clone of the workspace (Btrfs/APFS reflink `cp --reflink=auto` or clean directory copy fallback), never mutating the live working tree.
3. **Strict Lyapunov Convergence & Halting:** Every relaxation step must strictly reduce the deterministic tension vector `T(W, I)`. Non-improving branches are discarded immediately; a hard budget (`max_steps`, `max_parallel`) guarantees termination.
4. **Pluggable, Disposable Intelligence:** Oracles are invoked through a tiny trait (`Oracle`) with two built-in adapters in v1:
   - **`agy` adapter** (runs `agy -p` headless as a single-shot stateless oracle inside `W'`).
   - **`cmd` adapter** (runs any user-configured shell command / local LLM CLI / mock script, enabling deterministic offline testing and zero vendor lock-in).
5. **Human-Controlled Collapse:** By default (`--collapse=ask`), `rusteron` shows the exact unified diff and tension drop (`T: 20 -> 0`) and collapses into `W` only on confirmation (or automatically under explicit `--collapse=auto` when `T` strictly decreases). All collapses happen inline in `rusteron relax` (no persistent patch store or `rusteron apply` in v1 — `rusteron` stays 100% stateless between runs).

### Non-Goals (v1)
- No built-in TUI, chat window, or terminal multiplexer (users stay in their own editor/terminal).
- No MCP server multiplexer, OAuth vault, or `agy` plugin wrapper.
- No OS-level root/container runtime (Docker/Firecracker/cgroups) in v1 — isolation is filesystem CoW + subprocess timeout + restricted env; stronger OS sandboxing (Landlock/seccomp) is a future layer.
- No continuous background daemon in v1 (watching/continuous mode `rusteron watch` is explicit foreground watch, not a systemd daemon).

### Anti-Goals (What Would Make This a Failure Even If It Works)
- **Becoming another chat CLI:** If `rusteron` starts accumulating multi-turn conversation logs or prompt history across steps, the core invariant is broken.
- **Unverified mutations reaching `W`:** Even a single byte written to the live workspace when `T(W', I) >= T(W, I)` or when the oracle crashes is a critical failure.
- **Bloated dependency tree / slow startup:** The kernel must remain small, fast, and auditable (~1,000–2,000 LOC in v1, single static-friendly binary).

---

## 3. Environment & Constraints

- **Target OS (primary):** Linux (`btrfs` verified on `/home`, supporting instant zero-copy reflinks via `FICLONE` / `cp --reflink=auto`). Must degrade gracefully on non-CoW filesystems (ext4, macOS APFS, tmpfs) via fast filtered copy (excluding `.git/objects` heavy data or using hardlinks/reflinks where safe, always isolating mutable files).
- **Toolchain:** Rust 1.100.1 (`cargo`), edition 2024.
- **External binary available:** `/home/null/.local/bin/agy` for the `agy` oracle adapter, plus arbitrary `sh -c` commands for checks and the `cmd` oracle adapter.
- **Workspace hygiene & CoW mount affinity:** Ephemeral superposition directories MUST live on the **same filesystem as `W`** whenever possible so Btrfs/APFS reflinks (`FICLONE`) succeed without `EXDEV`. Default root: `${XDG_CACHE_HOME:-$HOME/.cache}/rusteron/runs/<ws_hash>/<run_id>/` when it shares the same device ID (`st_dev`) as `W`, falling back to `std::env::temp_dir()/rusteron/...` (with standard filtered copy) only when cross-device. This keeps `W`'s `git status` 100% clean AND lets heavy build caches like `target/` be zero-copy reflinked on Btrfs.

---

## 4. Approaches Considered

| Approach | Summary | Trade-offs |
|---|---|---|
| **A. Antigravity Plugin + Exoskeleton Wrapper** | Build `rusteron` as a Rust `hooks.json` + MCP hub + `agy` launcher. | Still coupled to `agy`'s internal chat tape, weekly breaking changes, and 2D seams. Treats symptoms rather than eliminating them. |
| **B. Elixir/BEAM Supervision Flight Computer** | Build the equilibrium loop as OTP supervision trees with actor mailboxes. | Best-in-class fault isolation for long-lived multi-agent daemons, but requires BEAM runtime, heavier setup, and isn't a single native binary in this Rust repo. |
| **C. Minimal Rust Equilibrium Kernel (`W / I / T / CoW-Relax`)** *(Chosen)* | Single Rust binary implementing Merkle World `W`, declarative Invariants `I` (`.rusteron.toml`), deterministic Tension `T(W, I)`, CoW superposition clones, stateless pluggable Oracle (`agy -p` / `cmd`), and Lyapunov Collapse Gate. | Zero lock-in, sub-millisecond startup, native Btrfs reflink CoW, testable offline with deterministic mock oracles, clean foundation for future AST/WASM/Landlock extensions. Trade-off: v1 relies on executable invariants (tests/linters/commands) for strict tension measurement; purely subjective intents still need a human collapse review. |

**Decision:** Approach **C** (my call, aligned with the Equilibrium Field paradigm we converged on and the existing Rust workspace).

---

## 5. Architecture & Exact Contracts

### 5.1 The Three Core Primitives

#### 1. World `W` & Invariants `I`
- **World `W`**: The target workspace directory, identified by a deterministic **Merkle/Content Hash** computed over all non-ignored workspace files (respecting `.gitignore` + skipping `.git/` and `.rusteron/`).
- **Invariants `I`**: Declared in `<workspace>/rusteron.toml`:
  ```toml
  [oracle]
  # "agy" | "cmd"
  kind = "agy"
  # Extra CLI args passed to `agy` (defaults to ["--mode", "accept-edits", "--disable-slash-commands"])
  args = ["--mode", "accept-edits", "--disable-slash-commands"]
  # Used when kind = "cmd"; receives projection JSON on stdin, runs inside W'
  command = ""
  timeout_secs = 120

  [field]
  max_steps = 5
  parallel = 1        # Number of superposition branches per step (1..=4)
  collapse = "ask"    # "ask" | "auto" | "never" (dry-run)

  # Deterministic executable invariants (contribute directly to Tension T)
  [[invariant]]
  name = "cargo-check"
  kind = "command"
  run = "cargo check --quiet"
  weight = 10

  [[invariant]]
  name = "cargo-test"
  kind = "command"
  run = "cargo test --quiet"
  weight = 10

  # Declarative intent invariants (included in Oracle projection; verified by executable invariants + human collapse)
  [[intent]]
  id = "auth-timeout"
  description = "All HTTP client calls must enforce a 30s timeout."
  ```

#### 2. Tension Function `T(W, I)`
- Evaluates every `[[invariant]]` command inside the given directory (`W` or `W'`) with a configurable timeout.
- Produces a deterministic **Tension Vector**:
  - `energy: u64` — sum of `weight` for every failing invariant (exit code != 0 or timeout). `energy == 0` means **Equilibrium**.
  - `results: Vec<InvariantResult>` — per-invariant `{ name, passed, exit_code, duration_ms, stdout_tail, stderr_tail }` (tails bounded to e.g. 4 KB each so projections stay tiny and cache-friendly).
- **Anti-Reward-Hacking Invariant (Trust Boundary):** `T(W', I)` ALWAYS evaluates the immutable `I` parsed from `W/rusteron.toml` before the run starts. Any candidate branch `W'` that modifies or deletes `rusteron.toml` (or `.gitignore`) is **rejected automatically** before scoring.
- **Strict Lyapunov Ordering & `T_0 == 0` Intent Semantics:**
  - Normal tension relaxation (`T_0.energy > 0`): `W'` strictly improves over the current best state `W_cur` iff `T(W').energy < T(W_cur).energy`. Persistent `[[intent]]` entries in `rusteron.toml` act as guidance during tension relaxation and do **not** trigger relaxation when `T_0.energy == 0` (preventing `rusteron watch` from looping forever).
  - Explicit `--intent "..."` CLI override when `T_0.energy == 0`: appends the CLI intent to `[[intent]]`, runs **exactly 1 step** (`parallel` branches), passes iff `T(W').energy == 0` AND `Δ = diff(W, W')` is non-empty, and **forces `--collapse=ask` or `--collapse=never`** (`--collapse=auto` is rejected when there is no strict Lyapunov decrease).

#### 3. CoW Superposition, Projection, Chained Relaxation & Single Collapse
1. **Measure `T_0 = T(W, I)`** and record `base_hash = merkle_hash(W)`. If `T_0.energy == 0` and no CLI `--intent` was passed, print `EQUILIBRIUM (T=0)` and exit `0`.
2. **Chained Multi-Step Loop Inside Superposition (`step = 1..=max_steps`, with `W_cur` starting at `W`):**
   - **Project `P(W_cur, I, T_cur)`** — a fresh, bounded, stateless JSON/Markdown projection containing ONLY: workspace root layout (bounded), active `[[intent]]` descriptions, and failing `[[invariant]]` commands + bounded stderr/stdout tails. *Never* any prior conversation history or failed attempt transcripts.
   - **Spawn Superposition Branches `W'_1..W'_k`**: clone `W_cur` into `${XDG_CACHE_HOME:-$HOME/.cache}/rusteron/runs/<ws_hash>/<run_id>/step-<s_idx>-branch-<k>/` using zero-copy CoW reflinks on matching `st_dev` (including ignored build dirs like `target/` so incremental builds stay warm; fallback to filtered copy on cross-device). Run up to `field.parallel` branches concurrently.
   - **Relax (`Oracle::relax(W'_k, P)`)**:
     - **`agy` adapter**: executes `agy -p "<rendered projection>" --print-timeout <timeout_secs>s <oracle.args...>` (default args: `--mode accept-edits --disable-slash-commands`) with `cwd = W'_k`.
     - **`cmd` adapter**: executes `sh -c "<oracle.command>"` with `cwd = W'_k` and projection JSON on `stdin`.
   - **Measure `T'_k = T(W'_k, I)` & Filter Tampering**: reject any branch touching `rusteron.toml` or `.gitignore`, then pick the branch with the lowest `T'_k.energy` (ties broken by smallest `.gitignore`-filtered diff size).
   - **Lyapunov Gate**: if `T'_best.energy < T_cur.energy` (or valid single-step `--intent` `0 -> 0` non-empty diff), promote `W_cur = W'_best`, `T_cur = T'_best`, discard losing branches, and stop early if `T_cur.energy == 0`. Otherwise halt immediately (no further improvement possible).
3. **Single Atomic Collapse (`Δ = diff(W, W_cur)`):**
   - Compute `Δ` strictly over the `.gitignore`-filtered, non-`.git/` file set (identical to `merkle_hash(W)`, so build artifacts like `target/` created during `T(W', I)` are never diffed or collapsed back into `W`).
   - Show concise summary: `T: <T_0> -> <T_cur>`, changed files, and unified diff `Δ`.
   - `--collapse=ask`: prompt `[y/N]` in terminal; verify `merkle_hash(W) == base_hash` (abort on concurrent workspace edit), then apply `Δ` atomically to `W` on `y`.
   - `--collapse=auto`: verify `merkle_hash(W) == base_hash`, then apply `Δ` atomically to `W` (only allowed when `T_cur.energy < T_0.energy`).
   - `--collapse=never`: print diff and exit without touching `W`.
4. **Cleanup:** Always remove all ephemeral superposition directories on drop/exit (RAII guard + `Ctrl+C` signal handler).

---

## 6. CLI Surface (v1)

```text
rusteron init                         # Creates starter rusteron.toml (auto-detects cargo/npm/pytest)
rusteron status                       # Computes Merkle hash of W and evaluates T(W, I); exits 0 iff T==0
rusteron relax [--intent "..."]       # Runs one equilibrium convergence cycle (up to max_steps)
               [--collapse ask|auto|never]
               [--parallel N]
               [--oracle agy|cmd]
rusteron watch                        # Watches W & rusteron.toml; triggers relax whenever T(W, I) > 0
```

Exit codes:
- `0`: Equilibrium reached (`T == 0`) or intent collapsed cleanly.
- `1`: Tension remains (`T > 0`) after `max_steps` or user declined collapse.
- `2`: Configuration or runtime error (invalid `rusteron.toml`, missing oracle binary).

---

## 7. What Is Left to the Builder

- Exact crate selection (e.g., `clap`, `serde`, `toml`, `blake3` or `sha2`, `similar` for unified diff, `ignore` for `.gitignore`-aware walking, `notify` for `watch`, `tokio` or `std::thread` for parallel branches).
- Exact CoW clone implementation strategy (e.g., `reflink-copy` crate vs `FICLONE` ioctl + fallback copy, and how `.git/` is handled so `git` commands inside `W'` work without touching `W/.git`).
- Exact prompt template rendered for the `agy -p` oracle adapter from the projection struct `P`.
- Atomic file-apply mechanics when collapsing `Δ` from `W'` into `W` (handling added, modified, and deleted files cleanly, plus rejecting collapse if `W`'s Merkle hash changed concurrently during `relax`!).
