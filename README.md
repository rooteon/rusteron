# rusteron

> **Sovereign Proof-Carrying Reality Kernel for Workspaces.**  
> *Read backwards — from the invariant that holds at the end to how transitions are admitted.*

---

## 1. The Sovereign Law ($L_0$ — Conservation of Reality)

`git` is a passive byte ledger: it commits broken builds, deleted tests, and tampered configs without verifying reality. `rusteron` stands above version control as a **self-contained, deterministic physical law** over any workspace (with zero `.git/` requirement):

1. **World $\perp$ Law Separation ($W \perp L$):**
   - `merkle_hash(W)` hashes tracked workspace files, symlinks, and Unix permissions (`& 0o777`).
   - `law_hash(L)` separately domain-hashes `TOML` (`rusteron.toml`), `IGN` (every active `.gitignore`), and `PROT` (`[field].protect` prefixes such as `tests/`).
   - No transition can weaken invariants or hide failing files behind `.gitignore` without explicit `--amend-law`, no `--collapse auto`, and explicit pre-execution confirmation before running modified commands.
2. **De Morgan Pareto & Lyapunov Gate:**
   $$\text{Passed}(W_{\text{before}}) \subseteq \text{Passed}(W_{\text{after}}) \;\land\; \Bigl(T_{\text{after}} < T_{\text{before}} \;\lor\; (0 \to 0 \text{ human-gated}) \;\lor\; \text{explicit law amendment}\Bigr)$$
3. **Universal Hermetic CoW Probes ($W \oplus \Delta$):**
   - `status`, `crystallize`, and `verify` **never** execute invariants against live workspace `W` or `.rusteron/`.
   - Every evaluation runs inside a disposable `reflink-copy` CoW clone (`XDG_CACHE_HOME/rusteron/...`) with optional Linux network namespace isolation (`unshare -rn`) and kernel `Landlock` ABI V3 write confinement (`FullyEnforced`).
4. **Content-Addressed Object Store & Crash-Atomic WAL (`.rusteron/`):**
   - Immutable BLAKE3 blobs (`.rusteron/objects/blobs/<hash>`), sealed transition receipts (`.rusteron/objects/nodes/<id>.json`), and a write-ahead journal (`.rusteron/JOURNAL`) guarantee deterministic recovery if interrupted mid-collapse.
   - `rusteron verify` reconstructs historical trees backward via $\Delta^{-1}$, proves forward unitarity (`compute_diff(W_before, W_after) == delta`), and empirically replays invariants under hermetic isolation.

---

## 2. Usage

```bash
# Install binary
cargo install --path .

# Initialize & inspect workspace equilibrium (never creates .rusteron/)
rusteron init                         # Generates starter rusteron.toml
rusteron status [--json]              # Computes W, L, and T(W, L) in CoW probe; exits 0 iff T == 0

# Isolated CoW session -> Crystallize -> Verify -> Revert
rusteron open [--json]                # Clones W into isolated CoW session worktree
rusteron sessions [--json]            # Lists active CoW sessions for current workspace
rusteron crystallize <id>             # Evaluates W + Δ in probe, checks Pareto/Law, commits StateNode
  [--collapse ask|auto|never]         #   ask (default), auto (only strict T decrease), never (dry-run)
  [--amend-law]                       #   required if rusteron.toml, .gitignore, or protect changed
  [-m|--message "..."]                #   optional transition message sealed into StateNode ID
rusteron discard <id>                 # Discards CoW session without touching W

# Auditable Proof Chain & Unitary Time-Travel
rusteron log [--limit 20] [--json]    # Walks verified HEAD chain
rusteron show [id] [--json]           # Displays sealed StateNode receipt + unified diff
rusteron verify [id]                  # Backward unitary reconstruction + hermetic T replay
  [--allow-unsafe-replay]             #   required when replaying configs without offline+sandbox
rusteron revert [id]                  # HEAD-only unitary rollback verifying on-disk post-images
  [--amend-law] [--collapse ask|never]

# Recovery & Garbage Collection
rusteron gc [--max-age-secs 86400]    # Recovers WAL journal, reaps stale sessions/runs & orphaned objects
```

### Exit Codes
- `0` — Equilibrium (`T == 0`), transition committed/reverted/verified, or dry-run accepted.
- `1` — Gate rejected (`T > 0`, Pareto regression, un-amended law change, empty diff, declined `[N]`, or `TAMPERED` receipt/blob/post-image).
- `2` — Invalid CLI/config/ID, dirty workspace, missing `HEAD`, unreachable target, or hermetic isolation preflight failure.

---

## 3. Configuration (`rusteron.toml`)

```toml
[tension]
offline = true              # Linux unshare -rn network isolation
sandbox = true              # Linux Landlock ABI V3 write-gate (W' only)
timeout_secs = 120          # Per-invariant command timeout

[field]
collapse = "ask"            # "ask" | "auto" | "never"
protect = ["tests/"]        # Component prefixes frozen as part of Law L

[[invariant]]
name = "cargo-check"
run = "cargo check --offline --quiet"
weight = 10

[[invariant]]
name = "cargo-test"
run = "cargo test --offline --quiet"
weight = 10
```
