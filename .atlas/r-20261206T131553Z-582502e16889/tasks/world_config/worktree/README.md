# rusteron

> **Equilibrium Field Kernel for Workspaces.**  
> *Read backwards — starting from the invariant that holds at the end, back to how it begins.*

---

## 1. The Invariant (What Is True at Equilibrium)

When `rusteron` finishes, **one law holds**:

$$(T(W_{\text{after}}, I) < T(W_{\text{before}}, I) \;\land\; \text{Passed}(W_{\text{before}}) \subseteq \text{Passed}(W_{\text{after}})) \quad \text{or} \quad W_{\text{after}} \equiv W_{\text{before}}$$

Live workspace `W` is **never** mutated by a crashing oracle, a reward-hacking test edit, a symlink escape, or a side-effect written by `cargo test` / `build.rs`.

### Hermetic Capability Separation (`v0.3`)

No single phase ever holds **Network + Code Execution** at the same time:

| Phase | Network | Disk Read | Disk Write | Code Exec | Output |
|---|:---:|:---:|:---:|:---:|---|
| **Oracle (`mode = "patch"`)** | Yes (LLM API) | No (empty dir; redacted `Projection` on `stdin`) | No | No | Validated JSON `Patch` |
| **Tension (`offline + sandbox`)** | No (`unshare -rn`) | Yes (RO `/`) | Only `W'` + `W'/.rusteron-tmp` (Linux `Landlock`) | Yes | `T: u64` + 4 KB tail (`W'` dropped) |
| **Collapse** | No | `W` | Only `W` (atomic rename, iff `T_final < T_initial` & `merkle_hash(W)` unchanged) | No | Next `W` |

---

## 2. Verified Guarantees (46/46 Passing Proofs)

Not promises — executable black-box theorems in `tests/`:

- **Zero-Damage CoW Superposition** ([equilibrium_proof.rs](tests/equilibrium_proof.rs)): Every candidate runs in a pure-Rust `reflink-copy` clone (`~/.cache/rusteron/runs/...` on same `st_dev` for instant Btrfs/APFS/ReFS zero-copy). Even initial `T_0` runs inside a CoW snapshot.
- **Quantum Tunneling** ([v02_symmetry_proof.rs](tests/v02_symmetry_proof.rs)): With `tunneling = true`, intermediate steps inside `W'` may cross temporary energy barriers (`T: 10 -> 20 -> 0`); the Collapse Gate still strictly enforces `T_final < T_initial`.
- **Zero-Disk Patch Oracle & Secret Redaction** ([v02_symmetry_proof.rs](tests/v02_symmetry_proof.rs)): `mode = "patch"` runs the oracle in an empty temporary directory, redacts secrets (`API_KEY=`, `TOKEN=`, `sk-`, `gho_`, `AKIA`, etc.) from `Projection`, and rejects `..`, `.git`, `.gitignore`, and `rusteron.toml` mutations.
- **Kernel Isolation** ([v03_hermetic_proof.rs](tests/v03_hermetic_proof.rs)): `offline = true` isolates network via `unshare -rn` with ephemeral `TMPDIR`; `sandbox = true` enforces Linux `Landlock` (`EACCES` on any write outside `W'`).
- **Antigravity Stop-Hook Membrane** ([receptor_proof.rs](tests/receptor_proof.rs)): `rusteron hook-stop` is silent (`{}`) when no `rusteron.toml` exists or `T == 0`, and blocks stop (`{"decision": "continue"}`) whenever `T > 0`.

---

## 3. Enter the Field (Usage)

```bash
# Install binary
cargo install --path .
# (or from GitHub)
cargo install --git https://github.com/rooteon/rusteron

# In any workspace
rusteron init                         # Auto-detects Cargo / npm / pytest -> rusteron.toml
rusteron status                       # blake3 Merkle hash of W + T(W, I); exits 0 iff T == 0

# Manual / Interactive / Automatic Collapse Modes
rusteron relax --collapse never       # Dry-run inside CoW; print diff without touching W
rusteron relax --collapse ask         # Interactive: show diff + prompt [y/N] before atomic collapse
rusteron relax --collapse auto        # Automatic collapse (only when T strictly decreases)
rusteron relax --parallel 2           # Race 2 isolated CoW branches; pick lowest T + smallest diff

# Intent on Equilibrium (T: 0 -> 0; requires human --collapse ask or dry-run --collapse never)
rusteron relax --intent "Add median() with unit tests" --collapse ask

# Continuous Self-Healing Field
rusteron watch --collapse ask         # Watch workspace; prompt [y/N] whenever T(W, I) > 0
rusteron watch --collapse auto        # Fully automatic self-healing loop on save
```

### Antigravity CLI (`agy`) Receptor Plugin

`rusteron` is a standalone workspace layer (like `git`), with a thin receptor for `agy`:

```bash
agy plugin install https://github.com/rooteon/rusteron
```

- Installs `hooks.json` (`Stop` -> `rusteron hook-stop`) and `skills/rusteron/SKILL.md`.
- Zero noise in repos without `rusteron.toml` or at `T == 0`; enforces equilibrium whenever `T > 0`.

---

## 4. Configuration (`rusteron.toml`)

```toml
[oracle]
kind = "agy"                # "agy" | "cmd"
mode = "direct"             # "direct" | "patch" (zero-disk JSON patch)
args = ["--mode", "accept-edits", "--disable-slash-commands"]
timeout_secs = 120

[tension]
offline = true              # Linux unshare -rn network isolation
sandbox = true              # Linux Landlock write-gate (W' only)

[field]
max_steps = 5
parallel = 1                # 1..=4 concurrent CoW branches
collapse = "ask"            # "ask" | "auto" | "never"
tunneling = true            # Allow temporary T increase inside W'; gate only at Collapse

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
```

---

## 5. Origin & Honest Boundaries

`rusteron` was constructed in **reverse time** (Backwards Induction): final black-box equilibrium proofs were written first, and each inner layer (`collapse` <- `field` <- `oracle` <- `tension`/`cow` <- `world`/`config`/`main`) was synthesized strictly as the weakest precondition of the layer above it.

**Honest boundary:** `rusteron` measures objective, executable invariants (compilers, tests, linters, schemas). Subjective taste (UI aesthetics, naming, architecture) is intentionally **not** delegated to an LLM judge — it remains with the human at the `[y/N]` Collapse Gate.
