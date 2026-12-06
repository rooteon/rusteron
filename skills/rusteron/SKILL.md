---
name: rusteron
description: Use when working in a repository with rusteron.toml, setting up deterministic equilibrium invariants in a project, testing risky changes in isolated Copy-on-Write superpositions, or when a rusteron Stop-hook gate blocks turn completion.
---

# `rusteron` — Equilibrium Field Receptor (`v0.3.2`)

`rusteron` enforces deterministic workspace equilibrium (`T(W, I) == 0`) with zero-damage CoW superpositions, De Morgan Pareto non-regression (`Passed(W) ⊆ Passed(W')`), and kernel isolation (`unshare -rn` + Linux `Landlock` ABI V3 fail-closed).

## Agent Rules (Read First)

- **Never run `--collapse ask` in non-interactive shells:** it blocks waiting for `[y/N]` on `stdin`. Use `--collapse never` (dry-run verified diff) or `--collapse auto` (only when explicitly requested by the user and `T > 0`).
- **Avoid recursive `agy` calls:** when already acting as the agent inside `agy` and `oracle.kind = "agy"`, fix files directly and verify with `rusteron status`. Use `rusteron relax --collapse never` only when intentionally running isolated CoW / `--parallel` trials or a `cmd` oracle.
- **Never cheat the judge:** do not weaken `rusteron.toml` or `.gitignore` to lower `T`.

## Commands & Exit Codes

- `rusteron init` — Generates starter `rusteron.toml` (auto-detects Cargo, npm, pytest).
- `rusteron status` — Computes `blake3` Merkle hash of `W` and evaluates all `[[invariant]]` entries under `[tension]` (`offline`/`sandbox`).
- `rusteron relax [--collapse never|auto|ask] [--parallel 1..4] [--intent "..."]` — Runs stateless relaxation inside zero-copy CoW (`~/.cache/rusteron/runs/...`), computes `Δ` before `Tension`, and enforces `T_final < T_initial` + zero regressions (`Passed(W) ⊆ Passed(W')`).
  - Note: `--intent "..."` at `T == 0` runs 1 step (`0 -> 0`) and **forbids `--collapse auto`** (exit `2`).
- `rusteron watch [--collapse ask|auto]` — Foreground watcher triggering `relax` whenever `T > 0`.

**Exit codes:**
- `0` — Equilibrium (`T == 0`) or intent dry-run/collapse succeeded.
- `1` — Tension remains (`T > 0`), branch rejected (crash/tamper/regression), or user declined collapse.
- `2` — Config or isolation failure (duplicate/empty invariant name, `weight = 0`, invalid `--parallel`, `--collapse auto` at `T == 0`, or `Landlock`/`unshare` preflight failure).

## Key `rusteron.toml` Capabilities

- `[oracle]`: `kind = "agy" | "cmd"`, `mode = "direct" | "patch"` (`patch` runs in an empty dir with redacted `Projection` JSON and `<= 64 KiB` context).
- `[tension]`: `offline = true` (`unshare -rn` + ephemeral `TMPDIR`), `sandbox = true` (Linux `Landlock` `FullyEnforced`, `Write = W'` only; fail-closed).
- `[field]`: `max_steps`, `parallel` (`1..=4`), `collapse`, `tunneling = true` (allows temporary energy barriers inside `W'`; Collapse still strictly requires `T_final < T_initial` and zero regressions).

## Stop-Hook Membrane (`rusteron hook-stop`)

Runs automatically on `Stop` when this plugin is enabled:
- Silent (`{}`) when no `rusteron.toml` exists, when `T == 0`, or when `continuationActive` / `USER_CANCELED` is set.
- Blocks stop (`{"decision": "continue", "reason": "..."}`) when `T > 0` **or** when `[tension]` sandbox/evaluation fails (fail-closed).
