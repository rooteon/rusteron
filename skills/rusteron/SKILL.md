---
name: rusteron
description: Use when working in a workspace with rusteron.toml to measure deterministic equilibrium tension (rusteron status) or test risky multi-file changes safely inside Copy-on-Write superpositions (rusteron relax --collapse never) without mutating the live working tree.
---

# `rusteron` — Equilibrium Field Receptor

`rusteron` acts as a deterministic gravity layer over any workspace containing `rusteron.toml`.

## Commands

- `rusteron status` — Computes the `.gitignore`-filtered `blake3` Merkle hash of `W` and evaluates every `[[invariant]]`. Exits `0` at `EQUILIBRIUM (T=0)` or `1` when `T > 0`.
- `rusteron init` — Generates a starter `rusteron.toml` auto-detecting Cargo, npm, or pytest.
- `rusteron relax --collapse never` — Runs stateless relaxation inside zero-copy Btrfs CoW superpositions (`~/.cache/rusteron/runs/...`) and prints the verified unified diff without touching `W`.
- `rusteron relax --collapse ask` — Interactive collapse gate prompting `[y/N]` only after strict Lyapunov energy decrease (`T' < T`).

## Stop-Hook Membrane

When this plugin is enabled, `rusteron hook-stop` runs automatically on `Stop`:
- Silent (`{}`) when the workspace has no `rusteron.toml`, when `T == 0`, or when `continuationActive` / `USER_CANCELED` is set.
- Returns `{"decision": "continue", "reason": "..."}` when `T > 0`, listing the exact failing invariants so broken work is never declared finished.
