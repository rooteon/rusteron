---
name: rusteron
description: Use when working in a workspace with rusteron.toml to measure deterministic equilibrium tension (rusteron status), stage and commit changes inside isolated Copy-on-Write sessions (rusteron open -> crystallize), or verify/revert proof-carrying StateNode transitions.
---

# `rusteron` — Sovereign Proof-Carrying Reality Kernel (`v1.0.0`)

`rusteron` enforces deterministic workspace truth (`W`, `L`, `T(W, L)`), De Morgan Pareto non-regression (`Passed(W) ⊆ Passed(W')`), hermetic CoW + Linux `Landlock` ABI V3 + `unshare -rn` probes, and crash-atomic content-addressed history in `.rusteron/`.

## Core Workflow for Agents & Humans

1. **Check equilibrium:** `rusteron status` (runs inside a disposable CoW clone; never mutates `W` or creates `.rusteron/`).
2. **Stage changes in isolation:** `rusteron open --json` → edit files inside the returned `work_dir` (never bypass the session by editing live `W` directly if preserving a continuous proof chain).
3. **Commit or discard:**
   - `rusteron crystallize <id_or_prefix> --collapse auto -m "..."` (only when `T` strictly decreases and law is unchanged), or `--collapse never` for non-mutating dry-run verification.
   - `rusteron discard <id_or_prefix>` to drop a speculative session cleanly.
4. **Audit & time-travel:**
   - `rusteron log`, `rusteron show [id]`, `rusteron verify [id]` (reconstructs backward via $\Delta^{-1}$ and replays invariants), `rusteron revert [id]`, `rusteron gc`.

## Rules of the Law

- **Never run `--collapse ask` in non-interactive shells:** it blocks on `stdin`. Use `--collapse never` (dry-run) or `--collapse auto` (strict `T` decrease only).
- **Never cheat the judge (`L`):** changing `rusteron.toml`, any `.gitignore`, or `[field].protect` paths requires `--amend-law` and interactive confirmation (`--collapse auto` is forbidden).
- **Exit codes:** `0` = success / equilibrium / verified; `1` = gate rejected / `T > 0` / tampered; `2` = invalid config / ID / dirty workspace / isolation failure.
