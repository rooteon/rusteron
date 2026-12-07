# Node `lattice_gate_cli` Implementation Plan (Final Node 5/5)

1. **Reverse-Time TDD (Proof-First)**: Write comprehensive failing acceptance proofs in `tests/v10_lattice_proof.rs` covering all 6 frozen Acceptance Criteria from Spec Section 5 (Zero Regression & Self-Hosting, All-or-Nothing Rollback & Bidirectional Swaps, Unitarity `revert` with NO `.git/`, Ruler Freeze `protect` & allowlist `.gitignore` & `--amend-law` flag matrix, Unified `W ⊕ Δ` & Replay Verification including multi-node chains + `<id_12>` prefixes + unsorted invariants + tampering, Security Proofs including ID traversal exit 2, unsafe replay exit 2, zero live-`W`/`.rusteron/` mutation on `status`/`hook-stop`/`log`). Confirm RED via `cargo test --test v10_lattice_proof`.
2. **Core Lattice & Session Modules**:
   - Export `lattice`, `session`, `gate` in `src/lib.rs`.
   - Implement `src/lattice.rs` (Spec 2.5): `LatticeError`, `StateNode` + fixed-width LE `canonical_bytes` + `seal()`, `LatticeStore` (`open`, `open_existing`, `lock_exclusive`, `head`, `set_head`, `write_object`, `remove_object`, `load`, `log`).
   - Implement `src/session.rs` (Spec 2.6 + Round-7 #5): `SessionManifest`, CSPRNG 32-hex IDs, `open`, `load`, `list`, `lock_session`, `remove_locked`, `discard`, global `gc`.
3. **Field, Gate & CLI Wiring**:
   - Update `src/field.rs` (Spec 2.7): `FieldParams` `#[derive(Default)]` + `protect`, `RelaxOutcome::Stalled { best_failing }`, CoW `T_0` in `run_relaxation`, `has_protected_tampering -> world::law_hash`, strict `W ⊕ Δ` branch probe (`drop(branch)` + `-clean`/`-eval`), non-empty `Δ` on all modes, update 5 unit tests.
   - Implement `src/gate.rs` (Spec 2.8 + Round-7 #1, #3): `TransitionProposal`, `evaluate_in_probe`, `has_shared_regression`, `commit_transition`, `crystallize_session`, `revert_head`, `verify_node`.
   - Update `src/main.rs` (Spec 4): new subcommands (`open`, `sessions`, `crystallize`, `discard`, `gc`, `log`, `revert`, `verify`), wire `status`/`watch`/`hook-stop`/`relax` to `evaluate_in_probe`, wire `relax` to `commit_transition`, harden `init` with `symlink_metadata` + `create_new(true)`.
4. **Full Verification**: Confirm `cargo test && cargo clippy --all-targets -- -D warnings` passes 100% (all 123 baseline tests + all new `lattice`/`session`/`gate`/`v10_lattice_proof` tests, 0 clippy warnings, 0 synthetic path backticks).
