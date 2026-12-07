# Node `cow` Change Plan (Reverse-Time TDD)

## Scope
- `src/cow.rs`

## Reverse-Time TDD Approach
1. Write failing unit tests in `src/cow.rs` first covering:
   - `next_run_id()` monotonic uniqueness across rapid calls.
   - `resolve_cache_dir_with_base` rejecting relative `XDG_CACHE_HOME`/`HOME`, rejecting cache roots inside `canonical_source` BEFORE creating any subdirectory inside `ws`, enforcing `0700` + `uid == current_uid()` + `(mode & 0o077) == 0` on temp fallback `rusteron-{uid}`, rejecting symlinked cache dirs, and selecting same-`st_dev` XDG dir (`<cache>/rusteron/runs`).
   - `all_cache_roots` returning validated existing roots cleanly.
   - `clone_tree_cow` skipping `.rusteron/`, copying symlinks non-dereferencing, and failing closed / skipping special files without hanging.
   - `create_superposition` holding exclusive `<label>.lock` inside `SuperpositionGuard`, rejecting invalid/traversal `ws_hash`/`run_id`/`label`, unlinking `<label>.lock` and pruning empty parents on `Drop` (`count_dirs_in == 0`).
2. Implement minimal subtractive Rust code in `src/cow.rs` (zero new crates, Rust 2024 `unsafe extern "C"`, no backticked nonexistent paths).
3. Verify with `cargo test && cargo clippy --all-targets -- -D warnings`.
