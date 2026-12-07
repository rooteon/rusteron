# Node `world_config` Change Plan (Reverse-Time TDD)

## Scope
- `src/world.rs`
- `src/config.rs`

## Reverse-Time TDD Approach
1. Write failing unit proof tests in `src/world.rs` and `src/config.rs` first covering:
   - `list_tracked_files` with allowlist `.gitignore` (`*\n!src/`), gitignored `rusteron.toml`, dangling symlink `rusteron.toml`, `.ignore`/parent `.gitignore` ignored, and non-UTF-8 rejection.
   - `merkle_hash` detecting `chmod +x`, length-prefixed structure (no NUL collision), symlink target hashing (`b'L'`), and rejecting non-regular files.
   - `normalize_protect_pattern` accepting `tests/`, `src/core` and rejecting `""`, `.`, `./tests/`, `tests/.`, `tests/./a`, `tests//a`, `/abs`, `../x`, `a\b`, NUL, `tests/**`, `*.rs`, `[a]`, `{a}`.
   - `matches_protected_prefix` component-wise prefix matching (`tests/` matches `tests/a.rs`, does NOT match `tests_extra/a.rs`).
   - `law_hash` hashing `TOML`/`IGN`/`PROT` symmetrically with `(mode & 0o777)_u32_le`, `MISSING` tag when `rusteron.toml` absent, allowlist `.gitignore` changes detected, `chmod +x rusteron.toml` / `.gitignore` / protected file detected, symlinked law files rejected.
   - `FieldConfig.protect` deserializing from `Vec<String>` and failing validation on `tests/**` / `./tests/`, defaulting to empty when omitted.
   - `RusteronConfig::load` rejecting symlinked `rusteron.toml`, and `generate_starter_config` emitting Linux `[tension]` isolation.
2. Implement minimal subtractive Rust code in `src/world.rs` and `src/config.rs` (zero new crates, Rust 2024 edition).
3. Verify with `cargo test && cargo clippy --all-targets -- -D warnings`.
