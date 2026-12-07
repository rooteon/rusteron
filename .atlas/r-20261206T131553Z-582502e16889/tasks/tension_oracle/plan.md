# Node `tension_oracle` Change Plan (Reverse-Time TDD)

## Scope
- `src/tension.rs`
- `src/oracle.rs`

## Reverse-Time TDD Approach
1. Write failing unit proof tests in `src/tension.rs` and `src/oracle.rs` first covering:
   - `TensionIsolation::join`, secret env-var scrubbing while preserving toolchain vars and `.rusteron-tmp` `TMPDIR`, `.rusteron-tmp` symlink/regular-file rejection, and `stdout_tail`/`stderr_tail` redaction.
   - `build_patch_projection` skipping external symlinks, symlinked ancestor dirs, and FIFOs/sockets (preserving infallible `-> Projection`).
   - `redact_secrets` handling PEM/PGP blocks, quoted/camelCase/kebab-case keys, `[ \t]*[:=]`, YAML block continuations, Bearer/Basic, URL userinfo, modern SaaS/PAT prefixes, while NOT corrupting `task-`/`disk-`/`ask-`.
   - `scrub_oracle_env` stripping non-LLM ambient secrets while preserving LLM provider keys, atomic `0700` `create_empty_oracle_dir` with `/dev/urandom` nonce, and `AgyPatchOracle::build_command_args` stripping `--mode <any>` and `--mode=*`.
2. Implement minimal subtractive Rust code in `src/tension.rs` and `src/oracle.rs` (zero new crates, no backticked synthetic repo paths in strings/comments).
3. Verify with `cargo test && cargo clippy --all-targets -- -D warnings`.
