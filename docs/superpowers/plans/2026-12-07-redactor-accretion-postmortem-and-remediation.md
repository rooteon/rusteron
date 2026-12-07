# Engineering Postmortem & Remediation Plan: Unplanned Parser Accretion in `src/oracle.rs` / `src/tension.rs`

**Date:** 2026-12-07  
**Status:** `OPEN — REMEDIATION REQUIRED`  
**Scope:** `src/oracle.rs` (`redact_secrets` / `SecretRedactor`), `src/tension.rs` (`read_redacted_bounded_tail`)  
**Core Lattice Integrity:** **UNAFFECTED** (`src/world.rs`, `src/lattice.rs`, `src/session.rs`, `src/gate.rs`, `src/collapse.rs`, `src/cow.rs`, `src/field.rs`, `src/main.rs`, `Cargo.toml` = 0 new crates, 0 `.git/` dependency)

---

## 1. Executive Summary

During the `rusteron v1.0` Atlas verification and closure passes, **`src/oracle.rs` grew from `702` total lines at baseline (`c13b1e58`) to `3,100` total lines (`1,917` production LOC + `1,183` test LOC)**, and `src/tension.rs` grew from `378` lines to `1,185` total lines (`655` production LOC + `530` test LOC).

Approximately **1,000+ lines** of that growth is an **architecturally unplanned, stateful polyglot text parser** inside `redact_secrets` / `SecretRedactor` and `read_redacted_bounded_tail` (tracking double/single quote parity, PEM-to-JSON quote handoffs, triple-quoted blocks, string concatenation `"key=" + "..."`, three `{`/`[` depth scanners, and 64 KiB streaming chunk continuations).

**This parser was NEVER part of the approved `rusteron v1.0` architecture.** It violated our subtractive minimalism principle ($\delta S = 0$) and must be replaced with a simple, fail-closed, auditable scrubber (~150–220 LOC).

---

## 2. Measured Evidence (Baseline vs. Closure Worktree)

| File | Baseline Total LOC (`c13b1e58`) | Closure Worktree Total LOC | Production LOC | Inline Test LOC | Assessment |
|---|---:|---:|---:|---:|---|
| `Cargo.toml` | 23 | 23 | 23 | 0 | Clean — 0 new crates |
| `src/lib.rs` | 11 | 14 | 14 | 0 | Clean |
| `src/config.rs` | 298 | 446 | 293 | 153 | Clean |
| `src/field.rs` | 435 | 692 | 353 | 339 | Clean |
| `src/main.rs` | 285 | 603 | 603 | 0 | Clean |
| `src/lattice.rs` | *(new)* | 839 | 621 | 218 | Clean — core `StateNode` store |
| `src/session.rs` | *(new)* | 646 | 472 | 174 | Clean — minimal CoW session lease |
| `src/gate.rs` | *(new)* | 1,319 | 1,025 | 294 | Clean — unified transition gate |
| `src/world.rs` | 99 | 1,430 | 713 | 717 | Justified — safe `.gitignore` walk + `law_hash` + shared `O_NOFOLLOW` |
| `src/cow.rs` | 172 | 2,337 | 1,195 | 1,142 | Heavy but security-justified — multi-user `/tmp`, multi-hop symlinks, flock, `FICLONE` |
| `src/collapse.rs` | 426 | 3,470 | 1,889 | 1,581 | Heavy due to 0-crate POSIX `dirfd` (`openat`/`mkdirat`/`unlinkat`/`renameat`) + rollback |
| **`src/oracle.rs`** | **702** | **3,100** | **1,917** | **1,183** | **ACCUMULATED UNPLANNED PARSER (~1,000+ prod LOC)** |
| **`src/tension.rs`** | **378** | **1,185** | **655** | **530** | **COUPLED STREAMING PARSER (~250+ prod LOC)** |

---

## 3. Root Cause Analysis — How This Happened

### 3.1 What the Approved Architecture Actually Specified
In [2026-12-06-rusteron-v1-lattice-architecture.md](../specs/2026-12-06-rusteron-v1-lattice-architecture.md) (Section 2.3), `redact_secrets` was specified as **4 simple, bounded rules** (~150 LOC total):
1. PEM & PGP private key blocks (`-----BEGIN ... PRIVATE KEY` through `-----END ... PRIVATE KEY`).
2. Quoted/unquoted secret key names (`api_key`, `*SECRET*`, `*TOKEN*`, `*PASSWORD*`, `*CREDENTIAL*`, `*AUTH*`, etc.) + YAML block continuation lines.
3. `Bearer <val>` / `Basic <val>` and URL userinfo `://user:pass@`.
4. Known SaaS/PAT token prefixes (`AKIA`, `AIza`, `ghp_`, `github_pat_`, `glpat-`, `xoxb-`, `sk_live_`, `sk-ant-`, `sk-proj-`).

Nowhere did the spec design a multi-language lexical parser for Rust char literals, Python triple quotes, JS/Java string concatenation, nested JSON arrays/objects on single lines, or 64 KiB no-newline streaming chunk continuation states.

### 3.2 The Failure Mechanism: "Adversarial Critic Heuristic Accretion Loop"
1. **Undecidable Surface:** Trying to perform *precision-preserving* secret redaction (redacting *only* the secret value while perfectly preserving arbitrary surrounding JSON, Rust, Python, TOML, YAML, and log text on the same line) is mathematically equivalent to parsing all of those languages simultaneously.
2. **Adversarial Critic Escalation Across 6+ Passes:** Isolated `security-critic` and `correctness-critic` agents treated `redact_secrets` as a hard security boundary and systematically generated increasingly exotic polyglot counterexamples on every pass:
   - Pass 0–2 (`tension_oracle`): inline JSON PEM ending (`-----END PRIVATE KEY-----", "api_key": "REAL_SECRET"`), single-quoted double quotes (`let q = '"'; let api_key = "REAL_SECRET";`), triple-quoted multiline values (`api_key = """\nSECRET\n"""`), `{ctx=1} api_key: [masked] REAL_SECRET`, >8 KiB pipe truncation.
   - Closure Pass 0: empty-rest PEM END lines, trailing whitespace/escapes before closing `"`, quoted keys ending in `=` / `:` (`{"password=": "REAL_SECRET"}`, `"password="+"REAL_SECRET"`), unmatched `"` with leading space (`err: unexpected " api_key=" SECRET_VALUE"`), `'''` inside open double quotes, >64 KiB no-newline split.
   - Closure Pass 1: `"""` inside single quotes (`let msg = 'api_key = """'`), prefixed string concat (`"prefix password=" + """REAL_SECRET"""`), unmatched `"` before `[...]`/`{...}` (`err: unexpected " tokens=["SEC1", "SEC2"]`), byte-65280 raw split with >256 trailing non-delimiter bytes (`"A".repeat(65274) + "/password=\"MY_SECRET\"/tail" + "X".repeat(300)`), >64 KiB `https://admin:SSS...@host` URL userinfo without `@`.
3. **Symptom-Patching Instead of Architectural Reframing:** Instead of questioning *why* a precision-preserving polyglot parser was growing inside a minimal kernel—and switching to **fail-closed coarser redaction**—each refine pass layered another state variable onto the ad-hoc byte scanner:
   - `in_open_dquote` → `pem_started_in_dquote` → `pending_open_dquote` → `continuation_open_dquote`
   - `LineBlockState { yaml_block, structured_depth, triple_quote }`
   - `StreamContinuation::{None, UnquotedToken, Quoted { quote, consume_closing_quote, .. }, UntilNewline, UrlUserinfo}`
   - Three separate quote-and-escape-aware `{`/`[` depth scanners
   - A 250+ line `redact_kv_in_line` state machine
4. **Feedback Instability ($\delta S \gg 0$):** Every new state variable interacted with earlier state variables, creating *new* parity inversions and edge-case bugs for the next critic pass to find.

---

## 4. Impact Assessment

### What Is **NOT** Broken
- **`rusteron`'s core Proof-Carrying Reality Lattice is completely unaffected.**
- `open`, `sessions`, `crystallize`, `discard`, `gc`, `log`, `revert`, `verify`, `status`, and `LatticeStore` never rely on `redact_secrets` for state hashing (`merkle_hash`), law freezing (`law_hash`), transactional collapse (`apply_diff_atomic_checked`), or replay verification (`verify_node`).
- `Cargo.toml` remains unchanged (0 new crates), and `.git/` is completely optional.

### What **IS** Degraded (Why Remediation Is Mandatory)
1. **Violation of $\delta S = 0$ Minimalism:** ~1,200+ lines of fragile, custom polyglot lexical state machinery live in a subsystem that is only secondary defense-in-depth for external LLM oracle prompts and command output tails.
2. **Auditability & Maintainability Debt:** Any future change to `redact_secrets` risks subtle quote-parity regressions across 6+ coupled state flags.
3. **False Security Boundary:** Complex string-parsing heuristics encourage treating text redaction as a formal security boundary, when the *real* secret boundary is structural (`.gitignore` exclusion, env var scrubbing, Landlock write confinement, `offline = true` network isolation, and trusted/local oracles).

---

## 5. Subtractive Remediation Plan (How to Fix Properly)

### Core Insight: Replace "Precision Polyglot Parsing" with **Fail-Closed Line-Level Redaction**

The entire ~1,000-line parser exists for ONE unnecessary goal: trying to preserve non-secret text that appears *later on the same line* after a secret key match.

When we drop that unnecessary goal and adopt **fail-closed redaction**, the complexity collapses by ~80% **and security strictly increases**:

1. **PEM / PGP Block Rule (~20 LOC):**
   - Line contains `-----BEGIN ` and `PRIVATE KEY` → emit `[REDACTED PEM BLOCK]` and set `in_pem_block = true`.
   - While `in_pem_block`: drop entire line until a line contains `-----END ` and `PRIVATE KEY` → emit `[REDACTED PEM END]` and set `in_pem_block = false` (redact the rest of the `END` line too so `-----END PRIVATE KEY-----", "api_key": "SECRET"` can NEVER leak!).
   - **Eliminates:** `pem_started_in_dquote`, `pending_open_dquote`, `continuation_open_dquote`, and ALL JSON-PEM quote-parity bugs!

2. **Secret Key Rule — Redact to End of Line (~45 LOC):**
   - Scan a line for any secret key token (`*SECRET*`, `*TOKEN*`, `*PASSWORD*`, `*PASSWD*`, `*CREDENTIAL*`, `*AUTH*`, `*_KEY`, `APIKEY`, `ACCESSKEY`, `PRIVATEKEY`, `SIGNINGKEY`, `SECRETKEY`, word-bounded `PASS`/`KEY`) followed by `:` or `=`.
   - When matched at delimiter `i`: keep `&line[..=i]` and replace the **entire remainder of the line** with ` [REDACTED]`!
   - If the original trimmed remainder indicates a multiline block (empty YAML value, `|`, `>`, or unclosed `"""` / `'''` / `{` / `[`): set a simple `MultilineBlock` mode (YAML indent threshold or closing marker `"""`/`'''`) that replaces subsequent lines with `[REDACTED]` until closed.
   - **Eliminates:** `in_open_dquote`, `advance_quote_state`, `is_closing_enclosing_quote`, `try_redact_concat_quoted`, `find_kv_value_end`, `scan_structured_depth`, `has_open_structured_prefix`, and the entire 250-line `redact_kv_in_line` loop!
   - **Strictly MORE secure:** Every single critic bypass (`let q = '"'; let api_key = "SECRET"`, `{"password=": "SECRET"}`, `"prefix password=" + """SECRET"""`, `err: unexpected " api_key=" SECRET"`, `err: unexpected " tokens=["S1","S2"]`, `{ctx=1} api_key: [masked] REAL_SECRET`) is automatically redacted **100% fail-closed** with zero quote-state tracking!

3. **Stateless Inline Token Rule (~40 LOC):**
   - On lines not already redacted by Rule 1 or Rule 2:
     - Case-insensitive `Bearer <token>` / `Basic <token>` → `Bearer [REDACTED]` / `Basic [REDACTED]`.
     - URL userinfo `://user:pass@` → `://user:[REDACTED]@`.
     - Known high-signal SaaS/PAT prefixes (`AKIA`, `AIza`, `ghp_`, `gho_`, `ghu_`, `ghs_`, `github_pat_`, `glpat-`, `xoxb-`, `xoxp-`, `sk_live_`, `sk_test_`, `sk-ant-`, `sk-proj-`) → `[REDACTED]`.

4. **Simple Bounded Line Streaming in `src/tension.rs` (~50 LOC):**
   - Read child stdout/stderr line-by-line with a hard per-line limit of **`MAX_LINE_BYTES = 4096`** (matching `MAX_TAIL_BYTES`).
   - If a line exceeds `4096` bytes without `\n`: emit **`[REDACTED: OVERSIZED LINE >4096B]`** (discarding all remaining bytes of that line until `\n`!).
   - **Eliminates:** `StreamContinuation`, `CARRY_RESERVE`, `MARKER_CARRY_RESERVE`, `find_safe_chunk_split`, `find_unclosed_url_userinfo_start`, `probe` cloning, and **100%** of 64 KiB chunk-boundary smuggling attacks (`api_k|ey=`, `AKIA|...`, `https://u:SSS...|@h`, 70 KiB unbroken tokens) in 15 lines of fail-closed code!

5. **Preserve Existing Integration Test Contracts:**
   - Before executing the rewrite, verify every assertion in `tests/v02_symmetry_proof.rs` and `tests/v031_closure_proof.rs` (`proof_secret_redaction_strips_secrets_from_projection`, `proof_redaction_scrubs_json_pem_and_stderr_tails`) to confirm whether any existing test asserts preservation of a non-secret field *after* a secret on the same line (if none do—or only check that secrets are absent and safe lines remain—fail-closed end-of-line redaction passes 100% unchanged).

---

## 6. Process Guardrail for Future Atlas / Critic Runs

Add this explicit engineering constraint to future Atlas task packets whenever working on heuristic filters/scrubbers:

> **No Parser Accretion Rule ($\delta S = 0$):** Do NOT resolve adversarial text-redaction edge cases by adding multi-language lexical/quote/nesting parser state. Whenever an edge case breaks a precision-preserving heuristic, **widen the redaction to fail closed (e.g., redact to end-of-line or drop oversized no-newline lines)** so complexity decreases ($\delta S \le 0$) while security strictly increases.

---

## 7. Action Items (Checklist)

- [ ] Complete current v1.0 verification baseline (`r-20261206T205119Z-b8465a9aaba3`) or decide whether to apply remediation before merging to `main`.
- [ ] Audit `tests/v02_symmetry_proof.rs` and `tests/v031_closure_proof.rs` redaction assertions.
- [ ] Execute dedicated subtractive `/atlas` run replacing the ~1,200-LOC stateful redactor in `src/oracle.rs` + `src/tension.rs` with the ~180–220 LOC fail-closed design in Section 5.
- [ ] Verify target metrics:
  - `src/oracle.rs` production LOC reduced from ~1,917 → **< 950 LOC** (`-1,000+` lines removed).
  - `src/tension.rs` production LOC reduced from ~655 → **< 450 LOC** (`-200+` lines removed).
  - All existing + fail-closed redaction proofs pass (`cargo test && cargo clippy --all-targets -- -D warnings`, 0 warnings, `VERIFIED OK`).
