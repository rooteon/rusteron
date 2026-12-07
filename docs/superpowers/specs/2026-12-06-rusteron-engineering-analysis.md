# `rusteron` — First-Principles Engineering Analysis of `antigravity-cli` (1,543 Open Issues)

> [!IMPORTANT]
> This analysis is grounded in **all 1,543 open non-PR issues** fetched from `google-antigravity/antigravity-cli` (697 `bug`, 501 `feature request`, 356 `comp:agent capabilities`, 345 `comp:conversations`, 335 `comp:customizations`, 147 `ACP`, 126 `comp:auth`, 98 `comp:billing/quota`, 84 `performance`), analyzed via 6 isolated domain scouts and mapped against Antigravity's real extension surfaces (`hooks.json`, `mcp_config.json`, `plugin.json`, `agy acp`, `AGY_LLM_GATEWAY_URL`).

---

## 1. The Core Engineering Diagnosis

Almost **55–60% (~800–900)** of `antigravity-cli`'s 1,543 open issues are **not** 800 unrelated bugs. They are symptoms of **one structural choice**:

`agy` is a **monolithic, stateful, synchronous Go binary** that couples 6 orthogonal systems concerns inside a single process:
1. **Terminal UI & Input** (Bubble Tea v2 + Glamour)
2. **Process, Shell & OS Sandbox Execution** (`run_command`, `WinSta0\exebox`, AppArmor userns)
3. **MCP Transport, OAuth Vault & Tool Schema Pipeline** (per-session uncoordinated clients, non-atomic secret files, eager tool declarations)
4. **Durable Memory, Context Hygiene & Execution Control** (treating the mutable LLM message array as sole state)
5. **OS Containment, Config Overlay & Shared-State Concurrency** (unserialized SQLite/token writes, leaked FDs/RAM, raw TTY crashes)
6. **Wire Transport, Gateway Auth, ACP Framing & Observability** (static gateway keys, 5m idle SSE drops, nonblocking ACP stdout, no OTLP)

The remaining **~40–45%** are **Layer C (genuinely upstream-only)**: Google backend eligibility/geo-fencing (`#437`, `#630`, `#1521`), billing/4x custom-agent multipliers (`#1998`, `#2108`), hidden `sir_flash_lite` safety monitors (`#1886`, `#1823`), closed-source CPU ISA (`SIGILL` `#378`), server-side KV-cache sharding (`#1720`, `#1533`), and internal Go runtime panics (`#1845`).

---

## 2. Solvability Matrix Across All 1,543 Issues

| Domain Cluster | Issues | Layer A (Pure Plugin: Hooks + MCP) | Layer B (Rust Daemon / Proxy / Launcher / TUI) | Layer C (Upstream-Only) |
|---|---:|---|---|---|
| **Tools, Shell, Sandbox & Perms** | 428 | Fast `ripgrep`/UTF-8 FS & PTY MCP tools (`#1106`, `#1209`, `#826`, `#165`, `#1366`), deterministic AST/argv policy (`#619`, `#422`) | Landlock/Seatbelt/ConPTY sandbox (`#1512`, `#1188`, `#1648`), XDG/`settings.d/` overlay (`#155`, `#2248`, `#1933`), headless contract watchdog (`#794`, `#947`) | `sir_flash_lite` safety gate (`#1823`), `PreToolUse` allow override bug (`#1053`), internal `--sandbox` (`#36`) |
| **Perf, Crashes, Install & OS** | 346 | MCP stderr drain & auto-respawn (`#1223`, `#623`, `#657`), schema normalizer (`#1740`, `#2038`) | `cgroups v2`/JobObject RSS+CPU watchdog & `termios` recovery (`#978`, `#1293`, `#1606`, `#2074`), `flock` startup/token vault & 0-step `.db` hygiene (`#1602`, `#1884`, `#1375`, `#2036`), ACP reframing proxy (`#1847`, `#1961`) | CPU ISA `SIGILL` (`#378`), TCMalloc/glibc/seccomp (`#9`, `#1079`), internal Go epoll/WAL leaks (`#1486`, `#2017`) |
| **Auth, Models, Quota & API** | 265 | Runaway-loop & velocity circuit breaker (`#1646`, `#1406`), hook-driven OTLP & budget MCP (`#366`, `#448`) | Local Gateway (`AGY_LLM_GATEWAY_URL`): dynamic `apiKeyHelper`/OIDC (`#514`, `#1645`), SSE keepalive (`#1402`, `#1882`), 429 breaker (`#1786`), HTTP/2 + proxy fix (`#1255`, `#1490`), single-flight MCP OAuth (`#1707`, `#2161`, `#25`) | Eligibility/geo (`#630`, `#1521`), 4x multiplier (`#1998`), backend KV cache (`#1720`), internal Keychain wipes (`#1798`), ACP model allowlist (`#1318`) |
| **Context, Memory & Sessions** | 239 | Shadow SQLite+FTS5 ledger on `transcriptPath`, Context Firewall (`PostToolUse` blob offload `#1245`, `#1661`), Compaction-proof re-hydration (`#1002`, `#1858`, `#2209`), strict Plan Mode gate (`#295`), Peer Bus (`#1419`, `#1712`) | Offline store doctor: FTS5 search (`#1385`, `#1440`), GC orphaned `.pb.*.tmp` (`#1381`), scrub invalid UTF-8/JPEG (`#1478`, `#1667`), ACP lazy MCP shim (`#1530`) | Backend compaction threshold (`#878`), `PreCompact`/`PostCompact` events (`#1317`), mid-stream steer (`#249`), native `/fork` prefix cache (`#2000`) |
| **TUI, Rendering, Input & UX** | 176 | StatusLine/HUD/chimes/LSP/PR watcher (`#199`, `#1810`, `#1973`) | Native Rust TUI (`ratatui` + `CSI ? 2026 h`) over `agy acp` OR `portable-pty` multiplexer: detach/reattach (`#1918`, `#1982`), IME/CJK/clipboard (`#1904`, `#2267`, `#310`), keymaps (`#1148`), step folding (`#1257`), OSC-8/search (`#1341`, `#1891`) | Bubble Tea internals (bypassed by Layer B), ACP Orchestrator/Effort parity (`#2063`, `#1735`), model turn fabrication (`#1796`) |
| **MCP, Plugins, Hooks & ACP** | 89 (+cross) | Sub-ms UDS hook daemon (`#2138`), async fan-out (`#1816`), dedup (`#1462`), schema lint (`#1859`, `#925`), trust gate (`#1400`) | Single Rust MCP Meta-Hub (StreamableHTTP/SSE/POST, OAuth vault, schema firewall, 2-tool lazy gateway `#2228`, `#2177`, `#2231`, hot-reload `#135`, upward discovery `#60`) + ACP stdio proxy (`#1693`, `#1874`, `#2037`) | Missing host hook events (`#180`, `#995`, `#2001`), host `proto_utils.go` panic (`#1845`), 20KB skill cap (`#2157`) |

---

## 3. The Unconventional First-Principles Architecture: `rusteron` as a Multi-Call Exoskeleton

Instead of patching individual symptoms or shipping a fragile script bundle, **`rusteron`** can be designed as **one static Rust binary** (busybox-style multi-call architecture) that cleanly externalizes every stateful, concurrent, and systems-level concern out of `agy` into a deterministic Rust microkernel:

```mermaid
flowchart TD
    User["User / IDE / CI"] -->|"Option B/C: rusteron run / tui / acp"| Sup["rusteron-supervise & TUI/ACP Proxy (Layer B)"]
    Sup -->|"cgroups v2 / JobObject + XDG overlay + flock"| Agy["agy (Closed-Source Go Binary)"]
    Agy -->|"AGY_LLM_GATEWAY_URL (optional)"| Gate["rusteron gate (Local HTTP/2 + SSE Keepalive + OTLP)"]
    Gate --> Upstream["LLM / Enterprise Gateway"]

    Agy -->|"hooks.json (<1ms shim)"| HookD["rusteron daemon (UDS + SQLite/FTS5 Shadow Ledger)"]
    Agy -->|"mcp_config.json (1 stdio server)"| McpHub["rusteron mcp (Meta-Hub + OAuth Vault + Executor + Peer Bus)"]

    HookD <-->|"Shared Local State"| McpHub
    McpHub -->|"Compliant HTTP/SSE/Stdio + flock OAuth"| RealMCP["All Upstream MCP Servers"]
    McpHub -->|"Landlock/Seatbelt/ConPTY + ripgrep"| OS["OS / Workspace"]
```

### The 5 High-Leverage Primitives Inside `rusteron`

1. **`rusteron mcp` — Unified MCP Meta-Hub, OAuth Vault & Capability Executor (Layer A)**
   - **Single entry in `mcp_config.json`** that owns all real upstream MCP servers (project-local, upward-discovered, `${ENV}`-expanded, hot-reloadable).
   - **Zero Turn-1 races & zero OAuth collisions**: Returns a deterministic cached catalog in <5ms, lazy-connects upstream, serializes RFC 8252 loopback OAuth + OS keyring via `flock` + atomic refresh.
   - **Schema Firewall + 2-Tool Lazy Meta-Gateway**: Strips ECMA-262 lookaheads (`#1327`) & `null`/empty enums (`#2038`), shortens names ≤64 chars (`#1740`), sorts deterministically for prompt cache (`#2177`), and collapses arbitrary toolsets into `discover_tools` + `call_tool` (eliminating the 20k budget cliff `#2228`/`#1530` and ~7.7k `toolSummary` bloat `#2231`).
   - **Built-in Fast Tools**: Embedded `ripgrep` search, atomic UTF-8 file edit/diff, and a persistent PTY/background job executor with Landlock/Seatbelt/ConPTY isolation and <1ms AST/argv policy rules.

2. **`rusteron hook` + `rusterond` — Sub-ms UDS Hook Daemon & Shadow Ledger (Layer A)**
   - Tails `transcriptPath` into a content-addressed **SQLite + FTS5** ledger:
   - **Context Firewall (`PostToolUse`)**: Offloads large/duplicate tool outputs into content-addressed blobs retrievable via `fetch_blob`, delaying premature compaction (`#1245`, `#1661`).
   - **Compaction-Proof Re-hydration (`SessionStart` / `PreInvocation`)**: Detects compaction checkpoints and re-injects pinned `AGENTS.md`, path-scoped subdirectory rules (`#1858`), and project auto-memory (`#2209`) via `injectSteps`.
   - **Deterministic Circuit Breaker & Strict Plan Gate (`PreToolUse` / `Stop`)**: Halts runaway token/repeat loops (`#1367`, `#1646`, `#1849`), blocks mutating tools in Plan Mode (`#295`), deduplicates symlink double-fires (`#1462`), and gates untrusted workspace hooks (`#1400`).
   - **Cross-Session Peer Bus + OTLP Telemetry**: Registers active sessions for cross-session messaging (`#1419`, `#1712`) and emits OTLP metrics + `statusLine` HUD data (`#366`).

3. **`rusteron run` — OS Containment Supervisor & Atomic State Guardian (Layer B)**
   - Wraps `agy` in `cgroups v2` / `JobObject` / process-group reaper with RSS/CPU/log caps, `SIGINT` escalation, and `termios` restore on crash/`ENOSPC`.
   - Synthesizes XDG/`AGY_HOME` + `settings.d/` + `${ENV}` ephemeral overlays, serializes concurrent startups with `flock`, snapshots secret files atomically, prunes 0-step `.db` stubs & stale `hub_*.json`, and provides `rusteron doctor` to scrub bricked UTF-8/JPEG sessions (`#1478`, `#1667`).

4. **`rusteron gate` — Resilient Local Wire Proxy (Layer B)**
   - Runs on `127.0.0.1` behind `AGY_LLM_GATEWAY_URL`: dynamic `apiKeyHelper`/OIDC header injection, SSE keepalive comments against 5m idle kills, smart 429 backoff/fail-fast, HTTP/2 + KeepAlive + `Content-Length`, and in-flight SSE `usageMetadata` → OTLP export.

5. **`rusteron acp` / `rusteron tui` — ACP Stdio Proxy & Detachable Rust Frontend (Layer B)**
   - Fixes macOS nonblocking ACP framing (`#1847`), serializes `session/prompt` (`#1448`), gates `session/new` on MCP readiness (`#1874`), and optionally provides a `ratatui` synchronized-output (`CSI ? 2026 h`) multi-session TUI with detach/reattach, proper IME/CJK/clipboard, and vim/emacs keymaps (~115+ TUI issues eliminated).

---

## 4. Strategic Engineering Trade-offs (3 Candidate Scopes for `rusteron`)

| Approach | Scope | Estimated Issues Addressed | Complexity & Risk | Best If... |
|---|---|---:|---|---|
| **Option 1: Pure Antigravity Plugin (`rusteron` = Hook Daemon + MCP Meta-Hub + Shadow Ledger)** | Layer A only (`plugin.json` + `hooks.json` + `mcp_config.json`) | **~220–300** (MCP, OAuth, schemas, context hygiene, memory, loops, Plan gate, fast FS/PTY, peer bus, OTLP) | **Lowest friction** — zero wrapper, works identically in `agy`, Antigravity 2.0, IDE, and ACP; zero risk of breaking native `agy` UX. | You want a drop-in Antigravity plugin anyone can install with `agy plugin install` and get immediate massive wins. |
| **Option 2: Plugin + Exoskeleton Launcher (`Option 1` + `rusteron run` Supervisor/State Guardian + `rusteron gate` + `rusteron acp` Proxy)** *(Recommended)* | Layer A + targeted Layer B (no custom TUI rewrite yet) | **~500–650** (adds OS containment, XDG/`settings.d/`, OAuth/SQLite race immunity, SSE keepalive, dynamic gateway auth, ACP stability, store doctor) | **Balanced** — keeps native `agy` TUI parity 100% intact while eliminating crashes, leaks, corruption, and protocol bugs; modular subcommands in one Rust binary. | You want maximum engineering leverage per line of Rust without fighting ACP/TUI feature-parity drift. |
| **Option 3: Full Microkernel + Native Rust TUI (`Option 2` + `rusteron tui` over `agy acp`)** | Layer A + full Layer B | **~650–800+** (also eliminates ~115+ Bubble Tea/Glamour/IME/clipboard/detach bugs) | **Highest complexity** — blocked in places by upstream ACP parity gaps (`#2063`, `#1735`, `#1812`) unless paired with a `portable-pty` fallback. | You want to replace `agy`'s entire terminal experience and build a multi-session Rust Command Center. |
