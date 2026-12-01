<p align="center">
  <img src="./assets/logo.svg" width="88" height="88" alt="Lucent logo" />
</p>

<h1 align="center">Lucent</h1>

<p align="center">
  <strong>Local-first, real-time network, multi-hop &amp; Docker pipeline monitor for AI apps and agents.</strong>
</p>

<p align="center">
  Built with Rust, Tauri v2, and React · 100% local (`127.0.0.1`) · Zero cloud · Zero telemetry
</p>

---

## What Lucent Does

Modern developer machines often run multiple AI desktop apps, CLI coding agents, MCP subprocesses, local relays, and Docker containers at the same time — making it hard to see where outbound traffic is actually going or when a background process starts uploading large volumes of data.

**Lucent** brings transparent, ground-truth visibility directly from the OS network layer into a clean desktop monitor:

- **One Card per AI App**: Automatically groups main processes, helpers, and child tasks by application, displaying real-time kernel-level `TX/s` & `RX/s` throughput, hardware NIC rates, CPU, and RAM usage. Click any card to drill down into per-PID connections, routes, and subprocesses.
- **Multi-Hop & Docker Pipeline Blocks**: Stitches cross-process local loopback relays (`App → Local Relay → Docker Container → Remote Host`) and supports on-demand inspection of running container network namespaces (`/proc/net/tcp`) to visualize chained hops as a single unified block.
- **Per-Hop & Whole-Chain Controls**: Pause or resume runaway host processes (`SIGSTOP` / `SIGCONT`), pause or disconnect individual Docker containers (`docker pause` / `docker network disconnect`), or block specific upstream routes (`403`) directly from the UI — with explicit confirmation prompts for disruptive actions and immediate 1-click restore.
- **Transparent Multi-Provider Router**: Includes a local pass-through HTTP/SSE router (`127.0.0.1:3425`, auto-falling back to `3426..3435` if occupied) compatible with **OpenAI-compatible**, **Anthropic**, **Ollama**, and **Custom** upstreams via `http://127.0.0.1:<port>/p/<slug>`. Enforces a default **64 MiB** max request body limit (configurable via `LUCENT_MAX_BODY_MB`), performs full-body read-only secret scanning and top-level JSON metadata inspection (model names, byte sizes, latency, and payload flags) without mutating request/response bodies or persisting API keys, and streams upstream responses directly back to clients.
- **Burst-Upload Alert & Optional Auto-Fuse**: Tracks rolling 10-second outbound bytes per application, alerting immediately on abnormal upload spikes (configurable threshold, default `10 MB / 10s`) with optional automatic freeze and configurable auto-resume TTL (default `30s`, or manual).

## Security Model

Lucent is designed as a strictly local workstation tool with defense-in-depth defaults:

- **Strict Loopback Binding**: The local router binds strictly to `127.0.0.1` (verified at runtime) — never exposed to LAN or external interfaces. Zero cloud, zero accounts, zero telemetry.
- **Desktop IPC by Default; Hardened Opt-In HTTP Admin API**: In desktop mode, the `/_monitor/*` HTTP admin API is **disabled by default** — the Tauri desktop UI communicates exclusively over native Tauri IPC commands and events. When explicitly enabled for browser development via `LUCENT_ENABLE_HTTP_ADMIN=1`, every `/_monitor/*` request requires strict loopback `Host`/`Origin` validation and a per-launch random 256-bit `Authorization: Bearer <token>` header (tokens are never passed in URL query strings).
- **Registered Providers Only & Loop Protection**: Arbitrary `x-target-upstream` forwarding is disabled. Only explicitly registered providers in `~/.lucent/providers.json` (`0600`) are proxied, with dynamic-port self-loop protection preventing proxy recursion back into Lucent's own listener.
- **Zero Secret Persistence**: Lucent never logs or persists API keys or raw request/response payloads to disk.
- **Crash-Safe Reversible Controls Journal**: All reversible controls (host process `SIGSTOP`, Docker container `pause` and `network disconnect`) are journaled atomically to `~/.lucent/active_controls.json` (`0600`) and automatically restored on normal exit, OS signals, panic, or the next Lucent startup after an unexpected crash.
- **On-Demand Docker Namespace Inspection**: Container `/proc/net/tcp` inspection (`docker exec`) is strictly on-demand (triggered manually from the UI or via `probe_docker_connections`) rather than running periodic background `docker exec` polling.

## Platform Support

| Platform | Support Level | Capabilities & Limitations |
| :--- | :--- | :--- |
| **macOS** | **Full support** | Process & socket discovery (`lsof`), live per-PID TX/RX rates (`nettop`), process freeze/resume (`SIGSTOP`/`SIGCONT`), Docker / OrbStack container discovery & controls, local transparent router. |
| **Linux** | **Core support** | Process & socket discovery (`lsof`), process freeze/resume (`SIGSTOP`/`SIGCONT`), Docker container discovery & controls, local transparent router. Live per-PID `nettop` rates are unavailable (`0 B/s` fallback). |
| **Windows** | **Basic support** | Basic TCP socket view (`netstat`) & local transparent router only. `SIGSTOP`/`SIGCONT` process freeze and per-PID `nettop` rates are **not supported**. |

## Quick Start

### Prerequisites

- **Rust** (`1.80+`) & **Cargo**
- **Node.js** (`20+`) & **npm**
- **macOS** (recommended for full support), **Linux** (core support), or **Windows** (basic socket view & local router only — see Platform Support above)

### Run in Development

```bash
npm install
npm run tauri dev
```

### Run Tests & Build

```bash
# Backend unit & integration tests
cargo test --manifest-path src-tauri/Cargo.toml

# Frontend type-check & production bundle
npm run build
```

## Architecture

- `src-tauri/src/monitor/os_probe.rs` — Real-time OS process, `LISTEN` port owner map, TCP socket, hardware NIC, and multi-hop chain stitching.
- `src-tauri/src/monitor/docker_probe.rs` — Optional Docker / OrbStack container discovery, on-demand `/proc/net/tcp` hex socket parser, and reversible container pause / network isolation.
- `src-tauri/src/monitor/controls.rs` — Atomic `~/.lucent/active_controls.json` (`0600`) WAL journal for crash-safe restoration of active reversible controls.
- `src-tauri/src/monitor/net_rates.rs` — Persistent 1-second macOS kernel `nettop` collector with clean child-process teardown.
- `src-tauri/src/gateway/mod.rs` — Loopback-only Axum transparent HTTP/SSE router, Tauri `monitor://snapshot` broadcaster, and opt-in Bearer-authenticated `/_monitor/*` admin endpoints.
- `src/` — Minimalist React + TypeScript + Tailwind CSS desktop interface (`AppOverviewGrid`, `AppDetailView`, `PipelineBlockStrip`, `DataFlowGraph`, `ProvidersView`, `ConfirmActionDialog`).

## License

[MIT](./LICENSE)
