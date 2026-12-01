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
- **Multi-Hop & Docker Pipeline Blocks**: Stitches cross-process local loopback relays (`App → Local Relay → Docker Container → Remote Host`) and inspects running container network namespaces (`/proc/net/tcp`) to visualize chained hops as a single unified block.
- **Per-Hop & Whole-Chain Controls**: Pause or resume runaway host processes (`SIGSTOP` / `SIGCONT`), pause or disconnect individual Docker containers (`docker pause` / `docker network disconnect`), or block specific upstream routes (`403`) directly from the UI.
- **Transparent Multi-Provider Router**: Includes a local pass-through HTTP/SSE router (`127.0.0.1:3425`, auto-falling back to `3426..3435` if occupied) compatible with **OpenAI-compatible**, **Anthropic**, **Ollama**, and **Custom** upstreams via `http://127.0.0.1:<port>/p/<slug>`. Requests and streaming responses pass through untouched while surfacing model names, byte sizes, latency, and read-only payload flags.
- **Burst-Upload Alert & Optional Auto-Fuse**: Tracks rolling 10-second outbound bytes per application, alerting immediately on abnormal upload spikes (configurable threshold, default `10 MB / 10s`) with optional automatic freeze.

## Local-First Guarantees

- **Loopback only**: The local router binds strictly to `127.0.0.1` (verified at runtime).
- **Zero cloud & zero telemetry**: No accounts, no analytics, no external servers. Works completely offline.
- **Zero secret persistence**: Lucent never reads, logs, or persists API keys or raw request/response payloads to disk. Provider routing configs are stored locally at `~/.lucent/providers.json` (`0600`).

## Quick Start

### Prerequisites

- **Rust** (`1.80+`) & **Cargo**
- **Node.js** (`20+`) & **npm**
- **macOS** (with built-in `lsof` and `nettop` for live per-PID rates) or **Windows**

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
- `src-tauri/src/monitor/docker_probe.rs` — Optional Docker / OrbStack container discovery, `/proc/net/tcp` hex socket parser, and reversible container pause / network isolation.
- `src-tauri/src/monitor/net_rates.rs` — Persistent 1-second macOS kernel `nettop` collector with clean child-process teardown.
- `src-tauri/src/gateway/mod.rs` — Loopback-only Axum transparent HTTP/SSE router, real-time SSE event push (`/_monitor/events`), and Tauri `monitor://snapshot` broadcaster.
- `src/` — Minimalist React + TypeScript + Tailwind CSS desktop interface (`AppOverviewGrid`, `AppDetailView`, `PipelineBlockStrip`, `DataFlowGraph`, `ProvidersView`).

## License

[MIT](./LICENSE)
