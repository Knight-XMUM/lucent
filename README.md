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

<p align="center">
  <img src="./assets/preview.png" width="960" alt="Lucent desktop monitor preview" />
</p>

---

## What Lucent Does

Modern developer machines often run multiple AI desktop apps, CLI coding agents, MCP subprocesses, local relays, and Docker containers at the same time — making it hard to see where outbound traffic is actually going or when a background process starts uploading large volumes of data.

**Lucent** brings transparent, ground-truth visibility directly from the OS network layer into a clean desktop monitor:

- **One Card per AI App**: Automatically identifies AI desktop apps, coding CLIs, IDE extensions, and local model servers via a layered signature table (macOS binary/XML `.app` `Info.plist` `CFBundleIdentifier` → exact/word-boundary executable name → interpreter script/package/module rules on full untruncated arguments → parent-process inheritance → destination-based AI domain fallback with forward-DNS IP caching and Clash/mihomo TUN Fake-IP resolution for VS Code extensions like GitHub Copilot / Cline / Continue). Separates distinct products (`Claude Desktop` vs `Claude Code`, `Gemini` vs `Antigravity` vs `Gemini CLI`) into independent cards with live kernel `TX/s` & `RX/s` throughput, hardware NIC rates, CPU, and RAM usage.
- **Multi-Hop & Docker Pipeline Blocks**: Stitches cross-process local loopback relays (`App → Local Relay → Docker Container → Remote Host`) and supports on-demand inspection of running container network namespaces (`/proc/net/tcp`) to visualize chained hops as a single unified block.
- **Per-Hop & Whole-Chain Controls**: Pause or resume runaway host processes (`SIGSTOP` / `SIGCONT` on macOS/Linux; capability-gated in the UI on unsupported platforms), pause or disconnect individual Docker containers (`docker pause` / `docker network disconnect`), or block specific upstream routes (`403`) directly from the UI — with explicit confirmation prompts for disruptive actions and immediate 1-click restore.
- **Transparent Multi-Provider Router**: Includes a local pass-through HTTP/SSE router (`127.0.0.1:3425`, auto-falling back to `3426..3435` if occupied) compatible with **OpenAI-compatible**, **Anthropic**, **Ollama**, and **Custom** upstreams via `http://127.0.0.1:<port>/p/<slug>`. Enforces a default **64 MiB** max request body limit (configurable via `LUCENT_MAX_BODY_MB`), performs full-body read-only **lightweight heuristic pattern tagging** (common PEM private-key headers, 64-hex private-key assignments, and a small set of common `.env` key prefixes — not a full DLP/secret scanner) plus top-level JSON metadata inspection (model names, byte sizes, latency, and session-log upload fields) without mutating request/response bodies or persisting API keys, streams upstream responses directly back to clients (preserving upstream `4xx`/`5xx` verbatim), and formats Lucent-originated proxy errors bilingually (English + Chinese) in the matching client protocol (`OpenAI`, `Anthropic`, or `Ollama`) with an `x-lucent-error-code` header (`4xx` for permanent configuration errors so SDKs do not retry; `502`/`504` strictly for upstream failures).
- **Bilingual Desktop UI (`EN / 中文`)**: Includes a top-bar language switch, stacked non-overwriting error notifications with expandable technical details and one-click copy, and an expandable Task Data Flow canvas.
- **Burst-Upload Alert & Optional Auto-Fuse**: Tracks rolling 10-second outbound bytes per application, alerting immediately on abnormal upload spikes (configurable threshold, default `10 MB / 10s`) with optional automatic freeze and configurable auto-resume TTL (default `30s`, or manual).

## Security Model

Lucent is designed as a strictly local workstation tool with defense-in-depth defaults:

- **Strict Loopback Binding & Host Validation**: The local router binds strictly to `127.0.0.1` (verified at runtime) — never exposed to LAN or external interfaces. Both admin and proxy routes validate the HTTP `Host` header against local/loopback (and Docker host-gateway) aliases to defend against DNS rebinding. Zero cloud, zero accounts, zero telemetry.
- **Desktop IPC by Default; Hardened Opt-In HTTP Admin API**: In desktop mode, the `/_monitor/*` HTTP admin API is **disabled by default** — the Tauri desktop UI communicates exclusively over native Tauri IPC commands and events under a strict WebView CSP. When explicitly enabled for browser development via `LUCENT_ENABLE_HTTP_ADMIN=1`, every `/_monitor/*` request requires strict loopback `Host`/`Origin` validation and an `Authorization: Bearer <token>` (or `X-Lucent-Token`) header (tokens are never accepted in URL query strings):
  - By default, Lucent generates a fresh 64-character hex (256-bit) per-session token and prints it once to `stderr` on startup.
  - To supply a fixed development token, set `LUCENT_ADMIN_TOKEN` to a string of **at least 32 characters** (values shorter than 32 characters emit a warning and are ignored in favor of a generated random token).
  - In browser preview (`npm run dev`), pass the token via `VITE_LUCENT_ADMIN_TOKEN` or `sessionStorage.setItem("lucent_admin_token", "<token>")`.
- **Registered Providers Only & Loop Protection**: Arbitrary `x-target-upstream` forwarding is disabled. Only explicitly registered providers in `~/.lucent/providers.json` (`0600`) are proxied, with dynamic-port self-loop protection preventing proxy recursion back into Lucent's own listener.
- **Zero Payload/Key Persistence**: Lucent never logs or persists API keys or raw request/response payloads to disk.
- **Single-Instance Lock & Crash-Safe Reversible Controls Journal**: Lucent acquires an OS-enforced single-instance lock (`~/.lucent/lucent.lock`, `0600`) before touching active controls so a second instance cannot undo or overwrite a running instance's state. All reversible controls (host process `SIGSTOP`, Docker container `pause` and `network disconnect`) are journaled atomically to `~/.lucent/active_controls.json` (`0600`) with owner `(pid, start_time)` metadata; stale recovery runs only after verifying the previous owner PID is no longer alive, and active controls are restored on normal exit, OS signals, fatal panics (lock-free emergency restore + `panic = "abort"` in release builds), or next startup after a crash.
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

# Frontend error normalization unit tests
npm test

# Frontend type-check & production bundle
npm run build
```

## Common Error Codes (常见错误)

Lucent surfaces structured error codes in the desktop UI (with expandable technical details and one-click copy) and in the `x-lucent-error-code` header of Lucent-originated proxy responses (verified automatically against `ALL_BACKEND_ERROR_CODES` in unit tests):

| Code | Cause | Recommended Action |
| :--- | :--- | :--- |
| `PROC_UNSUPPORTED_PLATFORM` | Local process freeze/resume is not supported on Windows. | Use local router `403` blocking or Docker container pause/disconnect instead. |
| `PROC_INVALID_PID` | Target PID string could not be parsed as a valid process ID. | Refresh the process list and try again. |
| `PROC_NOT_FOUND` | Process already exited or does not exist. | No action needed; the list updates automatically. |
| `PROC_UNTRACKED` | Target process is not in Lucent's active monitored AI process list. | Refresh the list; Lucent only controls actively tracked AI app processes. |
| `PROC_PID_REUSED` | Original process exited and its PID was recycled by the OS. | Cancelled for safety; refresh the view to inspect current processes. |
| `PROC_PROTECTED_SYSTEM` | Target is a critical OS component, Lucent itself, or its parent terminal/desktop session. | Blocked by design for safety; choose the AI application process instead. |
| `PROC_UID_MISMATCH` | Target process is owned by a different OS user account. | Lucent only controls processes owned by the signed-in user. |
| `PROC_NOT_STOPPED` | Resume requested for a process that is already running. | Refresh the view to confirm current status. |
| `PROC_SIGNAL_FAILED` | OS rejected the pause/resume control signal (`EPERM` or similar). | Verify the process is running and owned by your account, then retry. |
| `DOCKER_NOT_INSTALLED` | `docker` CLI binary was not found on this machine. | Install Docker Desktop or OrbStack and ensure `docker` is on `PATH`. |
| `DOCKER_DAEMON_UNAVAILABLE` | Docker daemon is not running or still starting up. | Start Docker Desktop / OrbStack and retry once ready. |
| `DOCKER_TIMEOUT` | Docker command did not finish within the safety timeout. | Check if Docker Desktop / OrbStack is unresponsive and retry. |
| `DOCKER_CONTAINER_NOT_FOUND` | Target container has stopped or is no longer in the active snapshot. | Refresh the list to verify container status. |
| `DOCKER_INVALID_TARGET` | Container ID or Docker network name failed strict validation. | Refresh the view and re-select the container. |
| `DOCKER_ACTION_FAILED` | Docker CLI returned a non-zero exit error. | Expand technical details to inspect Docker's stderr output. |
| `PIPELINE_NOT_FOUND` | Selected pipeline block is no longer active. | Refresh the view to inspect current connections. |
| `PIPELINE_NO_CONTROLLABLE_HOP` | Pipeline currently has no controllable Docker, router, or process hop. | Wait for traffic to establish or control an individual process in detail view. |
| `APP_SHUTTING_DOWN` | Lucent is quitting, so new freeze / pause / block actions are refused (resumes still run). | Reopen Lucent; every frozen process and container is restored on exit. |
| `PROVIDER_INVALID_SLUG` | Provider slug is empty after normalization. | Enter letters, digits, or hyphens (e.g. `openai`, `deepseek`). |
| `PROVIDER_SELF_LOOP` | A provider's `upstreamUrl` points back to Lucent's own local listener port (`400` on proxy). | Edit the provider's Upstream URL to the real upstream host or local model port (e.g. `11434`). |
| `PROVIDER_INVALID_URL` | Provider Upstream URL is missing `http://`/`https://` or a valid host. | Enter a complete URL such as `https://api.openai.com`. |
| `PROVIDER_NOT_FOUND` | Requested `/p/<slug>` or `x-provider` slug does not match an enabled provider (`404`). | Verify the slug in **Providers** and ensure it is enabled. |
| `PROVIDER_NO_DEFAULT` | No enabled default provider is configured for `/v1/*` or `/api/*` (`400` on proxy). | Add a provider and set it as Default in **Providers**, or use `/p/<slug>`. |
| `PROVIDER_SAVE_FAILED` | Failed to persist or update the provider registry. | Verify input fields and disk permissions for `~/.lucent/providers.json`. |
| `UPSTREAM_TIMEOUT` | Connection or response from the upstream AI provider timed out (`504`). | Check your internet connection, VPN/proxy settings, or retry later. |
| `UPSTREAM_DNS_FAILED` | Failed to resolve the upstream provider hostname (`502`). | Check DNS/network connectivity and verify the Upstream URL spelling. |
| `UPSTREAM_TLS_ERROR` | TLS certificate verification or handshake failed with the upstream host (`502`). | Verify system clock accuracy and any local TLS/proxy certificate settings. |
| `UPSTREAM_CONN_REFUSED` | Upstream service actively refused the TCP connection (`502`). | Ensure the target service (e.g. local Ollama on `11434`) is running on that port. |
| `UPSTREAM_REQUEST_FAILED` | General network error forwarding to the upstream provider (`502`). | Check network/proxy connectivity and the provider's Upstream URL. |
| `PROXY_TARGET_BLOCKED` | The target provider is currently blocked by Lucent's `403` route toggle. | Click **恢复放行** / **Unblock** in Lucent's pipeline controls to resume forwarding. |
| `PROXY_SECRET_BLOCKED` | Request payload matched a credential pattern while `Block on Secret` is enabled (`403`). | Remove sensitive keys from the payload or toggle `Block on Secret` off for that provider. |
| `PROXY_HEADER_DISABLED` | Arbitrary `x-target-upstream` forwarding header is disabled for security (`403`). | Register the provider in **Providers** and route via `/p/<slug>`. |
| `PROXY_HOST_FORBIDDEN` | Proxy request `Host` header is not an allowed loopback or Docker host-gateway alias (`403`). | Connect using `127.0.0.1`, `localhost`, or `host.docker.internal`. |
| `ADMIN_HOST_FORBIDDEN` | `/_monitor/*` request `Host` header is not a loopback address (`403`). | Access local admin endpoints only via `127.0.0.1` or `localhost`. |
| `ADMIN_ORIGIN_FORBIDDEN` | `/_monitor/*` request `Origin` is not in the local allowlist (`403`). | Use the desktop app directly or open browser dev from `localhost:1420`. |
| `ADMIN_UNAUTHORIZED` | Browser dev request to `/_monitor/*` is missing a valid Bearer token (`401`). | Use the desktop app directly, or pass the `stderr` session token / `LUCENT_ADMIN_TOKEN` (≥ 32 chars). |
| `ADMIN_HTTP_DISABLED` | HTTP `/_monitor/*` is disabled in desktop mode (`404`, client code). | Use the desktop app directly, or start with `LUCENT_ENABLE_HTTP_ADMIN=1`. |
| `ROUTER_UNREACHABLE` | Browser dev client could not reach `127.0.0.1:3425..3435` (client code). | Ensure Lucent is running locally. |
| `INTERNAL_ERROR` | Unexpected internal task or lock error (`500`). | Retry shortly or click **Copy Details** to report the issue. |

## Architecture

- `src-tauri/src/monitor/app_signatures.rs` — Data-driven layered AI software signature table (binary/XML macOS `Info.plist` `CFBundleIdentifier`, exact/word-boundary executable names, interpreter CLI package/module rules, and destination fallback classification).
- `src-tauri/src/monitor/ai_destinations.rs` — Background forward-DNS AI domain resolver and Clash/mihomo TUN Fake-IP (`198.18.0.0/15`) `/connections` client (Unix domain socket + loopback TCP).
- `src-tauri/src/monitor/errors.rs` — Typed backend errors (`ProcControlError`, `DockerControlError`, `ProviderError`) and bilingual `AppError` catalog (`ALL_BACKEND_ERROR_CODES`) shared across Tauri IPC, HTTP admin routes, and protocol-formatted proxy responses.
- `src-tauri/src/monitor/os_probe.rs` — Real-time OS process, `LISTEN` port owner map, TCP socket, hardware NIC, and multi-hop chain stitching.
- `src-tauri/src/monitor/docker_probe.rs` — Optional Docker / OrbStack container discovery, on-demand `/proc/net/tcp` hex socket parser, and reversible container pause / network isolation.
- `src-tauri/src/monitor/controls.rs` — Atomic `~/.lucent/active_controls.json` (`0600`) WAL journal for crash-safe restoration of active reversible controls.
- `src-tauri/src/monitor/net_rates.rs` — Persistent 1-second macOS kernel `nettop` collector with clean child-process teardown.
- `src-tauri/src/gateway/mod.rs` — Loopback-only Axum transparent HTTP/SSE router, Tauri `monitor://snapshot` broadcaster, and opt-in Bearer-authenticated `/_monitor/*` admin endpoints.
- `src/` — Minimalist React + TypeScript + Tailwind CSS desktop interface (`AppOverviewGrid`, `AppDetailView`, `PipelineBlockStrip`, `DataFlowGraph`, `ProvidersView`, `ErrorNotificationList`, `ConfirmActionDialog`) with `EN / 中文` toggle.

## License

[MIT](./LICENSE)
