use serde::{Deserialize, Serialize};
use std::error::Error as StdError;
use std::fmt;

/// Typed errors emitted directly by `OsProbe` process control operations (no brittle string matching).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcControlError {
    UnsupportedPlatform,
    InvalidPid { detail: String },
    NotFound { pid: u32 },
    Untracked { pid: u32 },
    PidReused { pid: u32 },
    ProtectedSystem { pid: u32, detail: String },
    UidMismatch { pid: u32, detail: String },
    NotStopped { pid: u32 },
    SignalFailed { pid: u32, detail: String },
    LockPoisoned,
}

impl fmt::Display for ProcControlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedPlatform => {
                write!(f, "OS process SIGSTOP/SIGCONT is not supported on Windows")
            }
            Self::InvalidPid { detail } => write!(f, "Invalid PID target: {}", detail),
            Self::NotFound { pid } => write!(f, "Target PID {} does not exist", pid),
            Self::Untracked { pid } => {
                write!(f, "Refusing to control untracked PID {}", pid)
            }
            Self::PidReused { pid } => {
                write!(f, "Refusing to control PID {}: process identity changed (PID reused)", pid)
            }
            Self::ProtectedSystem { pid, detail } => {
                write!(f, "Refusing to control protected PID {}: {}", pid, detail)
            }
            Self::UidMismatch { pid, detail } => {
                write!(f, "Refusing to control PID {} due to UID mismatch: {}", pid, detail)
            }
            Self::NotStopped { pid } => {
                write!(f, "Refusing to resume PID {}: process is not currently stopped", pid)
            }
            Self::SignalFailed { pid, detail } => {
                write!(f, "OS signal failed for PID {}: {}", pid, detail)
            }
            Self::LockPoisoned => write!(f, "Failed to acquire OS process lock"),
        }
    }
}

impl StdError for ProcControlError {}

/// Typed errors emitted directly by `DockerProbe` operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DockerControlError {
    NotInstalled,
    Timeout { detail: String },
    DaemonUnavailable { detail: String },
    ContainerNotFound { id: String },
    InvalidTarget { detail: String },
    ActionFailed { detail: String },
}

impl DockerControlError {
    /// Classify a non-zero Docker CLI stderr output into `DaemonUnavailable`, `ContainerNotFound`, or `ActionFailed`.
    pub fn from_cli_stderr(command: &str, stderr: &str) -> Self {
        let lower = stderr.to_ascii_lowercase();
        if lower.contains("cannot connect to the docker daemon")
            || lower.contains("is the docker daemon running")
            || lower.contains("error during connect")
            || lower.contains("daemon is not running")
        {
            return Self::DaemonUnavailable {
                detail: format!("{} failed: {}", command, stderr),
            };
        }
        if lower.contains("no such container")
            || (lower.contains("container") && lower.contains("not found"))
        {
            return Self::ContainerNotFound {
                id: stderr.to_string(),
            };
        }
        Self::ActionFailed {
            detail: format!("{} failed: {}", command, stderr),
        }
    }

    pub fn from_spawn_or_timeout(command: &str, err: String) -> Self {
        if err.to_ascii_lowercase().contains("timed out") {
            Self::Timeout {
                detail: format!("{}: {}", command, err),
            }
        } else {
            Self::ActionFailed {
                detail: format!("{}: {}", command, err),
            }
        }
    }
}

impl fmt::Display for DockerControlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotInstalled => write!(f, "Docker binary not found on this host"),
            Self::Timeout { detail } => write!(f, "Docker command timed out: {}", detail),
            Self::DaemonUnavailable { detail } => write!(f, "Docker daemon unavailable: {}", detail),
            Self::ContainerNotFound { id } => {
                write!(f, "Container '{}' not found in active Docker snapshot", id)
            }
            Self::InvalidTarget { detail } => write!(f, "Invalid Docker target: {}", detail),
            Self::ActionFailed { detail } => write!(f, "{}", detail),
        }
    }
}

impl StdError for DockerControlError {}

/// Typed errors emitted directly by `ProviderRegistry::upsert`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProviderError {
    InvalidSlug,
    InvalidUrl { detail: String },
    SelfLoop { listen_addr: String, upstream: String },
    SaveFailed { detail: String },
}

impl fmt::Display for ProviderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSlug => write!(f, "Provider slug cannot be empty"),
            Self::InvalidUrl { detail } => write!(f, "Invalid upstreamUrl: {}", detail),
            Self::SelfLoop {
                listen_addr,
                upstream,
            } => write!(
                f,
                "Refusing self-loop upstreamUrl pointing to Lucent router ({}): {}",
                listen_addr, upstream
            ),
            Self::SaveFailed { detail } => write!(f, "Failed to save provider: {}", detail),
        }
    }
}

impl StdError for ProviderError {}

/// Canonical registry of EVERY backend error code emitted by Lucent.
/// Used by automated tests to ensure README.md stays 100% synchronized.
pub const ALL_BACKEND_ERROR_CODES: &[&str] = &[
    "PROC_UNSUPPORTED_PLATFORM",
    "PROC_INVALID_PID",
    "PROC_NOT_FOUND",
    "PROC_UNTRACKED",
    "PROC_PID_REUSED",
    "PROC_PROTECTED_SYSTEM",
    "PROC_UID_MISMATCH",
    "PROC_NOT_STOPPED",
    "PROC_SIGNAL_FAILED",
    "DOCKER_NOT_INSTALLED",
    "DOCKER_DAEMON_UNAVAILABLE",
    "DOCKER_TIMEOUT",
    "DOCKER_CONTAINER_NOT_FOUND",
    "DOCKER_INVALID_TARGET",
    "DOCKER_ACTION_FAILED",
    "PIPELINE_NOT_FOUND",
    "PIPELINE_NO_CONTROLLABLE_HOP",
    "APP_SHUTTING_DOWN",
    "PROVIDER_INVALID_SLUG",
    "PROVIDER_SELF_LOOP",
    "PROVIDER_INVALID_URL",
    "PROVIDER_NOT_FOUND",
    "PROVIDER_NO_DEFAULT",
    "PROVIDER_SAVE_FAILED",
    "UPSTREAM_TIMEOUT",
    "UPSTREAM_DNS_FAILED",
    "UPSTREAM_TLS_ERROR",
    "UPSTREAM_CONN_REFUSED",
    "UPSTREAM_REQUEST_FAILED",
    "PROXY_TARGET_BLOCKED",
    "PROXY_SECRET_BLOCKED",
    "PROXY_HEADER_DISABLED",
    "PROXY_HOST_FORBIDDEN",
    "ADMIN_HOST_FORBIDDEN",
    "ADMIN_ORIGIN_FORBIDDEN",
    "ADMIN_UNAUTHORIZED",
    "INTERNAL_ERROR",
];

/// Structured, bilingual application error serialized identically across Tauri IPC and HTTP `/_monitor/*`.
/// Uses `Box<str>` fields (96 bytes total) so `Result<T, AppError>` stays compact on the stack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppError {
    pub code: Box<str>,
    pub message: Box<str>,
    pub action: Box<str>,
    #[serde(default)]
    pub message_en: Box<str>,
    #[serde(default)]
    pub action_en: Box<str>,
    pub detail: Box<str>,
}

impl AppError {
    pub fn new(
        code: impl Into<String>,
        message: impl Into<String>,
        action: impl Into<String>,
        message_en: impl Into<String>,
        action_en: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            code: code.into().into_boxed_str(),
            message: message.into().into_boxed_str(),
            action: action.into().into_boxed_str(),
            message_en: message_en.into().into_boxed_str(),
            action_en: action_en.into().into_boxed_str(),
            detail: detail.into().into_boxed_str(),
        }
    }

    /// Concise bilingual message returned inside protocol-formatted proxy error bodies for AI clients.
    /// Leads with English for global SDKs/CLIs (Claude Code, OpenAI SDK, etc.) and includes the Chinese summary.
    pub fn client_summary(&self) -> String {
        let en = if self.message_en.is_empty() {
            self.message.to_string()
        } else if self.action_en.is_empty() {
            self.message_en.to_string()
        } else {
            format!("{} {}", self.message_en, self.action_en)
        };
        if !self.message_en.is_empty() && !self.message.is_empty() {
            format!("Lucent [{}]: {} ({})", self.code, en, self.message)
        } else {
            format!("Lucent [{}]: {}", self.code, en)
        }
    }

    pub fn from_proc_error(stopping: bool, err: &ProcControlError) -> Self {
        let verb_zh = if stopping { "冻结" } else { "恢复" };
        let verb_en = if stopping { "pause" } else { "resume" };
        let detail = err.to_string();

        match err {
            ProcControlError::UnsupportedPlatform => Self::new(
                "PROC_UNSUPPORTED_PLATFORM",
                "当前系统（Windows）暂不支持暂停或恢复本地进程。",
                "如需拦截请求，请改用本地路由的 403 阻断，或暂停对应的 Docker 容器。",
                "Local process pause/resume is not supported on Windows.",
                "Use Lucent's local router 403 block or Docker container controls instead.",
                detail,
            ),
            ProcControlError::InvalidPid { .. } => Self::new(
                "PROC_INVALID_PID",
                format!("无法{}：目标进程编号无效。", verb_zh),
                "请刷新页面后重试。",
                format!("Cannot {}: invalid target process ID.", verb_en),
                "Refresh the process list and try again.",
                detail,
            ),
            ProcControlError::NotFound { pid } => Self::new(
                "PROC_NOT_FOUND",
                format!("无法{}：该进程（编号 {}）已退出或不存在。", verb_zh, pid),
                "无需额外操作，稍后列表会自动更新。",
                format!("Cannot {}: process {} has already exited.", verb_en, pid),
                "No action is needed; the list will refresh automatically.",
                detail,
            ),
            ProcControlError::Untracked { .. } => Self::new(
                "PROC_UNTRACKED",
                format!("无法{}：这个进程不在 Lucent 的监控列表里。", verb_zh),
                "为了系统安全，Lucent 只允许操作正在监控中的 AI 程序进程。",
                format!("Cannot {}: this process is not in Lucent's active monitored list.", verb_en),
                "For safety, Lucent only controls actively tracked AI application processes.",
                detail,
            ),
            ProcControlError::PidReused { pid } => Self::new(
                "PROC_PID_REUSED",
                format!("无法{}：原进程（编号 {}）已退出且编号被系统复用。", verb_zh, pid),
                "为避免误操作其他程序，已取消本次操作，请刷新列表确认最新进程。",
                format!("Cannot {}: original process {} exited and its ID was reused.", verb_en, pid),
                "Cancelled to avoid affecting another program; refresh to inspect current processes.",
                detail,
            ),
            ProcControlError::ProtectedSystem { .. } => Self::new(
                "PROC_PROTECTED_SYSTEM",
                format!("无法{}：该进程属于系统核心组件或 Lucent 自身运行环境。", verb_zh),
                "出于安全保护，Lucent 禁止暂停系统核心进程及启动它的终端/桌面环境。",
                format!("Cannot {}: target belongs to critical OS components or Lucent's own runtime.", verb_en),
                "Blocked by design for safety; choose the AI application process instead.",
                detail,
            ),
            ProcControlError::UidMismatch { pid, .. } => Self::new(
                "PROC_UID_MISMATCH",
                format!("无法{}：该进程（编号 {}）属于其他系统账户。", verb_zh, pid),
                "Lucent 只能操作当前登录用户启动的进程。",
                format!("Cannot {}: process {} belongs to another OS user account.", verb_en, pid),
                "Lucent can only control processes owned by the current signed-in user.",
                detail,
            ),
            ProcControlError::NotStopped { pid } => Self::new(
                "PROC_NOT_STOPPED",
                format!("无需恢复：该进程（编号 {}）当前已在正常运行。", pid),
                "请刷新界面查看最新状态。",
                format!("No resume needed: process {} is already running.", pid),
                "Refresh the view to see the latest status.",
                detail,
            ),
            ProcControlError::SignalFailed { pid, .. } => Self::new(
                "PROC_SIGNAL_FAILED",
                format!("{}进程（编号 {}）失败，系统拒绝了本次控制请求。", verb_zh, pid),
                "请确认进程仍在运行且当前用户拥有操作权限，然后重试。",
                format!("Failed to {} process {}: the OS rejected the control request.", verb_en, pid),
                "Verify the process is still running and owned by your user account, then retry.",
                detail,
            ),
            ProcControlError::LockPoisoned => Self::new(
                "INTERNAL_ERROR",
                format!("{}进程失败：内部状态锁异常。", verb_zh),
                "请重启 Lucent 后重试。",
                format!("Failed to {} process due to an internal lock error.", verb_en),
                "Restart Lucent and try again.",
                detail,
            ),
        }
    }

    pub fn from_docker_error(action_zh: &str, action_en: &str, err: &DockerControlError) -> Self {
        let detail = err.to_string();
        match err {
            DockerControlError::NotInstalled => Self::new(
                "DOCKER_NOT_INSTALLED",
                format!("无法{}：本机未找到 Docker 客户端。", action_zh),
                "请先安装并启动 Docker Desktop 或 OrbStack，或将 docker 加入系统 PATH。",
                format!("Cannot {}: Docker CLI binary was not found on this machine.", action_en),
                "Install and start Docker Desktop or OrbStack, or add docker to PATH.",
                detail,
            ),
            DockerControlError::Timeout { .. } => Self::new(
                "DOCKER_TIMEOUT",
                format!("无法{}：Docker 响应超时。", action_zh),
                "请检查 Docker Desktop / OrbStack 是否卡顿或正在启动，稍后重试。",
                format!("Cannot {}: Docker did not respond before the timeout.", action_en),
                "Check if Docker Desktop / OrbStack is busy or still starting, then retry.",
                detail,
            ),
            DockerControlError::DaemonUnavailable { .. } => Self::new(
                "DOCKER_DAEMON_UNAVAILABLE",
                format!("无法{}：Docker 服务当前没有运行。", action_zh),
                "请先打开 Docker Desktop 或 OrbStack，待服务就绪后再试。",
                format!("Cannot {}: the Docker daemon is not running.", action_en),
                "Open Docker Desktop or OrbStack and wait until it is ready, then retry.",
                detail,
            ),
            DockerControlError::ContainerNotFound { .. } => Self::new(
                "DOCKER_CONTAINER_NOT_FOUND",
                format!("无法{}：目标容器已停止或不在当前活跃列表中。", action_zh),
                "请刷新列表确认容器状态后再试。",
                format!("Cannot {}: target container is stopped or no longer active.", action_en),
                "Refresh the container list to confirm its status and try again.",
                detail,
            ),
            DockerControlError::InvalidTarget { .. } => Self::new(
                "DOCKER_INVALID_TARGET",
                format!("无法{}：目标容器标识或网络名称格式无效。", action_zh),
                "请刷新页面后重新选择容器。",
                format!("Cannot {}: invalid container ID or Docker network name.", action_en),
                "Refresh the view and re-select the container.",
                detail,
            ),
            DockerControlError::ActionFailed { .. } => Self::new(
                "DOCKER_ACTION_FAILED",
                format!("{}失败：Docker 返回了执行错误。", action_zh),
                "请展开下方技术详情查看 Docker 返回原因，并确认容器状态正常。",
                format!("Failed to {}: Docker returned an execution error.", action_en),
                "Expand technical details to inspect Docker's output and verify container state.",
                detail,
            ),
        }
    }

    pub fn from_provider_error(err: &ProviderError) -> Self {
        let detail = err.to_string();
        match err {
            ProviderError::InvalidSlug => Self::new(
                "PROVIDER_INVALID_SLUG",
                "服务商路径标识（Slug）不能为空。",
                "请填写字母、数字或连字符组成的标识（例如 openai、deepseek）。",
                "Provider slug cannot be empty.",
                "Enter letters, digits, or hyphens (for example: openai, deepseek).",
                detail,
            ),
            ProviderError::SelfLoop { .. } => Self::new(
                "PROVIDER_SELF_LOOP",
                "配置有误：上游地址指向了 Lucent 自己的本地路由端口，会造成无限循环转发。",
                "请在服务商设置里把上游地址改成真实的服务商域名或本地模型端口（如 11434）。",
                "Misconfiguration: upstream URL points back to Lucent's own local router port.",
                "Set Upstream URL to the real provider endpoint or local model port (e.g. 11434).",
                detail,
            ),
            ProviderError::InvalidUrl { .. } => Self::new(
                "PROVIDER_INVALID_URL",
                "服务商上游地址格式不正确。",
                "请输入以 http:// 或 https:// 开头的完整地址（例如 https://api.openai.com）。",
                "Provider upstream URL is invalid.",
                "Enter a full http:// or https:// URL (for example: https://api.openai.com).",
                detail,
            ),
            ProviderError::SaveFailed { .. } => Self::new(
                "PROVIDER_SAVE_FAILED",
                "保存服务商配置失败。",
                "请检查表单输入是否正确后重试。",
                "Failed to save provider configuration.",
                "Verify your input fields and try again.",
                detail,
            ),
        }
    }

    pub fn from_reqwest_error(host: &str, err: &reqwest::Error) -> Self {
        let display_host_zh = if host.is_empty() { "上游服务" } else { host };
        let display_host_en = if host.is_empty() { "upstream host" } else { host };
        let chain = collect_error_chain(err);
        let lower = chain.to_ascii_lowercase();

        if err.is_timeout() || lower.contains("timed out") {
            return Self::new(
                "UPSTREAM_TIMEOUT",
                format!("连不上 {}（连接或响应超时）。", display_host_zh),
                "请检查网络连接、系统代理设置或稍后重试。",
                format!("Timed out connecting to or reading from {}.", display_host_en),
                "Check your network connection, proxy/VPN settings, or retry shortly.",
                chain,
            );
        }
        if lower.contains("dns error")
            || lower.contains("failed to lookup address")
            || lower.contains("nodename nor servname")
            || lower.contains("no such host")
            || lower.contains("name or service not known")
        {
            return Self::new(
                "UPSTREAM_DNS_FAILED",
                format!("无法解析上游域名 {}。", display_host_zh),
                "请检查网络连通性、DNS 配置或上游地址是否拼写有误。",
                format!("Failed to resolve upstream hostname {}.", display_host_en),
                "Check DNS/network connectivity and verify the upstream URL spelling.",
                chain,
            );
        }
        if lower.contains("tls")
            || lower.contains("rustls")
            || lower.contains("certificate")
            || lower.contains("handshake")
            || lower.contains("ssl")
        {
            return Self::new(
                "UPSTREAM_TLS_ERROR",
                format!("与 {} 建立加密连接失败（证书校验或握手异常）。", display_host_zh),
                "请检查系统时间是否正确，或确认上游地址与代理证书配置正常。",
                format!("TLS handshake or certificate verification failed for {}.", display_host_en),
                "Check system clock accuracy and upstream/proxy TLS certificate settings.",
                chain,
            );
        }
        if lower.contains("connection refused")
            || lower.contains("os error 61")
            || lower.contains("os error 111")
        {
            return Self::new(
                "UPSTREAM_CONN_REFUSED",
                format!("{} 拒绝连接。", display_host_zh),
                "请确认目标服务（如本地 Ollama 或代理服务）已启动且端口正确。",
                format!("Connection refused by {}.", display_host_en),
                "Make sure the target service (e.g. local Ollama on port 11434) is running.",
                chain,
            );
        }
        Self::new(
            "UPSTREAM_REQUEST_FAILED",
            format!("无法连接到上游服务 {}。", display_host_zh),
            "请检查网络连接、系统代理或服务商上游地址配置后重试。",
            format!("Unable to reach upstream service {}.", display_host_en),
            "Check your network, proxy settings, or provider Upstream URL and retry.",
            chain,
        )
    }

    pub fn pipeline_not_found(target_id: &str) -> Self {
        Self::new(
            "PIPELINE_NOT_FOUND",
            "未找到对应的活跃链路，可能该连接刚刚已断开。",
            "请刷新界面查看当前活跃连接后再试。",
            "Active pipeline was not found; the connection may have just closed.",
            "Refresh the view to inspect current active connections.",
            format!("No matching pipeline block found for target '{}'", target_id),
        )
    }

    pub fn shutting_down() -> Self {
        Self::new(
            "APP_SHUTTING_DOWN",
            "Lucent 正在退出，已拒绝新的冻结或暂停操作。",
            "Lucent 退出时会自动恢复所有已冻结的进程和容器；如需继续操作，请重新打开 Lucent。",
            "Lucent is shutting down, so new freeze or pause actions are refused.",
            "Lucent restores every frozen process and container on exit; reopen Lucent to continue.",
            "control action rejected after shutdown began",
        )
    }

    pub fn pipeline_no_controllable_hop(block_id: &str) -> Self {
        Self::new(
            "PIPELINE_NO_CONTROLLABLE_HOP",
            "该条链路当前没有可执行阻断或暂停的控制节点。",
            "请稍等请求发出后再试，或在下钻视图中单独操作具体进程。",
            "This pipeline currently has no controllable hop to block or pause.",
            "Wait for traffic to establish or control an individual process in the detail view.",
            format!("Pipeline block '{}' has no controllable hop", block_id),
        )
    }

    pub fn proxy_target_blocked(provider_slug: &str, host: &str) -> Self {
        Self::new(
            "PROXY_TARGET_BLOCKED",
            format!("请求已被 Lucent 拦截：服务商「{}」({}) 当前处于阻断状态。", provider_slug, host),
            "请在 Lucent 界面的链路控制面板点击「恢复放行」解除阻断。",
            format!("Request blocked by Lucent: provider '{}' ({}) is currently blocked.", provider_slug, host),
            "Click Unblock / Resume in Lucent's pipeline controls to restore forwarding.",
            format!("Blocked provider={} target={}", provider_slug, host),
        )
    }

    pub fn proxy_secret_blocked(provider_slug: &str, flags: &[String]) -> Self {
        Self::new(
            "PROXY_SECRET_BLOCKED",
            format!(
                "请求已被 Lucent 拦截：在发往「{}」的内容中检测到敏感凭据模式。",
                provider_slug
            ),
            "请移除正文中的私钥或密钥内容，或在 Lucent 的 Providers 页面关闭该服务商的 Block on Secret 开关。",
            format!(
                "Request blocked by Lucent: sensitive credential pattern detected in payload for '{}'.",
                provider_slug
            ),
            "Remove private keys/secrets from the payload or disable Block on Secret for this provider in Lucent.",
            format!("provider={} flags={}", provider_slug, flags.join(",")),
        )
    }

    pub fn proxy_header_disabled() -> Self {
        Self::new(
            "PROXY_HEADER_DISABLED",
            "请求已被 Lucent 拒绝：出于安全原因，不支持通过自定义请求头转发到任意外部地址。",
            "请先在 Lucent 的 Providers 页面登记该服务商，再使用对应的 /p/<slug> 本地地址。",
            "Request rejected by Lucent: arbitrary upstream forwarding via custom header is disabled.",
            "Register the provider in Lucent -> Providers and send requests to /p/<slug>.",
            "x-target-upstream header is disabled",
        )
    }

    pub fn proxy_host_forbidden() -> Self {
        Self::new(
            "PROXY_HOST_FORBIDDEN",
            "请求已被 Lucent 拒绝：请求中的主机名不在本机允许范围内。",
            "请使用 127.0.0.1、localhost 或 host.docker.internal 访问 Lucent 本地路由。",
            "Request rejected by Lucent: Host header is not an allowed local alias.",
            "Access Lucent via 127.0.0.1, localhost, or host.docker.internal.",
            "Forbidden proxy Host header",
        )
    }

    pub fn proxy_self_loop(provider_slug: &str, listen_addr: &str) -> Self {
        Self::new(
            "PROVIDER_SELF_LOOP",
            format!(
                "配置有误：服务商「{}」的上游地址指向了 Lucent 自己（{}），会造成无限转发。",
                provider_slug, listen_addr
            ),
            "请在 Lucent 的 Providers 页面将该服务商的上游地址改成真实的服务端地址。",
            format!(
                "Misconfiguration: provider '{}' points back to Lucent's own router ({}).",
                provider_slug, listen_addr
            ),
            "Update this provider's Upstream URL in Lucent -> Providers to the real upstream server.",
            format!("Self-loop detected for provider={} listen={}", provider_slug, listen_addr),
        )
    }

    pub fn provider_not_found(slug: &str) -> Self {
        Self::new(
            "PROVIDER_NOT_FOUND",
            format!("未找到已启用的服务商「{}」。", slug),
            "请在 Lucent 的 Providers 页面确认路径标识（Slug）是否正确并已启用。",
            format!("No enabled provider found for slug '{}'.", slug),
            "Check the provider slug in Lucent -> Providers and ensure it is enabled.",
            format!("Unknown or disabled provider slug: {}", slug),
        )
    }

    pub fn no_default_provider() -> Self {
        Self::new(
            "PROVIDER_NO_DEFAULT",
            "当前没有可用的默认服务商配置。",
            "请在 Lucent 的 Providers 页面添加一个服务商并设为默认。",
            "No enabled default provider is configured in Lucent.",
            "Add a provider and mark it as Default in Lucent -> Providers, or route via /p/<slug>.",
            "No enabled default provider configured",
        )
    }

    pub fn admin_host_forbidden() -> Self {
        Self::new(
            "ADMIN_HOST_FORBIDDEN",
            "管理请求被拒绝：请求主机名不是本机回环地址。",
            "请仅通过 127.0.0.1 或 localhost 访问本地管理接口。",
            "Admin request rejected: Host header is not a loopback address.",
            "Access the local admin API only via 127.0.0.1 or localhost.",
            "Forbidden Host header on /_monitor/*",
        )
    }

    pub fn admin_origin_forbidden() -> Self {
        Self::new(
            "ADMIN_ORIGIN_FORBIDDEN",
            "管理请求被拒绝：请求来源不在本机允许列表中。",
            "请直接使用 Lucent 桌面客户端，或从本地开发地址（localhost:1420）访问。",
            "Admin request rejected: Origin is not in the local allowlist.",
            "Use the Lucent desktop app directly or open from localhost:1420.",
            "Forbidden Origin header on /_monitor/*",
        )
    }

    pub fn admin_unauthorized() -> Self {
        Self::new(
            "ADMIN_UNAUTHORIZED",
            "管理接口鉴权失败：缺少有效的访问令牌。",
            "请使用桌面端直接操作；如在浏览器开发模式，请在启动终端复制随机令牌，或设置不少于 32 字符的 LUCENT_ADMIN_TOKEN。",
            "Admin API authentication failed: missing or invalid Bearer token.",
            "Use the desktop app directly, or copy the startup stderr token / set LUCENT_ADMIN_TOKEN (>= 32 chars).",
            "Missing or invalid Bearer / X-Lucent-Token header",
        )
    }

    pub fn internal(
        message_zh: impl Into<String>,
        message_en: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self::new(
            "INTERNAL_ERROR",
            message_zh,
            "请稍后重试；若反复出现，可点击「复制详情」反馈问题。",
            message_en,
            "Try again shortly; if this persists, click Copy Details to report the issue.",
            detail,
        )
    }
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {} {}", self.code, self.message, self.action)
    }
}

impl StdError for AppError {}

fn collect_error_chain(err: &(dyn StdError + 'static)) -> String {
    let mut parts = vec![err.to_string()];
    let mut current = err.source();
    while let Some(src) = current {
        let s = src.to_string();
        if !parts.last().map(|last| last == &s).unwrap_or(false) {
            parts.push(s);
        }
        current = src.source();
    }
    parts.join(": ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn test_typed_errors_have_bilingual_readable_copy_without_internal_jargon() {
        let samples = vec![
            AppError::from_proc_error(true, &ProcControlError::UnsupportedPlatform),
            AppError::from_proc_error(
                true,
                &ProcControlError::InvalidPid {
                    detail: "abc".into(),
                },
            ),
            AppError::from_proc_error(true, &ProcControlError::NotFound { pid: 99999 }),
            AppError::from_proc_error(true, &ProcControlError::Untracked { pid: 1234 }),
            AppError::from_proc_error(true, &ProcControlError::PidReused { pid: 1234 }),
            AppError::from_proc_error(
                true,
                &ProcControlError::ProtectedSystem {
                    pid: 1,
                    detail: "ancestor".into(),
                },
            ),
            AppError::from_proc_error(
                true,
                &ProcControlError::UidMismatch {
                    pid: 1234,
                    detail: "0 != 501".into(),
                },
            ),
            AppError::from_proc_error(false, &ProcControlError::NotStopped { pid: 1234 }),
            AppError::from_proc_error(
                true,
                &ProcControlError::SignalFailed {
                    pid: 1234,
                    detail: "EPERM".into(),
                },
            ),
            AppError::from_docker_error("暂停容器", "pause container", &DockerControlError::NotInstalled),
            AppError::from_docker_error(
                "暂停容器",
                "pause container",
                &DockerControlError::DaemonUnavailable {
                    detail: "daemon not running".into(),
                },
            ),
            AppError::from_docker_error(
                "探测容器",
                "probe containers",
                &DockerControlError::Timeout {
                    detail: "5s".into(),
                },
            ),
            AppError::from_docker_error(
                "暂停容器",
                "pause container",
                &DockerControlError::ContainerNotFound {
                    id: "abcd12345678".into(),
                },
            ),
            AppError::from_docker_error(
                "暂停容器",
                "pause container",
                &DockerControlError::InvalidTarget {
                    detail: "bad".into(),
                },
            ),
            AppError::from_docker_error(
                "暂停容器",
                "pause container",
                &DockerControlError::ActionFailed {
                    detail: "exit 1".into(),
                },
            ),
            AppError::pipeline_not_found("pipe:1"),
            AppError::pipeline_no_controllable_hop("pipe:1"),
            AppError::from_provider_error(&ProviderError::InvalidSlug),
            AppError::from_provider_error(&ProviderError::SelfLoop {
                listen_addr: "127.0.0.1:3425".into(),
                upstream: "http://127.0.0.1:3425".into(),
            }),
            AppError::from_provider_error(&ProviderError::InvalidUrl {
                detail: "bad scheme".into(),
            }),
            AppError::from_provider_error(&ProviderError::SaveFailed {
                detail: "disk".into(),
            }),
            AppError::provider_not_found("missing"),
            AppError::no_default_provider(),
            AppError::proxy_target_blocked("openai", "api.openai.com"),
            AppError::proxy_secret_blocked("openai", &["PEM_PRIVATE_KEY".into()]),
            AppError::proxy_header_disabled(),
            AppError::proxy_host_forbidden(),
            AppError::proxy_self_loop("openai", "127.0.0.1:3425"),
            AppError::admin_host_forbidden(),
            AppError::admin_origin_forbidden(),
            AppError::admin_unauthorized(),
            AppError::internal("内部错误", "Internal error", "detail"),
        ];

        let catalog_set: HashSet<&str> = ALL_BACKEND_ERROR_CODES.iter().copied().collect();
        for err in &samples {
            assert!(
                catalog_set.contains(err.code.as_ref()),
                "Error code '{}' missing from ALL_BACKEND_ERROR_CODES",
                err.code
            );
            assert!(!err.message.is_empty(), "empty ZH message for {}", err.code);
            assert!(!err.action.is_empty(), "empty ZH action for {}", err.code);
            assert!(!err.message_en.is_empty(), "empty EN message for {}", err.code);
            assert!(!err.action_en.is_empty(), "empty EN action for {}", err.code);

            let combined = format!("{} {} {} {}", err.message, err.action, err.message_en, err.action_en);
            for jargon in ["SIGSTOP", "SIGCONT", "ancestor PID", "WAL", "x-lucent-loop-guard"] {
                assert!(
                    !combined.contains(jargon),
                    "user-facing error {} leaked internal jargon '{}': {}",
                    err.code,
                    jargon,
                    combined
                );
            }

            let summary = err.client_summary();
            assert!(
                summary.contains(err.message_en.as_ref()) && summary.contains(err.message.as_ref()),
                "client_summary should be bilingual for {}: {}",
                err.code,
                summary
            );
        }
    }

    #[test]
    fn test_all_backend_error_codes_are_documented_in_readme() {
        let readme_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("workspace root")
            .join("README.md");
        let readme = std::fs::read_to_string(&readme_path).expect("read README.md");
        let mut missing = Vec::new();
        for &code in ALL_BACKEND_ERROR_CODES {
            let needle = format!("`{}`", code);
            if !readme.contains(&needle) {
                missing.push(code);
            }
        }
        assert!(
            missing.is_empty(),
            "README.md is missing documentation for backend error codes: {:?}",
            missing
        );
    }
}
