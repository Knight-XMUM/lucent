use serde::{Deserialize, Serialize};
use std::error::Error as StdError;
use std::fmt;

/// Structured, user-readable application error serialized identically across Tauri IPC and HTTP `/_monitor/*`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppError {
    pub code: String,
    pub message: String,
    pub action: String,
    pub detail: String,
}

impl AppError {
    pub fn new(
        code: impl Into<String>,
        message: impl Into<String>,
        action: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            action: action.into(),
            detail: detail.into(),
        }
    }

    /// Concise single-line error message suitable for AI client proxy error bodies.
    pub fn client_summary(&self) -> String {
        if self.action.is_empty() {
            format!("Lucent [{}]: {}", self.code, self.message)
        } else {
            format!("Lucent [{}]: {} {}", self.code, self.message, self.action)
        }
    }

    pub fn from_process_error(pid: Option<u32>, stopping: bool, raw: &str) -> Self {
        let lower = raw.to_ascii_lowercase();
        let verb = if stopping { "冻结" } else { "恢复" };
        let pid_label = pid
            .map(|p| format!("（编号 {}）", p))
            .unwrap_or_default();

        if lower.contains("not supported on windows") {
            return Self::new(
                "PROC_UNSUPPORTED_PLATFORM",
                "当前系统（Windows）暂不支持暂停或恢复本地进程。",
                "如需拦截请求，请改用本地路由的 403 阻断，或暂停对应的 Docker 容器。",
                raw,
            );
        }
        if lower.contains("invalid pid target") {
            return Self::new(
                "PROC_INVALID_PID",
                format!("无法{}：目标进程编号无效。", verb),
                "请刷新页面后重试。",
                raw,
            );
        }
        if lower.contains("does not exist") {
            return Self::new(
                "PROC_NOT_FOUND",
                format!("无法{}：该进程{}已退出或不存在。", verb, pid_label),
                "无需额外操作，稍后列表会自动更新。",
                raw,
            );
        }
        if lower.contains("untracked") {
            return Self::new(
                "PROC_UNTRACKED",
                format!("无法{}：这个进程不在 Lucent 的监控列表里。", verb),
                "为了系统安全，Lucent 只允许操作正在监控中的 AI 程序进程。",
                raw,
            );
        }
        if lower.contains("reused") || lower.contains("identity changed") {
            return Self::new(
                "PROC_PID_REUSED",
                format!("无法{}：原进程{}已退出且编号被系统复用。", verb, pid_label),
                "为避免误操作其他程序，已取消本次操作，请刷新列表确认最新进程。",
                raw,
            );
        }
        if lower.contains("self or system init")
            || lower.contains("ancestor")
            || lower.contains("descendant")
            || lower.contains("critical os/system")
        {
            return Self::new(
                "PROC_PROTECTED_SYSTEM",
                format!("无法{}：该进程属于系统核心组件或 Lucent 自身运行环境。", verb),
                "出于安全保护，Lucent 禁止暂停系统核心进程及启动它的终端/桌面环境。",
                raw,
            );
        }
        if lower.contains("uid") {
            return Self::new(
                "PROC_UID_MISMATCH",
                format!("无法{}：该进程{}属于其他系统账户。", verb, pid_label),
                "Lucent 只能操作当前登录用户启动的进程。",
                raw,
            );
        }
        if lower.contains("not currently stopped") {
            return Self::new(
                "PROC_NOT_STOPPED",
                format!("无需恢复：该进程{}当前已在正常运行。", pid_label),
                "请刷新界面查看最新状态。",
                raw,
            );
        }
        Self::new(
            "PROC_SIGNAL_FAILED",
            format!("{}进程{}失败，系统拒绝了本次控制请求。", verb, pid_label),
            "请确认进程仍在运行且当前用户拥有操作权限，然后重试。",
            raw,
        )
    }

    pub fn from_docker_error(action_label: &str, raw: &str) -> Self {
        let lower = raw.to_ascii_lowercase();

        if lower.contains("docker binary not found") {
            return Self::new(
                "DOCKER_NOT_INSTALLED",
                format!("无法{}：本机未找到 Docker 客户端。", action_label),
                "请先安装并启动 Docker Desktop 或 OrbStack，或将 docker 加入系统 PATH。",
                raw,
            );
        }
        if lower.contains("timed out") {
            return Self::new(
                "DOCKER_TIMEOUT",
                format!("无法{}：Docker 响应超时。", action_label),
                "请检查 Docker Desktop / OrbStack 是否卡顿或正在启动，稍后重试。",
                raw,
            );
        }
        if lower.contains("cannot connect to the docker daemon")
            || lower.contains("is the docker daemon running")
            || lower.contains("error during connect")
            || lower.contains("daemon is not running")
        {
            return Self::new(
                "DOCKER_DAEMON_UNAVAILABLE",
                format!("无法{}：Docker 服务当前没有运行。", action_label),
                "请先打开 Docker Desktop 或 OrbStack，待服务就绪后再试。",
                raw,
            );
        }
        if lower.contains("not found in active docker snapshot")
            || lower.contains("no such container")
        {
            return Self::new(
                "DOCKER_CONTAINER_NOT_FOUND",
                format!("无法{}：目标容器已停止或不在当前活跃列表中。", action_label),
                "请刷新列表确认容器状态后再试。",
                raw,
            );
        }
        if lower.contains("invalid docker container id") || lower.contains("invalid docker network") {
            return Self::new(
                "DOCKER_INVALID_TARGET",
                format!("无法{}：目标容器标识或网络名称格式无效。", action_label),
                "请刷新页面后重新选择容器。",
                raw,
            );
        }
        Self::new(
            "DOCKER_ACTION_FAILED",
            format!("{}失败：Docker 返回了执行错误。", action_label),
            "请展开下方技术详情查看 Docker 返回原因，并确认容器状态正常。",
            raw,
        )
    }

    pub fn from_provider_error(raw: &str) -> Self {
        let lower = raw.to_ascii_lowercase();
        if lower.contains("slug cannot be empty") {
            return Self::new(
                "PROVIDER_INVALID_SLUG",
                "服务商路径标识（Slug）不能为空。",
                "请填写字母、数字或连字符组成的标识（例如 openai、deepseek）。",
                raw,
            );
        }
        if lower.contains("self-loop") || lower.contains("lucent local router") {
            return Self::new(
                "PROVIDER_SELF_LOOP",
                "配置有误：上游地址指向了 Lucent 自己的本地路由端口，会造成无限循环转发。",
                "请在服务商设置里把上游地址改成真实的服务商域名或本地模型端口（如 11434）。",
                raw,
            );
        }
        if lower.contains("upstreamurl") || lower.contains("http://") || lower.contains("host") {
            return Self::new(
                "PROVIDER_INVALID_URL",
                "服务商上游地址格式不正确。",
                "请输入以 http:// 或 https:// 开头的完整地址（例如 https://api.openai.com）。",
                raw,
            );
        }
        Self::new(
            "PROVIDER_SAVE_FAILED",
            "保存服务商配置失败。",
            "请检查表单输入是否正确后重试。",
            raw,
        )
    }

    pub fn from_reqwest_error(host: &str, err: &reqwest::Error) -> Self {
        let display_host = if host.is_empty() { "上游服务" } else { host };
        let chain = collect_error_chain(err);
        let lower = chain.to_ascii_lowercase();

        if err.is_timeout() || lower.contains("timed out") {
            return Self::new(
                "UPSTREAM_TIMEOUT",
                format!("连不上 {}（连接或响应超时）。", display_host),
                "请检查网络连接、系统代理设置或稍后重试。",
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
                format!("无法解析上游域名 {}。", display_host),
                "请检查网络连通性、DNS 配置或上游地址是否拼写有误。",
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
                format!("与 {} 建立加密连接失败（证书校验或握手异常）。", display_host),
                "请检查系统时间是否正确，或确认上游地址与代理证书配置正常。",
                chain,
            );
        }
        if lower.contains("connection refused") || lower.contains("os error 61") || lower.contains("os error 111") {
            return Self::new(
                "UPSTREAM_CONN_REFUSED",
                format!("{} 拒绝连接。", display_host),
                "请确认目标服务（如本地 Ollama 或代理服务）已启动且端口正确。",
                chain,
            );
        }
        Self::new(
            "UPSTREAM_REQUEST_FAILED",
            format!("无法连接到上游服务 {}。", display_host),
            "请检查网络连接、系统代理或服务商上游地址配置后重试。",
            chain,
        )
    }

    pub fn proxy_target_blocked(provider_slug: &str, host: &str) -> Self {
        Self::new(
            "PROXY_TARGET_BLOCKED",
            format!("请求已被 Lucent 拦截：服务商「{}」({}) 当前处于阻断状态。", provider_slug, host),
            "请在 Lucent 界面的链路控制面板点击「恢复放行」解除阻断。",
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
            format!("provider={} flags={}", provider_slug, flags.join(",")),
        )
    }

    pub fn proxy_header_disabled() -> Self {
        Self::new(
            "PROXY_HEADER_DISABLED",
            "请求已被 Lucent 拒绝：出于安全原因，不支持通过自定义请求头转发到任意外部地址。",
            "请先在 Lucent 的 Providers 页面登记该服务商，再使用对应的 /p/<slug> 本地地址。",
            "x-target-upstream header is disabled",
        )
    }

    pub fn proxy_host_forbidden() -> Self {
        Self::new(
            "PROXY_HOST_FORBIDDEN",
            "请求已被 Lucent 拒绝：请求中的主机名不在本机允许范围内。",
            "请使用 127.0.0.1、localhost 或 host.docker.internal 访问 Lucent 本地路由。",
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
            format!("Self-loop detected for provider={} listen={}", provider_slug, listen_addr),
        )
    }

    pub fn provider_not_found(slug: &str) -> Self {
        Self::new(
            "PROVIDER_NOT_FOUND",
            format!("未找到已启用的服务商「{}」。", slug),
            "请在 Lucent 的 Providers 页面确认路径标识（Slug）是否正确并已启用。",
            format!("Unknown or disabled provider slug: {}", slug),
        )
    }

    pub fn no_default_provider() -> Self {
        Self::new(
            "PROVIDER_NO_DEFAULT",
            "当前没有可用的默认服务商配置。",
            "请在 Lucent 的 Providers 页面添加一个服务商并设为默认。",
            "No enabled default provider configured",
        )
    }

    pub fn admin_host_forbidden() -> Self {
        Self::new(
            "ADMIN_HOST_FORBIDDEN",
            "管理请求被拒绝：请求主机名不是本机回环地址。",
            "请仅通过 127.0.0.1 或 localhost 访问本地管理接口。",
            "Forbidden Host header on /_monitor/*",
        )
    }

    pub fn admin_origin_forbidden() -> Self {
        Self::new(
            "ADMIN_ORIGIN_FORBIDDEN",
            "管理请求被拒绝：请求来源不在本机允许列表中。",
            "请直接使用 Lucent 桌面客户端，或从本地开发地址（localhost:1420）访问。",
            "Forbidden Origin header on /_monitor/*",
        )
    }

    pub fn admin_unauthorized() -> Self {
        Self::new(
            "ADMIN_UNAUTHORIZED",
            "管理接口鉴权失败：缺少有效的访问令牌。",
            "请使用桌面端直接操作；如在浏览器开发模式，请在启动终端复制随机令牌，或设置不少于 32 字符的 LUCENT_ADMIN_TOKEN。",
            "Missing or invalid Bearer / X-Lucent-Token header",
        )
    }

    pub fn internal(message: impl Into<String>, detail: impl Into<String>) -> Self {
        Self::new(
            "INTERNAL_ERROR",
            message,
            "请稍后重试；若反复出现，可点击「复制详情」反馈问题。",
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

    #[test]
    fn test_error_codes_have_readable_chinese_copy_without_internal_jargon() {
        let samples = vec![
            AppError::from_process_error(
                Some(1234),
                true,
                "Refusing to stop untracked PID 1234 (must be an actively monitored process)",
            ),
            AppError::from_process_error(
                Some(1),
                true,
                "Refusing to stop ancestor PID 1 of Lucent",
            ),
            AppError::from_process_error(
                Some(99),
                true,
                "OS process SIGSTOP/SIGCONT is not supported on Windows",
            ),
            AppError::from_docker_error(
                "暂停容器",
                "docker pause failed: Cannot connect to the Docker daemon at unix:///var/run/docker.sock",
            ),
            AppError::from_docker_error("暂停容器", "Command timed out after 5000ms"),
            AppError::from_provider_error(
                "Refusing self-loop upstreamUrl pointing to Lucent local router (127.0.0.1:3426)",
            ),
            AppError::proxy_target_blocked("openai", "api.openai.com"),
            AppError::proxy_secret_blocked("anthropic", &["private_key_pattern".to_string()]),
            AppError::proxy_header_disabled(),
            AppError::proxy_host_forbidden(),
            AppError::proxy_self_loop("anthropic", "127.0.0.1:3426"),
            AppError::provider_not_found("missing"),
            AppError::admin_unauthorized(),
        ];

        for err in samples {
            assert!(!err.code.is_empty());
            assert!(!err.message.is_empty(), "empty message for {}", err.code);
            assert!(!err.action.is_empty(), "empty action for {}", err.code);
            // User-facing message/action must avoid leaking raw internal terms
            let user_text = format!("{} {}", err.message, err.action);
            for jargon in ["SIGSTOP", "ancestor PID", "x-lucent-loop-guard", "x-target-upstream", "WAL"] {
                assert!(
                    !user_text.contains(jargon),
                    "error {} leaked internal jargon '{}' in user copy: {}",
                    err.code,
                    jargon,
                    user_text
                );
            }
        }
    }
}
