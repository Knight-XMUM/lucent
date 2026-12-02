//! macOS / Desktop system tray state machine, desktop notification deduplicator,
//! and Wave 2 frozen `SelfMetrics` DTO.
//!
//! # Wave 2 `SelfMetrics` Design Note (Frozen Contract)
//!
//! `SelfMetrics` is exposed as an optional camelCase field on `MonitorSnapshot`
//! (`selfMetrics?: SelfMetrics` in `src/types/monitor.ts`):
//!
//! ```text
//! {
//!   "cpuUsagePct": f32,         // Lucent process CPU usage %
//!   "memoryMb": f64,            // Lucent resident memory (MB)
//!   "pollIntervalMs": u64,      // Active poll interval (e.g. 1000ms visible / 5000ms hidden)
//!   "socketProbeBackend": str,  // "libproc" | "lsof" | "netstat"
//!   "windowVisible": bool       // Whether the main window is currently visible
//! }
//! ```
//!
//! # Offline Crate Resolution Note
//!
//! - `tauri` `"tray-icon"` feature is enabled (uses cached `tray-icon 0.27.0`).
//! - Tray PNG icons are decoded at compile time via `tauri::include_image!` (uses cached
//!   `tauri-codegen` + `png 0.18.1`, avoiding the uncached `image` crate required by `image-png`).
//! - `tauri-plugin-notification` and `tauri-plugin-updater` are not present in the local
//!   offline Cargo cache, so `send_desktop_notification` dispatches native OS notifications
//!   safely via `osascript` (macOS, passing title/body strictly through `argv` — never
//!   interpolated into script source) or `notify-send` (Linux), while also emitting
//!   `lucent://notification` to the webview.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tauri::image::Image;
use tauri::menu::{MenuBuilder, MenuItem, MenuItemBuilder};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{include_image, AppHandle, Emitter, Manager, Wry};

/// Stable tray icon identifier registered with Tauri v2.
pub const TRAY_ID: &str = "lucent-main-tray";

/// Tray menu item identifiers.
pub const MENU_ID_OPEN: &str = "tray-open";
pub const MENU_ID_STATUS: &str = "tray-status";
pub const MENU_ID_AUDIT: &str = "tray-run-audit";
pub const MENU_ID_QUIT: &str = "tray-quit";

/// Frontend event emitted when the user clicks "Run Audit Now" from the tray menu.
pub const TRAY_RUN_AUDIT_EVENT: &str = "tray://run-audit";

/// Frontend event emitted alongside native OS desktop notifications.
pub const DESKTOP_NOTIFICATION_EVENT: &str = "lucent://notification";

/// Default per-key desktop notification cooldown (5 minutes).
pub const DEFAULT_NOTIFICATION_COOLDOWN_SECS: u64 = 300;

const MAX_LIMITER_KEYS: usize = 256;
const MAX_NOTIFICATION_TEXT_CHARS: usize = 240;

const ICON_GREEN_BYTES: &[u8] = include_bytes!("../icons/tray-green.png");
const ICON_YELLOW_BYTES: &[u8] = include_bytes!("../icons/tray-yellow.png");
const ICON_RED_BYTES: &[u8] = include_bytes!("../icons/tray-red.png");

const ICON_GREEN_IMAGE: Image<'static> = include_image!("icons/tray-green.png");
const ICON_YELLOW_IMAGE: Image<'static> = include_image!("icons/tray-yellow.png");
const ICON_RED_IMAGE: Image<'static> = include_image!("icons/tray-red.png");

pub use crate::monitor::SelfMetrics;

/// Three-tier menu bar / system tray health indicator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum TrayHealthLevel {
    Green,
    Yellow,
    Red,
}

impl TrayHealthLevel {
    /// Human-readable status menu item label.
    pub fn status_label(self) -> &'static str {
        match self {
            Self::Green => "Status: Normal",
            Self::Yellow => "Status: Warning",
            Self::Red => "Status: Alert",
        }
    }

    /// Default tray hover tooltip for this level.
    pub fn default_tooltip(self) -> &'static str {
        match self {
            Self::Green => "Lucent — Normal",
            Self::Yellow => "Lucent — Warning",
            Self::Red => "Lucent — Alert",
        }
    }

    /// Raw embedded PNG bytes for this health level.
    pub fn icon_bytes(self) -> &'static [u8] {
        match self {
            Self::Green => ICON_GREEN_BYTES,
            Self::Yellow => ICON_YELLOW_BYTES,
            Self::Red => ICON_RED_BYTES,
        }
    }

    /// Pre-decoded RGBA Tauri `Image` (decoded at compile time via `tauri::include_image!`).
    pub fn icon_image(self) -> Image<'static> {
        match self {
            Self::Green => ICON_GREEN_IMAGE.clone(),
            Self::Yellow => ICON_YELLOW_IMAGE.clone(),
            Self::Red => ICON_RED_IMAGE.clone(),
        }
    }
}

/// Pure function mapping current audit + runtime security signals to a tray health color.
///
/// Priority order:
/// 1. `Red` if any high-severity audit finding OR active burst upload alert is present.
/// 2. `Yellow` if any medium-severity audit finding OR blocked targets are active.
/// 3. `Green` when all signals are clear.
pub fn compute_tray_health(
    has_high_audit: bool,
    has_medium_audit: bool,
    has_burst_alert: bool,
    has_blocked_targets: bool,
) -> TrayHealthLevel {
    if has_high_audit || has_burst_alert {
        TrayHealthLevel::Red
    } else if has_medium_audit || has_blocked_targets {
        TrayHealthLevel::Yellow
    } else {
        TrayHealthLevel::Green
    }
}

/// Per-key cooldown deduplicator so repeated alerts do not spam desktop notifications.
#[derive(Debug)]
pub struct NotificationLimiter {
    cooldown: Duration,
    last_sent: HashMap<String, Instant>,
}

impl Default for NotificationLimiter {
    fn default() -> Self {
        Self::new(Duration::from_secs(DEFAULT_NOTIFICATION_COOLDOWN_SECS))
    }
}

impl NotificationLimiter {
    pub fn new(cooldown: Duration) -> Self {
        Self {
            cooldown,
            last_sent: HashMap::new(),
        }
    }

    /// Returns `true` if a notification with `key` should be sent at `now` (and records `now`),
    /// or `false` if an identical `key` was sent within the cooldown window.
    pub fn should_notify(&mut self, key: &str, now: Instant) -> bool {
        if let Some(&prev) = self.last_sent.get(key) {
            if now.saturating_duration_since(prev) < self.cooldown {
                return false;
            }
        }

        if self.last_sent.len() >= MAX_LIMITER_KEYS && !self.last_sent.contains_key(key) {
            let cooldown = self.cooldown;
            self.last_sent
                .retain(|_, &mut ts| now.saturating_duration_since(ts) < cooldown);
            // If still at capacity (e.g. burst of distinct keys inside cooldown), evict oldest entry.
            if self.last_sent.len() >= MAX_LIMITER_KEYS {
                if let Some(oldest_key) = self
                    .last_sent
                    .iter()
                    .min_by_key(|(_, &ts)| ts)
                    .map(|(k, _)| k.clone())
                {
                    self.last_sent.remove(&oldest_key);
                }
            }
        }

        self.last_sent.insert(key.to_string(), now);
        true
    }

    /// Convenience wrapper using `Instant::now()`.
    pub fn should_notify_now(&mut self, key: &str) -> bool {
        self.should_notify(key, Instant::now())
    }

    /// Clear cooldown state for a specific alert key.
    pub fn reset(&mut self, key: &str) {
        self.last_sent.remove(key);
    }

    /// Clear all tracked notification keys.
    pub fn clear(&mut self) {
        self.last_sent.clear();
    }

    pub fn tracked_key_count(&self) -> usize {
        self.last_sent.len()
    }
}

/// Managed runtime handle for updating tray icon color and status menu label dynamically.
pub struct TrayRuntimeState {
    level: Mutex<TrayHealthLevel>,
    last_tooltip: Mutex<String>,
    status_item: MenuItem<Wry>,
}

fn show_main_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
    }
    if let Some(state) = app.try_state::<std::sync::Arc<crate::gateway::AppState>>() {
        state.set_window_visible(true);
    }
}

/// Build and register the Lucent menu bar / system tray icon with its interactive menu.
pub fn setup_tray(app: &AppHandle) -> tauri::Result<()> {
    let open_item = MenuItemBuilder::with_id(MENU_ID_OPEN, "Open Lucent").build(app)?;
    let status_item =
        MenuItemBuilder::with_id(MENU_ID_STATUS, TrayHealthLevel::Green.status_label())
            .enabled(false)
            .build(app)?;
    let audit_item = MenuItemBuilder::with_id(MENU_ID_AUDIT, "Run Audit Now").build(app)?;
    let quit_item = MenuItemBuilder::with_id(MENU_ID_QUIT, "Quit Lucent").build(app)?;

    let menu = MenuBuilder::new(app)
        .item(&open_item)
        .item(&status_item)
        .separator()
        .item(&audit_item)
        .separator()
        .item(&quit_item)
        .build()?;

    let initial_icon = TrayHealthLevel::Green.icon_image();

    TrayIconBuilder::with_id(TRAY_ID)
        .icon(initial_icon)
        .tooltip(TrayHealthLevel::Green.default_tooltip())
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app_handle, event| match event.id().as_ref() {
            MENU_ID_OPEN => {
                show_main_window(app_handle);
            }
            MENU_ID_AUDIT => {
                show_main_window(app_handle);
                let _ = app_handle.emit(TRAY_RUN_AUDIT_EVENT, ());
            }
            MENU_ID_QUIT => {
                if let Some(state) =
                    app_handle.try_state::<std::sync::Arc<crate::gateway::AppState>>()
                {
                    state.shutdown();
                }
                app_handle.exit(0);
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main_window(tray.app_handle());
            }
        })
        .build(app)?;

    app.manage(TrayRuntimeState {
        level: Mutex::new(TrayHealthLevel::Green),
        last_tooltip: Mutex::new(TrayHealthLevel::Green.default_tooltip().to_string()),
        status_item,
    });

    Ok(())
}

/// Update the system tray icon color, status menu label, and hover tooltip.
pub fn update_tray_state(app: &AppHandle, level: TrayHealthLevel, tooltip: &str) {
    let effective_tooltip = if tooltip.trim().is_empty() {
        level.default_tooltip()
    } else {
        tooltip
    };

    let (level_changed, tooltip_changed) = if let Some(state) = app.try_state::<TrayRuntimeState>()
    {
        let level_changed = {
            let mut guard = state.level.lock().unwrap_or_else(|e| e.into_inner());
            let changed = *guard != level;
            if changed {
                *guard = level;
                let _ = state.status_item.set_text(level.status_label());
            }
            changed
        };
        let tooltip_changed = {
            let mut guard = state.last_tooltip.lock().unwrap_or_else(|e| e.into_inner());
            let changed = *guard != effective_tooltip;
            if changed {
                *guard = effective_tooltip.to_string();
            }
            changed
        };
        (level_changed, tooltip_changed)
    } else {
        (true, true)
    };

    let Some(tray) = app.tray_by_id(TRAY_ID) else {
        return;
    };

    if level_changed {
        if let Err(err) = tray.set_icon(Some(level.icon_image())) {
            tracing::warn!("Failed to update tray icon: {}", err);
        }
    }

    if tooltip_changed {
        if let Err(err) = tray.set_tooltip(Some(effective_tooltip)) {
            tracing::warn!("Failed to update tray tooltip: {}", err);
        }
    }
}

fn sanitize_notification_text(raw: &str) -> String {
    raw.chars()
        .filter(|&c| c != '\0' && (c == ' ' || !c.is_control()))
        .take(MAX_NOTIFICATION_TEXT_CHARS)
        .collect::<String>()
        .trim()
        .to_string()
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct DesktopNotificationPayload {
    title: String,
    body: String,
}

/// Send a desktop notification (non-blocking, sanitized, best-effort).
///
/// Emits `lucent://notification` to the webview and dispatches an OS-level notification
/// using safe `argv` passing (no shell or AppleScript string interpolation).
pub fn send_desktop_notification(app: &AppHandle, title: &str, body: &str) {
    let clean_title = sanitize_notification_text(title);
    let clean_body = sanitize_notification_text(body);
    if clean_title.is_empty() && clean_body.is_empty() {
        return;
    }

    let _ = app.emit(
        DESKTOP_NOTIFICATION_EVENT,
        DesktopNotificationPayload {
            title: clean_title.clone(),
            body: clean_body.clone(),
        },
    );

    #[cfg(target_os = "macos")]
    {
        // Pass title & body strictly as argv items — never interpolate untrusted text into script source.
        std::thread::Builder::new()
            .name("lucent-notify".to_string())
            .spawn(move || {
                let script = "on run argv\ndisplay notification (item 2 of argv) with title (item 1 of argv)\nend run";
                let _ = std::process::Command::new("/usr/bin/osascript")
                    .arg("-e")
                    .arg(script)
                    .arg("--")
                    .arg(&clean_title)
                    .arg(&clean_body)
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status();
            })
            .ok();
    }

    #[cfg(target_os = "linux")]
    {
        std::thread::Builder::new()
            .name("lucent-notify".to_string())
            .spawn(move || {
                let _ = std::process::Command::new("notify-send")
                    .arg("--")
                    .arg(&clean_title)
                    .arg(&clean_body)
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status();
            })
            .ok();
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        tracing::info!("Lucent notification: {} — {}", clean_title, clean_body);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compute_tray_health_matrix() {
        // All clear -> Green
        assert_eq!(
            compute_tray_health(false, false, false, false),
            TrayHealthLevel::Green
        );

        // Medium audit or blocked targets -> Yellow
        assert_eq!(
            compute_tray_health(false, true, false, false),
            TrayHealthLevel::Yellow
        );
        assert_eq!(
            compute_tray_health(false, false, false, true),
            TrayHealthLevel::Yellow
        );
        assert_eq!(
            compute_tray_health(false, true, false, true),
            TrayHealthLevel::Yellow
        );

        // High audit or burst alert -> Red (takes precedence over Yellow)
        assert_eq!(
            compute_tray_health(true, false, false, false),
            TrayHealthLevel::Red
        );
        assert_eq!(
            compute_tray_health(false, false, true, false),
            TrayHealthLevel::Red
        );
        assert_eq!(
            compute_tray_health(true, true, false, true),
            TrayHealthLevel::Red
        );
        assert_eq!(
            compute_tray_health(false, true, true, true),
            TrayHealthLevel::Red
        );
        assert_eq!(
            compute_tray_health(true, true, true, true),
            TrayHealthLevel::Red
        );
    }

    #[test]
    fn test_tray_health_labels_and_tooltips() {
        assert_eq!(TrayHealthLevel::Green.status_label(), "Status: Normal");
        assert_eq!(TrayHealthLevel::Yellow.status_label(), "Status: Warning");
        assert_eq!(TrayHealthLevel::Red.status_label(), "Status: Alert");
        assert!(TrayHealthLevel::Green.default_tooltip().contains("Normal"));
        assert!(TrayHealthLevel::Yellow.default_tooltip().contains("Warning"));
        assert!(TrayHealthLevel::Red.default_tooltip().contains("Alert"));
    }

    #[test]
    fn test_notification_limiter_dedup_cooldown_and_reset() {
        let mut limiter = NotificationLimiter::new(Duration::from_secs(60));
        let t0 = Instant::now();

        // First alert fires immediately
        assert!(limiter.should_notify("burst:app:claude", t0));
        // Duplicate inside cooldown is suppressed
        assert!(!limiter.should_notify("burst:app:claude", t0 + Duration::from_secs(10)));
        assert!(!limiter.should_notify("burst:app:claude", t0 + Duration::from_secs(59)));
        // Distinct key is allowed independently
        assert!(limiter.should_notify("audit:high:secret", t0 + Duration::from_secs(10)));
        // Same key fires again once cooldown expires
        assert!(limiter.should_notify("burst:app:claude", t0 + Duration::from_secs(60)));
        assert!(!limiter.should_notify("burst:app:claude", t0 + Duration::from_secs(80)));

        // Explicit reset allows immediate re-fire
        limiter.reset("burst:app:claude");
        assert!(limiter.should_notify("burst:app:claude", t0 + Duration::from_secs(81)));

        limiter.clear();
        assert_eq!(limiter.tracked_key_count(), 0);
    }

    #[test]
    fn test_notification_limiter_bounded_capacity() {
        let mut limiter = NotificationLimiter::new(Duration::from_secs(300));
        let t0 = Instant::now();
        for i in 0..(MAX_LIMITER_KEYS + 32) {
            assert!(limiter.should_notify(
                &format!("alert-{}", i),
                t0 + Duration::from_millis(i as u64)
            ));
        }
        assert!(limiter.tracked_key_count() <= MAX_LIMITER_KEYS);
    }

    #[test]
    fn test_tray_png_icons_valid_png_and_decoded_tauri_image() {
        const PNG_SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

        for level in [
            TrayHealthLevel::Green,
            TrayHealthLevel::Yellow,
            TrayHealthLevel::Red,
        ] {
            // 1. Validate raw PNG file structure (signature, IHDR 44x44 8-bit RGBA)
            let bytes = level.icon_bytes();
            assert!(bytes.len() > 33, "{:?} PNG unexpectedly small", level);
            assert_eq!(&bytes[0..8], PNG_SIG, "{:?} invalid PNG signature", level);
            assert_eq!(&bytes[12..16], b"IHDR", "{:?} missing IHDR chunk", level);
            let width = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
            let height = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
            assert_eq!(width, 44, "{:?} PNG IHDR width must be 44", level);
            assert_eq!(height, 44, "{:?} PNG IHDR height must be 44", level);
            assert_eq!(bytes[24], 8, "{:?} PNG bit depth must be 8", level);
            assert_eq!(bytes[25], 6, "{:?} PNG color type must be RGBA (6)", level);

            // 2. Validate decoded `tauri::image::Image` produced by `tauri::include_image!`
            let img = level.icon_image();
            assert_eq!(img.width(), 44, "{:?} decoded width must be 44", level);
            assert_eq!(img.height(), 44, "{:?} decoded height must be 44", level);
            assert_eq!(
                img.rgba().len(),
                44 * 44 * 4,
                "{:?} decoded RGBA length mismatch",
                level
            );
            // Center pixel (22, 22) must be opaque and match expected hue
            let center_idx = (22 * 44 + 22) * 4;
            let [r, g, b, a] = [
                img.rgba()[center_idx],
                img.rgba()[center_idx + 1],
                img.rgba()[center_idx + 2],
                img.rgba()[center_idx + 3],
            ];
            assert_eq!(a, 255, "{:?} center pixel must be fully opaque", level);
            match level {
                TrayHealthLevel::Green => assert!(g > r && g > b, "green icon center RGB=({r},{g},{b})"),
                TrayHealthLevel::Yellow => assert!(r > 200 && g > 150 && b < 80, "yellow icon center RGB=({r},{g},{b})"),
                TrayHealthLevel::Red => assert!(r > 200 && g < 100 && b < 100, "red icon center RGB=({r},{g},{b})"),
            }
        }

        // Verify the 3 icon assets are distinct
        assert_ne!(ICON_GREEN_BYTES, ICON_YELLOW_BYTES);
        assert_ne!(ICON_GREEN_BYTES, ICON_RED_BYTES);
        assert_ne!(ICON_YELLOW_BYTES, ICON_RED_BYTES);
    }

    #[test]
    fn test_sanitize_notification_text_strips_controls_and_bounds_length() {
        let dirty = "  Alert!\0\n\r\tSecret leaked  ";
        assert_eq!(sanitize_notification_text(dirty), "Alert!Secret leaked");

        let huge = "x".repeat(500);
        assert_eq!(
            sanitize_notification_text(&huge).chars().count(),
            MAX_NOTIFICATION_TEXT_CHARS
        );
    }

    #[test]
    fn test_self_metrics_camel_case_contract() {
        let metrics = SelfMetrics {
            cpu_usage_pct: 0.45,
            memory_mb: 68.2,
            poll_interval_ms: 1000,
            socket_probe_backend: "libproc".to_string(),
            window_visible: true,
        };
        let val = serde_json::to_value(&metrics).expect("serialize SelfMetrics");
        let obj = val.as_object().expect("JSON object");
        assert!(obj.contains_key("cpuUsagePct"));
        assert!(obj.contains_key("memoryMb"));
        assert!(obj.contains_key("pollIntervalMs"));
        assert!(obj.contains_key("socketProbeBackend"));
        assert!(obj.contains_key("windowVisible"));
        assert_eq!(obj.len(), 5);
    }
}
