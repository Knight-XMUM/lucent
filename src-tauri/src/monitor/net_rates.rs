use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PidNetRate {
    pub tx_bytes_per_sec: u64,
    pub rx_bytes_per_sec: u64,
    pub total_tx_bytes: u64,
    pub total_rx_bytes: u64,
}

#[derive(Debug, Clone)]
struct PidSample {
    last_in: u64,
    last_out: u64,
    last_seen: Instant,
    rate: PidNetRate,
}

/// Pure deterministic rate-delta tracker (unit-testable without spawning `nettop`).
#[derive(Debug, Default)]
pub struct NetRateTracker {
    samples: HashMap<u32, PidSample>,
}

impl NetRateTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a cumulative `(bytes_in, bytes_out)` sample for `pid` at time `now`.
    /// Note: in macOS `nettop`, `bytes_in` = RX and `bytes_out` = TX.
    pub fn record_sample(&mut self, pid: u32, bytes_in: u64, bytes_out: u64, now: Instant) {
        if let Some(prev) = self.samples.get_mut(&pid) {
            let elapsed_secs = now.duration_since(prev.last_seen).as_secs_f64();
            let delta_rx = bytes_in.saturating_sub(prev.last_in);
            let delta_tx = bytes_out.saturating_sub(prev.last_out);

            let (rx_rate, tx_rate) = if elapsed_secs >= 0.2 {
                (
                    ((delta_rx as f64) / elapsed_secs).round() as u64,
                    ((delta_tx as f64) / elapsed_secs).round() as u64,
                )
            } else {
                (delta_rx, delta_tx)
            };

            prev.last_in = bytes_in;
            prev.last_out = bytes_out;
            prev.last_seen = now;
            prev.rate = PidNetRate {
                tx_bytes_per_sec: tx_rate,
                rx_bytes_per_sec: rx_rate,
                total_tx_bytes: bytes_out,
                total_rx_bytes: bytes_in,
            };
        } else {
            // First observation establishes baseline cumulative totals with 0/s instantaneous rate
            self.samples.insert(
                pid,
                PidSample {
                    last_in: bytes_in,
                    last_out: bytes_out,
                    last_seen: now,
                    rate: PidNetRate {
                        tx_bytes_per_sec: 0,
                        rx_bytes_per_sec: 0,
                        total_tx_bytes: bytes_out,
                        total_rx_bytes: bytes_in,
                    },
                },
            );
        }
    }

    /// Return current per-PID rates, zeroing instantaneous B/s for PIDs not updated within 2.5s.
    pub fn snapshot(&self, now: Instant) -> HashMap<u32, PidNetRate> {
        let stale_cutoff = Duration::from_millis(2500);
        self.samples
            .iter()
            .map(|(&pid, sample)| {
                let mut rate = sample.rate;
                if now.duration_since(sample.last_seen) > stale_cutoff {
                    rate.tx_bytes_per_sec = 0;
                    rate.rx_bytes_per_sec = 0;
                }
                (pid, rate)
            })
            .collect()
    }
}

/// Parse a single CSV line from `nettop -P -L 0 -s 1 -x -J bytes_in,bytes_out`.
///
/// Expected format: `<process_name>.<pid>,<bytes_in>,<bytes_out>,`
/// Handles process names containing dots or spaces via `rsplit_once('.')`.
pub fn parse_nettop_csv_line(line: &str) -> Option<(u32, u64, u64)> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }

    let mut cols = trimmed.split(',');
    let proc_col = cols.next()?.trim();
    let bytes_in_str = cols.next()?.trim();
    let bytes_out_str = cols.next()?.trim();

    // Skip CSV header rows (e.g. ",bytes_in,bytes_out," or "time,bytes_in,bytes_out,")
    if proc_col.is_empty() || bytes_in_str == "bytes_in" {
        return None;
    }

    let (_, pid_str) = proc_col.rsplit_once('.')?;
    let pid: u32 = pid_str.parse().ok()?;
    let bytes_in: u64 = bytes_in_str.parse().ok()?;
    let bytes_out: u64 = bytes_out_str.parse().ok()?;
    Some((pid, bytes_in, bytes_out))
}

/// Manages a persistent background macOS `nettop` child process (graceful 0-rate fallback on other OSes).
pub struct NetRateCollector {
    tracker: Arc<RwLock<NetRateTracker>>,
    shutdown: Arc<AtomicBool>,
    child: Arc<Mutex<Option<Child>>>,
}

impl Default for NetRateCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl NetRateCollector {
    pub fn new() -> Self {
        Self {
            tracker: Arc::new(RwLock::new(NetRateTracker::new())),
            shutdown: Arc::new(AtomicBool::new(false)),
            child: Arc::new(Mutex::new(None)),
        }
    }

    /// Start the persistent `nettop` reader thread on macOS via PTY wrapper `script -q /dev/null`
    /// so `nettop` flushes line-by-line immediately (~17ms) instead of libc block-buffering (~14s).
    #[cfg(target_os = "macos")]
    pub fn start(&self) {
        use std::os::unix::process::CommandExt;

        let tracker = self.tracker.clone();
        let shutdown = self.shutdown.clone();
        let child_slot = self.child.clone();

        std::thread::Builder::new()
            .name("lucent-nettop-collector".to_string())
            .spawn(move || {
                let mut cmd = Command::new("script");
                cmd.args([
                    "-q",
                    "/dev/null",
                    "nettop",
                    "-P",
                    "-L",
                    "0",
                    "-s",
                    "1",
                    "-x",
                    "-J",
                    "bytes_in,bytes_out",
                ])
                .process_group(0)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null());

                let mut child = match cmd.spawn() {
                    Ok(c) => c,
                    Err(err) => {
                        tracing::warn!("nettop PTY wrapper unavailable, using 0-rate fallback: {}", err);
                        return;
                    }
                };

                let Some(stdout) = child.stdout.take() else {
                    kill_child_group(&mut child);
                    return;
                };

                if let Ok(mut guard) = child_slot.lock() {
                    *guard = Some(child);
                }

                let reader = BufReader::new(stdout);
                for line in reader.lines() {
                    if shutdown.load(Ordering::Relaxed) {
                        break;
                    }
                    let Ok(line) = line else {
                        break;
                    };
                    if let Some((pid, bytes_in, bytes_out)) = parse_nettop_csv_line(&line) {
                        if let Ok(mut guard) = tracker.write() {
                            guard.record_sample(pid, bytes_in, bytes_out, Instant::now());
                        }
                    }
                }

                if let Ok(mut guard) = child_slot.lock() {
                    if let Some(mut c) = guard.take() {
                        kill_child_group(&mut c);
                    }
                }
            })
            .ok();
    }

    /// Graceful no-op fallback on non-macOS platforms.
    #[cfg(not(target_os = "macos"))]
    pub fn start(&self) {}

    pub fn snapshot(&self) -> HashMap<u32, PidNetRate> {
        self.tracker
            .read()
            .map(|g| g.snapshot(Instant::now()))
            .unwrap_or_default()
    }

    pub fn child_pid(&self) -> Option<u32> {
        self.child
            .lock()
            .ok()
            .and_then(|guard| guard.as_ref().map(|c| c.id()))
    }

    pub fn stop(&self) {
        self.shutdown.store(true, Ordering::Relaxed);
        if let Ok(mut guard) = self.child.lock() {
            if let Some(mut c) = guard.take() {
                kill_child_group(&mut c);
            }
        }
    }
}

#[cfg(unix)]
fn kill_child_group(child: &mut Child) {
    let pid = child.id();
    if pid > 0 {
        // macOS `script` calls `setsid()` for child `nettop`; terminate direct children by PPID first.
        let _ = Command::new("pkill")
            .args(["-9", "-P", &pid.to_string()])
            .status();
        let pgid = pid as libc::pid_t;
        // SAFETY: Child was spawned with `process_group(0)`.
        unsafe {
            libc::kill(-pgid, libc::SIGKILL);
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(not(unix))]
fn kill_child_group(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

impl Drop for NetRateCollector {
    fn drop(&mut self) {
        self.stop();
    }
}
