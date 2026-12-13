use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use sysinfo::{ProcessesToUpdate, System};

#[cfg(test)]
static TMP_SEQ: AtomicU64 = AtomicU64::new(1);
static SELF_START_TIME: OnceLock<u64> = OnceLock::new();

pub fn current_process_start_time() -> u64 {
    *SELF_START_TIME.get_or_init(|| {
        let self_pid = sysinfo::Pid::from_u32(std::process::id());
        let mut sys = System::new();
        sys.refresh_processes(ProcessesToUpdate::Some(&[self_pid]));
        sys.process(self_pid).map(|p| p.start_time()).unwrap_or(0)
    })
}

/// Whether a persisted WAL was written by *this* Lucent process.
/// A matching PID alone is not enough: after a reboot the OS may hand a new Lucent the same
/// PID as the crashed one, so the recorded `owner_start_time` must match too (legacy records
/// without a start time, or an unknown current start time, fall back to the PID check).
fn wal_owned_by_current_process(wal: &PersistedControls) -> bool {
    if wal.owner_pid != std::process::id() {
        return false;
    }
    let current_start = current_process_start_time();
    wal.owner_start_time == 0 || current_start == 0 || wal.owner_start_time == current_start
}

/// Verify whether `pid` (optionally matching `expected_start_time`) is still alive in the OS.
/// Returns `false` if the process has exited or its PID was recycled (different `start_time`).
pub fn is_process_still_alive(pid: u32, expected_start_time: u64) -> bool {
    if pid <= 1 {
        return false;
    }
    let target = sysinfo::Pid::from_u32(pid);
    let mut sys = System::new();
    sys.refresh_processes(ProcessesToUpdate::Some(&[target]));
    match sys.process(target) {
        None => false,
        Some(proc_entry) => {
            if expected_start_time > 0 {
                proc_entry.start_time() == expected_start_time
            } else {
                // Legacy WAL record without owner_start_time: conservative check — assume alive while PID exists.
                true
            }
        }
    }
}

/// Cross-platform OS-enforced single-instance advisory lock (`~/.lucent/lucent.lock`, 0600).
/// Automatically released by the kernel on process exit or crash (including `SIGKILL`).
pub struct SingleInstanceLock {
    _file: File,
    path: PathBuf,
}

impl SingleInstanceLock {
    pub fn acquire_default() -> Result<Self, String> {
        let path = dirs::home_dir()
            .ok_or_else(|| "Unable to locate home directory for single-instance lock".to_string())?
            .join(".lucent")
            .join("lucent.lock");
        Self::acquire(path)
    }

    pub fn acquire(path: PathBuf) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            crate::monitor::secure_fs::ensure_private_dir(parent)
                .map_err(|e| format!("Failed to create lock directory {}: {}", parent.display(), e))?;
        }

        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);

        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            // Exclusive sharing mode prevents a second instance from opening the lock file.
            opts.share_mode(0);
        }

        let mut file = opts.open(&path).map_err(|e| {
            format!(
                "Another Lucent instance may already be running (failed to open lock {}): {}",
                path.display(),
                e
            )
        })?;

        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            // SAFETY: Valid open file descriptor; non-blocking advisory exclusive lock.
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                return Err(format!(
                    "Another Lucent instance is already running (lock held on {}): {}",
                    path.display(),
                    err
                ));
            }
        }

        let _ = file.set_len(0);
        let _ = writeln!(file, "{}", std::process::id());
        let _ = file.sync_all();

        Ok(Self { _file: file, path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for SingleInstanceLock {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            // SAFETY: Valid open file descriptor owned by this lock; explicitly unlock before close
            // so transient concurrent fork() in other threads cannot delay lock release.
            let _ = unsafe { libc::flock(self._file.as_raw_fd(), libc::LOCK_UN) };
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoppedProcessRecord {
    pub pid: u32,
    pub start_time: u64,
    pub name: String,
    pub auto_frozen: bool,
    pub frozen_at_ms: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PausedContainerRecord {
    pub container_id: String,
    pub auto_frozen: bool,
    pub paused_at_ms: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DisconnectedNetworkRecord {
    pub container_id: String,
    pub network_name: String,
    pub disconnected_at_ms: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistedControls {
    pub owner_pid: u32,
    #[serde(default)]
    pub owner_start_time: u64,
    pub stopped_processes: Vec<StoppedProcessRecord>,
    pub paused_containers: Vec<PausedContainerRecord>,
    pub disconnected_networks: Vec<DisconnectedNetworkRecord>,
}

impl PersistedControls {
    pub fn is_empty(&self) -> bool {
        self.stopped_processes.is_empty()
            && self.paused_containers.is_empty()
            && self.disconnected_networks.is_empty()
    }
}

/// Thread-safe disk WAL for active reversible controls (`~/.lucent/active_controls.json`, 0600).
/// Enables crash/signal recovery so frozen host processes and paused/disconnected containers are always restored.
pub struct ControlJournal {
    path: Option<PathBuf>,
    inner: Mutex<PersistedControls>,
}

impl ControlJournal {
    pub fn default_disk() -> Self {
        let path = dirs::home_dir().map(|h| h.join(".lucent").join("active_controls.json"));
        Self::with_path(path)
    }

    pub fn with_path(path: Option<PathBuf>) -> Self {
        Self {
            path,
            inner: Mutex::new(PersistedControls {
                owner_pid: std::process::id(),
                owner_start_time: current_process_start_time(),
                ..PersistedControls::default()
            }),
        }
    }

    pub fn in_memory() -> Self {
        Self::with_path(None)
    }

    pub fn record_stopped_process(&self, rec: StoppedProcessRecord) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.owner_pid = std::process::id();
            guard.owner_start_time = current_process_start_time();
            guard.stopped_processes.retain(|r| r.pid != rec.pid);
            guard.stopped_processes.push(rec);
            self.persist_locked(&guard);
        }
    }

    pub fn remove_stopped_process(&self, pid: u32) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.owner_pid = std::process::id();
            guard.owner_start_time = current_process_start_time();
            guard.stopped_processes.retain(|r| r.pid != pid);
            self.persist_locked(&guard);
        }
    }

    pub fn record_paused_container(&self, rec: PausedContainerRecord) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.owner_pid = std::process::id();
            guard.owner_start_time = current_process_start_time();
            guard
                .paused_containers
                .retain(|r| r.container_id != rec.container_id);
            guard.paused_containers.push(rec);
            self.persist_locked(&guard);
        }
    }

    pub fn remove_paused_container(&self, container_id: &str) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.owner_pid = std::process::id();
            guard.owner_start_time = current_process_start_time();
            guard
                .paused_containers
                .retain(|r| r.container_id != container_id);
            self.persist_locked(&guard);
        }
    }

    pub fn record_disconnected_network(&self, rec: DisconnectedNetworkRecord) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.owner_pid = std::process::id();
            guard.owner_start_time = current_process_start_time();
            guard
                .disconnected_networks
                .retain(|r| r.container_id != rec.container_id);
            guard.disconnected_networks.push(rec);
            self.persist_locked(&guard);
        }
    }

    pub fn remove_disconnected_network(&self, container_id: &str) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.owner_pid = std::process::id();
            guard.owner_start_time = current_process_start_time();
            guard
                .disconnected_networks
                .retain(|r| r.container_id != container_id);
            self.persist_locked(&guard);
        }
    }

    /// Read a stale WAL left by a *dead* previous Lucent process (`owner_pid != current PID`,
    /// verified no longer alive via OS process check, and non-empty).
    pub fn load_stale_for_recovery(&self) -> Option<PersistedControls> {
        let path = self.path.as_ref()?;
        if !path.is_file() {
            return None;
        }
        let raw = fs::read_to_string(path).ok()?;
        let parsed: PersistedControls = serde_json::from_str(&raw).ok()?;
        if parsed.is_empty() || wal_owned_by_current_process(&parsed) {
            return None;
        }
        if is_process_still_alive(parsed.owner_pid, parsed.owner_start_time) {
            tracing::warn!(
                "Skipping stale WAL recovery for {}: owner PID {} is still alive",
                path.display(),
                parsed.owner_pid
            );
            return None;
        }
        Some(parsed)
    }

    /// Lock-free disk read used by emergency panic teardown when an in-memory mutex may be held by the panicking thread.
    /// Verifies that the persisted WAL actually belongs to the current Lucent process (`owner_pid` and `owner_start_time`)
    /// so an emergency hook can never touch another instance's records.
    pub fn read_disk_for_emergency(&self) -> Option<PersistedControls> {
        let path = self.path.as_ref()?;
        if !path.is_file() {
            return None;
        }
        let raw = fs::read_to_string(path).ok()?;
        let parsed: PersistedControls = serde_json::from_str(&raw).ok()?;
        if parsed.owner_pid != std::process::id() {
            return None;
        }
        let cur_st = current_process_start_time();
        if parsed.owner_start_time != 0 && cur_st != 0 && parsed.owner_start_time != cur_st {
            return None;
        }
        Some(parsed)
    }

    pub fn snapshot_controls(&self) -> PersistedControls {
        self.inner
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| PersistedControls {
                owner_pid: std::process::id(),
                owner_start_time: current_process_start_time(),
                ..PersistedControls::default()
            })
    }

    /// Replace the journal's tracked records with ONLY the remaining unresolved items (removing the WAL file if empty).
    pub fn replace_all(
        &self,
        stopped_processes: Vec<StoppedProcessRecord>,
        paused_containers: Vec<PausedContainerRecord>,
        disconnected_networks: Vec<DisconnectedNetworkRecord>,
    ) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.owner_pid = std::process::id();
            guard.owner_start_time = current_process_start_time();
            guard.stopped_processes = stopped_processes;
            guard.paused_containers = paused_containers;
            guard.disconnected_networks = disconnected_networks;
            self.persist_locked(&guard);
        }
    }

    pub fn clear_all(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.owner_pid = std::process::id();
            guard.owner_start_time = current_process_start_time();
            guard.stopped_processes.clear();
            guard.paused_containers.clear();
            guard.disconnected_networks.clear();
            if let Some(ref path) = self.path {
                let _ = fs::remove_file(path);
            }
        }
    }

    /// Non-blocking WAL clear for emergency panic teardown (never blocks if the panicking thread holds `inner`).
    pub fn try_clear_all_nonblocking(&self) {
        if let Ok(mut guard) = self.inner.try_lock() {
            guard.owner_pid = std::process::id();
            guard.owner_start_time = current_process_start_time();
            guard.stopped_processes.clear();
            guard.paused_containers.clear();
            guard.disconnected_networks.clear();
        }
        if let Some(ref path) = self.path {
            let _ = fs::remove_file(path);
        }
    }

    fn persist_locked(&self, state: &PersistedControls) {
        let Some(ref path) = self.path else {
            return;
        };
        if state.is_empty() {
            let _ = fs::remove_file(path);
            return;
        }
        if let Err(err) = atomic_write_json_0600(path, state) {
            tracing::warn!(
                "Failed to persist control journal to {}: {}",
                path.display(),
                err
            );
        }
    }
}

fn atomic_write_json_0600(path: &Path, state: &PersistedControls) -> std::io::Result<()> {
    let json = serde_json::to_vec_pretty(state)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    crate::monitor::secure_fs::atomic_write_0600(path, &json)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_control_journal_atomic_wal_and_stale_recovery() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "lucent-controls-test-{}-{}",
            std::process::id(),
            TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let wal_path = tmp_dir.join("active_controls.json");

        let journal = ControlJournal::with_path(Some(wal_path.clone()));
        journal.record_stopped_process(StoppedProcessRecord {
            pid: 4242,
            start_time: 1700000000,
            name: "claude".to_string(),
            auto_frozen: true,
            frozen_at_ms: 123456,
        });
        journal.record_paused_container(PausedContainerRecord {
            container_id: "abc123def456".to_string(),
            auto_frozen: false,
            paused_at_ms: 123457,
        });
        journal.record_disconnected_network(DisconnectedNetworkRecord {
            container_id: "abc123def456".to_string(),
            network_name: "llm-net".to_string(),
            disconnected_at_ms: 123458,
        });

        assert!(wal_path.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&wal_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Owned by current PID -> NOT stale
        assert!(journal.load_stale_for_recovery().is_none());

        // Simulate stale WAL left by a dead previous PID
        let mut stale = journal.snapshot_controls();
        stale.owner_pid = std::process::id().wrapping_add(99999).max(2);
        atomic_write_json_0600(&wal_path, &stale).unwrap();

        let recovered = journal
            .load_stale_for_recovery()
            .expect("stale WAL should load for recovery");
        assert_eq!(recovered.stopped_processes.len(), 1);
        assert_eq!(recovered.paused_containers.len(), 1);
        assert_eq!(recovered.disconnected_networks.len(), 1);

        journal.clear_all();
        assert!(!wal_path.exists());
        assert!(journal.snapshot_controls().is_empty());

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_single_instance_lock_prevents_concurrent_acquire_and_releases_on_drop() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "lucent-lock-test-{}-{}",
            std::process::id(),
            TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let lock_path = tmp_dir.join("lucent.lock");

        let first = SingleInstanceLock::acquire(lock_path.clone()).expect("first lock succeeds");
        assert!(
            SingleInstanceLock::acquire(lock_path.clone()).is_err(),
            "second concurrent acquire must fail while first lock is held"
        );

        drop(first);
        let second =
            SingleInstanceLock::acquire(lock_path.clone()).expect("lock must succeed after drop");
        drop(second);

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[cfg(unix)]
    #[test]
    fn test_load_stale_for_recovery_skips_live_owner_pid_and_recovers_after_exit() {
        use std::process::{Command, Stdio};

        let tmp_dir = std::env::temp_dir().join(format!(
            "lucent-liveness-test-{}-{}",
            std::process::id(),
            TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let wal_path = tmp_dir.join("active_controls.json");

        let mut owner_child = Command::new("sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn dummy live owner process");
        let owner_pid = owner_child.id();

        let mut sys = System::new();
        let pid_key = sysinfo::Pid::from_u32(owner_pid);
        sys.refresh_processes(ProcessesToUpdate::Some(&[pid_key]));
        let owner_start_time = sys
            .process(pid_key)
            .map(|p| p.start_time())
            .unwrap_or(0);

        let wal = PersistedControls {
            owner_pid,
            owner_start_time,
            stopped_processes: vec![StoppedProcessRecord {
                pid: 4242,
                start_time: 1700000000,
                name: "claude".to_string(),
                auto_frozen: false,
                frozen_at_ms: 123,
            }],
            paused_containers: Vec::new(),
            disconnected_networks: Vec::new(),
        };
        atomic_write_json_0600(&wal_path, &wal).unwrap();

        let journal = ControlJournal::with_path(Some(wal_path.clone()));
        assert!(
            journal.load_stale_for_recovery().is_none(),
            "WAL owned by a still-live process MUST NOT be treated as stale"
        );

        let _ = owner_child.kill();
        let _ = owner_child.wait();

        let recovered = journal
            .load_stale_for_recovery()
            .expect("WAL should recover once owner PID has exited");
        assert_eq!(recovered.owner_pid, owner_pid);
        assert_eq!(recovered.stopped_processes.len(), 1);

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_read_disk_for_emergency_verifies_current_owner_identity() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "lucent-emergency-owner-test-{}-{}",
            std::process::id(),
            TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let wal_path = tmp_dir.join("active_controls.json");
        let journal = ControlJournal::with_path(Some(wal_path.clone()));

        // Foreign owner_pid WAL MUST be ignored during emergency restore
        let foreign_wal = PersistedControls {
            owner_pid: std::process::id().saturating_add(99999),
            owner_start_time: 123456,
            stopped_processes: vec![StoppedProcessRecord {
                pid: 4242,
                start_time: 1700000000,
                name: "other".to_string(),
                auto_frozen: false,
                frozen_at_ms: 1,
            }],
            paused_containers: Vec::new(),
            disconnected_networks: Vec::new(),
        };
        atomic_write_json_0600(&wal_path, &foreign_wal).unwrap();
        assert!(
            journal.read_disk_for_emergency().is_none(),
            "emergency WAL read must ignore records owned by a different PID"
        );

        // Current owner_pid WAL is returned
        journal.record_stopped_process(StoppedProcessRecord {
            pid: 5151,
            start_time: 1700000001,
            name: "claude".to_string(),
            auto_frozen: false,
            frozen_at_ms: 2,
        });
        let owned = journal
            .read_disk_for_emergency()
            .expect("emergency WAL read should accept current process WAL");
        assert_eq!(owned.owner_pid, std::process::id());
        assert_eq!(owned.stopped_processes.len(), 1);

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_stale_wal_with_reused_pid_but_different_start_time_is_recovered() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "lucent-wal-pid-reuse-test-{}-{}",
            std::process::id(),
            TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let wal_path = tmp_dir.join("active_controls.json");
        let journal = ControlJournal::with_path(Some(wal_path.clone()));

        let current_start = current_process_start_time();
        assert!(current_start > 0, "test requires a known self start_time");

        // A WAL from a previous boot whose crashed owner had the same PID as us.
        let previous_boot_wal = PersistedControls {
            owner_pid: std::process::id(),
            owner_start_time: current_start.saturating_sub(86_400),
            stopped_processes: Vec::new(),
            paused_containers: vec![PausedContainerRecord {
                container_id: "abc123def456".to_string(),
                auto_frozen: false,
                paused_at_ms: 1,
            }],
            disconnected_networks: Vec::new(),
        };
        atomic_write_json_0600(&wal_path, &previous_boot_wal).unwrap();
        let recovered = journal
            .load_stale_for_recovery()
            .expect("same PID with a different start_time is a stale WAL from a dead owner");
        assert_eq!(recovered.paused_containers.len(), 1);

        // A WAL genuinely written by this process must never be treated as stale.
        let own_wal = PersistedControls {
            owner_start_time: current_start,
            ..previous_boot_wal
        };
        atomic_write_json_0600(&wal_path, &own_wal).unwrap();
        assert!(journal.load_stale_for_recovery().is_none());

        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
