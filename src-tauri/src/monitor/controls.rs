use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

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
            guard.stopped_processes.retain(|r| r.pid != rec.pid);
            guard.stopped_processes.push(rec);
            self.persist_locked(&guard);
        }
    }

    pub fn remove_stopped_process(&self, pid: u32) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.owner_pid = std::process::id();
            guard.stopped_processes.retain(|r| r.pid != pid);
            self.persist_locked(&guard);
        }
    }

    pub fn record_paused_container(&self, rec: PausedContainerRecord) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.owner_pid = std::process::id();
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
            guard
                .paused_containers
                .retain(|r| r.container_id != container_id);
            self.persist_locked(&guard);
        }
    }

    pub fn record_disconnected_network(&self, rec: DisconnectedNetworkRecord) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.owner_pid = std::process::id();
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
            guard
                .disconnected_networks
                .retain(|r| r.container_id != container_id);
            self.persist_locked(&guard);
        }
    }

    /// Read a stale WAL left by a previous Lucent process (`owner_pid != current PID` and non-empty).
    pub fn load_stale_for_recovery(&self) -> Option<PersistedControls> {
        let path = self.path.as_ref()?;
        if !path.is_file() {
            return None;
        }
        let raw = fs::read_to_string(path).ok()?;
        let parsed: PersistedControls = serde_json::from_str(&raw).ok()?;
        if parsed.owner_pid == std::process::id() || parsed.is_empty() {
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
                ..PersistedControls::default()
            })
    }

    pub fn clear_all(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.owner_pid = std::process::id();
            guard.stopped_processes.clear();
            guard.paused_containers.clear();
            guard.disconnected_networks.clear();
            if let Some(ref path) = self.path {
                let _ = fs::remove_file(path);
            }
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
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let json = serde_json::to_vec_pretty(state)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;

    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let base_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("active_controls.json");
    let tmp_path = parent.join(format!(
        ".{}.tmp.{}.{}",
        base_name,
        std::process::id(),
        seq
    ));

    let write_res = (|| -> std::io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(&json)?;
        file.sync_all()?;
        drop(file);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
        }

        #[cfg(windows)]
        {
            if path.exists() {
                let _ = fs::remove_file(path);
            }
        }
        fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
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
}
