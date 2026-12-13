//! Crash-safe, owner-only (`0600`) persistence shared by every writer under `~/.lucent`.
//!
//! [`atomic_write_0600`] writes into a uniquely named sibling temp file created with
//! `O_EXCL` and mode `0600`, `fsync`s it, then atomically `rename`s it over the target.
//! Readers therefore only ever observe the previous or the new complete file (never a
//! truncated one), a symlink planted at the target path is replaced rather than followed,
//! and the file is never visible with group/world permissions. On Unix the parent
//! directory is `fsync`ed as well so the rename itself survives power loss.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Create `dir` (and missing parents). Directories created here are `0700` on Unix;
/// existing directories keep their current mode.
pub fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    if dir.as_os_str().is_empty() || dir.is_dir() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)
    }
}

/// Atomically replace `path` with `contents`, readable and writable by the owner only.
pub fn atomic_write_0600(path: &Path, contents: &[u8]) -> io::Result<()> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    ensure_private_dir(parent)?;

    let base_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("lucent");
    // PID + sequence + random suffix: a temp file left behind by a crashed process that
    // happened to have the same PID can never make `create_new` fail with `EEXIST`.
    let tmp_path = parent.join(format!(
        ".{}.tmp.{}.{}.{:016x}",
        base_name,
        std::process::id(),
        TMP_SEQ.fetch_add(1, Ordering::Relaxed),
        random_suffix()
    ));

    let result = (|| -> io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(contents)?;
        file.sync_all()?;
        drop(file);

        #[cfg(unix)]
        {
            // Guard against an unusual umask stripping owner bits from the creation mode.
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
        }

        // `rename` replaces an existing target on every supported platform
        // (`rename(2)` on Unix, `MoveFileExW(MOVEFILE_REPLACE_EXISTING)` on Windows).
        fs::rename(&tmp_path, path)?;
        sync_dir(parent);
        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    result
}

fn random_suffix() -> u64 {
    let mut buf = [0u8; 8];
    if getrandom::getrandom(&mut buf).is_ok() {
        return u64::from_le_bytes(buf);
    }
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

/// Best-effort `fsync` of a directory so a completed `rename` is durable.
/// Some filesystems reject directory fsync; that only weakens durability, never correctness.
fn sync_dir(dir: &Path) {
    #[cfg(unix)]
    {
        if let Ok(handle) = fs::File::open(dir) {
            let _ = handle.sync_all();
        }
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "lucent_secure_fs_{}_{}_{:x}",
                label,
                std::process::id(),
                random_suffix()
            ));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn leftover_temp_files(dir: &Path) -> Vec<String> {
        fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".tmp."))
            .collect()
    }

    #[test]
    fn test_atomic_write_creates_replaces_and_leaves_no_temp_files() {
        let tmp = TempDir::new("replace");
        let target = tmp.0.join("nested").join("state.json");

        atomic_write_0600(&target, b"{\"v\":1}").unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "{\"v\":1}");

        atomic_write_0600(&target, b"{\"v\":2,\"longer\":true}").unwrap();
        assert_eq!(
            fs::read_to_string(&target).unwrap(),
            "{\"v\":2,\"longer\":true}"
        );

        atomic_write_0600(&target, b"[]").unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "[]");

        assert!(leftover_temp_files(target.parent().unwrap()).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn test_atomic_write_tightens_existing_world_readable_file_and_new_dir_is_private() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new("perms");
        let private_dir = tmp.0.join("lucent_home");
        let target = private_dir.join("providers.json");

        atomic_write_0600(&target, b"first").unwrap();
        let dir_mode = fs::metadata(&private_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            dir_mode, 0o700,
            "newly created state dir must be owner-only"
        );

        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
        atomic_write_0600(&target, b"second").unwrap();
        let file_mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(file_mode, 0o600);
        assert_eq!(fs::read_to_string(&target).unwrap(), "second");
    }

    #[cfg(unix)]
    #[test]
    fn test_atomic_write_replaces_symlink_instead_of_following_it() {
        let tmp = TempDir::new("symlink");
        let outside = tmp.0.join("outside.txt");
        fs::write(&outside, "untouched").unwrap();
        let target = tmp.0.join("last_audit_report.json");
        std::os::unix::fs::symlink(&outside, &target).unwrap();

        atomic_write_0600(&target, b"report").unwrap();

        assert_eq!(fs::read_to_string(&outside).unwrap(), "untouched");
        assert!(!fs::symlink_metadata(&target)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(fs::read_to_string(&target).unwrap(), "report");
    }

    #[test]
    fn test_concurrent_atomic_writers_never_expose_partial_contents() {
        let tmp = TempDir::new("concurrent");
        let target = tmp.0.join("dismissed.json");
        atomic_write_0600(&target, b"[]").unwrap();

        let writers: Vec<_> = (0..6)
            .map(|worker| {
                let target = target.clone();
                std::thread::spawn(move || {
                    for round in 0..25 {
                        let ids: Vec<String> = (0..(worker * 40 + round))
                            .map(|i| format!("finding-{worker}-{i}"))
                            .collect();
                        let json = serde_json::to_vec(&ids).unwrap();
                        atomic_write_0600(&target, &json).unwrap();
                    }
                })
            })
            .collect();

        let reader = {
            let target = target.clone();
            std::thread::spawn(move || {
                for _ in 0..200 {
                    let raw = fs::read(&target).unwrap();
                    serde_json::from_slice::<Vec<String>>(&raw)
                        .expect("reader must never observe a partially written file");
                }
            })
        };

        for w in writers {
            w.join().unwrap();
        }
        reader.join().unwrap();
        assert!(leftover_temp_files(&tmp.0).is_empty());
    }
}
