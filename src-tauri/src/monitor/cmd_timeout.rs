use std::ffi::OsStr;
use std::io::Read;
use std::process::{Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// Maximum bytes retained per stream (stdout / stderr) while draining child pipes.
/// Pipes continue to be drained past this cap until EOF so child processes never deadlock on full OS buffers.
const MAX_CAPTURE_BYTES: usize = 4 * 1024 * 1024;
const POLL_INTERVAL: Duration = Duration::from_millis(15);

#[derive(Debug)]
pub struct CommandTimeoutOutput {
    pub status: ExitStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

fn spawn_capped_reader<R: Read + Send + 'static>(mut reader: R) -> thread::JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        let mut out = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if out.len() < MAX_CAPTURE_BYTES {
                        let remaining = MAX_CAPTURE_BYTES - out.len();
                        let take = n.min(remaining);
                        out.extend_from_slice(&buf[..take]);
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        out
    })
}

/// Spawn an external command with a hard wall-clock timeout and concurrent stdout/stderr draining.
pub fn run_command_with_timeout(
    program: &OsStr,
    args: &[&str],
    timeout: Duration,
) -> Result<CommandTimeoutOutput, String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| format!("Failed to spawn {:?}: {}", program, err))?;

    let stdout_handle = child.stdout.take().map(spawn_capped_reader);
    let stderr_handle = child.stderr.take().map(spawn_capped_reader);

    let deadline = Instant::now() + timeout;

    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let stdout = stdout_handle
                    .and_then(|h| h.join().ok())
                    .unwrap_or_default();
                let stderr = stderr_handle
                    .and_then(|h| h.join().ok())
                    .unwrap_or_default();
                return Ok(CommandTimeoutOutput {
                    status,
                    stdout,
                    stderr,
                });
            }
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    if let Some(h) = stdout_handle {
                        let _ = h.join();
                    }
                    if let Some(h) = stderr_handle {
                        let _ = h.join();
                    }
                    return Err(format!(
                        "Command timed out after {}ms: {:?}",
                        timeout.as_millis(),
                        program
                    ));
                }
                let sleep_for = POLL_INTERVAL.min(deadline.saturating_duration_since(now));
                thread::sleep(sleep_for);
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                if let Some(h) = stdout_handle {
                    let _ = h.join();
                }
                if let Some(h) = stderr_handle {
                    let _ = h.join();
                }
                return Err(format!("Failed while waiting for {:?}: {}", program, err));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn test_run_command_succeeds_and_captures_output() {
        let out = run_command_with_timeout(
            OsStr::new("sh"),
            &["-c", "printf hello; printf err >&2"],
            Duration::from_secs(2),
        )
        .expect("command should succeed");
        assert!(out.status.success());
        assert_eq!(out.stdout, b"hello");
        assert_eq!(out.stderr, b"err");
    }

    #[cfg(unix)]
    #[test]
    fn test_run_command_times_out_and_kills_child() {
        let started = Instant::now();
        let err = run_command_with_timeout(
            OsStr::new("sleep"),
            &["5"],
            Duration::from_millis(80),
        )
        .expect_err("sleep 5 should time out");
        assert!(err.contains("Command timed out after 80ms"));
        assert!(started.elapsed() < Duration::from_secs(2));
    }
}
