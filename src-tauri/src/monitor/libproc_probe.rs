//! Native macOS `libproc` TCP socket & listener enumerator.
//!
//! Replaces per-second `lsof -iTCP -n -P +c 0` subprocess spawning on macOS by
//! querying XNU directly via `proc_listpids`, `proc_pidinfo(PROC_PIDLISTFDS)`,
//! and `proc_pidfdinfo(PROC_PIDFDSOCKETINFO)`.

use crate::monitor::os_probe::{ListenerOwner, RawTcpConn};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Format a socket address matching `os_probe.rs` / `lsof -iTCP -n -P` conventions:
/// - IPv4 `127.0.0.1:3425` (or `*:3425` when `is_listen` and unspecified `0.0.0.0`)
/// - IPv6 `[::1]:3425` (or `*:3425` when `is_listen` and unspecified `::`)
/// - IPv4-mapped IPv6 (`::ffff:127.0.0.1`) normalized to IPv4 `127.0.0.1:3425`
pub fn format_socket_addr(ip: IpAddr, port: u16, is_listen: bool) -> String {
    match ip {
        IpAddr::V4(v4) => {
            if is_listen && v4.is_unspecified() {
                format!("*:{}", port)
            } else {
                format!("{}:{}", v4, port)
            }
        }
        IpAddr::V6(v6) => {
            if is_listen && v6.is_unspecified() {
                return format!("*:{}", port);
            }
            if let Some(v4) = v6.to_ipv4_mapped() {
                if is_listen && v4.is_unspecified() {
                    format!("*:{}", port)
                } else {
                    format!("{}:{}", v4, port)
                }
            } else {
                format!("[{}]:{}", v6, port)
            }
        }
    }
}

/// Enumerate active TCP connections and TCP `LISTEN` socket owners using macOS `libproc`.
///
/// Excludes PID `0` and `self_pid`, and silently skips PIDs returning `EPERM` or `ESRCH`.
#[cfg(target_os = "macos")]
pub fn read_active_tcp_and_listeners_libproc(
    self_pid: u32,
) -> Result<(Vec<RawTcpConn>, HashMap<u16, ListenerOwner>), String> {
    let pids = list_all_pids(self_pid)?;
    Ok(read_tcp_for_pids(&pids))
}

#[cfg(not(target_os = "macos"))]
pub fn read_active_tcp_and_listeners_libproc(
    _self_pid: u32,
) -> Result<(Vec<RawTcpConn>, HashMap<u16, ListenerOwner>), String> {
    Err("libproc is macOS-only".to_string())
}

#[cfg(target_os = "macos")]
mod macos {
    use super::*;
    use std::collections::HashSet;
    use std::ffi::{c_int, c_void, CStr};
    use std::mem::{align_of, offset_of, size_of, MaybeUninit};

    // Upper bounds to guard against pathological kernel responses / overflow.
    const MAX_PIDS: usize = 1 << 20; // 1,048,576 PIDs
    const MAX_FDS_PER_PID: usize = 65_536;

    // XNU `<sys/proc_info.h>` constants (verified against arm64 & x86_64 macOS SDK).
    const PROC_ALL_PIDS: u32 = 1;
    const PROC_PIDFDSOCKETINFO: c_int = 3;
    const SOCKINFO_TCP: c_int = 2;

    // XNU `<sys/proc_info.h>` `in_sockinfo.insi_vflag` bit flags.
    const INI_IPV4: u8 = 0x1;
    const INI_IPV6: u8 = 0x2;

    // XNU `<sys/proc_info.h>` `tcp_sockinfo.tcpsi_state` constants.
    const TSI_S_CLOSED: c_int = 0;
    const TSI_S_LISTEN: c_int = 1;
    const TSI_S_SYN_SENT: c_int = 2;
    const TSI_S_SYN_RECEIVED: c_int = 3;
    const TSI_S_ESTABLISHED: c_int = 4;
    const TSI_S_CLOSE_WAIT: c_int = 5;
    const TSI_S_FIN_WAIT_1: c_int = 6;
    const TSI_S_CLOSING: c_int = 7;
    const TSI_S_LAST_ACK: c_int = 8;
    const TSI_S_FIN_WAIT_2: c_int = 9;
    const TSI_S_TIME_WAIT: c_int = 10;

    /// ABI-exact representation of XNU `struct in_sockinfo` (80 bytes, align 8).
    /// Address fields use raw `[u8; 16]` instead of C unions to avoid union-tag UB:
    /// - IPv4 (`in4in6_addr.i46a_addr4`) occupies bytes `12..16` (network byte order)
    /// - IPv6 (`in6_addr.s6_addr`) occupies bytes `0..16` (network byte order)
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(super) struct InSockInfo {
        pub(super) insi_fport: c_int,
        pub(super) insi_lport: c_int,
        pub(super) _insi_gencnt: u64,
        pub(super) _insi_flags: u32,
        pub(super) _insi_flow: u32,
        pub(super) insi_vflag: u8,
        pub(super) _pad_after_vflag: [u8; 7],
        pub(super) insi_faddr: [u8; 16],
        pub(super) insi_laddr: [u8; 16],
        pub(super) _pad_tail: [u64; 2],
    }

    /// ABI-exact representation of XNU `struct tcp_sockinfo` (120 bytes, align 8).
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct TcpSockInfo {
        tcpsi_ini: InSockInfo,
        tcpsi_state: c_int,
        _pad_tail: [u32; 9],
    }

    /// ABI-exact representation of XNU `struct socket_info` (768 bytes, align 8)
    /// with `soi_proto.pri_tcp` laid out at offset 240.
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SocketInfo {
        _pad_before_family: [u64; 20],
        soi_family: c_int,
        _pad_between_family_kind: [u32; 17],
        soi_kind: c_int,
        _pad_before_proto: u32,
        pri_tcp: TcpSockInfo,
        _pad_proto_tail: [u64; 51],
    }

    /// ABI-exact representation of XNU `struct socket_fdinfo` (792 bytes, align 8).
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SocketFdInfo {
        _pfi: [u64; 3],
        psi: SocketInfo,
    }

    // Compile-time ABI verification matching both arm64 and x86_64 macOS `<sys/proc_info.h>`.
    const _: () = {
        assert!(size_of::<InSockInfo>() == 80);
        assert!(offset_of!(InSockInfo, insi_fport) == 0);
        assert!(offset_of!(InSockInfo, insi_lport) == 4);
        assert!(offset_of!(InSockInfo, insi_vflag) == 24);
        assert!(offset_of!(InSockInfo, insi_faddr) == 32);
        assert!(offset_of!(InSockInfo, insi_laddr) == 48);

        assert!(size_of::<TcpSockInfo>() == 120);
        assert!(offset_of!(TcpSockInfo, tcpsi_ini) == 0);
        assert!(offset_of!(TcpSockInfo, tcpsi_state) == 80);

        assert!(size_of::<SocketInfo>() == 768);
        assert!(offset_of!(SocketInfo, soi_family) == 160);
        assert!(offset_of!(SocketInfo, soi_kind) == 232);
        assert!(offset_of!(SocketInfo, pri_tcp) == 240);

        assert!(size_of::<SocketFdInfo>() == 792);
        assert!(align_of::<SocketFdInfo>() == 8);
        assert!(offset_of!(SocketFdInfo, psi) == 24);
    };

    /// Map XNU `tcpsi_state` to `lsof`-compatible TCP state strings.
    /// Returns `None` for states skipped by `os_probe::parse_lsof_tcp_with_listeners`
    /// (`CLOSED`, `CLOSE_WAIT`, `TIME_WAIT`) or unknown values.
    pub(super) fn map_tcp_state(state: c_int) -> Option<&'static str> {
        match state {
            TSI_S_LISTEN => Some("LISTEN"),
            TSI_S_ESTABLISHED => Some("ESTABLISHED"),
            TSI_S_SYN_SENT => Some("SYN_SENT"),
            TSI_S_SYN_RECEIVED => Some("SYN_RCVD"),
            TSI_S_FIN_WAIT_1 => Some("FIN_WAIT_1"),
            TSI_S_CLOSING => Some("CLOSING"),
            TSI_S_LAST_ACK => Some("LAST_ACK"),
            TSI_S_FIN_WAIT_2 => Some("FIN_WAIT_2"),
            TSI_S_CLOSED | TSI_S_CLOSE_WAIT | TSI_S_TIME_WAIT => None,
            _ => None,
        }
    }

    /// Dynamically size and fetch all active PIDs on macOS via `libc::proc_listpids`.
    pub(super) fn list_all_pids(self_pid: u32) -> Result<Vec<u32>, String> {
        let pid_size = size_of::<libc::pid_t>();

        // Query required byte count first.
        // SAFETY: Passing null buffer + 0 size is the documented libproc size query.
        let estimated_bytes = unsafe {
            libc::proc_listpids(PROC_ALL_PIDS, 0, std::ptr::null_mut(), 0)
        };
        if estimated_bytes <= 0 {
            return Err(format!(
                "proc_listpids size query failed (rc={}, errno={})",
                estimated_bytes,
                std::io::Error::last_os_error()
            ));
        }

        let mut capacity = ((estimated_bytes as usize) / pid_size)
            .saturating_add(64)
            .clamp(64, MAX_PIDS);

        for attempt in 0..3 {
            let mut buf: Vec<libc::pid_t> = vec![0; capacity];
            let byte_len = match capacity
                .checked_mul(pid_size)
                .and_then(|n| c_int::try_from(n).ok())
            {
                Some(n) => n,
                None => return Err("proc_listpids buffer size overflow".to_string()),
            };

            // SAFETY: `buf` is uniquely owned and `byte_len == buf.len() * size_of::<pid_t>()`.
            let filled_bytes = unsafe {
                libc::proc_listpids(
                    PROC_ALL_PIDS,
                    0,
                    buf.as_mut_ptr().cast::<c_void>(),
                    byte_len,
                )
            };
            if filled_bytes <= 0 {
                return Err(format!(
                    "proc_listpids failed (rc={}, errno={})",
                    filled_bytes,
                    std::io::Error::last_os_error()
                ));
            }

            let count = ((filled_bytes as usize) / pid_size).min(buf.len());
            if count == buf.len() && attempt < 2 && capacity < MAX_PIDS {
                capacity = capacity.saturating_mul(2).min(MAX_PIDS);
                continue;
            }

            let mut seen = HashSet::with_capacity(count);
            let mut pids = Vec::with_capacity(count);
            for &raw_pid in &buf[..count] {
                if raw_pid <= 0 {
                    continue;
                }
                let pid = raw_pid as u32;
                if pid == 0 || pid == self_pid {
                    continue;
                }
                if seen.insert(pid) {
                    pids.push(pid);
                }
            }
            return Ok(pids);
        }

        Err("proc_listpids exhausted retries".to_string())
    }

    /// Fetch short process name for `pid` via `libc::proc_name`, falling back to
    /// `PROC_PIDTBSDINFO` and finally `pid-<pid>`.
    fn fetch_proc_name(pid: u32) -> String {
        let mut name_buf = [0u8; 256];
        // SAFETY: `name_buf` is valid writable memory of length `name_buf.len()`.
        let rc = unsafe {
            libc::proc_name(
                pid as c_int,
                name_buf.as_mut_ptr().cast::<c_void>(),
                name_buf.len() as u32,
            )
        };
        if rc > 0 {
            name_buf[name_buf.len() - 1] = 0;
            if let Ok(cstr) = CStr::from_bytes_until_nul(&name_buf) {
                let s = cstr.to_string_lossy().trim().to_string();
                if !s.is_empty() {
                    return s;
                }
            }
        }

        // Fallback: PROC_PIDTBSDINFO (`pbi_name` or `pbi_comm`).
        let mut bsd_info = MaybeUninit::<libc::proc_bsdinfo>::zeroed();
        let bsd_size = size_of::<libc::proc_bsdinfo>() as c_int;
        // SAFETY: `bsd_info` has exact size `bsd_size` for `PROC_PIDTBSDINFO`.
        let bsd_rc = unsafe {
            libc::proc_pidinfo(
                pid as c_int,
                libc::PROC_PIDTBSDINFO,
                0,
                bsd_info.as_mut_ptr().cast::<c_void>(),
                bsd_size,
            )
        };
        if bsd_rc >= bsd_size {
            // SAFETY: Kernel initialized full `proc_bsdinfo` struct (`bsd_rc >= bsd_size`).
            let info = unsafe { bsd_info.assume_init() };
            for raw_slice in [info.pbi_name.as_slice(), info.pbi_comm.as_slice()] {
                let bytes: Vec<u8> = raw_slice
                    .iter()
                    .take_while(|&&c| c != 0)
                    .map(|&c| c as u8)
                    .collect();
                if let Ok(s) = std::str::from_utf8(&bytes) {
                    let trimmed = s.trim();
                    if !trimmed.is_empty() {
                        return trimmed.to_string();
                    }
                }
            }
        }

        format!("pid-{}", pid)
    }

    /// List all file descriptors for a single PID via `PROC_PIDLISTFDS`.
    /// Returns `None` if the PID is inaccessible (`EPERM`) or has exited (`ESRCH`).
    fn list_fds_for_pid(pid: u32) -> Option<Vec<libc::proc_fdinfo>> {
        let fd_size = size_of::<libc::proc_fdinfo>();

        // SAFETY: Null buffer + 0 size queries required byte count for `PROC_PIDLISTFDS`.
        let needed_bytes = unsafe {
            libc::proc_pidinfo(
                pid as c_int,
                libc::PROC_PIDLISTFDS,
                0,
                std::ptr::null_mut(),
                0,
            )
        };
        if needed_bytes <= 0 {
            return None;
        }

        let capacity = ((needed_bytes as usize) / fd_size)
            .saturating_add(16)
            .clamp(16, MAX_FDS_PER_PID);
        let byte_len = capacity
            .checked_mul(fd_size)
            .and_then(|n| c_int::try_from(n).ok())?;

        let mut fds: Vec<libc::proc_fdinfo> = vec![
            libc::proc_fdinfo {
                proc_fd: 0,
                proc_fdtype: 0,
            };
            capacity
        ];

        // SAFETY: `fds` is initialized and `byte_len == fds.len() * size_of::<proc_fdinfo>()`.
        let filled_bytes = unsafe {
            libc::proc_pidinfo(
                pid as c_int,
                libc::PROC_PIDLISTFDS,
                0,
                fds.as_mut_ptr().cast::<c_void>(),
                byte_len,
            )
        };
        if filled_bytes <= 0 {
            return None;
        }

        let count = ((filled_bytes as usize) / fd_size).min(fds.len());
        fds.truncate(count);
        Some(fds)
    }

    /// Extract local & remote `(IpAddr, port)` from macOS `InSockInfo` + `soi_family`.
    ///
    /// Handles pure IPv4, pure IPv6, and dual-stack AF_INET6 sockets serving IPv4 peers
    /// (where `insi_vflag` has `INI_IPV4` set).
    pub(super) fn extract_in_sock_endpoints(
        ini: &InSockInfo,
        soi_family: c_int,
    ) -> Option<(IpAddr, u16, IpAddr, u16)> {
        // XNU stores network-byte-order 16-bit ports in the low 16 bits of `c_int`.
        let local_port = u16::from_be((ini.insi_lport & 0xFFFF) as u16);
        let remote_port = u16::from_be((ini.insi_fport & 0xFFFF) as u16);

        let is_v4 = if (ini.insi_vflag & INI_IPV4) != 0 {
            true
        } else if (ini.insi_vflag & INI_IPV6) != 0 {
            false
        } else {
            soi_family == libc::AF_INET
        };

        if is_v4 {
            let local_ip = Ipv4Addr::new(
                ini.insi_laddr[12],
                ini.insi_laddr[13],
                ini.insi_laddr[14],
                ini.insi_laddr[15],
            );
            let remote_ip = Ipv4Addr::new(
                ini.insi_faddr[12],
                ini.insi_faddr[13],
                ini.insi_faddr[14],
                ini.insi_faddr[15],
            );
            Some((
                IpAddr::V4(local_ip),
                local_port,
                IpAddr::V4(remote_ip),
                remote_port,
            ))
        } else if soi_family == libc::AF_INET6 || (ini.insi_vflag & INI_IPV6) != 0 {
            let local_ip = Ipv6Addr::from(ini.insi_laddr);
            let remote_ip = Ipv6Addr::from(ini.insi_faddr);
            Some((
                IpAddr::V6(local_ip),
                local_port,
                IpAddr::V6(remote_ip),
                remote_port,
            ))
        } else {
            None
        }
    }

    /// Inspect TCP sockets for a specific slice of PIDs.
    ///
    /// Factored out from `read_active_tcp_and_listeners_libproc` so unit tests can
    /// verify real loopback IPv4/IPv6 `TcpListener` + `TcpStream` sockets owned by
    /// the current test process deterministically.
    pub(super) fn read_tcp_for_pids(
        pids: &[u32],
    ) -> (Vec<RawTcpConn>, HashMap<u16, ListenerOwner>) {
        let mut conns = Vec::new();
        let mut listeners: HashMap<u16, ListenerOwner> = HashMap::new();
        let socket_fdinfo_size = size_of::<SocketFdInfo>() as c_int;
        let socket_fdtype = libc::PROX_FDTYPE_SOCKET as u32;

        for &pid in pids {
            if pid == 0 {
                continue;
            }
            let Some(fds) = list_fds_for_pid(pid) else {
                // Silently skip EPERM / ESRCH processes.
                continue;
            };

            let mut cached_proc_name: Option<String> = None;

            for fd_info in fds {
                if fd_info.proc_fdtype != socket_fdtype {
                    continue;
                }

                let mut sinfo = MaybeUninit::<SocketFdInfo>::zeroed();
                // SAFETY: `sinfo` has exact ABI size `socket_fdinfo_size` (792) for `PROC_PIDFDSOCKETINFO`.
                let ret = unsafe {
                    libc::proc_pidfdinfo(
                        pid as c_int,
                        fd_info.proc_fd,
                        PROC_PIDFDSOCKETINFO,
                        sinfo.as_mut_ptr().cast::<c_void>(),
                        socket_fdinfo_size,
                    )
                };
                if ret < socket_fdinfo_size {
                    continue;
                }

                // SAFETY: Kernel filled the entire `SocketFdInfo` (`ret >= socket_fdinfo_size`).
                let sinfo = unsafe { sinfo.assume_init() };
                let psi = &sinfo.psi;

                if psi.soi_kind != SOCKINFO_TCP {
                    continue;
                }
                if psi.soi_family != libc::AF_INET && psi.soi_family != libc::AF_INET6 {
                    continue;
                }

                let tcp = &psi.pri_tcp;
                let Some(state_str) = map_tcp_state(tcp.tcpsi_state) else {
                    continue;
                };

                let Some((local_ip, local_port, remote_ip, remote_port)) =
                    extract_in_sock_endpoints(&tcp.tcpsi_ini, psi.soi_family)
                else {
                    continue;
                };

                if state_str == "LISTEN" {
                    if local_port == 0 {
                        continue;
                    }
                    let bind_addr = format_socket_addr(local_ip, local_port, true);
                    let proc_name = cached_proc_name
                        .get_or_insert_with(|| fetch_proc_name(pid))
                        .clone();
                    listeners.entry(local_port).or_insert(ListenerOwner {
                        pid,
                        proc_name,
                        bind_addr,
                        port: local_port,
                    });
                    continue;
                }

                // Skip unconnected sockets (no remote peer -> not emitted by `lsof` with `->`).
                if local_port == 0 || remote_port == 0 {
                    continue;
                }

                let local_addr = format_socket_addr(local_ip, local_port, false);
                let remote_addr = format_socket_addr(remote_ip, remote_port, false);

                conns.push(RawTcpConn {
                    pid,
                    local_addr,
                    remote_addr,
                    state: state_str.to_string(),
                });
            }
        }

        (conns, listeners)
    }
}

#[cfg(target_os = "macos")]
use macos::{list_all_pids, read_tcp_for_pids};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::monitor::os_probe::parse_lsof_tcp_with_listeners;

    #[test]
    fn test_format_socket_addr_matches_lsof_conventions() {
        assert_eq!(
            format_socket_addr(IpAddr::V4(Ipv4Addr::LOCALHOST), 3425, false),
            "127.0.0.1:3425"
        );
        assert_eq!(
            format_socket_addr(IpAddr::V4(Ipv4Addr::LOCALHOST), 3425, true),
            "127.0.0.1:3425"
        );
        assert_eq!(
            format_socket_addr(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 3425, true),
            "*:3425"
        );
        assert_eq!(
            format_socket_addr(IpAddr::V6(Ipv6Addr::LOCALHOST), 3425, false),
            "[::1]:3425"
        );
        assert_eq!(
            format_socket_addr(IpAddr::V6(Ipv6Addr::LOCALHOST), 3425, true),
            "[::1]:3425"
        );
        assert_eq!(
            format_socket_addr(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 3425, true),
            "*:3425"
        );
        // IPv4-mapped IPv6 normalizes cleanly to IPv4
        let mapped: Ipv6Addr = "::ffff:127.0.0.1".parse().unwrap();
        assert_eq!(
            format_socket_addr(IpAddr::V6(mapped), 8080, false),
            "127.0.0.1:8080"
        );
    }

    #[test]
    fn test_format_matches_parse_lsof_tcp_with_listeners() {
        let sample_lsof = "\
COMMAND   PID  USER   FD   TYPE DEVICE SIZE/OFF NODE NAME
lucent  10001 alice   10u  IPv4 0x1111      0t0  TCP *:3425 (LISTEN)
node    10002 alice   11u  IPv4 0x2222      0t0  TCP 127.0.0.1:54321->127.0.0.1:3425 (ESTABLISHED)
node    10002 alice   12u  IPv6 0x3333      0t0  TCP [::1]:54322->[::1]:3425 (ESTABLISHED)
";
        let (lsof_conns, lsof_listeners) = parse_lsof_tcp_with_listeners(sample_lsof, 99999);
        assert_eq!(
            lsof_listeners.get(&3425).unwrap().bind_addr,
            format_socket_addr(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 3425, true)
        );
        assert_eq!(
            lsof_conns[0].local_addr,
            format_socket_addr(IpAddr::V4(Ipv4Addr::LOCALHOST), 54321, false)
        );
        assert_eq!(
            lsof_conns[0].remote_addr,
            format_socket_addr(IpAddr::V4(Ipv4Addr::LOCALHOST), 3425, false)
        );
        assert_eq!(
            lsof_conns[1].local_addr,
            format_socket_addr(IpAddr::V6(Ipv6Addr::LOCALHOST), 54322, false)
        );
        assert_eq!(
            lsof_conns[1].remote_addr,
            format_socket_addr(IpAddr::V6(Ipv6Addr::LOCALHOST), 3425, false)
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_libproc_tcp_state_mapping() {
        assert_eq!(macos::map_tcp_state(1), Some("LISTEN"));
        assert_eq!(macos::map_tcp_state(4), Some("ESTABLISHED"));
        assert_eq!(macos::map_tcp_state(0), None); // CLOSED
        assert_eq!(macos::map_tcp_state(5), None); // CLOSE_WAIT
        assert_eq!(macos::map_tcp_state(10), None); // TIME_WAIT
        assert_eq!(macos::map_tcp_state(999), None);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_extract_in_sock_endpoints_ipv4_ipv6_and_dual_stack() {
        // 1. Pure IPv4: 127.0.0.1:54321 -> 127.0.0.1:3425 (network byte order ports)
        let mut ini_v4 = macos::InSockInfo {
            insi_fport: (3425u16.to_be()) as std::ffi::c_int,
            insi_lport: (54321u16.to_be()) as std::ffi::c_int,
            _insi_gencnt: 0,
            _insi_flags: 0,
            _insi_flow: 0,
            insi_vflag: 0x1, // INI_IPV4
            _pad_after_vflag: [0; 7],
            insi_faddr: [0; 16],
            insi_laddr: [0; 16],
            _pad_tail: [0; 2],
        };
        ini_v4.insi_laddr[12..16].copy_from_slice(&[127, 0, 0, 1]);
        ini_v4.insi_faddr[12..16].copy_from_slice(&[127, 0, 0, 1]);
        let (lip, lport, rip, rport) =
            macos::extract_in_sock_endpoints(&ini_v4, libc::AF_INET).expect("extract v4");
        assert_eq!(format_socket_addr(lip, lport, false), "127.0.0.1:54321");
        assert_eq!(format_socket_addr(rip, rport, false), "127.0.0.1:3425");

        // 2. Dual-stack AF_INET6 socket carrying an IPv4 peer (INI_IPV4 set)
        let (lip_ds, lport_ds, rip_ds, rport_ds) =
            macos::extract_in_sock_endpoints(&ini_v4, libc::AF_INET6).expect("extract dual-stack");
        assert_eq!(format_socket_addr(lip_ds, lport_ds, false), "127.0.0.1:54321");
        assert_eq!(format_socket_addr(rip_ds, rport_ds, false), "127.0.0.1:3425");

        // 3. Pure IPv6: [::1]:54322 -> [::1]:3425
        let ini_v6 = macos::InSockInfo {
            insi_fport: (3425u16.to_be()) as std::ffi::c_int,
            insi_lport: (54322u16.to_be()) as std::ffi::c_int,
            _insi_gencnt: 0,
            _insi_flags: 0,
            _insi_flow: 0,
            insi_vflag: 0x2, // INI_IPV6
            _pad_after_vflag: [0; 7],
            insi_faddr: Ipv6Addr::LOCALHOST.octets(),
            insi_laddr: Ipv6Addr::LOCALHOST.octets(),
            _pad_tail: [0; 2],
        };
        let (lip6, lport6, rip6, rport6) =
            macos::extract_in_sock_endpoints(&ini_v6, libc::AF_INET6).expect("extract v6");
        assert_eq!(format_socket_addr(lip6, lport6, false), "[::1]:54322");
        assert_eq!(format_socket_addr(rip6, rport6, false), "[::1]:3425");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_libproc_detects_real_loopback_ipv4_and_ipv6_listen_and_established() {
        use std::io::ErrorKind;
        use std::net::{TcpListener, TcpStream};

        let self_pid = std::process::id();

        // 1. Bind a real IPv4 loopback listener + attempt to establish a loopback TCP connection.
        let v4_listener = TcpListener::bind("127.0.0.1:0").expect("bind ipv4 loopback");
        let v4_listen_addr = v4_listener.local_addr().unwrap();
        let v4_conn_pair = match TcpStream::connect(v4_listen_addr) {
            Ok(client) => {
                let (server, _) = v4_listener.accept().expect("accept ipv4 loopback");
                let client_local = client.local_addr().unwrap();
                Some((client, server, client_local))
            }
            Err(e) if e.kind() == ErrorKind::PermissionDenied => {
                // Restricted macOS sandbox blocks outbound connect(); still verify LISTEN + wildcard sockets.
                None
            }
            Err(e) => panic!("unexpected connect ipv4 loopback error: {}", e),
        };

        // 2. Bind wildcard IPv4 listener (`0.0.0.0:0`) to verify `*:port` formatting matches `lsof`.
        let v4_any_listener = TcpListener::bind("0.0.0.0:0").ok();
        let v4_any_port = v4_any_listener
            .as_ref()
            .and_then(|l| l.local_addr().ok())
            .map(|a| a.port());

        // 3. Also test IPv6 loopback listener (+ established stream when not sandbox-restricted).
        let v6_listener = TcpListener::bind("[::1]:0").ok();
        let v6_listen_addr = v6_listener.as_ref().and_then(|l| l.local_addr().ok());
        let v6_conn_pair = match (&v6_listener, v6_listen_addr) {
            (Some(listener), Some(listen_addr)) => match TcpStream::connect(listen_addr) {
                Ok(client) => {
                    let (server, _) = listener.accept().expect("accept ipv6 loopback");
                    let client_local = client.local_addr().unwrap();
                    Some((client, server, client_local))
                }
                Err(e) if e.kind() == ErrorKind::PermissionDenied => None,
                Err(_) => None,
            },
            _ => None,
        };

        let (conns, listeners) = read_tcp_for_pids(&[self_pid]);

        // Verify IPv4 LISTEN socket
        let owner_v4 = listeners
            .get(&v4_listen_addr.port())
            .expect("libproc must detect IPv4 LISTEN socket");
        assert_eq!(owner_v4.pid, self_pid);
        assert_eq!(owner_v4.port, v4_listen_addr.port());
        assert_eq!(
            owner_v4.bind_addr,
            format!("127.0.0.1:{}", v4_listen_addr.port())
        );
        assert!(!owner_v4.proc_name.is_empty());

        // Verify wildcard IPv4 LISTEN socket formats as `*:port`
        if let Some(any_port) = v4_any_port {
            let owner_any = listeners
                .get(&any_port)
                .expect("libproc must detect wildcard 0.0.0.0 LISTEN socket");
            assert_eq!(owner_any.pid, self_pid);
            assert_eq!(owner_any.bind_addr, format!("*:{}", any_port));
        }

        // Verify IPv4 ESTABLISHED client -> server connection when connect() is permitted
        if let Some((_v4_client, _v4_server, v4_client_local)) = &v4_conn_pair {
            let expected_v4_local = format!("127.0.0.1:{}", v4_client_local.port());
            let expected_v4_remote = format!("127.0.0.1:{}", v4_listen_addr.port());
            let found_v4_conn = conns.iter().any(|c| {
                c.pid == self_pid
                    && c.state == "ESTABLISHED"
                    && c.local_addr == expected_v4_local
                    && c.remote_addr == expected_v4_remote
            });
            assert!(
                found_v4_conn,
                "libproc must detect IPv4 ESTABLISHED {}->{}, got conns={:?}",
                expected_v4_local, expected_v4_remote, conns
            );
        }

        // Verify IPv6 LISTEN (& ESTABLISHED when connect() is permitted)
        if let Some(v6_addr) = v6_listen_addr {
            let owner_v6 = listeners
                .get(&v6_addr.port())
                .expect("libproc must detect IPv6 LISTEN socket");
            assert_eq!(owner_v6.pid, self_pid);
            assert_eq!(owner_v6.bind_addr, format!("[::1]:{}", v6_addr.port()));

            if let Some((_v6_client, _v6_server, v6_client_local)) = &v6_conn_pair {
                let expected_v6_local = format!("[::1]:{}", v6_client_local.port());
                let expected_v6_remote = format!("[::1]:{}", v6_addr.port());
                let found_v6_conn = conns.iter().any(|c| {
                    c.pid == self_pid
                        && c.state == "ESTABLISHED"
                        && c.local_addr == expected_v6_local
                        && c.remote_addr == expected_v6_remote
                });
                assert!(
                    found_v6_conn,
                    "libproc must detect IPv6 ESTABLISHED {}->{}, got conns={:?}",
                    expected_v6_local, expected_v6_remote, conns
                );
            }
        }

        // Verify top-level `read_active_tcp_and_listeners_libproc(self_pid)` excludes `self_pid`
        // and does not fail due to EPERM on root/system processes.
        let (all_conns, all_listeners) = read_active_tcp_and_listeners_libproc(self_pid)
            .expect("libproc full system scan must succeed");
        assert!(
            all_conns.iter().all(|c| c.pid != self_pid && c.pid != 0),
            "self_pid and pid 0 must be excluded from connections"
        );
        assert!(
            all_listeners
                .values()
                .all(|o| o.pid != self_pid && o.pid != 0),
            "self_pid and pid 0 must be excluded from listeners"
        );

        // Keep sockets alive until after assertions
        drop(v6_conn_pair);
        drop(v6_listener);
        drop(v4_any_listener);
        drop(v4_conn_pair);
        drop(v4_listener);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_libproc_skips_inaccessible_and_nonexistent_pids_gracefully() {
        // PID 1 (launchd) returns EPERM for non-root, and 999_999_999 returns ESRCH.
        let (conns, listeners) = read_tcp_for_pids(&[0, 1, 999_999_999]);
        assert!(conns.iter().all(|c| c.pid != 0));
        assert!(listeners.values().all(|l| l.pid != 0));
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn test_libproc_returns_err_on_non_macos() {
        let err = read_active_tcp_and_listeners_libproc(std::process::id()).unwrap_err();
        assert_eq!(err, "libproc is macOS-only");
    }
}
