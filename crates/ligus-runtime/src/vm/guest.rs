//! The guest side of the Linux sandbox VM: PID 1 after `ligus-vm-init`
//! switches root (`ligus __ligus-vm-guest`).
//!
//! It connects the control channel to the Mac, reads the turn, mounts the
//! turn's shares at the Mac's own paths, starts the vsock relays for the
//! egress proxy and the Ligus MCP socket, then runs the program under the
//! existing Linux sandbox (bubblewrap + the helper's Landlock and seccomp,
//! `executor::linux`) and reports its output and exit code. Then it powers
//! the VM off. Nothing here outlives the turn: the VM is discarded.

use std::ffi::{CString, OsString};
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

use super::frame;
use super::spec::{self, GuestTurn};
use crate::egress::HostPort;
use crate::executor::{linux, EgressPlan, EnforcementPlan};

const BWRAP: &str = "/usr/bin/bwrap";

/// If this process is the VM's init (`ligus __ligus-vm-guest` as PID 1),
/// run the turn and power off; never returns then. Hosts call it first in
/// `main`, after `linux::maybe_run_helper`.
pub fn maybe_run() {
    if std::env::args_os().nth(1).as_deref() != Some(std::ffi::OsStr::new(spec::GUEST_INIT_ARG)) {
        return;
    }
    if std::process::id() != 1 {
        eprintln!("ligus: {} is the Linux sandbox VM's init; it only runs as PID 1 inside that VM", spec::GUEST_INIT_ARG);
        std::process::exit(2);
    }
    let ctl = match connect_vsock(spec::PORT_CONTROL) {
        Ok(fd) => File::from(fd),
        Err(e) => power_off(&format!("can't reach the host's control channel: {e}")),
    };
    let writer = Arc::new(Mutex::new(ctl.try_clone().unwrap_or_else(|e| power_off(&format!("control channel: {e}")))));
    let code = match run(ctl, writer.clone()) {
        Ok(code) => code,
        Err(e) => {
            let _ = frame::write_frame(&mut *writer.lock().unwrap(), frame::ERROR, e.as_bytes());
            power_off(&e)
        }
    };
    let _ = frame::write_frame(&mut *writer.lock().unwrap(), frame::EXIT, &frame::i32_payload(code));
    power_off("")
}

fn power_off(msg: &str) -> ! {
    if !msg.is_empty() {
        eprintln!("ligus vm guest: {msg}");
    }
    unsafe {
        libc::sync();
        libc::reboot(libc::RB_POWER_OFF);
    }
    loop {
        std::thread::park();
    }
}

fn connect_vsock(port: u32) -> std::io::Result<OwnedFd> {
    unsafe {
        let fd = libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let fd = OwnedFd::from_raw_fd(fd);
        let mut addr: libc::sockaddr_vm = std::mem::zeroed();
        addr.svm_family = libc::AF_VSOCK as libc::sa_family_t;
        addr.svm_cid = libc::VMADDR_CID_HOST;
        addr.svm_port = port;
        let r = libc::connect(std::os::fd::AsRawFd::as_raw_fd(&fd), (&addr as *const libc::sockaddr_vm).cast(), std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t);
        if r != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(fd)
    }
}

fn mount(src: &str, dst: &Path, fstype: &str, flags: libc::c_ulong, data: &str) -> Result<(), String> {
    let c = |s: &str| CString::new(s).map_err(|_| format!("NUL in {s:?}"));
    let (s, d, t, o) = (c(src)?, c(&dst.to_string_lossy())?, c(fstype)?, c(data)?);
    let r = unsafe { libc::mount(s.as_ptr(), d.as_ptr(), t.as_ptr(), flags, if data.is_empty() { std::ptr::null() } else { o.as_ptr().cast() }) };
    if r == 0 {
        Ok(())
    } else {
        Err(format!("mount {fstype} {src} on {}: {}", dst.display(), std::io::Error::last_os_error()))
    }
}

fn base_mounts() -> Result<(), String> {
    const NOSUID: libc::c_ulong = libc::MS_NOSUID | libc::MS_NODEV;
    for (dir, fs, flags, data) in [
        ("/run", "tmpfs", NOSUID, "mode=0755"),
        ("/tmp", "tmpfs", NOSUID, "mode=1777"),
        ("/dev/pts", "devpts", libc::MS_NOSUID | libc::MS_NOEXEC, "newinstance,ptmxmode=0666,mode=0620"),
        ("/dev/shm", "tmpfs", NOSUID, "mode=1777"),
    ] {
        std::fs::create_dir_all(dir).map_err(|e| format!("mkdir {dir}: {e}"))?;
        mount(fs, Path::new(dir), fs, flags, data)?;
    }
    let _ = std::os::unix::fs::symlink("/dev/pts/ptmx", "/dev/ptmx");
    std::fs::create_dir_all("/run/ligus").map_err(|e| format!("mkdir /run/ligus: {e}"))?;
    Ok(())
}

fn set_clock(epoch_ms: u64) {
    if epoch_ms == 0 {
        return;
    }
    let ts = libc::timespec { tv_sec: (epoch_ms / 1000) as _, tv_nsec: ((epoch_ms % 1000) * 1_000_000) as _ };
    unsafe { libc::clock_settime(libc::CLOCK_REALTIME, &ts) };
}

/// The shares, at the Mac's own paths. A path that isn't absolute, or has
/// `..` in it, is refused (the host never sends one).
fn mount_shares(t: &GuestTurn) -> Result<(), String> {
    for m in &t.mounts {
        let p = &m.guest;
        if !p.is_absolute() || p.components().any(|c| matches!(c, std::path::Component::ParentDir)) {
            return Err(format!("bad share path {}", p.display()));
        }
        std::fs::create_dir_all(p).map_err(|e| format!("mkdir {}: {e}", p.display()))?;
        let mut flags = libc::MS_NOSUID | libc::MS_NODEV;
        if m.read_only {
            flags |= libc::MS_RDONLY;
        }
        mount(&m.tag, p, "virtiofs", flags, "")?;
    }
    Ok(())
}

/// Relay every connection to `path` in the guest to vsock `port` (the Mac
/// end decides where it goes).
fn start_shim(path: &str, port: u32) -> Result<(), String> {
    let _ = std::fs::remove_file(path);
    let l = UnixListener::bind(path).map_err(|e| format!("listen on {path}: {e}"))?;
    std::thread::spawn(move || {
        for c in l.incoming().flatten() {
            std::thread::spawn(move || {
                let Ok(v) = connect_vsock(port) else { return };
                let v = File::from(v);
                let (Ok(mut v2), Ok(mut c2)) = (v.try_clone(), c.try_clone()) else { return };
                let (mut v, mut c) = (v, c);
                let t = std::thread::spawn(move || {
                    let _ = std::io::copy(&mut v2, &mut c2);
                    let _ = c2.shutdown(std::net::Shutdown::Write);
                });
                let _ = std::io::copy(&mut c, &mut v);
                unsafe { libc::shutdown(std::os::fd::AsRawFd::as_raw_fd(&v), libc::SHUT_WR) };
                let _ = t.join();
            });
        }
    });
    Ok(())
}

/// The host's plan as `linux::bwrap_args` reads it.
pub fn enforcement_plan(t: &GuestTurn) -> EnforcementPlan {
    let p = &t.plan;
    let egress = match p.egress.as_str() {
        "open" => EgressPlan::Open,
        "proxy" => EgressPlan::Proxy { allow: p.loop_ports.iter().map(|port| HostPort::new("127.0.0.1", *port)).collect() },
        _ => EgressPlan::Closed,
    };
    EnforcementPlan {
        purpose: crate::executor::Purpose::Tool,
        worktree: p.worktree.clone(),
        worktree_writable: p.worktree_writable,
        read_only: p.read_only.clone(),
        deny_read: p.deny_read.clone(),
        allow_read: p.allow_read.clone(),
        home: p.home.clone(),
        home_read: p.home_read.clone(),
        write_extra: p.write_extra.clone(),
        read_grants: Vec::new(),
        tmp: p.tmp.clone(),
        egress,
        env: Vec::new(),
        args: Vec::new(),
        mcp: Vec::new(),
        ligus_mcp_socket: p.mcp.then(|| PathBuf::from(spec::GUEST_MCP_SOCK)),
        gateway: None,
        local_servers: p.local_servers,
    }
}

/// The guest command for `t`: bubblewrap as guest root, with a user
/// namespace that shows the agent as [`spec::SANDBOX_UID`] (outside it the
/// agent is uid 0 with no capabilities: the Mac's file server shows every
/// shared file as uid 0), then the helper, then the program.
pub fn command(t: &GuestTurn) -> Command {
    let mut c;
    if t.bare {
        c = Command::new(&t.program);
        c.args(&t.args);
    } else {
        let plan = enforcement_plan(t);
        let proxy = (t.plan.egress == "proxy").then(|| (Path::new(spec::GUEST_EGRESS_SOCK), t.proxy_port.unwrap_or(0)));
        let uid = spec::SANDBOX_UID.to_string();
        c = Command::new(BWRAP);
        c.args(["--unshare-user", "--uid", &uid, "--gid", &uid, "--cap-drop", "ALL"])
            .args(linux::bwrap_args(&plan, &t.cwd))
            .arg("--")
            .arg(spec::GUEST_RUNTIME_DIR.to_string() + "/ligus")
            .arg(linux::HELPER_ARG)
            .args(linux::helper_args_for(&plan, proxy))
            .arg("--")
            .arg(&t.program)
            .args(&t.args);
    }
    c.current_dir(&t.cwd).env_clear().envs(t.env.iter().map(|(k, v)| (OsString::from(k), OsString::from(v))));
    // The helper takes the token out of its env before the program starts.
    if !t.bare && t.plan.egress == "proxy" {
        c.env(linux::PROXY_TOKEN_ENV, &t.proxy_token);
    }
    c
}

/// A pseudo-terminal (master, slave) of `size` (rows, columns).
fn open_pty(size: Option<(u16, u16)>) -> Result<(File, File), String> {
    let (mut m, mut s) = (0, 0);
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    let (rows, cols) = size.unwrap_or((24, 80));
    ws.ws_row = rows;
    ws.ws_col = cols;
    let r = unsafe { libc::openpty(&mut m, &mut s, std::ptr::null_mut(), std::ptr::null(), &ws) };
    if r != 0 {
        return Err(format!("openpty: {}", std::io::Error::last_os_error()));
    }
    // SAFETY: openpty returned two new descriptors we now own.
    Ok(unsafe { (File::from_raw_fd(m), File::from_raw_fd(s)) })
}

fn run(mut ctl: File, writer: Arc<Mutex<File>>) -> Result<i32, String> {
    base_mounts()?;
    let t: GuestTurn = match frame::read_frame(&mut ctl) {
        Ok(Some((frame::SPEC, p))) => serde_json::from_slice(&p).map_err(|e| format!("bad turn spec: {e}"))?,
        Ok(_) => return Err("the host sent no turn".into()),
        Err(e) => return Err(format!("control channel: {e}")),
    };
    if t.protocol != spec::PROTOCOL {
        return Err(format!("turn protocol {} isn't this guest's ({})", t.protocol, spec::PROTOCOL));
    }
    set_clock(t.epoch_ms);
    mount_shares(&t)?;
    if t.plan.egress == "proxy" {
        start_shim(spec::GUEST_EGRESS_SOCK, spec::PORT_EGRESS)?;
    }
    if t.plan.mcp {
        start_shim(spec::GUEST_MCP_SOCK, spec::PORT_MCP)?;
    }
    if !t.bare {
        let _ = std::fs::create_dir_all(linux::placeholder_dir(&enforcement_plan(&t)));
    }
    let mut cmd = command(&t);
    // The program's stdio mirrors what ligus-vmm was given on the Mac: a
    // pipe, /dev/null (a turn's CLI), or a terminal (an interactive sign-in:
    // a pseudo-terminal here, so the CLI sees a tty; it lives and dies with
    // this VM).
    let mut tty_master: Option<File> = None;
    match t.stdin.as_str() {
        "tty" => {
            let (master, slave) = open_pty(t.tty_size)?;
            let dup = |f: &File| f.try_clone().map_err(|e| format!("pty: {e}"));
            cmd.stdin(Stdio::from(dup(&slave)?)).stdout(Stdio::from(dup(&slave)?)).stderr(Stdio::from(slave));
            tty_master = Some(master);
        }
        "null" => {
            cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        }
        _ => {
            cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        }
    }
    crate::executor::new_session(&mut cmd);
    let _ = frame::write_frame(&mut *writer.lock().unwrap(), frame::READY, &[]);
    let mut child = cmd.spawn().map_err(|e| format!("couldn't start {}: {e}", if t.bare { t.program.as_str() } else { BWRAP }))?;
    drop(cmd);
    let pid = child.id() as i32;
    drop(t);
    let mut stdin: Option<Box<dyn Write + Send>> = match &tty_master {
        Some(m) => m.try_clone().ok().map(|m| Box::new(m) as Box<dyn Write + Send>),
        None => child.stdin.take().map(|s| Box::new(s) as Box<dyn Write + Send>),
    };
    let readers: Vec<(Box<dyn Read + Send>, u8)> = match tty_master {
        Some(m) => vec![(Box::new(m), frame::STDOUT)],
        None => [(child.stdout.take().map(|s| Box::new(s) as Box<dyn Read + Send>), frame::STDOUT), (child.stderr.take().map(|s| Box::new(s) as Box<dyn Read + Send>), frame::STDERR)]
            .into_iter()
            .filter_map(|(r, kind)| r.map(|r| (r, kind)))
            .collect(),
    };
    let pumps: Vec<_> = readers
        .into_iter()
        .map(|(mut r, kind)| {
            let w = writer.clone();
            std::thread::spawn(move || {
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    match r.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if frame::write_frame(&mut *w.lock().unwrap(), kind, &buf[..n]).is_err() {
                                break;
                            }
                        }
                    }
                }
            })
        })
        .collect();
    // Host → guest: stdin and signals.
    std::thread::spawn(move || loop {
        match frame::read_frame(&mut ctl) {
            Ok(Some((frame::STDIN, p))) => {
                if let Some(s) = stdin.as_mut() {
                    if s.write_all(&p).is_err() {
                        stdin = None;
                    }
                }
            }
            Ok(Some((frame::STDIN_EOF, _))) => stdin = None,
            Ok(Some((frame::SIGNAL, p))) => {
                // Every process in the VM but this init: the program inside
                // its sandbox gets the signal itself (a stop it can handle),
                // not only bubblewrap. The VM holds nothing else.
                if let Some(sig) = frame::payload_i32(&p).filter(|s| matches!(*s, libc::SIGTERM | libc::SIGINT | libc::SIGHUP | libc::SIGKILL)) {
                    unsafe { libc::kill(-1, sig) };
                }
            }
            Ok(Some(_)) => {}
            // The host is gone: end the program.
            Ok(None) | Err(_) => {
                unsafe { libc::kill(-pid, libc::SIGKILL) };
                break;
            }
        }
    });
    // PID 1 reaps every orphan; the turn ends when its own child does.
    let code = loop {
        let mut status = 0;
        let r = unsafe { libc::waitpid(-1, &mut status, 0) };
        if r == pid {
            break if libc::WIFEXITED(status) {
                libc::WEXITSTATUS(status)
            } else if libc::WIFSIGNALED(status) {
                128 + libc::WTERMSIG(status)
            } else {
                1
            };
        }
        if r < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD) {
            break 1;
        }
    };
    std::mem::forget(child);
    // Whatever the program left running goes now, so its output pipes close.
    unsafe { libc::kill(-pid, libc::SIGKILL) };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    for p in pumps {
        while !p.is_finished() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
    Ok(code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vm::spec::{GuestPlan, Mount};

    fn turn() -> GuestTurn {
        GuestTurn {
            protocol: spec::PROTOCOL,
            program: "/opt/ligus-tools/bin/agy".into(),
            args: vec!["--print".into(), "hi".into()],
            cwd: "/Users/a/repo".into(),
            env: vec![("HOME".into(), "/var/t/home".into())],
            mounts: vec![Mount { tag: "s0".into(), guest: "/Users/a/repo".into(), read_only: false }],
            plan: GuestPlan {
                worktree: "/Users/a/repo".into(),
                worktree_writable: true,
                tmp: "/var/t".into(),
                egress: "proxy".into(),
                loop_ports: vec![11434],
                mcp: true,
                ..Default::default()
            },
            proxy_port: Some(40000),
            proxy_token: "secret-token".into(),
            ..Default::default()
        }
    }

    #[test]
    fn plan_round_trips_the_fields_the_sandbox_reads() {
        let p = enforcement_plan(&turn());
        assert!(p.worktree_writable);
        assert_eq!(p.ligus_mcp_socket.as_deref(), Some(Path::new(spec::GUEST_MCP_SOCK)));
        assert!(matches!(&p.egress, EgressPlan::Proxy { allow } if allow.len() == 1 && allow[0].is_loopback()));
        let mut t = turn();
        t.plan.egress = "nonsense".into();
        assert_eq!(enforcement_plan(&t).egress, EgressPlan::Closed, "an unknown egress word fails closed");
    }

    #[test]
    fn command_wraps_the_program_in_bwrap_as_an_unprivileged_user() {
        let c = command(&turn());
        assert_eq!(c.get_program(), BWRAP);
        let args: Vec<String> = c.get_args().map(|a| a.to_string_lossy().into_owned()).collect();
        assert_eq!(&args[..7], ["--unshare-user", "--uid", "1000", "--gid", "1000", "--cap-drop", "ALL"]);
        assert!(args.contains(&"--unshare-net".to_string()));
        let helper = args.iter().position(|a| a == linux::HELPER_ARG).unwrap();
        assert_eq!(args[helper - 1], "/opt/ligus/ligus");
        assert!(args.windows(2).any(|w| w[0] == "--proxy-sock" && w[1] == spec::GUEST_EGRESS_SOCK));
        assert!(args.windows(2).any(|w| w[0] == "--mcp-sock" && w[1] == spec::GUEST_MCP_SOCK));
        assert!(args.windows(2).any(|w| w[0] == "--loop-port" && w[1] == "11434"));
        assert!(args.ends_with(&["/opt/ligus-tools/bin/agy".to_string(), "--print".into(), "hi".into()]));
        // The token is in the helper's env (it removes it), never on argv.
        assert!(!args.iter().any(|a| a.contains("secret-token")));
        let env: Vec<_> = c.get_envs().collect();
        assert!(env.iter().any(|(k, v)| *k == linux::PROXY_TOKEN_ENV && v.is_some_and(|v| v == "secret-token")));
    }
}
