//! The host side of a turn's vsock channels: the control channel (spec,
//! stdio, signals, exit) and the egress and MCP relays. Independent of
//! Virtualization.framework, so it's tested with ordinary sockets.

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::frame;
use crate::spec::GuestTurn;

pub use crate::spec::PROXY_TOKEN_ENV;

/// At most this many egress and MCP relays are open at once per VM.
pub const MAX_RELAYS: usize = 32;
static RELAYS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
/// The VM didn't start, or stopped before the program finished.
pub const EXIT_VM_FAILED: i32 = 125;
const NO_CODE: i32 = i32::MIN;

/// One turn's channels.
pub struct Session {
    guest: Mutex<Option<GuestTurn>>,
    writer: Mutex<Option<File>>,
    connected: AtomicBool,
    /// The guest drives a terminal on this side: its output is filtered.
    tty: bool,
    code: AtomicI32,
    finished: AtomicBool,
    ready: AtomicBool,
    /// When the guest reported READY (ms after the session was made).
    ready_ms: AtomicU64,
    t0: std::time::Instant,
    pub egress_socket: Option<PathBuf>,
    pub mcp_socket: Option<PathBuf>,
}

impl Session {
    pub fn new(guest: GuestTurn, egress_socket: Option<PathBuf>, mcp_socket: Option<PathBuf>) -> Arc<Self> {
        let tty = guest.stdin == "tty";
        Arc::new(Self {
            tty,
            guest: Mutex::new(Some(guest)),
            writer: Mutex::new(None),
            connected: AtomicBool::new(false),
            code: AtomicI32::new(NO_CODE),
            finished: AtomicBool::new(false),
            ready: AtomicBool::new(false),
            ready_ms: AtomicU64::new(0),
            t0: std::time::Instant::now(),
            egress_socket,
            mcp_socket,
        })
    }

    pub fn connected(&self) -> bool {
        self.connected.load(Ordering::SeqCst)
    }
    /// Milliseconds from the session's start to the guest's READY.
    pub fn ready_ms(&self) -> Option<u64> {
        self.ready.load(Ordering::SeqCst).then(|| self.ready_ms.load(Ordering::SeqCst))
    }
    pub fn finished(&self) -> bool {
        self.finished.load(Ordering::SeqCst)
    }
    /// The program's exit code, or [`EXIT_VM_FAILED`] if it never reported one.
    pub fn exit_code(&self) -> i32 {
        match self.code.load(Ordering::SeqCst) {
            NO_CODE => EXIT_VM_FAILED,
            c => c,
        }
    }

    fn finish(&self, code: i32) {
        let _ = self.code.compare_exchange(NO_CODE, code, Ordering::SeqCst, Ordering::SeqCst);
        self.finished.store(true, Ordering::SeqCst);
    }

    /// Whether to take a new control connection: only the first one.
    pub fn accept_control(&self) -> bool {
        !self.connected.swap(true, Ordering::SeqCst)
    }

    /// Run the control channel on `fd` (the first connection to the control
    /// port). Sends the spec, pumps `stdin` to the guest and the guest's
    /// output to `stdout`/`stderr`, and records the exit code.
    pub fn run_control(self: &Arc<Self>, fd: OwnedFd, stdin: Option<File>, stdout: File, stderr: File) {
        let sock = File::from(fd);
        let Some(guest) = self.guest.lock().unwrap().take() else { return };
        let mut w = match sock.try_clone() {
            Ok(w) => w,
            Err(e) => return self.fail(&format!("control channel: {e}")),
        };
        let spec = serde_json::to_vec(&guest).unwrap_or_default();
        drop(guest);
        if let Err(e) = frame::write_frame(&mut w, frame::SPEC, &spec) {
            return self.fail(&format!("couldn't send the turn to the VM: {e}"));
        }
        *self.writer.lock().unwrap() = Some(w);
        if let Some(mut input) = stdin {
            let me = self.clone();
            std::thread::spawn(move || {
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    match input.read(&mut buf) {
                        Ok(0) | Err(_) => {
                            me.send(frame::STDIN_EOF, &[]);
                            break;
                        }
                        Ok(n) => {
                            if !me.send(frame::STDIN, &buf[..n]) {
                                break;
                            }
                        }
                    }
                }
            });
        } else {
            self.send(frame::STDIN_EOF, &[]);
        }
        let me = self.clone();
        std::thread::spawn(move || me.read_loop(sock, stdout, stderr));
    }

    fn read_loop(&self, mut sock: File, mut stdout: File, mut stderr: File) {
        let mut filter = self.tty.then(TerminalFilter::default);
        loop {
            match frame::read_frame(&mut sock) {
                Ok(Some((frame::STDOUT, p))) => {
                    let out = match filter.as_mut() {
                        Some(f) => f.feed(&p),
                        None => p,
                    };
                    let _ = stdout.write_all(&out);
                    let _ = stdout.flush();
                }
                Ok(Some((frame::STDERR, p))) => {
                    let _ = stderr.write_all(&p);
                    let _ = stderr.flush();
                }
                Ok(Some((frame::READY, _))) => {
                    self.ready_ms.store(self.t0.elapsed().as_millis() as u64, Ordering::SeqCst);
                    self.ready.store(true, Ordering::SeqCst);
                }
                Ok(Some((frame::EXIT, p))) => {
                    self.finish(frame::payload_i32(&p).unwrap_or(EXIT_VM_FAILED));
                    return;
                }
                Ok(Some((frame::ERROR, p))) => {
                    let _ = writeln!(stderr, "ligus-vmm: the Linux sandbox couldn't start the program: {}", String::from_utf8_lossy(&p));
                    self.finish(EXIT_VM_FAILED);
                    return;
                }
                // Anything else from the guest is ignored.
                Ok(Some(_)) => {}
                Ok(None) | Err(_) => {
                    let _ = writeln!(stderr, "ligus-vmm: the Linux sandbox stopped before the program finished");
                    self.finish(EXIT_VM_FAILED);
                    return;
                }
            }
        }
    }

    fn fail(&self, msg: &str) {
        eprintln!("ligus-vmm: {msg}");
        self.finish(EXIT_VM_FAILED);
    }

    /// Send a frame to the guest; false once the channel is gone.
    pub fn send(&self, kind: u8, payload: &[u8]) -> bool {
        let mut g = self.writer.lock().unwrap();
        match g.as_mut() {
            Some(w) => frame::write_frame(w, kind, payload).is_ok(),
            None => false,
        }
    }

    pub fn signal(&self, sig: i32) -> bool {
        self.send(frame::SIGNAL, &frame::i32_payload(sig))
    }

    /// A guest connection to the egress or MCP port: relay it to the host
    /// socket this session was given for that port (never one the guest
    /// names). False (refuse) when the turn has none.
    pub fn relay(target: Option<&PathBuf>, fd: OwnedFd) -> bool {
        Self::relay_capped(target, fd, &RELAYS)
    }

    /// [`Session::relay`] counting open relays in `open`: past
    /// [`MAX_RELAYS`] a new one is refused, so a guest can't use up this
    /// process's threads or file descriptors (or, through them, Ligus's).
    pub fn relay_capped(target: Option<&PathBuf>, fd: OwnedFd, open: &'static std::sync::atomic::AtomicUsize) -> bool {
        let Some(target) = target.cloned() else { return false };
        if open.fetch_add(1, Ordering::SeqCst) >= MAX_RELAYS {
            open.fetch_sub(1, Ordering::SeqCst);
            return false;
        }
        let spawned = std::thread::Builder::new().spawn(move || {
            if let Ok(host) = UnixStream::connect(&target) {
                splice(File::from(fd), host);
            }
            open.fetch_sub(1, Ordering::SeqCst);
        });
        if spawned.is_err() {
            open.fetch_sub(1, Ordering::SeqCst);
            return false;
        }
        true
    }
}

/// Wait for one of `max` slots in `dir` (an exclusive `flock` on
/// `slot-<n>.lock`) and keep it while the returned file is open. No dir or
/// `max` 0: no cap.
pub fn acquire_slot(dir: Option<&std::path::Path>, max: u32) -> std::io::Result<Option<File>> {
    let Some(dir) = dir.filter(|_| max > 0) else { return Ok(None) };
    std::fs::create_dir_all(dir)?;
    let mut waited = false;
    loop {
        for n in 0..max {
            let f = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(dir.join(format!("slot-{n}.lock")))?;
            if unsafe { libc::flock(std::os::fd::AsRawFd::as_raw_fd(&f), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                return Ok(Some(f));
            }
        }
        if !waited {
            eprintln!("ligus-vmm: {max} Linux sandbox VMs are already running on this Mac; waiting for one to finish");
            waited = true;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
}

/// What a guest program may send to the person's real terminal: text and
/// the cursor and colour sequences a terminal program needs, but no OSC
/// (title, clipboard, hyperlinks, colour queries), DCS, APC, PM or SOS
/// strings, whose replies or side effects reach past the program.
#[derive(Default)]
pub struct TerminalFilter {
    /// 0 text, 1 after ESC, 2 inside a string sequence, 3 ESC inside one.
    state: u8,
}

impl TerminalFilter {
    pub fn feed(&mut self, input: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(input.len());
        for &b in input {
            match (self.state, b) {
                (0, 0x1b) => self.state = 1,
                // C1 string introducers in 8-bit form.
                (0, 0x90 | 0x9d | 0x9e | 0x9f | 0x98) => self.state = 2,
                (0, _) => out.push(b),
                (1, b']' | b'P' | b'_' | b'^' | b'X') => self.state = 2,
                (1, _) => {
                    out.push(0x1b);
                    out.push(b);
                    self.state = 0;
                }
                (2, 0x07 | 0x9c) => self.state = 0,
                (2, 0x1b) => self.state = 3,
                (2, _) => {}
                (3, b'\\') => self.state = 0,
                (3, _) => self.state = 2,
                _ => self.state = 0,
            }
        }
        out
    }
}

/// Copy both ways until each side closes.
pub fn splice(guest: File, host: UnixStream) {
    let (Ok(mut g2), Ok(mut h2)) = (guest.try_clone(), host.try_clone()) else { return };
    let (mut g, mut h) = (guest, host);
    let t = std::thread::spawn(move || {
        let _ = std::io::copy(&mut h2, &mut g2);
        // Half-close toward the guest.
        unsafe { libc::shutdown(std::os::fd::AsRawFd::as_raw_fd(&g2), libc::SHUT_WR) };
    });
    let _ = std::io::copy(&mut g, &mut h);
    let _ = h.shutdown(std::net::Shutdown::Write);
    let _ = t.join();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    fn pair() -> (OwnedFd, UnixStream) {
        let (a, b) = UnixStream::pair().unwrap();
        (OwnedFd::from(a), b)
    }

    #[test]
    fn control_sends_spec_relays_output_and_exit() {
        let g = GuestTurn { protocol: crate::spec::PROTOCOL, program: "/bin/true".into(), proxy_token: "tok".into(), ..Default::default() };
        let s = Session::new(g, None, None);
        assert!(s.accept_control());
        assert!(!s.accept_control(), "a second control connection is refused");
        let (host_end, mut guest) = pair();
        let dir = std::env::temp_dir().join(format!("ligus-vmm-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = File::create(dir.join("out")).unwrap();
        let err = File::create(dir.join("err")).unwrap();
        s.run_control(host_end, None, out, err);
        let (k, p) = frame::read_frame(&mut guest).unwrap().unwrap();
        assert_eq!(k, frame::SPEC);
        let back: GuestTurn = serde_json::from_slice(&p).unwrap();
        assert_eq!(back.proxy_token, "tok");
        assert_eq!(frame::read_frame(&mut guest).unwrap().unwrap().0, frame::STDIN_EOF);
        frame::write_frame(&mut guest, frame::STDOUT, b"hi\n").unwrap();
        frame::write_frame(&mut guest, frame::STDERR, b"oops\n").unwrap();
        frame::write_frame(&mut guest, frame::EXIT, &frame::i32_payload(3)).unwrap();
        for _ in 0..200 {
            if s.finished() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(s.exit_code(), 3);
        assert_eq!(std::fs::read_to_string(dir.join("out")).unwrap(), "hi\n");
        assert_eq!(std::fs::read_to_string(dir.join("err")).unwrap(), "oops\n");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn guest_hangup_without_exit_is_a_failure() {
        let s = Session::new(GuestTurn::default(), None, None);
        let (host_end, guest) = pair();
        let dir = std::env::temp_dir().join(format!("ligus-vmm-test2-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        s.run_control(host_end, None, File::create(dir.join("o")).unwrap(), File::create(dir.join("e")).unwrap());
        drop(guest);
        for _ in 0..200 {
            if s.finished() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(s.exit_code(), EXIT_VM_FAILED);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn slots_cap_concurrent_vms() {
        let dir = std::env::temp_dir().join(format!("ligus-vmm-slots-{}", std::process::id()));
        let a = acquire_slot(Some(&dir), 1).unwrap();
        assert!(a.is_some());
        // The only slot is held: a second taker waits (checked from a thread).
        let d2 = dir.clone();
        let t = std::thread::spawn(move || acquire_slot(Some(&d2), 1).unwrap().is_some());
        std::thread::sleep(std::time::Duration::from_millis(400));
        assert!(!t.is_finished(), "a second VM must wait for the slot");
        drop(a);
        assert!(t.join().unwrap(), "and get it once the first is done");
        assert!(acquire_slot(None, 2).unwrap().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn terminal_filter_drops_string_sequences_only() {
        let mut f = TerminalFilter::default();
        let out = f.feed(b"a\x1b[1mb\x1b[0m\x1b]52;c;ZXZpbA==\x07c\x1b]0;title\x1b\\d\x1bP+q\x1b\\e");
        assert_eq!(out, b"a\x1b[1mb\x1b[0mcde".to_vec());
        // Split across frames.
        let mut f = TerminalFilter::default();
        let mut out = f.feed(b"x\x1b]8;;https://evil");
        out.extend(f.feed(b"\x07y"));
        assert_eq!(out, b"xy".to_vec());
    }

    #[test]
    fn relays_are_capped() {
        static OPEN: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!("ligus-vmm-cap-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("s");
        let _l = UnixListener::bind(&sock).unwrap();
        let mut keep = vec![];
        let accepted = (0..200)
            .filter(|_| {
                let (fd, g) = pair();
                keep.push(g);
                Session::relay_capped(Some(&sock), fd, &OPEN)
            })
            .count();
        assert!(accepted <= MAX_RELAYS, "accepted {accepted}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn relay_goes_only_to_the_configured_socket() {
        let (fd, _g) = pair();
        assert!(!Session::relay(None, fd), "no socket for the port: refused");
        let dir = std::env::temp_dir().join(format!("ligus-vmm-test3-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("s");
        let l = UnixListener::bind(&sock).unwrap();
        let (fd, mut g) = pair();
        assert!(Session::relay(Some(&sock), fd));
        let (mut h, _) = l.accept().unwrap();
        g.write_all(b"ping").unwrap();
        let mut buf = [0u8; 4];
        h.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"ping");
        h.write_all(b"pong").unwrap();
        g.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"pong");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
