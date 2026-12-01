//! `ligus-vmm`: runs one Ligus agent turn in a Linux microVM on Apple's
//! Virtualization.framework. Ligus starts it per turn (the `LinuxVm` turn
//! executor); it is not meant to be run by hand.
//!
//! The VM has no network device. Its only ways out are virtiofs shares the
//! host chose (read-only ones enforced by the host's file server) and three
//! fixed vsock ports: the control channel (the program's stdio, signals and
//! exit code), the turn's egress proxy and the turn's Ligus MCP socket.
//! Nothing the guest sends names a host path.

#[path = "../../ligus-runtime/src/vm/frame.rs"]
#[allow(dead_code)]
mod frame;
#[path = "../../ligus-runtime/src/vm/spec.rs"]
#[allow(dead_code)]
mod spec;

#[cfg(unix)]
mod control;
#[cfg(target_os = "macos")]
mod vz;

use std::path::PathBuf;

const HELP: &str = "\
ligus-vmm: run one Ligus agent turn in a Linux microVM (Apple Virtualization.framework)

Ligus starts this helper for every turn that runs in the Linux sandbox on a
Mac; you don't need to run it yourself. To set the sandbox up, see
`ligus sandbox vm --help`.

USAGE:
    ligus-vmm run --launch <FILE>
    ligus-vmm --version
    ligus-vmm --help

COMMANDS:
    run         Boot the VM described by <FILE>, run the turn's program in it
                and exit with the program's exit code. <FILE> is the launch
                spec Ligus writes for the turn (JSON); it is deleted once read.

ENVIRONMENT:
    LIGUS_SANDBOX_PROXY_TOKEN
                The turn's egress proxy token, passed to the guest over the
                control channel (removed from this process's environment).
    LIGUS_VMM_TIMING
                Set: print `ligus-vmm: ready after N ms` on stderr at the end
                (the time from start to the guest starting the program).

SIGNALS:
    SIGTERM, SIGINT, SIGHUP are forwarded to the program in the guest; a
    second one (or 5 seconds without an exit) stops the VM. SIGKILL ends this
    process and the VM with it.

EXIT CODES:
    the program's exit code (128 + N when signal N ended it), or
    125  the VM couldn't start or stopped before the program finished
    2    bad usage

REQUIREMENTS:
    macOS 13 or later on Apple silicon; this binary must be signed with the
    com.apple.security.virtualization entitlement.
";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args.first().map(String::as_str) {
        Some("--help") | Some("-h") | Some("help") | None => {
            print!("{HELP}");
            if args.is_empty() { 2 } else { 0 }
        }
        Some("--version") | Some("-V") => {
            println!("ligus-vmm {} (protocol {})", env!("CARGO_PKG_VERSION"), spec::PROTOCOL);
            0
        }
        Some("run") => match parse_run(&args[1..]) {
            Ok(launch) => run(launch),
            Err(e) => {
                eprintln!("ligus-vmm: {e}\n\n{HELP}");
                2
            }
        },
        Some(other) => {
            eprintln!("ligus-vmm: unknown command {other:?} (try --help)");
            2
        }
    };
    std::process::exit(code);
}

fn parse_run(args: &[String]) -> Result<PathBuf, String> {
    let mut launch = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--launch" => launch = Some(PathBuf::from(it.next().ok_or("--launch needs a file")?)),
            other => return Err(format!("unknown option {other:?}")),
        }
    }
    launch.ok_or_else(|| "run needs --launch <FILE>".to_string())
}

#[cfg(not(unix))]
fn run(_path: PathBuf) -> i32 {
    eprintln!("ligus-vmm: the Linux sandbox VM runs only on macOS");
    125
}

#[cfg(unix)]
fn read_launch(path: &std::path::Path) -> Result<spec::Launch, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("can't read the launch spec {}: {e}", path.display()))?;
    let _ = std::fs::remove_file(path);
    let mut l: spec::Launch = serde_json::from_slice(&bytes).map_err(|e| format!("bad launch spec: {e}"))?;
    if l.protocol != spec::PROTOCOL || l.guest.protocol != spec::PROTOCOL {
        return Err(format!("launch spec protocol {} isn't this ligus-vmm's ({})", l.protocol, spec::PROTOCOL));
    }
    l.guest.proxy_token = std::env::var(control::PROXY_TOKEN_ENV).unwrap_or_default();
    // SAFETY (edition 2021): single-threaded here, before any thread starts.
    std::env::remove_var(control::PROXY_TOKEN_ENV);
    let (mode, size) = stdin_mode();
    l.guest.stdin = mode.into();
    l.guest.tty_size = size;
    l.guest.epoch_ms = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0);
    Ok(l)
}

/// What this process's stdin is: a terminal (with its size), `/dev/null`
/// or anything else ("pipe"). The guest gives the program the same kind.
#[cfg(unix)]
fn stdin_mode() -> (&'static str, Option<(u16, u16)>) {
    unsafe {
        if libc::isatty(0) == 1 {
            let mut ws: libc::winsize = std::mem::zeroed();
            let size = (libc::ioctl(0, libc::TIOCGWINSZ, &mut ws) == 0 && ws.ws_row > 0).then_some((ws.ws_row, ws.ws_col));
            return ("tty", size);
        }
        let (mut a, mut b): (libc::stat, libc::stat) = (std::mem::zeroed(), std::mem::zeroed());
        if libc::fstat(0, &mut a) == 0 && libc::stat(c"/dev/null".as_ptr(), &mut b) == 0 && (a.st_mode & libc::S_IFMT) == libc::S_IFCHR && a.st_rdev == b.st_rdev {
            return ("null", None);
        }
    }
    ("pipe", None)
}

/// The terminal in raw mode while the guest's pseudo-terminal drives it
/// (restored on drop).
#[cfg(unix)]
struct RawTerminal(libc::termios);

#[cfg(unix)]
impl RawTerminal {
    fn enable() -> Option<Self> {
        unsafe {
            let mut t: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(0, &mut t) != 0 {
                return None;
            }
            let saved = t;
            libc::cfmakeraw(&mut t);
            // Keep output processing: the guest's pty already sends \r\n.
            t.c_oflag = saved.c_oflag;
            libc::tcsetattr(0, libc::TCSANOW, &t);
            Some(RawTerminal(saved))
        }
    }
}

#[cfg(unix)]
impl Drop for RawTerminal {
    fn drop(&mut self) {
        unsafe { libc::tcsetattr(0, libc::TCSANOW, &self.0) };
    }
}

#[cfg(unix)]
fn run(path: PathBuf) -> i32 {
    let launch = match read_launch(&path) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("ligus-vmm: {e}");
            return 2;
        }
    };
    // Hold a concurrency slot for the life of this process (the lock goes
    // with it, however it ends). Ctrl-C still works while waiting for one:
    // the terminal goes raw only after.
    let _slot = match control::acquire_slot(launch.slots_dir.as_deref(), launch.max_concurrent) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("ligus-vmm: {e}");
            return control::EXIT_VM_FAILED;
        }
    };
    let _raw = (launch.guest.stdin == "tty").then(RawTerminal::enable).flatten();
    #[cfg(target_os = "macos")]
    {
        vz::run(launch)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = launch;
        eprintln!("ligus-vmm: the Linux sandbox VM runs only on macOS");
        control::EXIT_VM_FAILED
    }
}
