//! The VM itself, on Virtualization.framework. Everything VZ is called on
//! the main thread (the VM's queue is the main queue), which runs the main
//! run loop until the turn ends.

use std::cell::OnceCell;
use std::fs::File;
use std::os::fd::{FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use block2::RcBlock;
use objc2::rc::Retained;
use objc2::runtime::ProtocolObject;
use objc2::{define_class, msg_send, AnyThread, DefinedClass};
use objc2_foundation::{NSArray, NSDate, NSError, NSFileHandle, NSObject, NSObjectProtocol, NSRunLoop, NSString, NSURL};
use objc2_virtualization::*;

use crate::control::{Session, EXIT_VM_FAILED};
use crate::spec::{self, Launch};

/// The kernel command line. The initramfs's `/init` (ligus-vm-init) does
/// the rest; `panic=-1` turns a guest kernel panic into a reboot, which
/// VZ reports as a stop.
const CMDLINE: &str = "console=hvc0 quiet loglevel=3 panic=-1 init=/init";

static SIGNALLED: AtomicI32 = AtomicI32::new(0);

extern "C" fn on_signal(sig: libc::c_int) {
    SIGNALLED.store(sig, Ordering::SeqCst);
}

fn url(p: &std::path::Path) -> Retained<NSURL> {
    NSURL::fileURLWithPath(&NSString::from_str(&p.to_string_lossy()))
}

fn err_text(e: &NSError) -> String {
    e.localizedDescription().to_string()
}

struct ListenerIvars {
    session: Arc<Session>,
}

define_class!(
    // SAFETY: NSObject has no subclassing requirements; no Drop impl.
    #[unsafe(super(NSObject))]
    #[name = "LigusVmmVsockListener"]
    #[ivars = ListenerIvars]
    struct Listener;

    unsafe impl NSObjectProtocol for Listener {}

    unsafe impl VZVirtioSocketListenerDelegate for Listener {
        #[unsafe(method(listener:shouldAcceptNewConnection:fromSocketDevice:))]
        fn should_accept(&self, _l: &VZVirtioSocketListener, conn: &VZVirtioSocketConnection, _d: &VZVirtioSocketDevice) -> bool {
            accept(&self.ivars().session, conn)
        }
    }
);

fn accept(s: &Arc<Session>, conn: &VZVirtioSocketConnection) -> bool {
    let port = unsafe { conn.destinationPort() };
    // The connection object owns its descriptor and closes it when
    // released; keep our own duplicate.
    let fd = unsafe { libc::dup(conn.fileDescriptor()) };
    if fd < 0 {
        return false;
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    match port {
        spec::PORT_CONTROL => {
            if !s.accept_control() {
                return false;
            }
            let stdin = dup_file(0);
            let (Some(out), Some(err)) = (dup_file(1), dup_file(2)) else { return false };
            s.run_control(fd, stdin, out, err);
            true
        }
        spec::PORT_EGRESS => Session::relay(s.egress_socket.as_ref(), fd),
        spec::PORT_MCP => Session::relay(s.mcp_socket.as_ref(), fd),
        _ => false,
    }
}

impl Listener {
    fn new(session: Arc<Session>) -> Retained<Self> {
        let this = Self::alloc().set_ivars(ListenerIvars { session });
        unsafe { msg_send![super(this), init] }
    }
}

fn dup_file(fd: i32) -> Option<File> {
    let d = unsafe { libc::dup(fd) };
    (d >= 0).then(|| unsafe { File::from_raw_fd(d) })
}

/// The guest console (written by guest root, so untrusted and unbounded):
/// this VM's own log file, truncated, keeping at most [`CONSOLE_CAP`] bytes;
/// the rest is read and dropped. Returns the pipe's write end for VZ.
const CONSOLE_CAP: u64 = 1 << 20;

fn console_pipe(path: &std::path::Path) -> std::io::Result<i32> {
    use std::io::{Read, Write};
    let mut out = std::fs::OpenOptions::new().create(true).write(true).truncate(true).open(path)?;
    let mut fds = [0i32; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut r = unsafe { File::from_raw_fd(fds[0]) };
    std::thread::spawn(move || {
        let mut written = 0u64;
        let mut buf = [0u8; 8192];
        while let Ok(n) = r.read(&mut buf) {
            if n == 0 {
                break;
            }
            let keep = (CONSOLE_CAP.saturating_sub(written) as usize).min(n);
            if keep > 0 {
                let _ = out.write_all(&buf[..keep]);
                written += keep as u64;
            }
        }
    });
    Ok(fds[1])
}

fn file_handle(fd: i32) -> Retained<NSFileHandle> {
    NSFileHandle::initWithFileDescriptor_closeOnDealloc(NSFileHandle::alloc(), fd, true)
}

fn configure(l: &Launch) -> Result<Retained<VZVirtualMachineConfiguration>, String> {
    unsafe {
        let boot = VZLinuxBootLoader::initWithKernelURL(VZLinuxBootLoader::alloc(), &url(&l.kernel));
        boot.setInitialRamdiskURL(Some(&url(&l.initrd)));
        boot.setCommandLine(&NSString::from_str(CMDLINE));

        let cfg = VZVirtualMachineConfiguration::new();
        cfg.setBootLoader(Some(&boot));
        let cpus = (l.cpus as usize).clamp(VZVirtualMachineConfiguration::minimumAllowedCPUCount(), VZVirtualMachineConfiguration::maximumAllowedCPUCount());
        cfg.setCPUCount(cpus);
        let mem = (l.memory_mib * 1024 * 1024).clamp(VZVirtualMachineConfiguration::minimumAllowedMemorySize(), VZVirtualMachineConfiguration::maximumAllowedMemorySize());
        cfg.setMemorySize(mem);

        // Console: guest output to the log file (or nowhere); no input.
        let devnull = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR);
        let out_fd = match &l.console_log {
            Some(p) => console_pipe(p).map_err(|e| format!("console log {}: {e}", p.display()))?,
            None => libc::dup(devnull),
        };
        let att = VZFileHandleSerialPortAttachment::initWithFileHandleForReading_fileHandleForWriting(
            VZFileHandleSerialPortAttachment::alloc(),
            Some(&file_handle(devnull)),
            Some(&file_handle(out_fd)),
        );
        let serial = VZVirtioConsoleDeviceSerialPortConfiguration::new();
        serial.setAttachment(Some(&att));
        cfg.setSerialPorts(&NSArray::from_retained_slice(&[Retained::into_super(serial)]));

        cfg.setEntropyDevices(&NSArray::from_retained_slice(&[Retained::into_super(VZVirtioEntropyDeviceConfiguration::new())]));
        cfg.setSocketDevices(&NSArray::from_retained_slice(&[Retained::into_super(VZVirtioSocketDeviceConfiguration::new())]));
        // No network device: setNetworkDevices is never called.

        let disk = VZDiskImageStorageDeviceAttachment::initWithURL_readOnly_error(VZDiskImageStorageDeviceAttachment::alloc(), &url(&l.rootfs), true)
            .map_err(|e| format!("root image {}: {}", l.rootfs.display(), err_text(&e)))?;
        let blk = VZVirtioBlockDeviceConfiguration::initWithAttachment(VZVirtioBlockDeviceConfiguration::alloc(), &disk);
        cfg.setStorageDevices(&NSArray::from_retained_slice(&[Retained::into_super(blk)]));

        let mut fs = Vec::new();
        let mut add = |tag: &str, host: &std::path::Path, ro: bool| -> Result<(), String> {
            VZVirtioFileSystemDeviceConfiguration::validateTag_error(&NSString::from_str(tag)).map_err(|e| format!("share tag {tag}: {}", err_text(&e)))?;
            let dir = VZSharedDirectory::initWithURL_readOnly(VZSharedDirectory::alloc(), &url(host), ro);
            let share = VZSingleDirectoryShare::initWithDirectory(VZSingleDirectoryShare::alloc(), &dir);
            let dev = VZVirtioFileSystemDeviceConfiguration::initWithTag(VZVirtioFileSystemDeviceConfiguration::alloc(), &NSString::from_str(tag));
            dev.setShare(Some(&share));
            fs.push(Retained::into_super(dev));
            Ok(())
        };
        add(spec::RUNTIME_TAG, &l.runtime_dir, true)?;
        if let Some(t) = &l.tools_dir {
            add(spec::TOOLS_TAG, t, true)?;
        }
        for s in &l.shares {
            if !s.host.is_dir() {
                return Err(format!("{} isn't a directory", s.host.display()));
            }
            add(&s.tag, &s.host, s.read_only)?;
        }
        cfg.setDirectorySharingDevices(&NSArray::from_retained_slice(&fs));

        cfg.validateWithError().map_err(|e| format!("invalid VM configuration: {}", err_text(&e)))?;
        Ok(cfg)
    }
}

pub fn run(l: Launch) -> i32 {
    unsafe {
        for s in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
            libc::signal(s, on_signal as *const () as libc::sighandler_t);
        }
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
    if !unsafe { VZVirtualMachine::isSupported() } {
        eprintln!("ligus-vmm: this Mac can't run virtual machines (Virtualization.framework reports it unsupported)");
        return EXIT_VM_FAILED;
    }
    let cfg = match configure(&l) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("ligus-vmm: {e}");
            return EXIT_VM_FAILED;
        }
    };
    let session = Session::new(l.guest.clone(), l.egress_socket.clone(), l.mcp_socket.clone());
    let vm = unsafe { VZVirtualMachine::initWithConfiguration(VZVirtualMachine::alloc(), &cfg) };
    let listener_obj = Listener::new(session.clone());
    let start_err: Arc<std::sync::Mutex<Option<String>>> = Default::default();
    let started = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let keep: OnceCell<Retained<VZVirtioSocketListener>> = OnceCell::new();
    {
        let (se, st) = (start_err.clone(), started.clone());
        let block = RcBlock::new(move |err: *mut NSError| {
            if let Some(e) = unsafe { err.as_ref() } {
                *se.lock().unwrap() = Some(err_text(e));
            }
            st.store(true, Ordering::SeqCst);
        });
        unsafe {
            // Listeners before start, so the guest's first connect finds them.
            let devs = vm.socketDevices();
            let Some(dev) = devs.firstObject() else {
                eprintln!("ligus-vmm: the VM has no vsock device");
                return EXIT_VM_FAILED;
            };
            let Ok(dev) = dev.downcast::<VZVirtioSocketDevice>() else {
                eprintln!("ligus-vmm: unexpected socket device");
                return EXIT_VM_FAILED;
            };
            let listener = VZVirtioSocketListener::new();
            listener.setDelegate(Some(ProtocolObject::from_ref(&*listener_obj)));
            for port in [spec::PORT_CONTROL, spec::PORT_EGRESS, spec::PORT_MCP] {
                dev.setSocketListener_forPort(&listener, port);
            }
            let _ = keep.set(listener);
            vm.startWithCompletionHandler(&block);
        }
    }
    let rl = NSRunLoop::mainRunLoop();
    let tick = || rl.runUntilDate(&NSDate::dateWithTimeIntervalSinceNow(0.01));
    let t0 = Instant::now();
    let boot_timeout = Duration::from_millis(l.boot_timeout_ms.max(1000));
    let mut signalled_at: Option<Instant> = None;
    let mut forwarded = 0;
    loop {
        tick();
        if let Some(e) = start_err.lock().unwrap().take() {
            eprintln!("ligus-vmm: the VM didn't start: {e}");
            return EXIT_VM_FAILED;
        }
        if session.finished() {
            break;
        }
        let state = unsafe { vm.state() };
        if started.load(Ordering::SeqCst) && (state == VZVirtualMachineState::Stopped || state == VZVirtualMachineState::Error) {
            if !session.finished() {
                eprintln!("ligus-vmm: the VM stopped before the program finished{}", console_hint(&l));
            }
            break;
        }
        if !session.connected() && t0.elapsed() > boot_timeout {
            eprintln!("ligus-vmm: the VM didn't come up within {} ms{}", boot_timeout.as_millis(), console_hint(&l));
            return EXIT_VM_FAILED;
        }
        let sig = SIGNALLED.swap(0, Ordering::SeqCst);
        if sig != 0 {
            forwarded += 1;
            if forwarded == 1 && session.signal(sig) {
                signalled_at = Some(Instant::now());
            } else {
                break;
            }
        }
        if signalled_at.is_some_and(|t| t.elapsed() > Duration::from_secs(5)) {
            break;
        }
    }
    let code = session.exit_code();
    // `ligus sandbox vm doctor` reads the boot time from here.
    if std::env::var_os("LIGUS_VMM_TIMING").is_some() {
        if let Some(ms) = session.ready_ms() {
            eprintln!("ligus-vmm: ready after {ms} ms");
        }
    }
    // The guest powers itself off after reporting; give it a moment so its
    // last writes to the shares are flushed, then stop it regardless.
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline && unsafe { vm.state() } != VZVirtualMachineState::Stopped {
        tick();
    }
    if unsafe { vm.state() } != VZVirtualMachineState::Stopped && unsafe { vm.canStop() } {
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let d = done.clone();
        let block = RcBlock::new(move |_e: *mut NSError| d.store(true, Ordering::SeqCst));
        unsafe { vm.stopWithCompletionHandler(&block) };
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline && !done.load(Ordering::SeqCst) {
            tick();
        }
    }
    code
}

fn console_hint(l: &Launch) -> String {
    match &l.console_log {
        Some(p) => format!(" (guest console: {})", p.display()),
        None => String::new(),
    }
}
