//! `/init` in the Linux sandbox VM's initramfs (static, no dependencies but
//! libc). It mounts the read-only root image (erofs on `/dev/vda`) under a
//! RAM overlay, mounts the `ligus-runtime` share read-only at `/opt/ligus`,
//! switches root and execs `/opt/ligus/ligus __ligus-vm-guest`, which does
//! the rest as PID 1 (see `ligus_runtime::vm::guest`).
//!
//! Every failure is printed to the console and powers the VM off, which the
//! host reports as "the VM stopped before the program finished".

#[cfg(target_os = "linux")]
mod init {
    use std::ffi::CString;
    use std::ptr::null;

    fn c(s: &str) -> CString {
        CString::new(s).expect("no NUL in a fixed path")
    }

    fn mount(src: &str, dst: &str, fstype: &str, flags: libc::c_ulong, data: &str) -> Result<(), String> {
        let (s, d, t, o) = (c(src), c(dst), c(fstype), c(data));
        let r = unsafe { libc::mount(s.as_ptr(), d.as_ptr(), t.as_ptr(), flags, if data.is_empty() { null() } else { o.as_ptr().cast() }) };
        if r == 0 {
            Ok(())
        } else {
            Err(format!("mount {fstype} {src} on {dst}: {}", std::io::Error::last_os_error()))
        }
    }

    fn mkdir(p: &str) -> Result<(), String> {
        std::fs::create_dir_all(p).map_err(|e| format!("mkdir {p}: {e}"))
    }

    fn mv(src: &str, dst: &str) -> Result<(), String> {
        let (s, d) = (c(src), c(dst));
        if unsafe { libc::mount(s.as_ptr(), d.as_ptr(), null(), libc::MS_MOVE, null()) } == 0 {
            Ok(())
        } else {
            Err(format!("move {src} to {dst}: {}", std::io::Error::last_os_error()))
        }
    }

    pub fn run() -> Result<(), String> {
        const NOSUID: libc::c_ulong = libc::MS_NOSUID | libc::MS_NODEV;
        for d in ["/proc", "/sys", "/dev", "/lower", "/upper", "/newroot"] {
            mkdir(d)?;
        }
        mount("proc", "/proc", "proc", NOSUID | libc::MS_NOEXEC, "")?;
        mount("sysfs", "/sys", "sysfs", NOSUID | libc::MS_NOEXEC, "")?;
        mount("devtmpfs", "/dev", "devtmpfs", libc::MS_NOSUID, "mode=0755")?;
        mount("/dev/vda", "/lower", "erofs", libc::MS_RDONLY, "")?;
        mount("tmpfs", "/upper", "tmpfs", NOSUID, "mode=0755")?;
        mkdir("/upper/u")?;
        mkdir("/upper/w")?;
        mount("overlay", "/newroot", "overlay", 0, "lowerdir=/lower,upperdir=/upper/u,workdir=/upper/w")?;
        mkdir("/newroot/opt/ligus")?;
        mount("ligus-runtime", "/newroot/opt/ligus", "virtiofs", libc::MS_RDONLY | libc::MS_NODEV, "")?;
        for d in ["dev", "proc", "sys"] {
            mkdir(&format!("/newroot/{d}"))?;
            mv(&format!("/{d}"), &format!("/newroot/{d}"))?;
        }
        std::env::set_current_dir("/newroot").map_err(|e| format!("chdir /newroot: {e}"))?;
        mv(".", "/")?;
        let dot = c(".");
        if unsafe { libc::chroot(dot.as_ptr()) } != 0 {
            return Err(format!("chroot: {}", std::io::Error::last_os_error()));
        }
        std::env::set_current_dir("/").map_err(|e| format!("chdir /: {e}"))?;
        let prog = c("/opt/ligus/ligus");
        let argv = [c("ligus"), c("__ligus-vm-guest")];
        let argv_p: Vec<*const libc::c_char> = argv.iter().map(|a| a.as_ptr()).chain(std::iter::once(null())).collect();
        let envp = [c("PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")];
        let envp_p: Vec<*const libc::c_char> = envp.iter().map(|a| a.as_ptr()).chain(std::iter::once(null())).collect();
        unsafe { libc::execve(prog.as_ptr(), argv_p.as_ptr(), envp_p.as_ptr()) };
        Err(format!("exec /opt/ligus/ligus: {}", std::io::Error::last_os_error()))
    }

    pub fn die(msg: &str) -> ! {
        eprintln!("ligus-vm-init: {msg}");
        unsafe {
            libc::sync();
            libc::reboot(libc::RB_POWER_OFF);
        }
        loop {
            std::thread::park();
        }
    }
}

fn main() {
    #[cfg(target_os = "linux")]
    {
        if std::process::id() != 1 {
            eprintln!("ligus-vm-init is the Linux sandbox VM's init; it only runs as PID 1 inside that VM");
            std::process::exit(2);
        }
        if let Err(e) = init::run() {
            init::die(&e);
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        eprintln!("ligus-vm-init runs only as PID 1 inside the Linux sandbox VM");
        std::process::exit(2);
    }
}
