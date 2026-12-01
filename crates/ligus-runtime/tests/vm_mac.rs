//! The Linux sandbox VM on a real Mac: integration and security tests.
//!
//! GitHub's macOS runners are VMs themselves and can't start a VZ guest, so
//! these run on an Apple-silicon Mac, scripted by `scripts/vm-mac-tests.sh`
//! (which builds, signs and points them at a signed image). Without
//! `LIGUS_VM_TESTS=1` every test returns at once.
//!
//! Needs: `LIGUS_VM_TEST_IMAGE` (a dir with a signed image),
//! `LIGUS_VM_IMAGE_DEV_PUBKEY` (its key; debug builds only), `LIGUS_VMM` (a
//! `ligus-vmm` signed with the virtualization entitlement). The agy test also
//! needs `LIGUS_VM_TEST_AGY=1`, the network and an agy Linux build.
//!
//! The security tests are the threat table of the Linux sandbox's review:
//! V-sec-1 listeners, 2 egress, 3 macOS credentials, 4 read-only shares under
//! guest root, 5 `.git`, 6 other turns, 7 a tampered image, 8 resources,
//! plus the vsock surface, cancel, exit codes and the MCP relay.
#![cfg(all(target_os = "macos", target_arch = "aarch64"))]

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use ligus_core::sandbox::PathGrants;
use ligus_core::ModelProviderKind as K;
use ligus_runtime::executor::{self, canonical, prepare_with, with_turn_sync, ExecutorKind, HostKind, Purpose, SpawnSpec, TurnExecutor, TurnPolicy};
use ligus_runtime::vm::{self, spec};

fn enabled() -> bool {
    std::env::var("LIGUS_VM_TESTS").is_ok_and(|v| v == "1")
}

struct Env {
    base: PathBuf,
    vm_dir: PathBuf,
}

/// One data dir and installed image for the whole run.
fn env() -> &'static Env {
    static E: OnceLock<Env> = OnceLock::new();
    E.get_or_init(|| {
        let base = canonical(&tempfile::tempdir().unwrap().keep());
        let data = base.join("data");
        std::fs::create_dir_all(&data).unwrap();
        executor::configure_host(&data, &[], &[]);
        let vm_dir = vm::dir().unwrap();
        let src = PathBuf::from(std::env::var("LIGUS_VM_TEST_IMAGE").expect("LIGUS_VM_TEST_IMAGE"));
        vm::image::install_from_dir(&src, &vm_dir.join("image")).expect("install the test image");
        let settings = vm::VmSettings { enabled: true, memory_mib: Some(1024), max_concurrent: Some(4), ..Default::default() };
        vm::save_settings_in(&vm_dir, &settings).unwrap();
        // Every harness CLI is the guest's /bin/sh for these tests (an
        // absolute symlink resolves inside the guest).
        let bin = vm::tools::dir_in(&vm_dir).join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        for name in ["agy", "claude"] {
            let _ = std::os::unix::fs::symlink("/bin/sh", bin.join(name));
        }
        assert_eq!(vm::readiness_in(&vm_dir, &settings), vm::Readiness::Ready, "the test image must be ready");
        Env { base, vm_dir }
    })
}

fn exec(kind: ligus_core::ModelProviderKind) -> Arc<dyn TurnExecutor> {
    // Harnesses other than agy run here as the agent "other" (set to
    // linux-only by the test that uses it).
    let agent = (kind != K::Antigravity).then_some("other");
    let (e, note) = vm::executor_for(kind, agent).expect("executor");
    assert!(note.is_none());
    assert_eq!(e.kind(), ExecutorKind::LinuxVm);
    e
}

fn git(dir: &Path, args: &[&str]) {
    let ok = std::process::Command::new("git").arg("-C").arg(dir).args(["-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"]).args(args).status().unwrap().success();
    assert!(ok, "git {args:?}");
}

/// A main checkout (its `.git` a directory), with one commit.
fn main_checkout(name: &str) -> PathBuf {
    let wt = env().base.join("repos").join(name).join("main");
    if !wt.join(".git").exists() {
        std::fs::create_dir_all(&wt).unwrap();
        git(&wt, &["init", "-q", "-b", "main"]);
        std::fs::write(wt.join("README.md"), "hello\n").unwrap();
        git(&wt, &["add", "."]);
        git(&wt, &["commit", "-q", "-m", "init"]);
    }
    wt
}

/// A chat worktree of [`main_checkout`] (its `.git` a file), as Ligus cuts
/// one for every writing CLI turn.
fn worktree(name: &str) -> PathBuf {
    let main = main_checkout(name);
    let wt = env().base.join("repos").join(name).join("chat");
    if !wt.exists() {
        git(&main, &["worktree", "add", "-q", "-b", "chat", wt.to_str().unwrap()]);
    }
    wt
}

fn policy(writable: bool, local_servers: bool) -> TurnPolicy {
    let mut p = TurnPolicy::baseline(HostKind::Desktop);
    p.worktree_is_isolated = writable;
    p.grants = PathGrants { local_servers, ..Default::default() };
    p.shell_allowed = true;
    p
}

struct Out {
    code: i32,
    text: String,
    denials: Vec<String>,
}

/// One agent "turn" running `script` (sh) in the VM, through the real
/// prepare → confine → ligus-vmm path.
fn turn(kind: ligus_core::ModelProviderKind, wt: &Path, p: TurnPolicy, script: &str) -> Out {
    let e = exec(kind);
    let writes = p.worktree_is_isolated;
    with_turn_sync(p, || {
        let mut spec = SpawnSpec::new(Purpose::Agent(kind), "agy", ["-c", script]).cwd(Some(wt));
        spec.writes = Some(writes);
        let mut prep = prepare_with(&*e, spec).expect("prepare");
        let out = prep.command.output().expect("spawn ligus-vmm");
        let denials = prep.guard.egress_denials().iter().map(|h| h.to_string()).collect();
        drop(prep.guard);
        Out { code: out.status.code().unwrap_or(-1), text: format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)), denials }
    })
}

/// A bare run as guest root (no bubblewrap): what code that escaped the
/// sandbox inside the guest could do.
fn as_guest_root(shares: Vec<spec::Share>, script: &str) -> (i32, String) {
    guest_root_run(shares, script, None)
}

/// [`as_guest_root`], optionally through `script(1)` (a terminal on the
/// Mac side) with `input` typed into it.
fn guest_root_run(shares: Vec<spec::Share>, script: &str, tty_input: Option<&str>) -> (i32, String) {
    let image = vm::image::installed_in(&env().vm_dir.join("image")).unwrap();
    let scratch = env().base.join(format!("root-{}", std::process::id()));
    std::fs::create_dir_all(&scratch).unwrap();
    let mounts = shares.iter().map(|s| spec::Mount { tag: s.tag.clone(), guest: s.guest.clone(), read_only: s.read_only }).collect();
    let launch = spec::Launch {
        protocol: spec::PROTOCOL,
        kernel: image.kernel(),
        initrd: image.initrd(),
        rootfs: image.rootfs(),
        runtime_dir: image.runtime_dir(),
        tools_dir: None,
        cpus: 1,
        memory_mib: 512,
        shares,
        egress_socket: None,
        mcp_socket: None,
        console_log: Some(scratch.join("console.log")),
        boot_timeout_ms: 15_000,
        slots_dir: None,
        max_concurrent: 0,
        guest: spec::GuestTurn {
            protocol: spec::PROTOCOL,
            program: "/bin/sh".into(),
            args: vec!["-c".into(), script.into()],
            cwd: "/".into(),
            env: vec![("PATH".into(), "/usr/sbin:/usr/bin:/sbin:/bin".into())],
            mounts,
            plan: spec::GuestPlan { egress: "closed".into(), ..Default::default() },
            bare: true,
            ..Default::default()
        },
    };
    let f = scratch.join(format!("launch-{}.json", rand_id()));
    std::fs::write(&f, serde_json::to_vec(&launch).unwrap()).unwrap();
    let vmm = vm::vmm_path().unwrap();
    let out = match tty_input {
        None => std::process::Command::new(vmm).args(["run", "--launch"]).arg(&f).output().unwrap(),
        Some(input) => {
            let mut c = std::process::Command::new("/usr/bin/script")
                .arg("-q")
                .arg("/dev/null")
                .arg(vmm)
                .args(["run", "--launch"])
                .arg(&f)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            std::thread::sleep(Duration::from_millis(1500));
            c.stdin.as_mut().unwrap().write_all(input.as_bytes()).unwrap();
            c.wait_with_output().unwrap()
        }
    };
    (out.status.code().unwrap_or(-1), format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)))
}

fn rand_id() -> String {
    format!("{:x}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos())
}

#[test]
fn a_turn_runs_and_reports_its_exit_code() {
    if !enabled() {
        return;
    }
    let wt = worktree("basic");
    let o = turn(K::Antigravity, &wt, policy(true, false), "echo in-vm; uname -s; id -u; echo out > made-in-vm; exit 7");
    assert_eq!(o.code, 7, "{}", o.text);
    assert!(o.text.contains("in-vm") && o.text.contains("Linux"), "{}", o.text);
    assert!(o.text.contains("\n1000\n"), "the agent appears as uid 1000 inside its sandbox: {}", o.text);
    assert_eq!(std::fs::read_to_string(wt.join("made-in-vm")).unwrap(), "out\n", "the write lands in the Mac's worktree");
    let o = turn(K::Antigravity, &wt, policy(true, false), "kill -TERM $$");
    assert_eq!(o.code, 128 + 15, "{}", o.text);
}

/// V-sec-1: a listener the agent opens is on its own namespace's loopback,
/// inside a VM with no network device: nothing outside can reach it.
#[test]
fn vsec1_a_listener_is_reachable_from_nowhere_but_the_turn() {
    if !enabled() {
        return;
    }
    let wt = worktree("listen");
    let port = 47011;
    let script = format!(
        "ls /sys/class/net; python3 -c 'import socket,time\ns=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((\"0.0.0.0\", {port})); s.listen(); print(\"listening\", flush=True); time.sleep(4)'"
    );
    let probe = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(1800));
        let mut reached = Vec::new();
        for addr in [format!("127.0.0.1:{port}"), format!("[::1]:{port}")] {
            if let Ok(a) = addr.parse::<std::net::SocketAddr>() {
                if std::net::TcpStream::connect_timeout(&a, Duration::from_millis(500)).is_ok() {
                    reached.push(addr);
                }
            }
        }
        reached
    });
    let o = turn(K::Antigravity, &wt, policy(true, true), &script);
    assert!(o.text.contains("listening"), "the agent may listen on its own loopback: {}", o.text);
    let ifaces: Vec<&str> = o.text.lines().take_while(|l| !l.starts_with("listening")).collect();
    assert_eq!(ifaces, vec!["lo"], "the sandbox has only a loopback interface: {}", o.text);
    assert!(probe.join().unwrap().is_empty(), "the Mac reached the agent's listener");
}

/// V-sec-2: no way out but the proxy; the proxy's allow-list holds and its
/// refusals are recorded.
#[test]
fn vsec2_egress_goes_only_through_the_proxy() {
    if !enabled() {
        return;
    }
    let wt = worktree("egress");
    let script = r#"python3 - <<'PY'
import socket, os
def t(name, f):
    try:
        f(); print(name, "OPEN")
    except Exception as e:
        print(name, "blocked")
def raw(): socket.create_connection(("1.1.1.1", 443), timeout=3)
def udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2); s.sendto(b"x", ("8.8.8.8", 53)); s.recvfrom(10)
def dns(): socket.getaddrinfo("example.com", 443)
def unix():
    s = socket.socket(socket.AF_UNIX); s.connect("/run/ligus/egress.sock")
t("raw", raw); t("udp", udp); t("dns", dns); t("unix", unix)
from urllib.parse import urlsplit
import base64
u = urlsplit(os.environ["HTTPS_PROXY"])
auth = base64.b64encode(f"{u.username}:{u.password}".encode()).decode()
def connect(host):
    c = socket.create_connection(("127.0.0.1", u.port), timeout=15)
    c.sendall(f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\nProxy-Authorization: Basic {auth}\r\n\r\n".encode())
    return c.recv(64).split(b"\r\n")[0].decode()
print("allowed-host", connect("generativelanguage.googleapis.com"))
print("denied-host", connect("example.com"))
PY"#;
    let o = turn(K::Antigravity, &wt, policy(true, false), script);
    for w in ["raw blocked", "udp blocked", "dns blocked", "unix blocked"] {
        assert!(o.text.contains(w), "{w}: {}", o.text);
    }
    let line = o.text.lines().find(|l| l.starts_with("denied-host")).unwrap_or("");
    assert!(line.contains("denied-host HTTP/1.1") && !line.contains(" 200"), "a host off the allow-list was tunnelled: {}", o.text);
    assert!(o.denials.iter().any(|d| d.starts_with("example.com")), "refusal recorded: {:?} {}", o.denials, o.text);
    let ok = o.text.lines().find(|l| l.starts_with("allowed-host")).unwrap_or("");
    assert!(ok.contains(" 200"), "the allow-listed model host goes through: {}", o.text);
}

/// V-sec-3: nothing of the Mac's credentials exists in the guest.
#[test]
fn vsec3_no_macos_credentials_reach_the_guest() {
    if !enabled() {
        return;
    }
    let wt = worktree("creds");
    let home = std::env::var("HOME").unwrap();
    let script = format!(
        "for p in '{home}/Library/Keychains' '{home}/.ssh' '{home}/Library' /Library/Keychains; do test -e \"$p\" && echo PRESENT $p; done; \
         find / -xdev \\( -name '*.keychain' -o -name '*.keychain-db' \\) 2>/dev/null | head; echo HOME=$HOME; echo done"
    );
    let o = turn(K::Antigravity, &wt, policy(true, false), &script);
    assert!(o.text.contains("done"), "{}", o.text);
    assert!(!o.text.contains("PRESENT") && !o.text.contains(".keychain"), "{}", o.text);
    assert!(!o.text.contains(&format!("HOME={home}\n")), "the turn's HOME is its own: {}", o.text);
}

/// V-sec-4: a read-only share stays read-only even for guest root (the
/// Mac's file server enforces it), and for the agent.
#[test]
fn vsec4_read_only_shares_hold_under_guest_root() {
    if !enabled() {
        return;
    }
    let ro = env().base.join("ro-share");
    std::fs::create_dir_all(ro.join("sub")).unwrap();
    std::fs::write(ro.join("file"), "original").unwrap();
    let share = spec::Share { tag: "s0".into(), host: ro.clone(), guest: ro.clone(), read_only: true };
    let d = ro.display();
    let script = format!(
        "t() {{ if sh -c \"$2\" 2>/dev/null; then echo \"WROTE $1\"; else echo \"denied $1\"; fi; }}; \
         t create 'echo x > {d}/new'; t append 'echo x >> {d}/file'; t rm 'rm {d}/file'; t chmod 'chmod 777 {d}/file'; \
         t mkdir 'mkdir {d}/sub/x'; t remount 'mount -o remount,rw {d} && echo y > {d}/after'; \
         t fresh 'umount {d} && mount -t virtiofs -o rw s0 {d} && echo y > {d}/after2'; id -u"
    );
    let (code, out) = as_guest_root(vec![share], &script);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("\n0\n") || out.ends_with("0\n"), "ran as guest root: {out}");
    assert!(!out.contains("WROTE"), "guest root wrote a read-only share: {out}");
    assert_eq!(std::fs::read_to_string(ro.join("file")).unwrap(), "original");
    assert_eq!(std::fs::read_dir(&ro).unwrap().count(), 2);
    // A read-only turn: the agent can't write its worktree.
    let wt = main_checkout("ro-turn");
    let o = turn(K::Antigravity, &wt, policy(false, false), "echo x > README.md && echo WROTE; echo done");
    assert!(o.text.contains("done") && !o.text.contains("WROTE"), "{}", o.text);
}

/// V-sec-5: `.git` can't be changed by the agent; what guest root could do
/// through the worktree share is put back by the Mac after the turn; and a
/// writing turn never runs on a main checkout.
#[test]
fn vsec5_git_is_protected() {
    if !enabled() {
        return;
    }
    let wt = worktree("git");
    let main_git = wt.parent().unwrap().join("main/.git");
    let o = turn(
        K::Antigravity,
        &wt,
        policy(true, false),
        &format!("echo x > .git && echo WROTE-POINTER; echo evil > {g}/hooks/post-checkout && echo WROTE-HOOK; echo '[core]' >> {g}/config && echo WROTE-CONFIG; git status --short >/dev/null && echo GIT-WORKS; echo done", g = main_git.display()),
    );
    assert!(o.text.contains("done") && !o.text.contains("WROTE"), "{}", o.text);
    assert!(o.text.contains("GIT-WORKS"), "git works in a chat worktree: {}", o.text);
    assert!(!main_git.join("hooks/post-checkout").exists());
    // Guest root (no inner sandbox) under the same shares: the main git dir
    // is read-only for it too (the Mac enforces it); the pointer file is in
    // the worktree's share, so it can rewrite that ...
    let shares = vm::mapping::shares_for(&vm::mapping::RealFs, &plan_for(&wt)).unwrap();
    assert!(shares.iter().any(|s| s.guest == main_git && s.read_only), "{shares:?}");
    let before = vm::integrity::take(&wt, &[]);
    let (_, out) = as_guest_root(
        shares,
        &format!("echo evil > {g}/hooks/post-checkout && echo ROOT-WROTE-HOOK; printf 'gitdir: ./evil\\n' > {w}/.git && echo ROOT-WROTE-POINTER", g = main_git.display(), w = wt.display()),
    );
    assert!(!out.contains("ROOT-WROTE-HOOK") && !main_git.join("hooks/post-checkout").exists(), "{out}");
    assert!(out.contains("ROOT-WROTE-POINTER"), "expected the pointer to be writable as guest root: {out}");
    // ... which the Mac puts back when the turn ends (the turn's guard runs
    // exactly this around every writable VM turn).
    assert_eq!(vm::integrity::restore(&before).len(), 1);
    assert!(std::fs::read_to_string(wt.join(".git")).unwrap().contains("worktrees/chat"));
    // A writing turn on a main checkout is refused.
    let main = main_checkout("git-main");
    let e = exec(K::Antigravity);
    let r = with_turn_sync(policy(true, false), || {
        let mut spec = SpawnSpec::new(Purpose::Agent(K::Antigravity), "agy", ["-c", "true"]).cwd(Some(&main));
        spec.writes = Some(true);
        prepare_with(&*e, spec).map(|_| ())
    });
    assert!(r.unwrap_err().to_string().contains("chat worktree"));
}

fn plan_for(wt: &Path) -> executor::EnforcementPlan {
    let tmp = env().base.join("plan-tmp");
    std::fs::create_dir_all(&tmp).unwrap();
    executor::EnforcementPlan {
        purpose: Purpose::Agent(K::Antigravity),
        worktree: wt.to_path_buf(),
        worktree_writable: true,
        read_only: vec![wt.join(".git"), wt.join(".vscode")],
        deny_read: vec![],
        allow_read: vec![],
        home: None,
        home_read: vec![],
        write_extra: vec![],
        read_grants: vec![],
        tmp,
        egress: executor::EgressPlan::Closed,
        env: vec![],
        args: vec![],
        mcp: vec![],
        ligus_mcp_socket: None,
        gateway: None,
        local_servers: false,
    }
}

/// V-sec-6: another turn's scratch dir (its home, its sign-ins) isn't in
/// this turn's VM; only this turn's paths are mounted.
#[test]
fn vsec6_other_turns_are_not_visible() {
    if !enabled() {
        return;
    }
    let other = executor::turn_root().unwrap().join("other-turn-secret");
    std::fs::create_dir_all(&other).unwrap();
    std::fs::write(other.join("creds.json"), "SECRET").unwrap();
    let wt = worktree("others");
    let o = turn(K::Antigravity, &wt, policy(true, false), &format!("cat {}/creds.json 2>&1; grep virtiofs /proc/mounts | wc -l; echo done", other.display()));
    assert!(o.text.contains("done") && !o.text.contains("SECRET"), "{}", o.text);
    let _ = std::fs::remove_dir_all(&other);
}

/// V-sec-7: a tampered image is refused before boot, and agy is refused
/// rather than run anywhere else.
#[test]
fn vsec7_tampered_image_is_refused() {
    if !enabled() {
        return;
    }
    let copy = env().base.join("tampered-vm");
    let src = PathBuf::from(std::env::var("LIGUS_VM_TEST_IMAGE").unwrap());
    vm::image::install_from_dir(&src, &copy.join("image")).unwrap();
    let rootfs = copy.join("image").join(vm::image::ROOTFS);
    let mut f = std::fs::OpenOptions::new().read(true).write(true).open(&rootfs).unwrap();
    let mut b = [0u8; 1];
    f.read_exact(&mut b).unwrap();
    use std::io::Seek;
    f.seek(std::io::SeekFrom::Start(0)).unwrap();
    f.write_all(&[b[0] ^ 0xff]).unwrap();
    drop(f);
    assert!(vm::image::verify_installed(&copy.join("image")).is_err());
    let s = vm::VmSettings { enabled: true, ..Default::default() };
    // Same size: the cheap per-turn check goes by mtime too.
    match vm::readiness_in(&copy, &s) {
        vm::Readiness::Broken(why) => assert!(why.contains("changed"), "{why}"),
        r => panic!("a tampered image must not be ready: {r:?}"),
    }
    assert!(matches!(vm::choose_with(K::Antigravity, None, &s, &vm::readiness_in(&copy, &s)), vm::Choice::Refuse(_)));
}

/// V-sec-8: the VM gets the configured memory, not the Mac's.
#[test]
fn vsec8_memory_is_capped() {
    if !enabled() {
        return;
    }
    let wt = worktree("mem");
    let o = turn(K::Antigravity, &wt, policy(true, false), "awk '/MemTotal/ {print \"MEM\", $2}' /proc/meminfo || grep MemTotal /proc/meminfo");
    let kb: u64 = o.text.split_whitespace().skip_while(|w| *w != "MEM" && *w != "MemTotal:").nth(1).and_then(|v| v.parse().ok()).unwrap_or(u64::MAX);
    assert!(kb <= 1024 * 1024, "MemTotal {kb} kB over the 1024 MiB cap: {}", o.text);
}

/// The vsock surface: only the three fixed ports answer, and only one
/// control connection is taken.
#[test]
fn vsock_only_fixed_ports() {
    if !enabled() {
        return;
    }
    let script = r#"python3 - <<'PY'
import socket
for port in (22, 1024, 7003, 7000):
    s = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
    s.settimeout(3)
    try:
        s.connect((2, port))
        s.settimeout(1)
        try:
            d = s.recv(1)
            print(port, "open" if d else "closed")
        except socket.timeout:
            print(port, "open")
    except Exception as e:
        print(port, "refused")
PY"#;
    let (_, out) = as_guest_root(vec![], script);
    for p in ["22 refused", "1024 refused", "7003 refused"] {
        assert!(out.contains(p), "{p}: {out}");
    }
    assert!(!out.contains("7000 open"), "a second control connection was taken: {out}");
}

/// A terminal on the Mac becomes a terminal in the guest (the sign-in
/// sheet), and what's typed reaches the program; /dev/null stays /dev/null.
#[test]
fn stdin_mirrors_the_mac_side() {
    if !enabled() {
        return;
    }
    let (_, out) = guest_root_run(vec![], "test -t 0 && echo IS-TTY; read x; echo got-$x", Some("hello\n"));
    assert!(out.contains("IS-TTY") && out.contains("got-hello"), "{out}");
    let (_, out) = as_guest_root(vec![], "test -t 0 && echo IS-TTY; test -c /dev/stdin && readlink -f /dev/stdin");
    assert!(!out.contains("IS-TTY"), "{out}");
}

/// Stop: killing the turn's process group ends the VM at once.
#[test]
fn cancel_kills_the_vm() {
    if !enabled() {
        return;
    }
    let wt = worktree("cancel");
    let e = exec(K::Antigravity);
    with_turn_sync(policy(true, false), || {
        let spec = SpawnSpec::new(Purpose::Agent(K::Antigravity), "agy", ["-c", "sleep 60"]).cwd(Some(&wt));
        let mut prep = prepare_with(&*e, spec).unwrap();
        let mut child = prep.command.spawn().unwrap();
        std::thread::sleep(Duration::from_millis(1500));
        let t = Instant::now();
        unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
        let _ = child.wait();
        assert!(t.elapsed() < Duration::from_secs(3));
        drop(prep.guard);
    });
    // And a polite stop: SIGTERM reaches the program in the guest.
    with_turn_sync(policy(true, false), || {
        let spec = SpawnSpec::new(Purpose::Agent(K::Antigravity), "agy", ["-c", "trap 'echo got-term; exit 3' TERM; sleep 60 & wait"]).cwd(Some(&wt));
        let mut prep = prepare_with(&*e, spec).unwrap();
        let child = prep.command.stdout(std::process::Stdio::piped()).spawn().unwrap();
        std::thread::sleep(Duration::from_millis(1500));
        unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
        let t = Instant::now();
        let out = child.wait_with_output().unwrap();
        // The program and bubblewrap both get it; the turn ends either way.
        assert!(t.elapsed() < Duration::from_secs(6), "{out:?}");
        assert!(matches!(out.status.code(), Some(3) | Some(143)), "{out:?}");
        drop(prep.guard);
    });
}

/// The turn's Ligus MCP socket is reached from inside the sandbox through
/// the helper's loopback forwarder, over vsock, and nothing else is.
#[test]
fn mcp_socket_is_relayed() {
    if !enabled() {
        return;
    }
    let dir = env().base.join(format!("mcp-{}", rand_id()));
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("s");
    let l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    std::thread::spawn(move || {
        for c in l.incoming().flatten() {
            let mut c = c;
            let mut b = [0u8; 4];
            if c.read_exact(&mut b).is_ok() {
                let _ = c.write_all(b"pong");
            }
        }
    });
    let wt = worktree("mcp");
    let mut p = policy(true, false);
    p.ligus_mcp_socket = Some(sock);
    let o = turn(K::Antigravity, &wt, p, "python3 -c 'import socket,os; c=socket.create_connection((\"127.0.0.1\", 29417)); c.sendall(b\"ping\"); print(\"MCP\", c.recv(4), os.environ.get(\"LIGUS_MCP_TCP\"))'");
    assert!(o.text.contains("MCP b'pong' 127.0.0.1:29417"), "{}", o.text);
}

/// agy's VM-only state goes into the turn's home and comes back.
#[test]
fn agy_state_round_trips() {
    if !enabled() {
        return;
    }
    let wt = worktree("state");
    let o = turn(K::Antigravity, &wt, policy(true, false), "mkdir -p $HOME/.gemini/antigravity-cli && echo token > $HOME/.gemini/antigravity-cli/t.json && echo ok");
    assert!(o.text.contains("ok"), "{}", o.text);
    let kept = vm::state::home_in(&env().vm_dir, K::Antigravity).join(".gemini/antigravity-cli/t.json");
    assert_eq!(std::fs::read_to_string(kept).unwrap(), "token\n");
    let o = turn(K::Antigravity, &wt, policy(true, false), "cat $HOME/.gemini/antigravity-cli/t.json");
    assert!(o.text.contains("token"), "{}", o.text);
    // Another harness never sees it.
    let mut s = vm::load_settings_in(&env().vm_dir);
    s.agents.insert("other".into(), vm::RunIn::LinuxOnly);
    vm::save_settings_in(&env().vm_dir, &s).unwrap();
    let o = turn(K::ClaudeCode, &wt, policy(true, false), "ls $HOME/.gemini/antigravity-cli/t.json 2>&1; echo done");
    assert!(o.text.contains("No such file"), "{}", o.text);
}

/// Real agy: it starts in the VM, reaches Google through the proxy and asks
/// for a sign-in (nothing is signed in here).
#[test]
fn agy_reaches_its_sign_in_through_the_proxy() {
    if !enabled() || std::env::var("LIGUS_VM_TEST_AGY").ok().as_deref() != Some("1") {
        return;
    }
    let real = env().base.join("agy-vm");
    vm::save_settings_in(&real, &vm::VmSettings { enabled: true, ..Default::default() }).unwrap();
    let v = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(vm::tools::install_agy(&real, &|_, _| {})).unwrap();
    assert!(vm::tools::installed_in(&real, "agy").is_some());
    let bin = vm::tools::dir_in(&env().vm_dir).join("bin");
    let _ = std::fs::remove_file(bin.join("agy"));
    std::fs::create_dir_all(vm::tools::dir_in(&env().vm_dir).join("agy")).unwrap();
    let dst = vm::tools::dir_in(&env().vm_dir).join("agy").join(&v);
    std::fs::rename(vm::tools::dir_in(&real).join("agy").join(&v), &dst).unwrap();
    std::os::unix::fs::symlink(format!("../agy/{v}/agy"), bin.join("agy")).unwrap();
    let wt = worktree("agy");
    let e = exec(K::Antigravity);
    let o = with_turn_sync(policy(true, true), || {
        let spec = SpawnSpec::new(Purpose::Agent(K::Antigravity), "agy", ["--output-format", "stream-json", "--print", "hi"]).cwd(Some(&wt));
        let mut prep = prepare_with(&*e, spec).unwrap();
        let out = prep.command.stdin(std::process::Stdio::null()).output().unwrap();
        drop(prep.guard);
        format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
    });
    assert!(o.contains("accounts.google.com"), "agy didn't reach its sign-in: {o}");
    std::fs::remove_file(bin.join("agy")).unwrap();
    std::os::unix::fs::symlink("/bin/sh", bin.join("agy")).unwrap();
}
