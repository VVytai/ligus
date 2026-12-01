//! `ligus sandbox vm …`: the Linux sandbox on a Mac (agent turns in a
//! per-turn Linux microVM; see `ligus_runtime::vm`). Device-local: every
//! command reads and writes `<data dir>/vm/` on this Mac only.
//!
//! - `status` — on or off, ready or why not, the image, agy's Linux build
//!   and sign-in, the last boot time or failure, and per-agent "run in".
//! - `enable` — download and verify the image (or `--from DIR`), install
//!   agy's Linux build (unless `--no-agy`), turn the tier on and boot it
//!   once (the self-test). Idempotent.
//! - `disable` — turn it off (`--purge` also removes the image, the Linux
//!   builds and the VM sign-ins).
//! - `update` — fetch this Ligus version's image again, and agy's latest.
//! - `doctor` — verify every hash and the signature, then boot and run the
//!   sandboxed self-test.
//! - `tools [CLI [--from FILE] [--version V] | --remove CLI]` — list, install
//!   or add a harness's Linux arm64 build.
//! - `signin agy [--forget]` — the one-time agy sign-in inside the sandbox.
//! - `run-in AGENT mac|linux|linux-only` — where an agent runs on this Mac.

use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Result};
use ligus_runtime::checks::{Check, Report};
use ligus_runtime::vm::{self, Readiness, RunIn};
use serde_json::{json, Value};

use crate::help::usage_error;
use crate::problem::{Problem, EXIT_FIXABLE, EXIT_HUMAN};

pub const SCHEMA: &str = "ligus.sandbox-vm.v1";
const USAGE: &str = "usage: ligus sandbox vm status | enable [--from DIR] [--no-agy] [--cpus N] [--memory-mib N] [--max-concurrent N] | disable [--purge] | update [--from DIR] | doctor | tools [CLI [--from FILE] [--version V] | --remove CLI] | signin agy [--forget] | run-in AGENT mac|linux|linux-only";

fn fixable(msg: impl Into<String>, fix: impl Into<String>) -> anyhow::Error {
    anyhow::Error::new(Problem { exit: EXIT_FIXABLE, code: "precondition", message: msg.into(), fix: Some(fix.into()) })
}

fn vm_dir() -> Result<PathBuf> {
    vm::dir().ok_or_else(|| anyhow!("no data dir for the Linux sandbox"))
}

/// A resolver from an agent's name (or id) to its id, given by the caller
/// (it needs the workspace).
pub type AgentResolver<'a> = &'a dyn Fn(&str) -> Result<String>;

struct Args<'a> {
    words: Vec<&'a str>,
    rest: &'a [String],
}

impl<'a> Args<'a> {
    fn new(rest: &'a [String]) -> Self {
        let mut words = Vec::new();
        let mut it = rest.iter().peekable();
        while let Some(a) = it.next() {
            if a.starts_with("--") {
                if VALUE_FLAGS.contains(&a.as_str()) {
                    it.next();
                }
                continue;
            }
            words.push(a.as_str());
        }
        Args { words, rest }
    }
    fn has(&self, f: &str) -> bool {
        self.rest.iter().any(|a| a == f)
    }
    fn val(&self, f: &str) -> Option<&'a str> {
        self.rest.iter().position(|a| a == f).and_then(|i| self.rest.get(i + 1)).map(String::as_str)
    }
}

const VALUE_FLAGS: &[&str] = &["--from", "--version", "--remove", "--cpus", "--memory-mib", "--max-concurrent"];

pub fn cmd(rest: &[String], resolve: AgentResolver<'_>) -> Result<()> {
    let a = Args::new(rest);
    match a.words.first().copied() {
        Some("vm") => cmd_vm(&a.words[1..], &a, resolve),
        _ => Err(usage_error(USAGE)),
    }
}

fn cmd_vm(words: &[&str], a: &Args<'_>, resolve: AgentResolver<'_>) -> Result<()> {
    let json = a.has("--json");
    match words.first().copied() {
        Some("status") | None => status(json),
        Some("enable") => enable(a, json),
        Some("disable") => disable(a.has("--purge"), json),
        Some("update") => update(a.val("--from"), json),
        Some("doctor") => doctor(json),
        Some("tools") => tools(words.get(1).copied(), a, json),
        Some("signin") => signin(words.get(1).copied(), a.has("--forget")),
        Some("run-in") => run_in(words.get(1).copied(), words.get(2).copied(), resolve, json),
        _ => Err(usage_error(USAGE)),
    }
}

fn readiness_text(r: &Readiness) -> String {
    match r {
        Readiness::Ready => "ready".into(),
        Readiness::Off => "off".into(),
        Readiness::Unsupported(w) => format!("not available: {w}"),
        Readiness::Broken(w) => format!("on, but broken: {w}"),
    }
}

fn status_doc() -> Result<Value> {
    let d = vm_dir()?;
    let s = vm::load_settings_in(&d);
    let r = vm::readiness_in(&d, &s);
    let st = vm::load_status_in(&d);
    let image = vm::image::installed_in(&d.join("image")).ok();
    Ok(json!({
        "schema": SCHEMA,
        "supported": vm::platform_supported().is_ok(),
        "unsupportedReason": vm::platform_supported().err(),
        "enabled": s.enabled,
        "ready": r == Readiness::Ready,
        "readiness": readiness_text(&r),
        "image": image.as_ref().map(|i| json!({
            "id": i.id(),
            "ligusVersion": i.manifest.ligus_version,
            "imageVersion": i.manifest.image_version,
            "kernelVersion": i.manifest.kernel_version,
        })),
        "vmm": vm::vmm_path().map(|p| p.display().to_string()),
        "tools": vm::tools::cli_names().iter().filter_map(|n| vm::tools::installed_in(&d, n).map(|_| (n.to_string(), json!(vm::tools::version_in(&d, n))))).collect::<serde_json::Map<_, _>>(),
        "agySignedIn": vm::signin::agy_signed_in(),
        "lastBootMs": st.last_boot_ms,
        "lastFailure": st.last_failure,
        "cpus": s.cpus(),
        "memoryMib": s.memory_mib(),
        "maxConcurrent": s.max_concurrent(),
        "agents": s.agents.iter().map(|(k, v)| (k.clone(), json!(v.as_str()))).collect::<serde_json::Map<_, _>>(),
    }))
}

fn status(json_out: bool) -> Result<()> {
    let doc = status_doc()?;
    if json_out {
        println!("{doc}");
        return Ok(());
    }
    println!("Linux sandbox : {}", doc["readiness"].as_str().unwrap_or(""));
    if let Some(i) = doc["image"].as_object() {
        println!("image         : {} (Ligus {}, kernel {})", i["id"].as_str().unwrap_or(""), i["ligusVersion"].as_str().unwrap_or(""), i["kernelVersion"].as_str().unwrap_or(""));
    }
    match doc["lastBootMs"].as_u64() {
        Some(ms) => println!("starts in     : {:.1} s", ms as f64 / 1000.0),
        None => {}
    }
    if let Some(f) = doc["lastFailure"].as_str() {
        println!("last failure  : {f}");
    }
    let tools = doc["tools"].as_object().cloned().unwrap_or_default();
    if tools.is_empty() {
        println!("Linux builds  : none");
    } else {
        let list: Vec<String> = tools.iter().map(|(k, v)| format!("{k} {}", v.as_str().unwrap_or("?"))).collect();
        println!("Linux builds  : {}", list.join(", "));
    }
    println!("agy sign-in   : {}", if doc["agySignedIn"].as_bool() == Some(true) { "kept for the Linux sandbox" } else { "not yet (ligus sandbox vm signin agy)" });
    println!("per VM        : {} CPUs, {} MiB, at most {} at once", doc["cpus"], doc["memoryMib"], doc["maxConcurrent"]);
    for (k, v) in doc["agents"].as_object().into_iter().flatten() {
        println!("agent {k} runs in: {}", v.as_str().unwrap_or(""));
    }
    Ok(())
}

fn rt() -> Result<tokio::runtime::Runtime> {
    Ok(tokio::runtime::Builder::new_current_thread().enable_all().build()?)
}

fn progress_printer(what: &'static str) -> impl Fn(u64, u64) + Send + Sync {
    let last = std::sync::Mutex::new(0u64);
    move |done, total| {
        let pct = if total > 0 { done * 100 / total } else { 0 };
        let mut l = last.lock().unwrap();
        if pct >= *l + 10 || (pct == 100 && *l != 100) {
            *l = pct;
            eprintln!("{what}: {pct}% ({} of {} MB)", done / 1_000_000, total / 1_000_000);
        }
    }
}

fn install_image(from: Option<&str>, d: &Path) -> Result<vm::image::Manifest> {
    let image_dir = d.join("image");
    let m = match from {
        Some(dir) => vm::image::install_from_dir(Path::new(dir), &image_dir),
        None => {
            let url = vm::image::default_base_url();
            eprintln!("downloading the Linux sandbox image from {url}");
            let p = progress_printer("image");
            rt()?.block_on(vm::image::download(&url, &image_dir, &p))
        }
    };
    m.map_err(|e| fixable(format!("the Linux sandbox image: {e}"), "check the network (or pass --from DIR with a verified image) and run it again"))
}

fn install_agy(d: &Path) -> Result<String> {
    let p = progress_printer("agy");
    rt()?.block_on(vm::tools::install_agy(d, &p)).map_err(|e| fixable(format!("agy's Linux build: {e}"), "run `ligus sandbox vm tools agy` again"))
}

fn self_test(d: &Path, report: &mut Report) -> bool {
    let Some(vmm) = vm::vmm_path() else {
        report.add(Check::fail("vm.vmm", "ligus-vmm", "not installed next to Ligus").fix("reinstall Ligus (the helper ships with it)"));
        return false;
    };
    match vm::doctor::run(d, &vmm) {
        Ok(t) => {
            let boot = t.boot_ms.map(|ms| format!("starts in {:.1} s", ms as f64 / 1000.0)).unwrap_or_else(|| format!("ran in {:.1} s", t.total_ms as f64 / 1000.0));
            report.add(Check::ok("vm.boot", "boot", format!("{boot} (Linux {})", t.kernel)));
            match t.sandboxed {
                Ok(()) => {
                    report.add(Check::ok("vm.sandbox", "sandbox", "bubblewrap, Landlock and seccomp run; the turn's own loopback works"));
                    true
                }
                Err(e) => {
                    report.add(Check::fail("vm.sandbox", "sandbox", e).fix("ligus sandbox vm update, then ligus sandbox vm doctor"));
                    false
                }
            }
        }
        Err(e) => {
            report.add(Check::fail("vm.boot", "boot", e).fix("check that ligus-vmm is signed with the virtualization entitlement, then ligus sandbox vm doctor"));
            false
        }
    }
}

fn finish(report: Report, json_out: bool) -> Result<()> {
    let code = if report.ok() { 0 } else { EXIT_FIXABLE };
    if json_out {
        println!("{}", report.to_json(code));
    } else {
        for c in &report.checks {
            print!("{}", Report::check_text(c));
        }
        println!("{}", report.summary());
    }
    if code != 0 {
        std::process::exit(code);
    }
    Ok(())
}

fn enable(a: &Args<'_>, json_out: bool) -> Result<()> {
    if let Err(why) = vm::platform_supported() {
        return Err(fixable(why, "run agents that need Linux (agy) on a Linux host instead"));
    }
    let d = vm_dir()?;
    let mut report = Report::new("sandbox vm enable");
    let mut s = vm::load_settings_in(&d);
    if let Some(n) = a.val("--cpus") {
        s.cpus = Some(n.parse().map_err(|_| usage_error("--cpus takes a number"))?);
    }
    if let Some(n) = a.val("--memory-mib") {
        s.memory_mib = Some(n.parse().map_err(|_| usage_error("--memory-mib takes a number"))?);
    }
    if let Some(n) = a.val("--max-concurrent") {
        s.max_concurrent = Some(n.parse().map_err(|_| usage_error("--max-concurrent takes a number"))?);
    }
    let have_image = vm::image::installed_in(&d.join("image")).is_ok_and(|i| i.manifest.ligus_version == env!("CARGO_PKG_VERSION"));
    if a.val("--from").is_some() || !have_image {
        let m = install_image(a.val("--from"), &d)?;
        report.add(Check::ok("vm.image", "image", format!("verified (Ligus {}, kernel {})", m.ligus_version, m.kernel_version)));
    } else {
        report.add(Check::ok("vm.image", "image", "already installed and verified"));
    }
    if !a.has("--no-agy") {
        match vm::tools::installed_in(&d, "agy") {
            Some(_) => report.add(Check::ok("vm.agy", "agy", format!("Linux build {}", vm::tools::version_in(&d, "agy").unwrap_or_default()))),
            None => {
                let v = install_agy(&d)?;
                report.add(Check::ok("vm.agy", "agy", format!("Linux build {v} installed")));
            }
        }
    }
    s.enabled = true;
    vm::save_settings_in(&d, &s)?;
    if self_test(&d, &mut report) && !vm::signin::agy_signed_in() && vm::tools::installed_in(&d, "agy").is_some() {
        report.add(Check::warn("vm.agy-signin", "agy sign-in", "agy isn't signed in inside the Linux sandbox yet").fix("ligus sandbox vm signin agy (a person opens a link and pastes a code)"));
        report.next("ligus sandbox vm signin agy");
    }
    finish(report, json_out)
}

fn disable(purge: bool, json_out: bool) -> Result<()> {
    let d = vm_dir()?;
    let mut s = vm::load_settings_in(&d);
    s.enabled = false;
    vm::save_settings_in(&d, &s)?;
    if purge {
        for sub in ["image", "tools", "state", "logs", "status.json"] {
            let p = d.join(sub);
            let _ = if p.is_dir() { std::fs::remove_dir_all(&p) } else { std::fs::remove_file(&p) };
        }
    }
    if json_out {
        println!("{}", json!({ "schema": SCHEMA, "enabled": false, "purged": purge }));
    } else {
        println!("the Linux sandbox is off{}", if purge { "; its image, Linux builds and sign-ins are removed" } else { " (ligus sandbox vm disable --purge also removes its files)" });
    }
    Ok(())
}

fn update(from: Option<&str>, json_out: bool) -> Result<()> {
    if let Err(why) = vm::platform_supported() {
        return Err(fixable(why, "nothing to update on this machine"));
    }
    let d = vm_dir()?;
    let mut report = Report::new("sandbox vm update");
    let m = install_image(from, &d)?;
    report.add(Check::ok("vm.image", "image", format!("verified (Ligus {}, kernel {})", m.ligus_version, m.kernel_version)));
    if vm::tools::installed_in(&d, "agy").is_some() {
        let v = install_agy(&d)?;
        report.add(Check::ok("vm.agy", "agy", format!("Linux build {v}")));
    }
    if vm::load_settings_in(&d).enabled {
        self_test(&d, &mut report);
    }
    finish(report, json_out)
}

fn doctor(json_out: bool) -> Result<()> {
    let d = vm_dir()?;
    let mut report = Report::new("sandbox vm doctor");
    match vm::platform_supported() {
        Ok(()) => report.add(Check::ok("vm.platform", "this Mac", "Apple silicon, macOS 13 or later")),
        Err(e) => {
            report.add(Check::skip("vm.platform", "this Mac", e));
            return finish(report, json_out);
        }
    }
    let s = vm::load_settings_in(&d);
    if !s.enabled {
        report.add(Check::warn("vm.enabled", "Linux sandbox", "off").fix("ligus sandbox vm enable"));
    }
    match vm::image::verify_installed(&d.join("image")) {
        Ok(i) => report.add(Check::ok("vm.image", "image", format!("signature and every hash verify ({}, Ligus {})", i.id(), i.manifest.ligus_version))),
        Err(e) => {
            report.add(Check::fail("vm.image", "image", e).fix("ligus sandbox vm update"));
            return finish(report, json_out);
        }
    }
    match vm::tools::installed_in(&d, "agy") {
        Some(_) => report.add(Check::ok("vm.agy", "agy", format!("Linux build {}", vm::tools::version_in(&d, "agy").unwrap_or_default()))),
        None => report.add(Check::warn("vm.agy", "agy", "no Linux build").fix("ligus sandbox vm tools agy")),
    }
    self_test(&d, &mut report);
    finish(report, json_out)
}

fn tools(name: Option<&str>, a: &Args<'_>, json_out: bool) -> Result<()> {
    let d = vm_dir()?;
    if let Some(r) = a.val("--remove") {
        if vm::tools::kind_for(r).is_none() {
            return Err(usage_error(format!("unknown harness CLI {r:?}")));
        }
        let _ = std::fs::remove_file(vm::tools::dir_in(&d).join("bin").join(r));
        let _ = std::fs::remove_dir_all(vm::tools::dir_in(&d).join(r));
        println!("removed {r}'s Linux build");
        return Ok(());
    }
    match name {
        None => {
            let list: Vec<(String, Option<String>)> = vm::tools::cli_names().iter().filter(|n| vm::tools::installed_in(&d, n).is_some()).map(|n| (n.to_string(), vm::tools::version_in(&d, n))).collect();
            if json_out {
                println!("{}", json!({ "schema": SCHEMA, "tools": list.iter().map(|(n, v)| json!({"cli": n, "version": v})).collect::<Vec<_>>() }));
            } else if list.is_empty() {
                println!("no Linux builds yet (ligus sandbox vm tools agy)");
            } else {
                for (n, v) in list {
                    println!("{n} {}", v.unwrap_or_default());
                }
            }
            Ok(())
        }
        Some("agy") if a.val("--from").is_none() => {
            let v = install_agy(&d)?;
            println!("agy {v}: Linux build installed for the Linux sandbox");
            Ok(())
        }
        Some(cli) => {
            let from = a.val("--from").ok_or_else(|| usage_error(format!("ligus sandbox vm tools {cli} --from FILE: give a Linux arm64 build of {cli}")))?;
            let version = a.val("--version").unwrap_or("local");
            vm::tools::add_from_file(&d, cli, Path::new(from), version).map_err(|e| fixable(e, "give a Linux arm64 (aarch64) build of the CLI"))?;
            println!("{cli} {version}: Linux build added for the Linux sandbox");
            Ok(())
        }
    }
}

fn signin(which: Option<&str>, forget: bool) -> Result<()> {
    if which != Some("agy") {
        return Err(usage_error("usage: ligus sandbox vm signin agy [--forget]"));
    }
    if forget {
        vm::signin::forget_agy().map_err(|e| anyhow!(e))?;
        println!("agy's sign-in in the Linux sandbox is removed");
        return Ok(());
    }
    if !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        return Err(anyhow::Error::new(Problem {
            exit: EXIT_HUMAN,
            code: "needs_person",
            message: "agy's sign-in needs a person: it prints a link to open and waits for the code".into(),
            fix: Some("run `ligus sandbox vm signin agy` in a terminal (or use Settings → Sandbox in the desktop app)".into()),
        }));
    }
    let prepared = vm::signin::agy_command().map_err(|e| fixable(e, "ligus sandbox vm enable, then ligus sandbox vm tools agy"))?;
    eprintln!("Starting agy in the Linux sandbox. Open the link it prints in your browser, sign in, and paste the code here.");
    let mut cmd = prepared.command;
    let status = cmd.status()?;
    drop(prepared.guard);
    if status.success() {
        vm::signin::mark_agy_signed_in();
        println!("agy is signed in inside the Linux sandbox (kept for agy turns on this Mac only)");
        Ok(())
    } else {
        bail!("agy's sign-in didn't finish (exit {})", status.code().unwrap_or(-1))
    }
}

fn run_in(agent: Option<&str>, place: Option<&str>, resolve: AgentResolver<'_>, json_out: bool) -> Result<()> {
    let (Some(agent), Some(place)) = (agent, place) else {
        return Err(usage_error("usage: ligus sandbox vm run-in AGENT mac|linux|linux-only"));
    };
    let r = RunIn::parse(place).ok_or_else(|| usage_error("run-in takes mac, linux or linux-only"))?;
    let id = resolve(agent)?;
    let d = vm_dir()?;
    let mut s = vm::load_settings_in(&d);
    if r == RunIn::Mac {
        s.agents.remove(&id);
    } else {
        s.agents.insert(id.clone(), r);
    }
    vm::save_settings_in(&d, &s)?;
    if json_out {
        println!("{}", json!({ "schema": SCHEMA, "agent": id, "runIn": r.as_str() }));
    } else {
        let what = match r {
            RunIn::Mac => "the Mac sandbox",
            RunIn::Linux => "the Linux sandbox (the Mac sandbox if it can't start)",
            RunIn::LinuxOnly => "the Linux sandbox only",
        };
        println!("{agent} runs in {what} on this Mac");
    }
    Ok(())
}
