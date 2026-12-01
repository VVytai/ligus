//! "Run my agents without the sandbox on this device": the device's own
//! person turns the agent sandbox off for **their own agents, in turns only
//! they started**, on this device. Off by default; never synced.
//!
//! ## Who and how long
//!
//! - Set by the device's own person with local presence (Touch ID or the
//!   OS password on a Mac desktop, a passkey elsewhere, the person's
//!   passkey or recovery key from a terminal for `ligus sandbox off`). No
//!   workspace role: the device isn't the workspace's. The host verifies
//!   the presence before it calls [`turn_off`]; an agent has no way to ask
//!   for it (it is not an item any tool offers).
//! - Until Ligus quits (the default: the setting names the moment it was
//!   set, and a host process started after that moment reads it as ended),
//!   or, with "Keep it off" and a second confirmation, until it is turned
//!   back on, with an Inbox reminder every [`REMIND_EVERY_MS`].
//! - Stored in the data dir as `sandbox-off.json` with an HMAC keyed by a
//!   Ligus-only secret ([`MAC_SECRET`]): an edited file reads as tampered at
//!   the next start (and at every turn), and the sandbox comes back on. On
//!   macOS the key's keychain trusts only Ligus; elsewhere a process that
//!   can read Ligus's secret store could forge it (a residual the docs
//!   name). Under the data-dir guard a turn can't reach the file at all.
//!
//! ## Which turns
//!
//! [`decide`]: only when the turn's agent is this device's person's own, every
//! person behind the turn is that person (a teammate's message, hand-off or
//! workflow run keeps the turn sandboxed), the workspace's rule allows it
//! (`WorkspaceSandboxSet.unsandboxedTurns`, the Owner's), a workspace with
//! other human members also has the device's "also in shared workspaces"
//! tick, and the chat isn't locked down and the workspace isn't in Guarded
//! mode (then: sandboxed, with a note). Turns started outside a turn (the
//! summarizer, titles, a runtime's Test) are never in scope.
//!
//! ## What "off" means
//!
//! The executor's [`OffGuard`]: Seatbelt and bubblewrap keep Ligus's own data
//! dir and token files out of reach and leave everything else open (the
//! data-dir guard); the Landlock tier, native Windows and a host with no
//! sandbox run the turn with no OS confinement at all, and then only on a
//! device where every workspace has this person as its only human member
//! (any other workspace's keys and messages would be readable). The
//! process-level controls stay everywhere: the env allow-list, the CLI
//! flags, the isolated worktree with diffs as proposals, redaction, the
//! author gate and the shell gate.

use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, RwLock};

use hmac::{KeyInit, Mac};
use ligus_core::sandbox::TightenedBy;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::secret_store::{SecretId, SecretStore};

pub use crate::executor::OffGuard;

/// The setting's file in the data dir.
pub const FILE: &str = "sandbox-off.json";
/// How often a kept switch brings an Inbox reminder.
pub const REMIND_EVERY_MS: i64 = 7 * 86_400_000;
/// The secret (in this data dir's secret store) that keys the setting's MAC.
pub const MAC_SECRET: (&str, &str) = ("device", "sandbox-off-mac");
/// The presence challenge's domain.
const CHALLENGE_CONTEXT: &[u8] = b"ligus.sandbox-off.v1\0";

/// The switch, as its person set it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OffSwitch {
    pub v: u32,
    /// The device it was set on: a file copied from another device is
    /// ignored.
    pub device_id: Uuid,
    /// "Keep it off": survives a restart (and brings the weekly reminder).
    pub keep: bool,
    /// "Also in shared workspaces": applies in workspaces with other human
    /// members (where their Owner allows it).
    pub shared_workspaces: bool,
    /// When it was set (ms since the epoch).
    pub set_at_ms: i64,
    /// How its person confirmed it (`touch-id`, `passkey`, `recovery-key`).
    pub via: String,
    /// When the last reminder was shown (kept switches).
    #[serde(default)]
    pub reminded_at_ms: i64,
    /// Whose turns it covers, by account, when that isn't this device's own
    /// person: on a box (a service member, which has no person), the person
    /// who proved their presence at its terminal. `None`: this device's own
    /// person (a desktop, a person's own CLI device).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub person: Option<Uuid>,
}

/// What the person asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OffOptions {
    pub keep: bool,
    pub shared_workspaces: bool,
}

#[derive(Serialize, Deserialize)]
struct Stored {
    switch: OffSwitch,
    mac: String,
}

/// The setting as read from the data dir.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Loaded {
    /// Not set: sandboxed.
    Absent,
    On(OffSwitch),
    /// "Until I quit Ligus", set before this process started: over.
    Ended,
    /// The file doesn't verify (edited, copied from another device, or the
    /// key is gone): sandboxed, and the file is removed.
    Tampered(String),
}

fn mac_of(key: &[u8], sw: &OffSwitch) -> String {
    let mut m = hmac::Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes any key length");
    m.update(b"ligus.sandbox-off.mac.v1\0");
    m.update(&serde_json::to_vec(sw).expect("serialize the switch"));
    ligus_core::keys::hex(&m.finalize().into_bytes())
}

fn mac_ok(key: &[u8], sw: &OffSwitch, mac: &str) -> bool {
    let want = mac_of(key, sw);
    // Constant time over equal-length hex.
    want.len() == mac.len() && want.bytes().zip(mac.bytes()).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
}

/// Read the setting in `data_dir` for `device_id`, as a process started at
/// `started_ms` sees it. `key` is the MAC key (`None`: the store has none,
/// so any file is tampered).
pub fn read(data_dir: &Path, key: Option<&[u8]>, device_id: Uuid, started_ms: i64) -> Loaded {
    let path = data_dir.join(FILE);
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Loaded::Absent,
        Err(e) => return Loaded::Tampered(format!("couldn't read {FILE}: {e}")),
    };
    let Ok(stored) = serde_json::from_slice::<Stored>(&bytes) else { return Loaded::Tampered(format!("{FILE} isn't a setting this build reads")) };
    let Some(key) = key else { return Loaded::Tampered("the key that signs the setting is missing".into()) };
    if !mac_ok(key, &stored.switch, &stored.mac) {
        return Loaded::Tampered(format!("{FILE} was changed outside Ligus"));
    }
    let sw = stored.switch;
    if sw.v != 1 || sw.device_id != device_id {
        return Loaded::Tampered(format!("{FILE} was set on another device"));
    }
    if !sw.keep && sw.set_at_ms < started_ms {
        return Loaded::Ended;
    }
    Loaded::On(sw)
}

/// Write `sw` to `data_dir`, MAC'd with `key` (owner-only, atomic).
pub fn write(data_dir: &Path, key: &[u8], sw: &OffSwitch) -> std::io::Result<()> {
    let stored = Stored { switch: sw.clone(), mac: mac_of(key, sw) };
    let bytes = serde_json::to_vec_pretty(&stored).map_err(|e| std::io::Error::other(e.to_string()))?;
    crate::private_file::write_private_atomic(&data_dir.join(FILE), &bytes)
}

/// Remove the setting (the sandbox is on).
pub fn remove(data_dir: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(data_dir.join(FILE)) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// The MAC key in `store`, created when `create` and missing.
pub fn mac_key(store: &dyn SecretStore, create: bool) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
    let id = SecretId::new(MAC_SECRET.0, MAC_SECRET.1);
    match store.get(&id).map_err(|e| e.to_string())? {
        Some(k) if k.len() >= 32 => Ok(Some(k)),
        _ if create => {
            let mut k = Zeroizing::new(vec![0u8; 32]);
            getrandom::fill(&mut k[..]).map_err(|e| e.to_string())?;
            store.put(&id, &k).map_err(|e| e.to_string())?;
            Ok(Some(k))
        }
        _ => Ok(None),
    }
}

/// The challenge a person's passkey (or recovery key) signs to turn the
/// sandbox off on `device_id` with `opts`: bound to this device, the
/// options and a fresh `nonce`, under its own domain (it can't pass for an
/// event's presence, whose challenge is an envelope digest).
pub fn presence_challenge(device_id: Uuid, opts: OffOptions, nonce: &[u8; 16]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(CHALLENGE_CONTEXT);
    h.update(device_id.as_bytes());
    h.update([u8::from(opts.keep), u8::from(opts.shared_workspaces)]);
    h.update(nonce);
    h.finalize().into()
}

/// What the confirmation shows, in words.
pub fn presence_summary(label: &str, opts: OffOptions) -> String {
    let how_long = if opts.keep { "until you turn it back on" } else { "until Ligus quits" };
    let shared = if opts.shared_workspaces { ", also in shared workspaces" } else { "" };
    format!("Run your agents without the sandbox on {label}, {how_long}{shared}")
}

// ---------------------------------------------------------------------------
// This host's switch
// ---------------------------------------------------------------------------

struct Host {
    data_dir: PathBuf,
    device_id: Uuid,
    started_ms: i64,
    store: Arc<dyn SecretStore>,
}

fn slot() -> &'static RwLock<Option<Host>> {
    static S: OnceLock<RwLock<Option<Host>>> = OnceLock::new();
    S.get_or_init(|| RwLock::new(None))
}

/// Now, in ms since the epoch.
pub fn now_ms() -> i64 {
    (time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000) as i64
}

/// `ms` as RFC 3339 (empty when out of range).
pub fn rfc3339(ms: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms) * 1_000_000)
        .ok()
        .and_then(|t| t.format(&time::format_description::well_known::Rfc3339).ok())
        .unwrap_or_default()
}

/// What a host found at start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Startup {
    Sandboxed,
    /// A kept switch is still on.
    On(OffSwitch),
    /// A switch from before this start ended ("until I quit Ligus").
    Ended,
    /// The setting didn't verify and was removed: the sandbox is back on.
    Reset(String),
}

/// Configure this process's switch (each host, once, at start): its data
/// dir, device and secret store. A setting that doesn't verify is removed.
pub fn configure(data_dir: &Path, device_id: Uuid, store: Arc<dyn SecretStore>) -> Startup {
    let started_ms = now_ms();
    let found = load_with(data_dir, store.as_ref(), device_id, started_ms);
    let out = match found {
        Loaded::Absent => Startup::Sandboxed,
        Loaded::On(sw) => Startup::On(sw),
        Loaded::Ended => {
            let _ = remove(data_dir);
            Startup::Ended
        }
        Loaded::Tampered(why) => {
            let _ = remove(data_dir);
            tracing::warn!(target: "sandbox", "the sandbox off-switch didn't verify ({why}): the sandbox is back on");
            Startup::Reset(why)
        }
    };
    *slot().write().unwrap_or_else(|e| e.into_inner()) = Some(Host { data_dir: data_dir.to_path_buf(), device_id, started_ms, store });
    out
}

fn load_with(data_dir: &Path, store: &dyn SecretStore, device_id: Uuid, started_ms: i64) -> Loaded {
    if !data_dir.join(FILE).exists() {
        return Loaded::Absent;
    }
    match mac_key(store, false) {
        Ok(k) => read(data_dir, k.as_deref().map(|k| &k[..]), device_id, started_ms),
        Err(e) => Loaded::Tampered(format!("couldn't read the key that signs the setting: {e}")),
    }
}

/// The switch in force on this host now, if it is on. Read from the data dir
/// every time (another process, `ligus sandbox`, may have changed it); a
/// setting that no longer verifies is removed. `None` when this process
/// configured no switch (a test, a tool).
pub fn current() -> Option<OffSwitch> {
    let g = slot().read().unwrap_or_else(|e| e.into_inner());
    let h = g.as_ref()?;
    match load_with(&h.data_dir, h.store.as_ref(), h.device_id, h.started_ms) {
        Loaded::On(sw) => Some(sw),
        Loaded::Absent => None,
        Loaded::Ended => {
            let _ = remove(&h.data_dir);
            None
        }
        Loaded::Tampered(why) => {
            tracing::warn!(target: "sandbox", "the sandbox off-switch didn't verify ({why}): the sandbox is back on");
            let _ = remove(&h.data_dir);
            None
        }
    }
}

/// Turn the sandbox off on this host, after the host verified its person's
/// presence (`via` says how). Returns the switch now in force.
pub fn turn_off(opts: OffOptions, via: &str) -> Result<OffSwitch, String> {
    let g = slot().read().unwrap_or_else(|e| e.into_inner());
    let h = g.as_ref().ok_or("this process has no sandbox switch")?;
    turn_off_in(&h.data_dir, h.store.as_ref(), h.device_id, opts, via, None, now_ms())
}

/// [`turn_off`] for a data dir (the `ligus sandbox` command, tests), for
/// `person`'s turns (`None`: this device's own person).
pub fn turn_off_in(
    data_dir: &Path,
    store: &dyn SecretStore,
    device_id: Uuid,
    opts: OffOptions,
    via: &str,
    person: Option<Uuid>,
    at_ms: i64,
) -> Result<OffSwitch, String> {
    let key = mac_key(store, true)?.ok_or("couldn't create the key that signs the setting")?;
    let sw = OffSwitch {
        v: 1,
        device_id,
        keep: opts.keep,
        shared_workspaces: opts.shared_workspaces,
        set_at_ms: at_ms,
        via: via.to_string(),
        reminded_at_ms: at_ms,
        person,
    };
    write(data_dir, &key, &sw).map_err(|e| format!("couldn't save the setting: {e}"))?;
    Ok(sw)
}

/// Turn the sandbox back on (no presence needed: it only tightens).
pub fn turn_on() -> std::io::Result<()> {
    match slot().read().unwrap_or_else(|e| e.into_inner()).as_ref() {
        Some(h) => turn_on_in(&h.data_dir, now_ms()),
        None => Ok(()),
    }
}

/// [`turn_on`] for a data dir: removes the setting, remembering when it was
/// on ([`LastOff`], for `ligus doctor`'s "since unsandboxed" check).
pub fn turn_on_in(data_dir: &Path, at_ms: i64) -> std::io::Result<()> {
    if let Some(sw) = std::fs::read(data_dir.join(FILE)).ok().and_then(|b| serde_json::from_slice::<Stored>(&b).ok()) {
        let last = LastOff { set_at_ms: sw.switch.set_at_ms, ended_at_ms: at_ms };
        let _ = crate::private_file::write_private_atomic(&data_dir.join(LAST_FILE), &serde_json::to_vec(&last).unwrap_or_default());
    }
    remove(data_dir)
}

/// When the switch was last on (informational: `ligus doctor`).
pub const LAST_FILE: &str = "sandbox-off-last.json";

/// The last time the switch was on, from [`LAST_FILE`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LastOff {
    pub set_at_ms: i64,
    pub ended_at_ms: i64,
}

/// [`LAST_FILE`] in `data_dir`, if any.
pub fn last_off(data_dir: &Path) -> Option<LastOff> {
    serde_json::from_slice(&std::fs::read(data_dir.join(LAST_FILE)).ok()?).ok()
}

/// Files outside Ligus that make a program run later as the user (login
/// items, autostart and user services, shell start-up files, programs on
/// `PATH`) changed between `since_ms` and `until_ms`: what an unsandboxed
/// turn could have left behind. Best effort (`ligus doctor --sandbox`);
/// nothing here is a control.
pub fn persistence_changes(home: &Path, path_dirs: &[PathBuf], since_ms: i64, until_ms: i64) -> Vec<PathBuf> {
    let modified_ms = |p: &Path| -> Option<i64> {
        let m = std::fs::symlink_metadata(p).ok()?.modified().ok()?;
        Some(m.duration_since(std::time::UNIX_EPOCH).ok()?.as_millis() as i64)
    };
    let in_window = |p: &Path| modified_ms(p).is_some_and(|t| t >= since_ms && t <= until_ms);
    let mut out = Vec::new();
    let dirs = [
        "Library/LaunchAgents",
        ".config/autostart",
        ".config/systemd/user",
        ".config/systemd/user/default.target.wants",
        ".config/environment.d",
    ];
    let files = [
        ".zshrc", ".zprofile", ".zshenv", ".zlogin", ".bashrc", ".bash_profile", ".bash_login", ".profile", ".config/fish/config.fish",
        ".gitconfig", ".config/git/config", ".ssh/config", ".ssh/authorized_keys", ".ssh/rc",
    ];
    for d in dirs {
        let Ok(rd) = std::fs::read_dir(home.join(d)) else { continue };
        for e in rd.flatten() {
            if in_window(&e.path()) {
                out.push(e.path());
            }
        }
    }
    for f in files {
        let p = home.join(f);
        if in_window(&p) {
            out.push(p);
        }
    }
    for d in path_dirs {
        let Ok(rd) = std::fs::read_dir(d) else { continue };
        for e in rd.flatten().take(5_000) {
            if in_window(&e.path()) {
                out.push(e.path());
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Whether a kept switch is due its weekly reminder at `now_ms`.
pub fn reminder_due(sw: &OffSwitch, now_ms: i64) -> bool {
    sw.keep && now_ms.saturating_sub(sw.reminded_at_ms.max(sw.set_at_ms)) >= REMIND_EVERY_MS
}

/// Record that the reminder was shown (re-signs the setting).
pub fn mark_reminded(now: i64) -> Result<(), String> {
    let g = slot().read().unwrap_or_else(|e| e.into_inner());
    let h = g.as_ref().ok_or("this process has no sandbox switch")?;
    let Loaded::On(mut sw) = load_with(&h.data_dir, h.store.as_ref(), h.device_id, h.started_ms) else { return Ok(()) };
    sw.reminded_at_ms = now;
    let key = mac_key(h.store.as_ref(), false)?.ok_or("the key that signs the setting is missing")?;
    write(&h.data_dir, &key, &sw).map_err(|e| e.to_string())
}

/// Whether to post the "Sandbox back on" note in `chat` now: once per chat
/// per process, so a locked-down chat doesn't get one on every turn.
pub fn note_once(chat: Uuid) -> bool {
    static SEEN: OnceLock<std::sync::Mutex<std::collections::HashSet<Uuid>>> = OnceLock::new();
    SEEN.get_or_init(Default::default).lock().unwrap_or_else(|e| e.into_inner()).insert(chat)
}

// ---------------------------------------------------------------------------
// Which turns
// ---------------------------------------------------------------------------

/// What [`decide`] judges a turn by (gathered by
/// [`crate::ChatService::unsandboxed_turn_facts`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TurnFacts {
    /// The turn's agent is this device's person's own (the primary `@ligus`
    /// of this device is).
    pub agent_is_mine: bool,
    /// Every person behind the turn (the author-gate chain, hand-off cards,
    /// a workflow run's initiator) is this device's person, and there is at
    /// least one.
    pub people_all_me: bool,
    /// This person is the workspace's only human member.
    pub solo: bool,
    /// The workspace's rule allows it (the Owner's).
    pub rule_allows: bool,
    /// A lockdown of the chat, or Guarded mode on the workspace.
    pub tightened: Option<TightenedBy>,
    /// Some workspace on this device has another human member (or the list
    /// couldn't be read).
    pub device_has_shared_workspace: bool,
}

/// What a host does with a turn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Sandboxed as usual (the switch is off, or doesn't cover this turn).
    Sandboxed,
    /// Without the sandbox, keeping `OffGuard`.
    Unsandboxed(OffGuard),
    /// The switch would have covered it, but a lockdown or Guarded mode
    /// wins: sandboxed, with this note.
    SandboxBack(String),
}

impl Decision {
    /// The policy's [`crate::executor::TurnPolicy::unsandboxed`].
    pub fn guard(&self) -> Option<OffGuard> {
        match self {
            Decision::Unsandboxed(g) => Some(*g),
            _ => None,
        }
    }
}

/// The note when a lockdown or Guarded mode keeps the sandbox on.
pub fn sandbox_back_note(by: TightenedBy) -> String {
    match by {
        TightenedBy::Lockdown => "Sandbox back on: this chat is locked down".into(),
        TightenedBy::Dearth => "Sandbox back on: this workspace is in Guarded mode".into(),
    }
}

/// The decision for one turn, given the switch in force (`None`: off) and
/// the host's guard. Pure.
pub fn decide(switch: Option<&OffSwitch>, f: &TurnFacts, guard: OffGuard) -> Decision {
    let Some(sw) = switch else { return Decision::Sandboxed };
    // Never another person's agent, and never a turn anyone else started.
    if !f.agent_is_mine || !f.people_all_me {
        return Decision::Sandboxed;
    }
    if let Some(by) = f.tightened {
        return Decision::SandboxBack(sandbox_back_note(by));
    }
    if !f.rule_allows {
        return Decision::Sandboxed;
    }
    if !f.solo && !sw.shared_workspaces {
        return Decision::Sandboxed;
    }
    // With no guard the turn reads every workspace on this device (keys,
    // messages): only where nobody else's is here.
    if guard == OffGuard::Unguarded && (f.device_has_shared_workspace || !f.solo) {
        return Decision::Sandboxed;
    }
    Decision::Unsandboxed(guard)
}

/// Why the switch doesn't apply here at all, for Settings and `ligus
/// sandbox status` (one line), given the host's guard and whether a shared
/// workspace is on this device.
pub fn unguarded_limit(guard: OffGuard, device_has_shared_workspace: bool) -> Option<&'static str> {
    (guard == OffGuard::Unguarded && device_has_shared_workspace).then_some(
        "this device can't keep Ligus's own data out of an unsandboxed agent's reach, so the switch applies only while every \
         workspace on it has you as its only member",
    )
}

/// The warning the switch shows before it turns off, for this host's guard.
pub fn warning(guard: OffGuard, device: &str) -> String {
    let protect = match guard {
        OffGuard::DataDirGuard => format!("Ligus keeps its own keys and database out of their reach on this {device}."),
        OffGuard::Unguarded => "Ligus can't protect its own keys and database here: an agent could read every workspace's messages and keys on this device.".into(),
    };
    format!(
        "Agents will run without the sandbox on this {device}. Your own agents, in turns you start, could read and change any of your \
         files, use your keychain and logins, reach your network and other machines, and leave programs running after the turn. {protect} \
         Agents still can't commit, and their edits still come back as proposals. Other people's agents, and turns other people start, \
         always stay sandboxed. Turn this on only for agents and repositories you trust."
    )
}

/// What this OS calls the machine in the warning.
pub fn device_word() -> &'static str {
    if cfg!(target_os = "macos") {
        "Mac"
    } else if cfg!(windows) {
        "PC"
    } else {
        "computer"
    }
}

#[cfg(test)]
#[path = "sandbox_off_tests.rs"]
mod tests;
