//! Device names, and who sees them.
//!
//! A device's name is for its person. Other members need a device's key,
//! its tier and whether it is revoked (they verify signatures with them),
//! never what its person calls it. So:
//!
//! * **Default names are generic**: "Mac", "Windows PC", "Linux box",
//!   "lt on Mac", never the computer's host name or Sharing name (those are
//!   often a real name: "Michael's MacBook Air", "zaz-sff"). The person can
//!   name a device when they add it, and rename it any time.
//! * **The name is kept on this device** ([`local_name`]), in the store's
//!   device-local settings, never synced.
//! * **Per workspace, "Show my device names here"** ([`names_shown`]): on,
//!   the name also goes to that workspace's log (`DeviceLabelSet`), so your
//!   other devices there show it too; off, the log gets an empty label and
//!   other members see "one of Ana's devices". Unset, it follows the
//!   workspace: **on while you're its only person, off once anyone else
//!   is in it** ([`default_shown`]). Boxes are hosts for others: their name
//!   is always shown.
//!
//! Nothing here changes the wire: `DeviceLabelSet` and its empty "clear"
//! are what every build already writes and folds, and labels are
//! render-only (no rule reads them). An older peer shows "Device 1a2b3c4d"
//! for a device without a label. Names written before stay in older
//! history: a clear hides them from the current view, not from the log.

use uuid::Uuid;

use crate::event_store::{EventStore, Result};

/// What a computer is called until its person names it.
pub fn generic_computer_name() -> &'static str {
    if cfg!(target_os = "macos") {
        "Mac"
    } else if cfg!(target_os = "windows") {
        "Windows PC"
    } else if cfg!(target_os = "linux") {
        "Linux box"
    } else {
        "Computer"
    }
}

/// A tool's default name on this computer: "lt on Mac", "ligus on Linux box".
pub fn generic_tool_name(tool: &str) -> String {
    format!("{tool} on {}", generic_computer_name())
}

/// Every name [`generic_computer_name`] gives on any platform.
const GENERIC: [&str; 4] = ["Mac", "Windows PC", "Linux box", "Computer"];

/// Whether `label` is a generic default (a kind, not a name someone chose):
/// "Mac", "lt on Linux box", "iPhone", "Phone".
pub fn is_generic(label: &str) -> bool {
    let l = label.trim();
    let base = l.rsplit_once(" on ").map(|(_, b)| b).unwrap_or(l);
    GENERIC.contains(&base) || ["iPhone", "iPad", "Phone", "Desktop", "This device", "this computer", "Ligus box", "box"].contains(&l)
}

/// What other members call a device of `person` whose name isn't shown to
/// them: "one of Ana's devices".
pub fn anonymous(person: &str) -> String {
    format!("one of {person}'s devices")
}

/// `n` devices of `person`, for a list line: "One of Ben's devices", "2 of
/// Ben's devices".
pub fn counted(n: usize, person: &str) -> String {
    if n == 1 {
        format!("One of {person}'s devices")
    } else {
        format!("{n} of {person}'s devices")
    }
}

fn name_key(device: Uuid) -> String {
    format!("device-name:{device}")
}

fn shown_key(workspace: Uuid) -> String {
    format!("device-names-shown:{workspace}")
}

fn applied_key(workspace: Uuid) -> String {
    format!("device-names-applied:{workspace}")
}

/// The name this device knows `device` by (one of its person's, or itself),
/// if it was given one here.
pub fn local_name(store: &EventStore, device: Uuid) -> Option<String> {
    store.repo_setting(&name_key(device)).ok().flatten().filter(|n| !n.trim().is_empty())
}

/// Keep `name` for `device` on this device only (empty forgets it).
pub fn remember_name(store: &EventStore, device: Uuid, name: &str) -> Result<()> {
    let name = name.trim();
    store.set_repo_setting(&name_key(device), (!name.is_empty()).then_some(name))
}

/// The person's choice for `workspace`, if they made one.
pub fn names_shown_choice(store: &EventStore, workspace: Uuid) -> Option<bool> {
    match store.repo_setting(&shown_key(workspace)).ok().flatten().as_deref() {
        Some("on") => Some(true),
        Some("off") => Some(false),
        _ => None,
    }
}

/// Record the person's choice for `workspace` (`None`: follow the default).
pub fn set_names_shown_choice(store: &EventStore, workspace: Uuid, on: Option<bool>) -> Result<()> {
    store.set_repo_setting(&shown_key(workspace), on.map(|b| if b { "on" } else { "off" }))
}

/// The default when the person hasn't chosen: shown while they're alone in
/// the workspace, hidden once anyone else is in it.
pub fn default_shown(solo: bool) -> bool {
    solo
}

/// Whether names are shown in `workspace`: the person's choice, else
/// [`default_shown`].
pub fn names_shown(store: &EventStore, workspace: Uuid, solo: bool) -> bool {
    names_shown_choice(store, workspace).unwrap_or_else(|| default_shown(solo))
}

/// The value last applied to `workspace`'s log by this device, if any.
pub fn applied(store: &EventStore, workspace: Uuid) -> Option<bool> {
    match store.repo_setting(&applied_key(workspace)).ok().flatten().as_deref() {
        Some("on") => Some(true),
        Some("off") => Some(false),
        _ => None,
    }
}

/// Remember that `workspace`'s log now follows `shown`.
pub fn set_applied(store: &EventStore, workspace: Uuid, shown: bool) -> Result<()> {
    store.set_repo_setting(&applied_key(workspace), Some(if shown { "on" } else { "off" }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_kinds_not_names() {
        let n = generic_computer_name();
        assert!(["Mac", "Windows PC", "Linux box", "Computer"].contains(&n));
        assert!(is_generic(n));
        assert!(is_generic(&generic_tool_name("lt")));
        assert!(is_generic("iPhone") && is_generic("lt on Mac") && is_generic("ligus on Linux box"));
        assert!(!is_generic("Michael's MacBook Air") && !is_generic("lt on Michael's MacBook Air") && !is_generic("zaz-sff"));
        assert_eq!(anonymous("Ana"), "one of Ana's devices");
        assert_eq!(counted(1, "Ben"), "One of Ben's devices");
        assert_eq!(counted(2, "Ben"), "2 of Ben's devices");
    }

    #[test]
    fn names_and_the_choice_stay_on_this_device() {
        let tmp = tempfile::tempdir().unwrap();
        let store = EventStore::open(tmp.path().join("ligus.db")).unwrap();
        let (d, ws) = (Uuid::new_v4(), Uuid::new_v4());
        assert_eq!(local_name(&store, d), None);
        remember_name(&store, d, "  Work Mac ").unwrap();
        assert_eq!(local_name(&store, d).as_deref(), Some("Work Mac"));
        remember_name(&store, d, "").unwrap();
        assert_eq!(local_name(&store, d), None);
        // Unset: shown alone, hidden with others.
        assert!(names_shown(&store, ws, true));
        assert!(!names_shown(&store, ws, false));
        set_names_shown_choice(&store, ws, Some(true)).unwrap();
        assert!(names_shown(&store, ws, false), "the person's choice wins");
        set_names_shown_choice(&store, ws, Some(false)).unwrap();
        assert!(!names_shown(&store, ws, true));
        set_names_shown_choice(&store, ws, None).unwrap();
        assert_eq!(names_shown_choice(&store, ws), None);
        assert_eq!(applied(&store, ws), None);
        set_applied(&store, ws, false).unwrap();
        assert_eq!(applied(&store, ws), Some(false));
    }
}
