//! Settings → Sandbox → "Run my agents without the sandbox on this device"
//! (`ligus_runtime::sandbox_off`): the device's own person turns the sandbox
//! off for their own agents, in turns only they start, after confirming it's
//! them on this device (Touch ID or the login password on a Mac; a passkey
//! elsewhere). No workspace role is involved. The workspace Owner's rule for
//! it is set here too (with a passkey).
//!
//! The switch is device-local and never synced. Every turn is decided where
//! it runs (`ChatService::unsandboxed_turn`); this module only sets and shows
//! the switch.

use std::sync::Mutex;

use tauri::{AppHandle, Manager};

use crate::{map_err, AppState};

/// Set at start when the setting didn't verify (shown once in Settings).
static RESET_NOTE: Mutex<String> = Mutex::new(String::new());

/// Configure this process's switch at start: a setting that doesn't verify,
/// or one set "until I quit Ligus" by an earlier run, is gone.
pub(crate) fn configure(data_dir: &std::path::Path, device_id: uuid::Uuid) {
    let store = ligus_runtime::secret_store::for_data_dir(data_dir);
    if let ligus_runtime::sandbox_off::Startup::Reset(why) = ligus_runtime::sandbox_off::configure(data_dir, device_id, store) {
        *RESET_NOTE.lock().unwrap_or_else(|e| e.into_inner()) =
            format!("The sandbox is back on: the setting that turned it off was changed outside Ligus ({why}).");
    }
}

use ligus_runtime::sandbox_off::{now_ms, rfc3339};

fn guard_wire(g: ligus_runtime::executor::OffGuard) -> String {
    g.wire().to_string()
}

/// How this device confirms its person.
fn presence_kind() -> &'static str {
    if cfg!(target_os = "macos") {
        "touch-id"
    } else {
        "passkey"
    }
}

/// The switch as Settings shows it, for the active workspace.
pub(crate) fn switch_dto(state: &AppState) -> ligus_proto::SandboxSwitchDto {
    let guard = ligus_runtime::executor::off_guard();
    let sw = ligus_runtime::sandbox_off::current();
    let ws = state.active_workspace_id();
    let svc = state.service.lock().unwrap();
    let shared = svc.device_has_shared_workspace();
    let rule = svc.unsandboxed_turns_rule(ws);
    let config = svc.load_in(ws, ligus_core::workspace_config_session_id(ws)).ok().flatten();
    let me = svc.author().id.clone();
    let local = svc.is_local_workspace(ws);
    let can_set_rule = !local && config.as_ref().is_some_and(|c| c.role_of(&me) == ligus_core::WorkspaceRole::Owner);
    let solo = local
        || config.as_ref().is_none_or(|c| {
            let links = svc.device_links(ws).unwrap_or_default();
            ligus_runtime::turn_dispatch::human_member_count(c, &links) <= 1
        });
    drop(svc);
    ligus_proto::SandboxSwitchDto {
        unsandboxed: sw.is_some(),
        keep: sw.as_ref().is_some_and(|s| s.keep),
        shared_workspaces: sw.as_ref().is_some_and(|s| s.shared_workspaces),
        set_at: sw.as_ref().map(|s| rfc3339(s.set_at_ms)).unwrap_or_default(),
        via: sw.as_ref().map(|s| s.via.clone()).unwrap_or_default(),
        guard: guard_wire(guard),
        tier: ligus_runtime::executor::sandbox_status().tier().to_string(),
        warning: ligus_runtime::sandbox_off::warning(guard, ligus_runtime::sandbox_off::device_word()),
        device_has_shared_workspace: shared,
        limit: ligus_runtime::sandbox_off::unguarded_limit(guard, shared).unwrap_or_default().to_string(),
        presence: presence_kind().into(),
        workspace_rule: if ligus_core::sandbox::UnsandboxedTurns::allows(rule) { "allowed".into() } else { "forbidden".into() },
        can_set_rule,
        solo,
        reminder_due: sw.as_ref().is_some_and(|s| ligus_runtime::sandbox_off::reminder_due(s, now_ms())),
        reset_note: RESET_NOTE.lock().unwrap_or_else(|e| e.into_inner()).clone(),
    }
}

#[tauri::command]
pub(crate) async fn get_sandbox_switch(app: AppHandle) -> Result<ligus_proto::SandboxSwitchDto, String> {
    crate::off_main(app, move |app| Ok(switch_dto(&app.state::<AppState>()))).await
}

/// Turn the sandbox off (after confirming it's this device's person) or
/// back on (no confirmation: it only tightens). `keep` needs `confirm_keep`
/// (the sheet's second confirmation).
#[tauri::command]
pub(crate) async fn set_sandbox_switch(
    app: AppHandle,
    unsandboxed: bool,
    keep: bool,
    confirm_keep: bool,
    shared_workspaces: bool,
) -> Result<ligus_proto::SandboxSwitchDto, String> {
    crate::off_main(app, move |app| {
        let state = app.state::<AppState>();
        if !unsandboxed {
            ligus_runtime::sandbox_off::turn_on().map_err(map_err)?;
            RESET_NOTE.lock().unwrap_or_else(|e| e.into_inner()).clear();
            let _ = tauri::Emitter::emit(app, "sandbox://changed", ());
            return Ok(switch_dto(&state));
        }
        if keep && !confirm_keep {
            return Err("\"Keep it off\" needs its second confirmation".into());
        }
        let guard = ligus_runtime::executor::off_guard();
        if guard == ligus_runtime::executor::OffGuard::Unguarded && state.service.lock().unwrap().device_has_shared_workspace() {
            return Err(ligus_runtime::sandbox_off::unguarded_limit(guard, true).unwrap_or_default().to_string());
        }
        let opts = ligus_runtime::sandbox_off::OffOptions { keep, shared_workspaces };
        let via = confirm_its_you(app, &state, opts)?;
        ligus_runtime::sandbox_off::turn_off(opts, via)?;
        RESET_NOTE.lock().unwrap_or_else(|e| e.into_inner()).clear();
        let _ = tauri::Emitter::emit(app, "sandbox://changed", ());
        Ok(switch_dto(&state))
    })
    .await
}

/// The kept switch's reminder was seen (Inbox → Keep it off).
#[tauri::command]
pub(crate) async fn ack_sandbox_reminder(app: AppHandle) -> Result<(), String> {
    crate::off_main(app, move |_| ligus_runtime::sandbox_off::mark_reminded(now_ms())).await
}

/// The Owner's rule for the active workspace (with a passkey).
#[tauri::command]
pub(crate) async fn set_unsandboxed_turns_rule(app: AppHandle, forbidden: bool) -> Result<ligus_proto::SandboxSwitchDto, String> {
    crate::off_main(app, move |app| {
        let state = app.state::<AppState>();
        let ws = state.active_workspace_id();
        let rule = if forbidden { ligus_core::sandbox::UnsandboxedTurns::Forbidden } else { ligus_core::sandbox::UnsandboxedTurns::Allowed };
        state.service.lock().unwrap().set_unsandboxed_turns_rule(ws, rule).map_err(map_err)?;
        let _ = tauri::Emitter::emit(app, "workspace://synced", 1);
        Ok(switch_dto(&state))
    })
    .await
}

/// Confirm it's this device's own person: Touch ID or the login password on
/// a Mac; elsewhere a passkey of theirs over a challenge bound to this
/// device and these options, verified here.
fn confirm_its_you(app: &AppHandle, state: &AppState, opts: ligus_runtime::sandbox_off::OffOptions) -> Result<&'static str, String> {
    let label = ligus_runtime::machine_hostname().unwrap_or_else(|| "this device".into());
    let summary = ligus_runtime::sandbox_off::presence_summary(&label, opts);
    #[cfg(target_os = "macos")]
    {
        let _ = app;
        let _ = state;
        crate::local_auth::confirm(&format!("turn off the agent sandbox: {summary}"))?;
        Ok("touch-id")
    }
    #[cfg(not(target_os = "macos"))]
    {
        let device = state.service.lock().unwrap().device_id();
        // A v4 UUID: 122 random bits from the OS generator.
        let nonce = *uuid::Uuid::new_v4().as_bytes();
        let challenge = ligus_runtime::sandbox_off::presence_challenge(device, opts, &nonce);
        let ws = state.active_workspace_id();
        let req = state
            .service
            .lock()
            .unwrap()
            .local_presence_request(ws, challenge, "sandboxOff", &summary)
            .map_err(map_err)?
            .ok_or("add a passkey first (Settings > Passkeys & keys): turning the sandbox off needs it")?;
        let assertion = crate::passkey_ui::presence_get(app, &req)?;
        state.service.lock().unwrap().verify_local_presence(&challenge, &assertion).map(|p| p.via).map_err(map_err)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_settings_presence_matches_the_platform() {
        let p = super::presence_kind();
        assert_eq!(p == "touch-id", cfg!(target_os = "macos"));
    }
}
