//! Revoke everywhere, and "Show my device names here", on the desktop.
//!
//! A device of yours is certified separately in each workspace, so revoking
//! it is one `DeviceRevoked` on each workspace's log, each with its own
//! passkey (`ligus_runtime::chat_service` device privacy). My devices opens
//! one sheet for it: the plan (every workspace on this computer where the
//! device is still yours and active), then one step per workspace with a
//! counted passkey sheet ("Revoke device …, in “Beta” (2 of 3)"), each
//! pushed to that workspace's relay. A step whose relay doesn't answer is
//! written here and "waiting": the app keeps sending it in the background
//! (only the open workspace syncs on its own), it goes when that workspace
//! is opened, and Retry sends it now. A cancelled passkey leaves that workspace as it was, with Retry.
//! A device revoked in some workspaces and not others (from the CLI, an
//! older desktop, a sheet closed half way) is listed under My devices with
//! where it is still active, so this or any other desktop of yours finishes
//! it. Nothing new goes on the wire.

use serde::Serialize;
use tauri::{AppHandle, Manager};
use uuid::Uuid;

use ligus_runtime::chat_service::DeviceStanding;
use ligus_runtime::workspace_invite::WorkspaceConn;

use crate::AppState;

/// One workspace on the sheet. `state` is `active` (to revoke) or
/// `revoked` (already, there).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RevokeRowDto {
    pub workspace_id: String,
    pub name: String,
    pub state: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RevokePlanDto {
    pub device_id: String,
    pub rows: Vec<RevokeRowDto>,
}

/// One step's outcome. `state`: `revoked` (and on the relay), `waiting`
/// (written here, not on the relay yet), `alreadyRevoked`, or `failed`
/// (nothing written: a cancelled passkey, the rules; `message` says why).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RevokeStepDto {
    pub workspace_id: String,
    pub state: String,
    pub message: Option<String>,
}

/// The workspaces this computer holds that a device of yours can be in:
/// every connection but this computer's own Home.
pub(crate) fn workspaces(st: &AppState) -> Vec<WorkspaceConn> {
    let local = st.local_workspace_id;
    st.settings.lock().unwrap().workspaces.iter().filter(|c| c.id() != local).cloned().collect()
}

/// The sheet's rows for `device` over `conns`: where it is yours, active or
/// already revoked. Workspaces where it isn't yours aren't listed.
pub(crate) fn plan_rows(conns: &[WorkspaceConn], standing: impl Fn(Uuid) -> DeviceStanding) -> Vec<RevokeRowDto> {
    conns
        .iter()
        .filter_map(|c| {
            let state = match standing(c.id()) {
                DeviceStanding::Active => "active",
                DeviceStanding::Revoked => "revoked",
                DeviceStanding::NotHere => return None,
            };
            Some(RevokeRowDto { workspace_id: c.id().to_string(), name: crate::shown(&c.display_name()), state: state.into() })
        })
        .collect()
}

/// Where `device`, one of your devices, can be revoked from this computer.
#[tauri::command]
pub(crate) async fn revoke_everywhere_plan(app: AppHandle, device_id: String) -> Result<RevokePlanDto, String> {
    crate::off_main(app, move |app| {
        let st = app.state::<AppState>();
        let device = Uuid::parse_str(device_id.trim()).map_err(|_| "That isn't a device id.".to_string())?;
        let conns = workspaces(&st);
        let svc = st.service.lock().unwrap();
        if device == svc.device_id() {
            return Err("You can't revoke the device you're using.".to_string());
        }
        let rows = plan_rows(&conns, |ws| svc.device_standing_in(ws, device));
        if rows.is_empty() {
            return Err("That isn't one of your devices in any workspace on this computer.".to_string());
        }
        Ok(RevokePlanDto { device_id: device.to_string(), rows })
    })
    .await
}

fn step(ws: Uuid, state: &str, message: Option<String>) -> RevokeStepDto {
    RevokeStepDto { workspace_id: ws.to_string(), state: state.into(), message }
}

/// The sentence for a relay that didn't take the revocation.
fn waiting_line(name: &str, why: &str) -> String {
    format!("Revoked on this computer. {name}'s relay didn't answer ({why}). Ligus keeps sending it while it's open, and when you open {name}; Retry sends it now.")
}

/// How long to wait before each background try to send a waiting
/// revocation: growing, for about two hours, while the app runs.
const KEEP_TRYING: [u64; 8] = [30, 60, 120, 300, 600, 1200, 1800, 3600];

/// Revoke `device` in one workspace (`index` of `total` on the sheet), with
/// its passkey, then push that workspace's log to its relay.
#[tauri::command]
pub(crate) async fn revoke_device_in_workspace(app: AppHandle, device_id: String, workspace_id: String, index: usize, total: usize) -> Result<RevokeStepDto, String> {
    let device = Uuid::parse_str(device_id.trim()).map_err(|_| "That isn't a device id.".to_string())?;
    let ws = Uuid::parse_str(workspace_id.trim()).map_err(|_| "That isn't a workspace id.".to_string())?;
    let app2 = app.clone();
    let outcome = crate::off_main(app, move |app| {
        let st = app.state::<AppState>();
        let conn = workspaces(&st).into_iter().find(|c| c.id() == ws).ok_or_else(|| "This computer isn't in that workspace any more.".to_string())?;
        let name = crate::shown(&conn.display_name());
        let r = crate::link_more::with_step(app, &name, index, total, |svc| svc.revoke_own_device_in(ws, device));
        if r.is_ok() {
            tracing::info!(target: "identity", device = %device, workspace = %ws, "revoked one of this account's devices");
        }
        Ok::<_, String>((r.map_err(|e| sentence(&e.to_string())), conn, name))
    })
    .await?;
    let (result, conn, name) = outcome;
    match result {
        Err(why) => Ok(step(ws, "failed", Some(why))),
        Ok(false) => Ok(step(ws, "alreadyRevoked", None)),
        Ok(true) => Ok(push(&app2, ws, &conn, &name).await),
    }
}

/// Send a workspace's log to its relay again (a step left `waiting`).
#[tauri::command]
pub(crate) async fn revoke_retry_sync(app: AppHandle, workspace_id: String) -> Result<RevokeStepDto, String> {
    let ws = Uuid::parse_str(workspace_id.trim()).map_err(|_| "That isn't a workspace id.".to_string())?;
    let conn = workspaces(&app.state::<AppState>()).into_iter().find(|c| c.id() == ws).ok_or_else(|| "This computer isn't in that workspace any more.".to_string())?;
    let name = crate::shown(&conn.display_name());
    Ok(push(&app, ws, &conn, &name).await)
}

async fn push(app: &AppHandle, ws: Uuid, conn: &WorkspaceConn, name: &str) -> RevokeStepDto {
    match crate::link_request_ui::sync_conn(&app.state::<AppState>(), conn).await {
        Ok(()) => step(ws, "revoked", None),
        Err(e) => {
            tracing::warn!(target: "identity", workspace = %ws, "the revocation isn't on the relay yet (trying again in the background): {e}");
            keep_trying(app.clone(), conn.clone());
            step(ws, "waiting", Some(waiting_line(name, &e)))
        }
    }
}

/// Only the open workspace syncs on its own: keep sending a waiting
/// revocation's workspace in the background until its relay takes it.
fn keep_trying(app: AppHandle, conn: WorkspaceConn) {
    tauri::async_runtime::spawn(async move {
        for secs in KEEP_TRYING {
            tokio::time::sleep(std::time::Duration::from_secs(secs)).await;
            if crate::link_request_ui::sync_conn(&app.state::<AppState>(), &conn).await.is_ok() {
                tracing::info!(target: "identity", workspace = %conn.id(), "a waiting revocation reached the relay");
                return;
            }
        }
    });
}

fn sentence(s: &str) -> String {
    let mut out = s.trim().to_string();
    if let Some(c) = out.get(..1) {
        out.replace_range(..1, &c.to_uppercase());
    }
    if !out.ends_with('.') {
        out.push('.');
    }
    out
}

/// For My devices: each of your devices revoked in some workspaces on this
/// computer and still active in others, with those workspaces' names.
/// `conns` is [`workspaces`], read before the service lock.
pub(crate) fn partly_revoked(conns: &[WorkspaceConn], svc: &ligus_runtime::ChatService) -> std::collections::HashMap<Uuid, (Vec<String>, Vec<String>)> {
    let ids: Vec<Uuid> = conns.iter().map(|c| c.id()).collect();
    let name = |ws: &Uuid| conns.iter().find(|c| c.id() == *ws).map(|c| crate::shown(&c.display_name())).unwrap_or_default();
    svc.partly_revoked_devices(&ids)
        .into_iter()
        .map(|p| (p.device_id, (p.revoked_in.iter().map(name).collect(), p.active_in.iter().map(name).collect())))
        .collect()
}

// ---- "Show my device names here" ----

/// Whether your device names show in the workspace the view shows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DeviceNamesDto {
    /// On: the names go on this workspace's log; off: other members see
    /// "one of <you>'s devices".
    pub shown: bool,
    /// Your choice, if you made one (else it follows `alone`).
    pub choice: Option<bool>,
    /// You're the workspace's only person (the default is on then).
    pub alone: bool,
    /// This computer's own Home: never synced, nothing to show.
    pub local: bool,
}

fn names_dto(svc: &ligus_runtime::ChatService, ws: Uuid) -> DeviceNamesDto {
    DeviceNamesDto { shown: svc.device_names_shown(ws), choice: svc.device_names_choice(ws), alone: svc.alone_in(ws), local: svc.is_local_workspace(ws) }
}

#[tauri::command]
pub(crate) async fn device_names_status(app: AppHandle, workspace_id: String) -> Result<DeviceNamesDto, String> {
    crate::off_main(app, move |app| {
        let st = app.state::<AppState>();
        let ws = crate::shown_workspace(&st, &workspace_id)?;
        let svc = st.service.lock().unwrap();
        Ok(names_dto(&svc, ws))
    })
    .await
}

/// Choose (`Some`) or go back to the default (`None`), and bring the
/// workspace's log in line now.
#[tauri::command]
pub(crate) async fn set_device_names_shown(app: AppHandle, workspace_id: String, on: Option<bool>) -> Result<DeviceNamesDto, String> {
    crate::off_main(app, move |app| {
        let st = app.state::<AppState>();
        let ws = crate::shown_workspace(&st, &workspace_id)?;
        let mut svc = st.service.lock().unwrap();
        svc.set_device_names_shown(ws, on).map_err(|e| e.to_string())?;
        Ok(names_dto(&svc, ws))
    })
    .await
}

/// This desktop's host label in `ws`: its name where names show there,
/// else what it is ("Mac"). Never the computer's Sharing name by default.
pub(crate) fn desktop_host_label(svc: &ligus_runtime::ChatService, ws: Uuid) -> String {
    let generic = ligus_runtime::device_names::generic_computer_name().to_string();
    if svc.device_names_shown(ws) {
        svc.own_device_name(ws, svc.device_id()).unwrap_or(generic)
    } else {
        generic
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn(room: &str) -> WorkspaceConn {
        WorkspaceConn {
            name: room[..1].to_uppercase() + &room[1..],
            relay_url: "https://relay.example".into(),
            room: room.into(),
            key: None,
            icon: None,
            dm_account: None,
            founder_actor_id: None,
            fk: None,
            inv: None,
            ek: Vec::new(),
            sig: None,
        }
    }

    #[test]
    fn the_plan_lists_where_the_device_is_yours() {
        let conns = [conn("acme"), conn("beta"), conn("gamma")];
        let beta = conns[1].id();
        let gamma = conns[2].id();
        let rows = plan_rows(&conns, |ws| {
            if ws == beta {
                DeviceStanding::Revoked
            } else if ws == gamma {
                DeviceStanding::NotHere
            } else {
                DeviceStanding::Active
            }
        });
        assert_eq!(rows.iter().map(|r| (r.name.as_str(), r.state.as_str())).collect::<Vec<_>>(), [("Acme", "active"), ("Beta", "revoked")]);
    }

    #[test]
    fn an_unreachable_relay_is_said_plainly() {
        let l = waiting_line("Beta", "connection refused");
        assert!(l.starts_with("Revoked on this computer. Beta's relay didn't answer"), "{l}");
        assert_eq!(sentence("the passkey sheet was cancelled"), "The passkey sheet was cancelled.");
    }
}
