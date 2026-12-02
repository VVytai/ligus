//! Devices and privacy: revoking one of your devices in every workspace,
//! and the device-name policy (`crate::device_names`).
//!
//! **Revoke everywhere.** A device is certified separately in each
//! workspace, so a revocation is a `DeviceRevoked` on each workspace's own
//! log, each with its own passkey (the rules ask presence for it). The
//! desktop runs [`ChatService::revoke_own_device_in`] for every workspace
//! [`ChatService::device_across`] lists as `Active`, one passkey each, and
//! pushes each log to its relay. A workspace whose relay can't be reached
//! keeps the revocation in this device's store and sends it with the next
//! sync. A device revoked in some workspaces and not in others (a revoke
//! from the CLI, from an older desktop, or one cut short) shows up in
//! [`ChatService::partly_revoked_devices`] so any of your desktops can
//! finish it. Nothing new goes on the wire: each workspace gets exactly the
//! event a single revoke writes today.

use uuid::Uuid;

use ligus_core::{workspace_config_session_id, ActorKind};

use super::{ChatError, ChatService, Result};
use crate::device_names;

/// Where one of your devices stands in one workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceStanding {
    /// Certified for you there and not revoked: a revoke would cut it.
    Active,
    /// Already revoked there.
    Revoked,
    /// Not one of your devices there (never added, or no copy of the log).
    NotHere,
}

/// A device of yours revoked in some workspaces and still active in others.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartlyRevoked {
    pub device_id: Uuid,
    pub revoked_in: Vec<Uuid>,
    pub active_in: Vec<Uuid>,
}

impl ChatService {
    /// Every device of this account in `workspace_id` and where it stands,
    /// from this device's copy of the log, folded under the workspace's own
    /// pinned founder.
    pub fn own_device_standings(&self, workspace_id: Uuid) -> std::collections::BTreeMap<Uuid, DeviceStanding> {
        let mut out = std::collections::BTreeMap::new();
        let Some(account) = self.author.account_id else { return out };
        let founder = match self.store.workspace_pin(workspace_id) {
            Ok(Some(pin)) => Some(pin.founder_account.to_string()),
            _ => self.trusted_founder.clone(),
        };
        let Ok((_, timeline)) = self.store.load_config(workspace_id, founder.as_deref(), self.local_workspace_id) else { return out };
        for (id, d) in &timeline.current().devices {
            // Certified by another account only: not yours to cut here.
            if d.accounts.contains(&account) {
                out.insert(*id, if d.revoked { DeviceStanding::Revoked } else { DeviceStanding::Active });
            }
        }
        out
    }

    /// `device`'s standing in `workspace_id`.
    pub fn device_standing_in(&self, workspace_id: Uuid, device: Uuid) -> DeviceStanding {
        self.own_device_standings(workspace_id).get(&device).copied().unwrap_or(DeviceStanding::NotHere)
    }

    /// `device`'s standing in each of `workspaces`.
    pub fn device_across(&self, device: Uuid, workspaces: &[Uuid]) -> Vec<(Uuid, DeviceStanding)> {
        workspaces.iter().map(|ws| (*ws, self.device_standing_in(*ws, device))).collect()
    }

    /// Revoke `device`, one of this account's, in `workspace_id`, under that
    /// workspace's own pinned founder (it may not be the open one). The
    /// passkey comes from the presence provider. `Ok(false)`: it was already
    /// revoked there.
    pub fn revoke_own_device_in(&mut self, workspace_id: Uuid, device: Uuid) -> Result<bool> {
        if device == self.device_id {
            return Err(ChatError::Unauthorized("you can't revoke the device you're using".into()));
        }
        match self.device_standing_in(workspace_id, device) {
            DeviceStanding::Revoked => return Ok(false),
            DeviceStanding::NotHere => return Err(ChatError::Unauthorized("that isn't one of your devices in this workspace".into())),
            DeviceStanding::Active => {}
        }
        let config = workspace_config_session_id(workspace_id);
        if self.store.workspace_pin(workspace_id)?.is_some() {
            self.with_pinned_founder(workspace_id, |svc| svc.revoke_device(config, workspace_id, device))?;
        } else {
            self.revoke_device(config, workspace_id, device)?;
        }
        Ok(true)
    }

    /// Your devices revoked in at least one of `workspaces` and still active
    /// in another: a revocation to finish.
    pub fn partly_revoked_devices(&self, workspaces: &[Uuid]) -> Vec<PartlyRevoked> {
        let standings: Vec<(Uuid, std::collections::BTreeMap<Uuid, DeviceStanding>)> =
            workspaces.iter().map(|ws| (*ws, self.own_device_standings(*ws))).collect();
        let mut devices: std::collections::BTreeSet<Uuid> = standings.iter().flat_map(|(_, m)| m.keys().copied()).collect();
        devices.remove(&self.device_id);
        devices
            .into_iter()
            .filter_map(|d| {
                let with = |want: DeviceStanding| -> Vec<Uuid> { standings.iter().filter(|(_, m)| m.get(&d) == Some(&want)).map(|(w, _)| *w).collect() };
                let (revoked_in, active_in) = (with(DeviceStanding::Revoked), with(DeviceStanding::Active));
                (!revoked_in.is_empty() && !active_in.is_empty()).then_some(PartlyRevoked { device_id: d, revoked_in, active_in })
            })
            .collect()
    }
}

// The device-name policy (`crate::device_names`).
impl ChatService {
    /// Whether this device's person is the only person in `workspace_id`
    /// (boxes and agents don't count).
    pub fn alone_in(&self, workspace_id: Uuid) -> bool {
        let me = self.author.id.clone();
        let account = self.author.account_id;
        let Ok(Some(config)) = self.load_in(workspace_id, workspace_config_session_id(workspace_id)) else { return true };
        !config
            .members
            .iter()
            .filter(|m| m.actor.kind == ActorKind::Human)
            .any(|m| m.actor.id != me && (account.is_none() || m.actor.account_id != account))
    }

    /// Whether your device names go on `workspace_id`'s log: your choice
    /// there, else on while you're alone in it. Always for a box.
    pub fn device_names_shown(&self, workspace_id: Uuid) -> bool {
        if self.author.kind == ActorKind::Service {
            return true;
        }
        device_names::names_shown(&self.store, workspace_id, self.alone_in(workspace_id))
    }

    /// Your choice for `workspace_id`, if you made one.
    pub fn device_names_choice(&self, workspace_id: Uuid) -> Option<bool> {
        device_names::names_shown_choice(&self.store, workspace_id)
    }

    /// Choose whether your device names show in `workspace_id` (`None`:
    /// follow the default), and bring the log in line now. Returns how many
    /// labels were written.
    pub fn set_device_names_shown(&mut self, workspace_id: Uuid, on: Option<bool>) -> Result<usize> {
        device_names::set_names_shown_choice(&self.store, workspace_id, on)?;
        self.apply_device_names(workspace_id)
    }

    /// Bring `workspace_id`'s log in line with the policy when it changed
    /// since this device last did (a choice, or someone else joining a
    /// workspace you were alone in). Cheap when nothing changed.
    pub fn reconcile_device_names(&mut self, workspace_id: Uuid) -> Result<usize> {
        if self.author.kind == ActorKind::Service || self.is_local_workspace(workspace_id) {
            return Ok(0);
        }
        let shown = self.device_names_shown(workspace_id);
        if device_names::applied(&self.store, workspace_id) == Some(shown) {
            return Ok(0);
        }
        self.apply_device_names(workspace_id)
    }

    /// Write each of your devices' names on `workspace_id`'s log (shown), or
    /// clear them (hidden). A name the log carries is kept on this device
    /// first, so My devices here still shows it. A delegated computer
    /// handles only itself.
    fn apply_device_names(&mut self, workspace_id: Uuid) -> Result<usize> {
        let Some(account) = self.author.account_id else { return Ok(0) };
        let Some(config) = self.load_in(workspace_id, workspace_config_session_id(workspace_id))? else { return Ok(0) };
        let shown = self.device_names_shown(workspace_id);
        let mut devices = vec![self.device_id];
        if !self.delegated {
            for d in self.own_devices(workspace_id)? {
                if !d.revoked && !devices.contains(&d.device_id) {
                    devices.push(d.device_id);
                }
            }
        }
        let mut wrote = 0;
        let mut failed = false;
        for d in devices {
            let current = config.device_labels.get(&d).and_then(|m| m.get(&account)).cloned().unwrap_or_default();
            if !current.trim().is_empty() && device_names::local_name(&self.store, d).is_none() {
                device_names::remember_name(&self.store, d, &current)?;
            }
            let want = if shown { device_names::local_name(&self.store, d).unwrap_or_else(|| current.clone()) } else { String::new() };
            if want == current {
                continue;
            }
            match self.publish_device_label(workspace_id, d, &want, false) {
                Ok(true) => wrote += 1,
                Ok(false) => {}
                Err(e) => {
                    failed = true;
                    tracing::warn!(target: "identity", device = %d, error = %e, "couldn't bring a device name in line with the workspace's setting");
                }
            }
        }
        if !failed {
            device_names::set_applied(&self.store, workspace_id, shown)?;
        }
        Ok(wrote)
    }

    /// What `device` is called on this device: the name it was given here,
    /// else the one its person's log shows in `workspace_id`.
    pub fn own_device_name(&self, workspace_id: Uuid, device: Uuid) -> Option<String> {
        device_names::local_name(&self.store, device).or_else(|| {
            let account = self.author.account_id?;
            self.device_label_of(workspace_id, device, account).filter(|l| !l.trim().is_empty())
        })
    }
}

#[cfg(test)]
#[path = "device_privacy_tests.rs"]
mod tests;
