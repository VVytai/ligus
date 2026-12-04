//! Workspace keys on the config log (Phase 0, B1): this device's own
//! key-agreement key, and signed key rotations.

use ligus_core::keys::SignedRotation;
use ligus_core::{workspace_config_session_id, SessionEvent, SessionEventEnvelope};
use uuid::Uuid;

use super::{ChatError, ChatService, Result};

/// A rotation this device just issued.
pub struct RotationIssued {
    pub rotation: SignedRotation,
    /// The new workspace key (this device is always one of its recipients).
    pub key: [u8; 32],
    pub envelope: SessionEventEnvelope,
}

impl ChatService {
    /// The config log folded with this device's founder pin for it. Keys are
    /// only ever decided on a pinned fold (B2 residual): without a pin a
    /// forged lower-lamport seed could choose the roster rotations seal to.
    pub(crate) fn pinned_config(
        &self,
        workspace_id: Uuid,
    ) -> Result<(Option<ligus_core::ChatSession>, std::sync::Arc<ligus_core::authz::ConfigTimeline>)> {
        let Some(pin) = self.store.workspace_pin(workspace_id)? else {
            return Err(ChatError::Unauthorized(
                "this device has no founder pin for the workspace (join it from an invite)".into(),
            ));
        };
        Ok(self.store.load_config(workspace_id, Some(&pin.founder_account.to_string()), self.local_workspace_id)?)
    }

    /// Publish this device's own X25519 key-agreement key on `workspace_id`'s
    /// config log, and its hybrid key (the same key with the ML-KEM-768 key
    /// derived from its seed, `docs/design/hybrid-key-seal.md` 2.2), unless
    /// the log already carries exactly those for this device. Rotations seal
    /// only to keys published this way, with the hybrid seal where there is a
    /// hybrid key. Returns whether it published.
    pub fn publish_key_agreement(&mut self, workspace_id: Uuid, ka: &ligus_core::KeyAgreementKeypair) -> Result<bool> {
        let ka_public = ka.public_key_bytes();
        let mlkem_public = ka.mlkem_public_key_bytes();
        let mlkem_public = mlkem_public.as_ref().map(|m| m.as_slice());
        if self.local_workspace_id == Some(workspace_id) {
            return Ok(false);
        }
        let (config, timeline) = self.pinned_config(workspace_id)?;
        if config.is_none() {
            return Ok(false);
        }
        let roster = timeline.current();
        let need_ka = !roster.ka_keys.get(&self.device_id).is_some_and(|k| k.as_slice() == ka_public);
        let need_hybrid = mlkem_public.is_some_and(|mlkem| {
            !roster.pq_keys.get(&self.device_id).is_some_and(|(k, m)| k.as_slice() == ka_public && m.as_slice() == mlkem)
        });
        if !need_ka && !need_hybrid {
            return Ok(false);
        }
        // The same X25519 key with a different ML-KEM key: this device lost
        // the ML-KEM seed it published (a restored or rolled-back data dir).
        // Rotations sealed to the old hybrid key can't be opened here; only a
        // new rotation, after this publication, reaches this device again.
        if let (Some((k, m)), Some(mlkem)) = (roster.pq_keys.get(&self.device_id), mlkem_public) {
            if k.as_slice() == ka_public && m.as_slice() != mlkem {
                tracing::warn!(
                    target: "keys",
                    "this device's ML-KEM key changed since it was published; key rotations sealed to the old one \
                     can't be opened here until an Admin rotates the workspace key again"
                );
            }
        }
        // The config log's roster must certify this device (a joiner may have
        // published its identity on a chat log only). This never asks for a
        // passkey: under rules v2 a new device of an account with one is
        // confirmed explicitly (`confirm_device`), and until then it publishes
        // no key.
        if !timeline.current().device_trusted(self.device_id) && !self.delegated && self.author.account_id.is_some() {
            let config_id = workspace_config_session_id(workspace_id);
            let certified = self.store.has_device_certificate_in(workspace_id, config_id, self.device_id, self.author.account_id.unwrap_or_default())?;
            if !certified {
                self.publish_identity(config_id, workspace_id)?;
            }
            if !self.device_confirmed(workspace_id)? {
                return Err(ChatError::Unauthorized(
                    "this device isn't confirmed for the workspace yet (Settings → Passkeys & keys → Confirm this device)".into(),
                ));
            }
        }
        if need_ka {
            self.append_signed(
                workspace_config_session_id(workspace_id),
                workspace_id,
                SessionEvent::DeviceKeyAgreementPublished { device_id: self.device_id, ka_public: ka_public.to_vec() },
            )?;
        }
        // After the X25519 key, so the fold already has the key it names.
        if let (true, Some(mlkem)) = (need_hybrid, mlkem_public) {
            self.append_signed(
                workspace_config_session_id(workspace_id),
                workspace_id,
                SessionEvent::DeviceHybridKeyPublished {
                    device_id: self.device_id,
                    ka_public: ka_public.to_vec(),
                    mlkem_public: mlkem.to_vec(),
                },
            )?;
        }
        Ok(true)
    }

    /// Rotate `workspace_id`'s key: a fresh key sealed to every recipient at
    /// the head of the config log (each current member's devices that
    /// published a key-agreement key, and bound agent hosts), signed as a
    /// `WorkspaceKeyRotated` at version head + 1. Admin+ (and presence under
    /// rules v2). The caller publishes the body to the relay keyring route
    /// ([`crate::keyring::publish_rotation`]) for devices whose config log is
    /// behind.
    pub fn rotate_workspace_key(&mut self, workspace_id: Uuid) -> Result<RotationIssued> {
        if self.local_workspace_id == Some(workspace_id) {
            return Err(ChatError::Unauthorized("the local workspace has no shared key".into()));
        }
        let (config, timeline) = self.pinned_config(workspace_id)?;
        if config.is_none() {
            return Err(ChatError::Unauthorized("the workspace configuration hasn't synced to this device yet".into()));
        }
        if !timeline.current().ka_keys.contains_key(&self.device_id) {
            return Err(ChatError::Unauthorized(
                "this device hasn't published its key-agreement key, so it couldn't read the new key".into(),
            ));
        }
        let (rotation, key) = crate::keyring::new_rotation(workspace_id, &timeline)
            .map_err(|e| ChatError::Unauthorized(e.to_string()))?;
        let envelope = self.append_signed(
            workspace_config_session_id(workspace_id),
            workspace_id,
            SessionEvent::WorkspaceKeyRotated { rotation: rotation.clone() },
        )?;
        Ok(RotationIssued { rotation, key, envelope })
    }
}

/// Refused where a workspace requires quantum-safe key delivery and the
/// other device's request offers no ML-KEM key.
pub const PQ_NEEDS_UPDATE: &str =
    "this workspace requires quantum-safe key delivery, and that device runs a Ligus without it: update it, then ask again";

/// A device that rotations seal to but that has no quantum-safe key yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqGap {
    pub device_id: Uuid,
    /// The accounts the device is certified for.
    pub accounts: Vec<Uuid>,
}

impl ChatService {
    /// Whether `workspace_id` requires quantum-safe key delivery, at the
    /// head of its config log as this device has it (folded from the founder
    /// pin). An error when that can't be known: callers refuse, rather than
    /// treat it as not required.
    pub fn pq_required(&self, workspace_id: Uuid) -> Result<bool> {
        Ok(self.pinned_config(workspace_id)?.1.current().pq_required)
    }

    /// The devices that keep `workspace_id` from requiring quantum-safe key
    /// delivery (`docs/design/hybrid-key-seal.md` 2.5): each still receives
    /// the workspace key with the X25519 seal alone.
    pub fn pq_readiness(&self, workspace_id: Uuid) -> Result<Vec<PqGap>> {
        let (_, timeline) = self.pinned_config(workspace_id)?;
        let roster = timeline.current();
        Ok(roster
            .pq_gaps()
            .into_iter()
            .map(|device_id| PqGap {
                device_id,
                accounts: roster.devices.get(&device_id).map(|d| d.holders.iter().copied().collect()).unwrap_or_default(),
            })
            .collect())
    }

    /// Require (or stop requiring) quantum-safe key delivery in
    /// `workspace_id`. Admin, with passkey presence. Turning it on is
    /// refused while a device lacks a hybrid key, and first rotates the
    /// workspace key (sealed hybrid to every device, since none lacks a
    /// hybrid key), then records the setting: protection starts with a key no
    /// X25519-only seal ever carried. Each is its own passkey step; stopped
    /// after the rotation, the workspace has a new key and the setting stays
    /// off, never "required" over an old key. Returns the rotation (none when
    /// turning it off, or when it failed before rotating) next to the
    /// outcome: the caller publishes a rotation to the relay keyring route
    /// even when the setting step then failed.
    pub fn set_pq_required(&mut self, workspace_id: Uuid, on: bool) -> (Option<RotationIssued>, Result<()>) {
        match self.set_pq_required_inner(workspace_id, on) {
            Ok(issued) => (issued, Ok(())),
            Err((issued, e)) => (issued, Err(e)),
        }
    }

    fn set_pq_required_inner(&mut self, workspace_id: Uuid, on: bool) -> std::result::Result<Option<RotationIssued>, (Option<RotationIssued>, ChatError)> {
        let before = |e: ChatError| (None, e);
        if self.local_workspace_id == Some(workspace_id) {
            return Err(before(ChatError::Unauthorized("the local workspace has no shared key".into())));
        }
        if on {
            let gaps = self.pq_readiness(workspace_id).map_err(before)?;
            if !gaps.is_empty() {
                return Err(before(ChatError::Unauthorized(format!(
                    "{} device{} still receive{} the workspace key without quantum protection: update {} or remove {} first",
                    gaps.len(),
                    if gaps.len() == 1 { "" } else { "s" },
                    if gaps.len() == 1 { "s" } else { "" },
                    if gaps.len() == 1 { "it" } else { "them" },
                    if gaps.len() == 1 { "it" } else { "them" },
                ))));
            }
        }
        if !on {
            self.append_signed(workspace_config_session_id(workspace_id), workspace_id, SessionEvent::PostQuantumSealsRequired { on })
                .map_err(before)?;
            return Ok(None);
        }
        let issued = self.rotate_workspace_key(workspace_id).map_err(before)?;
        // No gap means every recipient is sealed hybrid; the fold denies the
        // setting otherwise anyway (the head epoch must be hybrid).
        let res = self.append_signed(workspace_config_session_id(workspace_id), workspace_id, SessionEvent::PostQuantumSealsRequired { on });
        match res {
            Ok(_) => Ok(Some(issued)),
            Err(e) => Err((Some(issued), e)),
        }
    }
}

impl ChatService {
    /// Every authorized epoch key this device holds for `workspace_id`, for an
    /// invite or pairing payload (B1 newcomer bootstrap).
    pub fn delivered_epoch_keys(
        &self,
        workspace_id: Uuid,
        src: &crate::keyring::KeySource,
    ) -> Result<Vec<crate::keyring::DeliveredKey>> {
        let Ok((config, timeline)) = self.pinned_config(workspace_id) else { return Ok(Vec::new()) };
        if config.is_none() {
            return Ok(Vec::new());
        }
        let ring = crate::keyring::KeyringEngine::build(workspace_id, Some(&timeline), src, &[]);
        Ok(ring
            .authorized_keys(&timeline)
            .into_iter()
            .map(|(v, k)| crate::keyring::DeliveredKey::new(v, &k))
            .collect())
    }
}
