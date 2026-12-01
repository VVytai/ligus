//! The workspace roster over the config log's history ([`ConfigTimeline`]),
//! and the running roster a fold keeps while it walks one log
//! ([`RosterTracker`]).
//!
//! The config log is folded once (with its own authorization, in canonical
//! order). After every config event whose effect could change who may do
//! what, the tracker records a new [`RosterState`]; unchanged positions share
//! the previous one, so a log of heartbeats costs one `Arc` per event.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use uuid::Uuid;

use super::HoldReason;
use crate::events::{SessionEvent, SessionEventEnvelope};
use crate::identity::{ActorKind, CfgFrontier, WorkspaceRole};
use crate::session::ChatSession;

/// One member as authorization sees them.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MemberState {
    pub role: WorkspaceRole,
    pub account_id: Option<Uuid>,
    pub kind: ActorKind,
}

/// One workspace agent's binding.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AgentState {
    pub host_id: String,
    pub runtime_id: String,
    pub owner: String,
    /// Who may use it and its budgets (only the owner changes them).
    pub policy: crate::agent::AgentPolicy,
    /// Where it may run (its effective placement; rules 4 reads it).
    pub placement: crate::agent_run::Placement,
    /// The source it runs (its effective run's; a `pool` admits only
    /// workers offering it).
    pub source: String,
}

/// A host as rules 4 sees it (workspace model v3, 5.1): a record its own
/// device signed, whose device isn't revoked. Filled only under rules 4.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HostState {
    pub owner: String,
    pub kind: crate::workspace_host::HostKind,
    /// The sources it lists, when it published offers (`None`: an older
    /// writer's record, which lists none by name).
    pub offers: Option<Vec<String>>,
}

/// One device, as the trust events on this log certify it.
///
/// A device id is derived from the device's signing key
/// ([`crate::crypto::device_id_for`]) and a certificate whose id isn't its
/// key's never verifies, so every certificate of one id names one key, and
/// only that device can sign under its id. Another account can still
/// certify the same device (its key) for itself, but that never lets it
/// sign as the device; who *holds* the device is [`DeviceState::holders`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct DeviceState {
    /// Accounts whose (undisputed) key certified this device.
    pub accounts: BTreeSet<Uuid>,
    pub revoked: bool,
    /// The device's signing key: the one its id derives from.
    pub public_key: Vec<u8>,
    /// The accounts that hold this device (see
    /// [`RosterState::account_holds_device`]). When more than one account
    /// certified it anywhere on the log, the ones the device itself vouched
    /// for: a certificate of it the device published, or a config event it
    /// signed stamped for that account (only the device's holder can sign
    /// either, and the whole log is read, so no position, backdated or not,
    /// changes it). An account that certified someone else's device key for
    /// itself holds nothing. A device that vouched for no one (a phone: its
    /// person's laptop enrolls it) is held by every account that certified
    /// it.
    pub holders: BTreeSet<Uuid>,
    /// Whether [`DeviceState::holders`] was read from the device's own
    /// signatures (it vouched for them), rather than being every account
    /// that certified it. Only then does holding a device more than one
    /// account certified make it one's own to revoke (R5): a device that
    /// vouched for no one can't tell its person from an adopter.
    pub vouched: bool,
    /// Accounts this device acts for without holding their key: each one's
    /// certificate for it was only ever published by another device (the
    /// owner's desktop approving `ligus serve enroll`), or that a certified,
    /// non-delegated device of the account published for it (sticky: the
    /// device re-publishing the certificate it was handed doesn't undo it). A
    /// device that holds an account key publishes its own certificate for
    /// that account. A vote it
    /// signs for one of these accounts doesn't count toward a human gate (see
    /// `authz::authorize`).
    pub delegated_for: BTreeSet<Uuid>,
    /// A phone: its key is a P-256 Secure Enclave key (the certificate's
    /// `alg`, inside the account's signature and the id's derivation).
    /// Capped to the phone tier (`authz::phone`).
    pub phone: bool,
}

impl DeviceState {
    /// Whether this device signs for `account` as a delegated host.
    pub fn delegated_for(&self, account: Uuid) -> bool {
        self.delegated_for.contains(&account)
    }

    /// The device's key, when `env` (signed by this device) verifies under
    /// it and the account its stamp names (if any) certified this device.
    pub fn verifying_key(&self, env: &SessionEventEnvelope) -> Option<&[u8]> {
        let account = env.actor_stamp.as_ref().and_then(|s| s.actor.account_id);
        if account.is_some_and(|a| !self.accounts.contains(&a)) || self.public_key.is_empty() {
            return None;
        }
        crate::crypto::verify_envelope(env, &self.public_key)
            .is_ok()
            .then_some(self.public_key.as_slice())
    }
}

/// An agent signing key certified by its host device (A3).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AgentKeyState {
    pub agent_id: Uuid,
    pub host_device_id: Uuid,
    pub signing_public_key: Vec<u8>,
}

/// Who may do what at one position of the config log.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct RosterState {
    pub members: BTreeMap<String, MemberState>,
    pub agents: BTreeMap<Uuid, AgentState>,
    pub devices: BTreeMap<Uuid, DeviceState>,
    /// Rules 4: the live hosts by id ([`HostState`]); empty below it.
    pub hosts: BTreeMap<String, HostState>,
    /// Agent keys by `key_id` (an agent-signed envelope's `signer_device_id`).
    pub agent_keys: BTreeMap<Uuid, AgentKeyState>,
    pub dearth: bool,
    /// The workspace rules version in force (2 from the seed).
    pub rules: u32,
    /// The path zones (Admin-set review bars) in force.
    pub zones: Vec<crate::flow::PathZone>,
    /// The authorized workspace-key rotations so far (B1).
    pub key_epochs: crate::keys::KeyEpochs,
    /// Each device's own published X25519 key-agreement key (B1): the only
    /// keys a rotation seals to.
    pub ka_keys: BTreeMap<Uuid, Vec<u8>>,
    /// Each account's registered passkeys and recovery keys, by credential
    /// id (B3).
    pub passkeys: BTreeMap<Uuid, BTreeMap<String, crate::presence::PasskeyKey>>,
    /// Accounts without a credential that may register a first passkey,
    /// once (B.4.6): the founder (from the seed), and anyone an Admin's
    /// presence-confirmed act lets in: adding them as a new member, or
    /// re-granting their role after their credentials were removed.
    pub passkey_grants: BTreeSet<Uuid>,
    /// Each account's signing key as this log registers it, undisputed only.
    /// A link statement names the key in force at its position.
    pub account_keys: BTreeMap<Uuid, Vec<u8>>,
    /// Each account's live identity links, by link id (IDENTITY-AND-FORGES
    /// §2.2). Claims only: they grant nothing here, and whether one verifies
    /// is device-local.
    pub links: BTreeMap<Uuid, BTreeMap<Uuid, crate::identity_link::IdentityLink>>,
    /// The workspace's WebAuthn relying party (`WorkspaceRulesSet.presence`;
    /// `ligus.ai` until one is set). Every presence check uses it.
    pub presence_policy: crate::presence::PresencePolicy,
    /// Whether an allowed `WorkspaceRulesSet` is on the log (the genesis one
    /// is presence-free once, never again).
    pub rules_written: bool,
    /// The workspace's founder (the config seed's creator): outranks every
    /// other Owner and is the only one who cuts an Owner (review P-A2b).
    pub founder: String,
    /// The workspace's repositories by id (a removed one is a tombstone).
    pub repos: BTreeMap<Uuid, crate::workspace_repo::RepoEntry>,
    /// Each live repo's synced aliases (`WorkspaceRepoAliasesSet`; design
    /// 12). Names only; a device uses one only after a person there accepts
    /// it.
    pub repo_aliases: BTreeMap<Uuid, Vec<String>>,
    /// Synced host aliases, alias host → a live repo's canonical host
    /// (`WorkspaceHostAliasSet`).
    pub host_aliases: BTreeMap<String, String>,
    /// The attachment policy and the blocklist of content hashes in force
    /// (issue #118).
    pub attachments: crate::attachment::AttachmentRules,
    /// Rules 3: (device, account) certificates the log allowed that their
    /// device hasn't accepted yet, so they count for nothing. The device
    /// accepts by publishing its own copy, which needs no presence (the
    /// publisher's did).
    pub unaccepted: BTreeSet<(Uuid, Uuid)>,
}

impl RosterState {
    pub fn role_of(&self, actor_id: &str) -> Option<WorkspaceRole> {
        self.members.get(actor_id).map(|m| m.role)
    }

    /// Whether `repo_id` names a live (not removed) workspace repo here.
    pub fn repo_live(&self, repo_id: Uuid) -> bool {
        self.repos.get(&repo_id).is_some_and(|r| !r.removed)
    }

    /// Whether `account` certified `device` (and the device is not revoked).
    pub fn account_certified(&self, account: Uuid, device: Uuid) -> bool {
        self.devices
            .get(&device)
            .is_some_and(|d| d.accounts.contains(&account))
    }

    /// Whether `account` holds the device `device` names
    /// ([`DeviceState::holders`]): revoking a device is self-service for an
    /// account that holds it (R5), and an unbound agent of an account runs
    /// only on a device that account holds. An account that certified
    /// someone else's device (its key) for itself holds nothing.
    pub fn account_holds_device(&self, account: Uuid, device: Uuid) -> bool {
        self.devices
            .get(&device)
            .is_some_and(|d| d.holders.contains(&account))
    }

    /// Whether `device` is `account`'s own to revoke (R5, and a service
    /// member's own device): `account` holds it, and either the device
    /// itself vouched for it or no other current member holds it. A device
    /// more than one member certified that vouched for none of them (a
    /// phone, a box its person's desktop enrolled) is held by its person and
    /// any adopter alike, so it is no one's own: it is revoked down the
    /// ranks over all of them (or by its person once the others are gone).
    pub fn account_owns_device(&self, account: Uuid, device: Uuid) -> bool {
        self.devices.get(&device).is_some_and(|d| {
            d.holders.contains(&account)
                && (d.vouched
                    || d.holders.iter().all(|h| {
                        *h == account || !self.members.values().any(|m| m.account_id == Some(*h))
                    }))
        })
    }

    /// Whether a device is certified (by some undisputed account) and not
    /// revoked.
    pub fn device_trusted(&self, device: Uuid) -> bool {
        self.devices
            .get(&device)
            .is_some_and(|d| !d.revoked && !d.accounts.is_empty())
    }

    /// Whether `host` may hold keys for `agent_id` here: the agent is bound
    /// to that host, or, unbound, its owner's account holds the host.
    ///
    /// Rules 4 (G3, G14): by the agent's placement. A `host` placement
    /// admits that host while its record is live and its owner a member; a
    /// `pool` admits every live worker whose record offers the agent's
    /// source; the owner's devices as before; `chatCreator` (the default
    /// agent) holds no keys.
    pub fn agent_bound_to(&self, agent_id: Uuid, host: Uuid) -> bool {
        let Some(agent) = self.agents.get(&agent_id) else {
            return false;
        };
        if !self.device_trusted(host) {
            return false;
        }
        if self.rules >= super::RULES_V4 {
            use crate::agent_run::Placement;
            let live = |id: &str| {
                self.hosts
                    .get(id)
                    .filter(|h| self.members.contains_key(&h.owner))
            };
            return match &agent.placement {
                Placement::OwnerDevices => self.owner_holds(&agent.owner, host),
                Placement::Host { host_id } => {
                    *host_id == host.to_string() && live(host_id).is_some()
                }
                Placement::Pool => live(&host.to_string()).is_some_and(|h| {
                    h.kind == crate::workspace_host::HostKind::Worker
                        && h.offers.as_ref().is_some_and(|o| o.contains(&agent.source))
                        && self.is_box(&h.owner, host)
                }),
                Placement::ChatCreator | Placement::Unknown => false,
            };
        }
        if agent.host_id.is_empty() {
            let owner_account = self
                .members
                .get(&agent.owner)
                .and_then(|m| m.account_id)
                .or_else(|| Uuid::parse_str(&agent.owner).ok());
            owner_account.is_some_and(|a| self.account_holds_device(a, host))
        } else {
            agent.host_id == host.to_string()
        }
    }

    /// Whether `device` is a box rather than a person's own computer: its
    /// host record's owner is a service member, or the device acts for the
    /// owner's account without holding its key (enrolled for them). A
    /// record's `kind` is its writer's word, so a `pool` (which admits every
    /// worker offering its source) checks this too.
    fn is_box(&self, owner: &str, device: Uuid) -> bool {
        let Some(m) = self.members.get(owner) else {
            return false;
        };
        m.kind == crate::identity::ActorKind::Service
            || m.account_id.is_some_and(|a| {
                self.devices
                    .get(&device)
                    .is_some_and(|d| d.delegated_for(a))
            })
    }

    /// Whether `owner` (a member id, or an account id) holds `host`.
    fn owner_holds(&self, owner: &str, host: Uuid) -> bool {
        let owner_account = self
            .members
            .get(owner)
            .and_then(|m| m.account_id)
            .or_else(|| Uuid::parse_str(owner).ok());
        owner_account.is_some_and(|a| self.account_holds_device(a, host))
    }

    /// The agent key `key_id`, if it is valid at this position: certified,
    /// and its agent still bound to the certifying host. A rebinding
    /// invalidates the old key from that position on.
    pub fn valid_agent_key(&self, key_id: Uuid) -> Option<&AgentKeyState> {
        let key = self.agent_keys.get(&key_id)?;
        self.agent_bound_to(key.agent_id, key.host_device_id)
            .then_some(key)
    }

    /// Who a rotation at this position seals the new key to (B1): every
    /// device that published its own key-agreement key, is certified and not
    /// revoked, and acts for a current member's account (a member's own
    /// devices and the serve or worker boxes enrolled for them, which is how
    /// an agent's host gets the key). A device an agent is merely bound to
    /// is not enough: a removed member's box still hosting an agent would
    /// otherwise get every later key. Nor is a certificate alone: a current
    /// member who certified a removed member's device key for themselves
    /// doesn't hold it ([`DeviceState::holders`]), so the device stops
    /// getting keys when its own person leaves. Read only by the rotating
    /// device (no fold rule reads it). Device id → X25519 public key.
    pub fn rotation_recipients(&self) -> BTreeMap<Uuid, Vec<u8>> {
        let accounts: BTreeSet<Uuid> = self.members.values().filter_map(|m| m.account_id).collect();
        self.ka_keys
            .iter()
            .filter(|(device, _)| {
                let Some(d) = self.devices.get(device) else {
                    return false;
                };
                !d.revoked && d.holders.iter().any(|a| accounts.contains(a))
            })
            .map(|(d, k)| (*d, k.clone()))
            .collect()
    }

    fn fingerprint(&self) -> u64 {
        let mut h = std::collections::hash_map::DefaultHasher::new();
        self.hash(&mut h);
        h.finish()
    }
}

/// The running roster while one log is folded (see the module docs).
#[derive(Debug, Clone, Default)]
pub struct RosterTracker {
    pub state: RosterState,
    /// The log's account keys ([`crate::account_keys`]): registrations,
    /// rotations and the anchors the fold found.
    book: crate::account_keys::KeyBook,
    certs: Vec<crate::crypto::DeviceCertificate>,
    /// (device, account) certificates the device published itself (the
    /// envelope's signer is the certified device).
    self_published: BTreeSet<(Uuid, Uuid)>,
    /// (device, account) certificates that a *different*, certified and
    /// non-delegated device of that account published (an enrollment). Sticky:
    /// the enrolled device re-publishing its certificate later doesn't undo it
    /// (it only ever holds certificates it was handed).
    enrolled_by_other: BTreeSet<(Uuid, Uuid)>,
    /// Device id → the accounts it vouched for anywhere on the log, for each
    /// device more than one account certified ([`RosterTracker::vouched`]):
    /// what [`DeviceState::holders`] reads.
    vouched: Arc<BTreeMap<Uuid, BTreeSet<Uuid>>>,
    /// (device, account) certificates the device itself accepted anywhere on
    /// the log ([`RosterTracker::accepted`]): under rules 3 the only ones
    /// that count.
    accepted: Arc<BTreeSet<(Uuid, Uuid)>>,
}

impl RosterTracker {
    /// Seed from the base snapshot: rules v2, and the founder's one grant to
    /// register a first passkey (the workspace's only bootstrap; every other
    /// account's first credential needs an Admin's presence-confirmed grant).
    pub fn seeded(session: &ChatSession) -> Self {
        let mut t = Self::default();
        t.state.rules = super::RULES_GENESIS;
        t.state.founder = session.creator_actor_id.clone();
        if let Some(a) = session
            .members
            .iter()
            .find(|m| m.id == session.creator_actor_id && m.role == WorkspaceRole::Owner)
            .and_then(|m| m.actor.account_id)
        {
            t.state.passkey_grants.insert(a);
        }
        t.refresh(session);
        t
    }

    /// Index the log's certificates and registrations for the account-key
    /// rules (whole log, any position: a fold sets it before folding), and
    /// anchor the founder to the device that signed the base seed.
    pub fn set_key_index(
        &mut self,
        index: Arc<crate::account_keys::KeyIndex>,
        seed: &SessionEventEnvelope,
    ) {
        self.book = crate::account_keys::KeyBook::new(index, None);
        if let Some((account, device)) = crate::account_keys::seed_anchor(seed) {
            self.book.anchor(account, device);
        }
    }

    /// An account key registration that sorts before the log's base seed:
    /// the fold doesn't reach it, but the account-key rules read every
    /// registration wherever it sorts (as the ingest roster does), so the
    /// book judges it before the fold starts.
    pub fn register_key_before_base(&mut self, env: &SessionEventEnvelope) {
        if matches!(env.payload, SessionEvent::AccountKeyRegistered { .. }) {
            self.book.register(env);
        }
    }

    /// Every account's anchor so far: account → the device of its first word
    /// (see [`crate::account_keys`]).
    pub fn key_anchors(&self) -> BTreeMap<Uuid, Uuid> {
        self.book.anchors()
    }

    /// Record which certificates their devices accepted
    /// ([`RosterTracker::accepted`]); a fold of a log on rules 3 sets it
    /// before folding.
    pub fn set_accepted(&mut self, accepted: BTreeSet<(Uuid, Uuid)>) {
        self.accepted = Arc::new(accepted);
    }

    /// Rules 3 (identity model v2, "Rules 3 in 0.4"): the (device, account)
    /// certificates on `envelopes` (a whole log, any position, any verdict)
    /// that the certified device itself accepted. An Ed25519 device accepts
    /// an account by signing anything stamped for it (its own certificate,
    /// its admission, a key-agreement key, a label): a signature by its own
    /// key, so nobody else can add one. A phone accepts with its signed
    /// enrollment statement in the certificate (`phone_consent`), or, for a
    /// phone enrolled before statements existed, by being certified by that
    /// one account alone on the whole log. A certificate someone puts on
    /// another device's public key is never accepted, so it counts for
    /// nothing: it can't hold, borrow, block or redirect the device.
    pub fn accepted(
        envelopes: &[&SessionEventEnvelope],
        workspace_id: Uuid,
    ) -> BTreeSet<(Uuid, Uuid)> {
        let trust: Vec<SessionEventEnvelope> = envelopes
            .iter()
            .filter(|e| {
                matches!(
                    e.payload,
                    SessionEvent::AccountKeyRegistered { .. }
                        | SessionEvent::AccountKeyRotated { .. }
                        | SessionEvent::DeviceCertificateAdded { .. }
                )
            })
            .map(|e| (*e).clone())
            .collect();
        let directory = crate::copies::SignerDirectory::of(&trust);
        let devices: BTreeMap<Uuid, (&[u8], &BTreeSet<Uuid>)> = directory.devices().collect();
        let mut out: BTreeSet<(Uuid, Uuid)> = BTreeSet::new();
        // Phones: the statement, or a sole certifier. Only certificates the
        // signer directory verified count (the id is its key's, the
        // account's registered key signed it): a planted certificate, under
        // a key of someone's own or for a made-up account, neither carries a
        // statement nor makes a phone contested.
        let mut phone_certifiers: BTreeMap<Uuid, BTreeSet<Uuid>> = BTreeMap::new();
        for e in envelopes {
            if let SessionEvent::DeviceCertificateAdded { certificate: c } = &e.payload {
                let verified = c.alg == crate::crypto::SigAlg::P256
                    && c.id_matches_key()
                    && devices.get(&c.device_id).is_some_and(|(key, claimants)| {
                        *key == c.device_public_key.as_slice() && claimants.contains(&c.account_id)
                    });
                if verified {
                    phone_certifiers
                        .entry(c.device_id)
                        .or_default()
                        .insert(c.account_id);
                    if c.phone_consent_ok(workspace_id) {
                        out.insert((c.device_id, c.account_id));
                    }
                }
            }
        }
        for (device, accounts) in &phone_certifiers {
            if accounts.len() == 1 {
                out.extend(accounts.iter().map(|a| (*device, *a)));
            }
        }
        // Ed25519 devices: their own signature stamped for the account.
        for e in envelopes {
            let Some(signer) = e.signer_device_id else {
                continue;
            };
            let Some((key, claimants)) = devices.get(&signer) else {
                continue;
            };
            if key.len() != crate::crypto::KEY_LEN {
                continue;
            }
            let Some(account) = e.actor_stamp.as_ref().and_then(|s| s.actor.account_id) else {
                continue;
            };
            if !claimants.contains(&account) || out.contains(&(signer, account)) {
                continue;
            }
            if crate::crypto::verify_envelope(e, key).is_ok() {
                out.insert((signer, account));
            }
        }
        out
    }

    /// Record whom each device vouched for ([`RosterTracker::vouched`]); a
    /// fold of a log with certificates sets it before folding.
    pub fn set_vouched(&mut self, vouched: BTreeMap<Uuid, BTreeSet<Uuid>>) {
        self.vouched = Arc::new(vouched);
    }

    /// For each Ed25519 device that more than one account certified on
    /// `envelopes` (a whole log, any position, any verdict), the accounts
    /// among them it vouched for: a certificate of itself it published, or
    /// any event it signed stamped for the account. Each is a signature by
    /// the device's own key (the one its id derives from), so nobody else can
    /// add one. A phone's never count (a phone is enrolled by another device
    /// and can't enroll itself), so a stolen phone can't take its person's
    /// hold away.
    pub fn vouched(envelopes: &[&SessionEventEnvelope]) -> BTreeMap<Uuid, BTreeSet<Uuid>> {
        // Nothing to tell apart (the common case) unless some device id has
        // certificates naming more than one account: checked before any
        // signature is.
        let mut named: BTreeMap<Uuid, BTreeSet<Uuid>> = BTreeMap::new();
        for e in envelopes {
            if let SessionEvent::DeviceCertificateAdded { certificate } = &e.payload {
                named
                    .entry(certificate.device_id)
                    .or_default()
                    .insert(certificate.account_id);
            }
        }
        if named.values().all(|a| a.len() < 2) {
            return BTreeMap::new();
        }
        let trust: Vec<SessionEventEnvelope> = envelopes
            .iter()
            .filter(|e| {
                matches!(
                    e.payload,
                    SessionEvent::AccountKeyRegistered { .. }
                        | SessionEvent::AccountKeyRotated { .. }
                        | SessionEvent::DeviceCertificateAdded { .. }
                )
            })
            .map(|e| (*e).clone())
            .collect();
        let directory = crate::copies::SignerDirectory::of(&trust);
        let contested: BTreeMap<Uuid, (&[u8], &BTreeSet<Uuid>)> = directory
            .devices()
            .filter(|(_, (k, a))| a.len() > 1 && k.len() == crate::crypto::KEY_LEN)
            .collect();
        let mut out: BTreeMap<Uuid, BTreeSet<Uuid>> = BTreeMap::new();
        if contested.is_empty() {
            return out;
        }
        for e in envelopes {
            let Some((key, claimants)) = e.signer_device_id.and_then(|d| contested.get(&d)) else {
                continue;
            };
            let mut named: Vec<Uuid> = e
                .actor_stamp
                .as_ref()
                .and_then(|s| s.actor.account_id)
                .into_iter()
                .collect();
            if let SessionEvent::DeviceCertificateAdded { certificate } = &e.payload {
                if Some(certificate.device_id) == e.signer_device_id {
                    named.push(certificate.account_id);
                }
            }
            named.retain(|a| {
                claimants.contains(a)
                    && !out
                        .get(&e.signer_device_id.unwrap_or_default())
                        .is_some_and(|v| v.contains(a))
            });
            if !named.is_empty() && crate::crypto::verify_envelope(e, key).is_ok() {
                out.entry(e.signer_device_id.unwrap_or_default())
                    .or_default()
                    .extend(named);
            }
        }
        out
    }

    /// Fold the trust side of an event (account keys and device certificates
    /// are self-validating, not role-gated) and, for an allowed event, the
    /// roster side read back from the fold. Returns whether the state changed.
    pub fn observe(
        &mut self,
        env: &SessionEventEnvelope,
        allowed: bool,
        fold: &ChatSession,
    ) -> bool {
        let before = self.state.clone();
        if allowed {
            // An account's own admission (its device signed the
            // self-enrollment that made it a member) anchors its key
            // (`crate::account_keys`), before the roster refresh below
            // rebuilds the devices.
            if let SessionEvent::MemberAdded { member, .. } = &env.payload {
                let was_member = self.state.members.contains_key(&member.id);
                if let Some((account, device)) =
                    crate::account_keys::admission_anchor(env, was_member)
                {
                    self.book.anchor(account, device);
                }
            }
            self.note_grant(&env.payload);
        }
        match &env.payload {
            // Self-validating: judged by the account-key rules, not by role.
            SessionEvent::AccountKeyRegistered { .. } => {
                self.book.register(env);
                self.rebuild_devices(fold);
            }
            // A rotation the log refused (under rules v2, one without the
            // account's presence) re-pins nothing.
            SessionEvent::AccountKeyRotated { .. } if allowed => {
                self.book.rotate(env, true);
                self.rebuild_devices(fold);
            }
            // Only a certificate the log allowed certifies (under rules v2 a
            // new device of an account with a passkey needs its presence).
            SessionEvent::DeviceCertificateAdded { certificate } if allowed => {
                self.certs.push(certificate.clone());
                let key = (certificate.device_id, certificate.account_id);
                match env.signer_device_id {
                    // Published by the device itself: its signature under the
                    // key the certificate names (the one its id derives from)
                    // proves it, so nobody else can make one.
                    Some(s) if s == certificate.device_id => {
                        if crate::crypto::verify_envelope(env, &certificate.device_public_key)
                            .is_ok()
                        {
                            self.self_published.insert(key);
                        }
                    }
                    // Only a publisher that itself holds the account (certified,
                    // not revoked, not delegated, at this position) enrolls:
                    // anyone else re-publishing a cert can't mark it delegated.
                    Some(s)
                        if self.state.devices.get(&s).is_some_and(|d| {
                            !d.revoked
                                && d.accounts.contains(&certificate.account_id)
                                && !d.delegated_for(certificate.account_id)
                        }) =>
                    {
                        self.enrolled_by_other.insert(key);
                    }
                    _ => {}
                }
                self.rebuild_devices(fold);
            }
            SessionEvent::AgentKeyCertified { cert } if allowed => {
                self.state.agent_keys.insert(
                    cert.key_id,
                    AgentKeyState {
                        agent_id: cert.agent_id,
                        host_device_id: cert.host_device_id,
                        signing_public_key: cert.signing_public_key.clone(),
                    },
                );
            }
            SessionEvent::WorkspaceRulesSet { version, presence } if allowed => {
                let was = self.state.rules;
                self.state.rules = *version;
                self.state.rules_written = true;
                if let Some(p) = presence {
                    self.state.presence_policy = p.clone();
                }
                // Rules 3 changes which certificates count.
                if (was >= super::RULES_V3) != (*version >= super::RULES_V3) {
                    self.rebuild_devices(fold);
                }
                // Rules 4 reads the hosts.
                if (was >= super::RULES_V4) != (*version >= super::RULES_V4) {
                    self.refresh_hosts(fold);
                }
            }
            SessionEvent::WorkspaceKeyRotated { rotation } if allowed => {
                self.state.key_epochs.push(rotation, env.canonical_key());
            }
            SessionEvent::DeviceKeyAgreementPublished {
                device_id,
                ka_public,
            } if allowed => {
                self.state.ka_keys.insert(*device_id, ka_public.clone());
            }
            SessionEvent::PasskeyRegistered { credential } if allowed => {
                self.state.passkey_grants.remove(&credential.account_id);
                self.state
                    .passkeys
                    .entry(credential.account_id)
                    .or_default()
                    .insert(
                        credential.credential_id.clone(),
                        crate::presence::PasskeyKey::from(credential),
                    );
            }
            SessionEvent::PasskeyRemoved {
                account_id,
                credential_id,
            } if allowed => {
                if let Some(m) = self.state.passkeys.get_mut(account_id) {
                    m.remove(credential_id);
                    if m.is_empty() {
                        self.state.passkeys.remove(account_id);
                    }
                }
            }
            SessionEvent::WorkspaceRepoAdded { repo } if allowed => {
                self.state.repos.insert(
                    repo.id,
                    crate::workspace_repo::RepoEntry {
                        repo: repo.clone(),
                        removed: false,
                    },
                );
            }
            SessionEvent::WorkspaceRepoUpdated {
                repo_id,
                display_name,
                default_branch,
                scratch,
            } if allowed => {
                if let Some(r) = self.state.repos.get_mut(repo_id) {
                    r.repo.display_name = display_name.clone();
                    r.repo.default_branch = default_branch.clone();
                    // Kept: no longer scratch. Never the other way round.
                    if *scratch == Some(false) {
                        r.repo.scratch = false;
                    }
                }
            }
            SessionEvent::WorkspaceRepoRemoved { repo_id } if allowed => {
                if let Some(r) = self.state.repos.get_mut(repo_id) {
                    r.removed = true;
                }
                // Its aliases go with it (a later add starts clean).
                self.state.repo_aliases.remove(repo_id);
            }
            SessionEvent::WorkspaceRepoAliasesSet { repo_id, aliases } if allowed => {
                if aliases.is_empty() {
                    self.state.repo_aliases.remove(repo_id);
                } else {
                    self.state.repo_aliases.insert(*repo_id, aliases.clone());
                }
            }
            SessionEvent::WorkspaceHostAliasSet { alias, host } if allowed => {
                if host.is_empty() {
                    self.state.host_aliases.remove(alias);
                } else {
                    self.state.host_aliases.insert(alias.clone(), host.clone());
                }
            }
            SessionEvent::IdentityLinkPublished { link } if allowed => {
                let m = self.state.links.entry(link.account_id).or_default();
                m.retain(|_, l| l.subject_key() != link.subject_key());
                m.insert(link.link_id, link.clone());
            }
            SessionEvent::IdentityLinkRemoved {
                account_id,
                link_id,
            } if allowed => {
                if let Some(m) = self.state.links.get_mut(account_id) {
                    m.remove(link_id);
                    if m.is_empty() {
                        self.state.links.remove(account_id);
                    }
                }
            }
            SessionEvent::AttachmentPolicySet { policy } if allowed => {
                self.state.attachments.policy = policy.clone();
            }
            SessionEvent::AttachmentHashBlocked { sha256 } if allowed => {
                self.state.attachments.blocked.insert(sha256.clone());
            }
            SessionEvent::AttachmentHashUnblocked { sha256 } if allowed => {
                self.state.attachments.blocked.remove(sha256);
            }
            SessionEvent::WorkspaceHostUpserted { .. }
            | SessionEvent::WorkspaceHostsUpdated { .. }
            | SessionEvent::WorkspaceHostRemoved { .. }
                if allowed =>
            {
                self.refresh_hosts(fold)
            }
            e if allowed && touches_roster(e) => self.refresh(fold),
            _ => {}
        }
        self.state != before
    }

    /// B.4.6: an allowed act that lets an account without a credential
    /// register a first passkey. Both need an Admin's presence, except a
    /// self-enrollment through an invite an Admin issued (which itself needed
    /// presence when issued). An idempotent self re-add of an existing member
    /// grants nothing.
    fn note_grant(&mut self, e: &SessionEvent) {
        let account = match e {
            SessionEvent::MemberAdded { member, .. }
                if !self.state.members.contains_key(&member.id) =>
            {
                member.actor.account_id
            }
            SessionEvent::MemberRoleChanged { change, .. } => self
                .state
                .members
                .get(&change.member_id)
                .and_then(|m| m.account_id),
            _ => None,
        };
        if let Some(a) = account.filter(|a| self.state.passkeys.get(a).is_none_or(|m| m.is_empty()))
        {
            self.state.passkey_grants.insert(a);
        }
    }

    fn refresh(&mut self, fold: &ChatSession) {
        self.state.members = fold
            .members
            .iter()
            .map(|m| {
                (
                    m.id.clone(),
                    MemberState {
                        role: m.role,
                        account_id: m.actor.account_id,
                        kind: m.actor.kind,
                    },
                )
            })
            .collect();
        self.state.agents = fold
            .workspace_agents
            .iter()
            .map(|a| {
                (
                    a.id,
                    AgentState {
                        host_id: a.host_id.clone(),
                        runtime_id: a.runtime_id.clone(),
                        owner: a.owner_actor_id.clone(),
                        policy: a.policy(),
                        placement: a.effective_placement(),
                        source: a.effective_run().source,
                    },
                )
            })
            .collect();
        self.state.dearth = fold.guards.dearth_on().is_some();
        self.state.zones = fold.flow.zones.clone();
        self.rebuild_devices(fold);
        self.refresh_hosts(fold);
    }

    /// Rules 4: the live hosts (records their own devices signed, devices
    /// not revoked). Empty below rules 4, so older rules' roster states are
    /// what they always were.
    fn refresh_hosts(&mut self, fold: &ChatSession) {
        if self.state.rules < super::RULES_V4 {
            self.state.hosts.clear();
            return;
        }
        self.state.hosts = fold
            .workspace_hosts
            .iter()
            .filter(|h| {
                !super::rules4::host_inert(
                    h,
                    &fold.guards.revoked_devices,
                    &fold.authz.host_signers,
                )
            })
            .map(|h| {
                let offers = h
                    .offers
                    .as_ref()
                    .map(|_| h.listed_offers().into_iter().map(|o| o.name).collect());
                (
                    h.id.clone(),
                    HostState {
                        owner: h.owner_actor_id.clone(),
                        kind: h.kind,
                        offers,
                    },
                )
            })
            .collect();
    }

    fn rebuild_devices(&mut self, fold: &ChatSession) {
        let mut devices: BTreeMap<Uuid, DeviceState> = BTreeMap::new();
        let rules3 = self.state.rules >= super::RULES_V3;
        let mut unaccepted = BTreeSet::new();
        for cert in &self.certs {
            // Rules 3: only a certificate its device accepted counts.
            if rules3 && !self.accepted.contains(&(cert.device_id, cert.account_id)) {
                unaccepted.insert((cert.device_id, cert.account_id));
                continue;
            }
            // A disputed account certifies nothing.
            let Some(key) = self.book.key(cert.account_id) else {
                continue;
            };
            if cert.verify(key).is_ok() {
                let d = devices.entry(cert.device_id).or_default();
                d.accounts.insert(cert.account_id);
                // One key per id (it derives the id): every certificate of
                // this id names it.
                d.public_key = cert.device_public_key.clone();
                let phone = cert.alg == crate::crypto::SigAlg::P256;
                d.phone |= phone;
                let key = (cert.device_id, cert.account_id);
                // A phone holds its own key and signs only as its person (the
                // laptop enrolls it, but it never acts *for* them): not a
                // delegated host.
                if !phone
                    && (!self.self_published.contains(&key)
                        || self.enrolled_by_other.contains(&key))
                {
                    d.delegated_for.insert(cert.account_id);
                }
            }
        }
        // Who holds each device (see `DeviceState::holders`).
        for (id, d) in devices.iter_mut() {
            d.holders = match self.vouched.get(id) {
                Some(v) => d.accounts.intersection(v).copied().collect(),
                None => d.accounts.clone(),
            };
            d.vouched = !d.holders.is_empty() && self.vouched.contains_key(id);
        }
        for d in &fold.guards.revoked_devices {
            devices.entry(*d).or_default().revoked = true;
        }
        self.state.devices = devices;
        self.state.unaccepted = unaccepted;
        self.state.account_keys = self.book.keys();
    }
}

/// Events whose effect can change the roster state.
fn touches_roster(e: &SessionEvent) -> bool {
    matches!(
        e,
        SessionEvent::MemberAdded { .. }
            | SessionEvent::MemberRemoved { .. }
            | SessionEvent::MemberRetired { .. }
            | SessionEvent::MemberLeft { .. }
            | SessionEvent::MemberRoleChanged { .. }
            | SessionEvent::AgentRosterUpdated { .. }
            | SessionEvent::AgentUpserted { .. }
            | SessionEvent::AgentRemoved { .. }
            | SessionEvent::DeviceRevoked { .. }
            | SessionEvent::DearthModeChanged { .. }
            | SessionEvent::JoinApproved { .. }
            | SessionEvent::SessionSnapshot { .. }
    ) || matches!(
        e,
        SessionEvent::FlowRecorded {
            record: crate::flow::FlowRecord::Zone(_) | crate::flow::FlowRecord::ZoneRemoved { .. }
        }
    )
}

/// How far past this device's newest config event a frontier may claim to be
/// and still be waited for (A-14).
pub const FRONTIER_SLACK: u64 = 4096;

/// The roster at every position of one workspace's config log.
#[derive(Debug, Clone, Default)]
pub struct ConfigTimeline {
    /// Canonical keys of the folded config events, ascending.
    keys: Vec<(u64, Uuid)>,
    /// For each key, the index in `states` in force after that event.
    at: Vec<u32>,
    /// `states[0]` is the base seed's roster.
    states: Vec<Arc<RosterState>>,
    /// Every config event this device holds (folded or not) → its lamports
    /// (one per kept copy: two signers' copies of one id can sit at two
    /// lamports, see [`crate::copies`]).
    held: HashMap<Uuid, Vec<u64>>,
    /// Every account key and certificate on the log (all copies), and who
    /// can sign under each device and agent key id from them
    /// ([`crate::copies::SignerDirectory`], built on first use): what a chat
    /// fold tells copies of one id apart by.
    signer_events: Arc<Vec<SessionEventEnvelope>>,
    signers: Arc<std::sync::OnceLock<crate::copies::SignerDirectory>>,
    /// Every rotation body on the log, authorized or not: keys a device can
    /// open from these are read-only candidates (B1; never sealed under
    /// unless authorized).
    rotations: Vec<crate::keys::SignedRotation>,
    /// Every allowed removal, demotion and revocation, with its watermark
    /// (Phase A, item 2; see [`Cut`]).
    cuts: Vec<Cut>,
    /// Each account's anchor on this log (`crate::account_keys`): the device
    /// that signed its first word (the founder's seed, or its own admission).
    anchors: BTreeMap<Uuid, Uuid>,
    fingerprint: u64,
}

/// What a cut cuts.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum CutKind {
    /// `MemberRemoved`: the member's later events are judged as of the
    /// removal (not a member).
    Removed(String),
    /// A demoting `MemberRoleChanged`: judged with the new role.
    Demoted(String),
    /// `DeviceRevoked`: the device's later events never fold.
    Revoked(Uuid),
}

/// An allowed removal, demotion or revocation on the config log and the
/// watermark it carried ([`crate::watermark`]).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Cut {
    /// The cut event's canonical key (a config position).
    pub key: (u64, Uuid),
    /// Which copy of its id the cut event is ([`crate::copies::CopyRef`]):
    /// `0` unless another signer's copy shares the id.
    pub copy: u32,
    pub kind: CutKind,
    /// For a removal: the agent keys of agents the member owned there.
    pub agent_keys: BTreeSet<Uuid>,
    pub watermark: Vec<crate::watermark::Watermark>,
}

impl Cut {
    /// Whether this cut concerns `env` (see [`crate::watermark`]).
    pub fn applies(&self, env: &SessionEventEnvelope) -> bool {
        let author = env
            .actor_stamp
            .as_ref()
            .map(|s| s.actor.id.as_str())
            .unwrap_or("");
        match &self.kind {
            CutKind::Removed(m) => {
                author == m
                    || env
                        .signer_device_id
                        .is_some_and(|k| self.agent_keys.contains(&k))
            }
            CutKind::Demoted(m) => author == m,
            CutKind::Revoked(d) => env.signer_device_id == Some(*d),
        }
    }

    /// The events of one log this cut's watermark covers (held by its
    /// author), as `(signer, event id)`: an id names a signer's own event.
    pub fn covered(
        &self,
        log: Uuid,
        chains: &crate::watermark::Chains,
    ) -> BTreeSet<(Option<Uuid>, Uuid)> {
        let mut out = BTreeSet::new();
        for w in self.watermark.iter().filter(|w| w.log == log) {
            out.extend(
                chains
                    .ancestors(w.signer, &w.heads, &w.gaps)
                    .into_iter()
                    .map(|id| (Some(w.signer), id)),
            );
        }
        out
    }

    /// Whether `env` (the copy `copy` of its id) sorts before this cut in
    /// the fold's order.
    pub fn is_before(&self, env: &SessionEventEnvelope, copy: u32) -> bool {
        (env.canonical_key(), copy) < (self.key, self.copy)
    }

    /// The config position the cut's later events are judged at.
    pub fn frontier(&self) -> CfgFrontier {
        CfgFrontier {
            lamport: self.key.0,
            event_id: self.key.1,
        }
    }
}

impl ConfigTimeline {
    /// Start a timeline at the base seed.
    pub fn begin(seed: RosterState) -> Self {
        Self {
            states: vec![Arc::new(seed)],
            ..Default::default()
        }
    }

    /// Note an event of the config log this device holds (folded or not).
    pub fn note_held(&mut self, event_id: Uuid, lamport: u64) {
        let l = self.held.entry(event_id).or_default();
        if !l.contains(&lamport) {
            l.push(lamport);
        }
    }

    /// Record the log's account keys and certificates (see
    /// [`crate::copies::signer_events`]).
    pub fn set_signer_events(&mut self, events: Vec<SessionEventEnvelope>) {
        self.signer_events = Arc::new(events);
        self.signers = Arc::default();
    }

    /// Who can sign on this workspace, from the config log's certificates.
    pub fn signers(&self) -> &crate::copies::SignerDirectory {
        self.signers
            .get_or_init(|| crate::copies::SignerDirectory::of(&self.signer_events))
    }

    /// Note a rotation body seen on the log (authorized or not).
    pub fn note_rotation(&mut self, rotation: &crate::keys::SignedRotation) {
        if !self.rotations.contains(rotation) {
            self.rotations.push(rotation.clone());
        }
    }

    /// Every rotation body seen on the log, authorized or not.
    pub fn rotation_candidates(&self) -> &[crate::keys::SignedRotation] {
        &self.rotations
    }

    /// Record an allowed cut.
    pub fn push_cut(&mut self, cut: Cut) {
        self.cuts.push(cut);
    }

    /// Every allowed removal, demotion and revocation, in canonical order.
    pub fn cuts(&self) -> &[Cut] {
        &self.cuts
    }

    /// Record the accounts' key anchors the fold found.
    pub fn set_anchors(&mut self, anchors: BTreeMap<Uuid, Uuid>) {
        self.anchors = anchors;
    }

    /// Each account's key anchor on this log: account → device (see
    /// [`crate::account_keys`]).
    pub fn anchors(&self) -> &BTreeMap<Uuid, Uuid> {
        &self.anchors
    }

    /// Record the state after the folded event `key` (`changed` = a new state).
    pub fn push(&mut self, key: (u64, Uuid), state: &RosterState, changed: bool) {
        if changed {
            self.states.push(Arc::new(state.clone()));
        }
        self.keys.push(key);
        self.at.push((self.states.len() - 1) as u32);
    }

    /// [`finish`](Self::finish), or an empty timeline when the fold had no
    /// base (no snapshot): nothing then resolves, so every frontier holds.
    pub fn finish_if_begun(self) -> Self {
        if self.states.is_empty() {
            self
        } else {
            self.finish()
        }
    }

    /// Seal: compute the fingerprint of what the timeline decides.
    pub fn finish(mut self) -> Self {
        let mut h = std::collections::hash_map::DefaultHasher::new();
        let mut last = u32::MAX;
        for (key, idx) in self.keys.iter().zip(&self.at) {
            if *idx != last {
                key.hash(&mut h);
                self.states[*idx as usize].fingerprint().hash(&mut h);
                last = *idx;
            }
        }
        self.states[0].fingerprint().hash(&mut h);
        self.cuts.hash(&mut h);
        for e in self.signer_events.iter() {
            e.event_id.hash(&mut h);
            crate::copies::copy_key(e).hash(&mut h);
        }
        self.fingerprint = h.finish().max(1);
        self
    }

    /// A stable fingerprint of the roster history (changes only when some
    /// position's roster changes), for keying cached chat projections.
    pub fn fingerprint(&self) -> u64 {
        self.fingerprint
    }

    /// How many config events this device holds.
    pub fn events_held(&self) -> usize {
        self.held.len()
    }

    /// Whether the config event `event_id` is held on this device.
    pub fn holds(&self, event_id: Uuid) -> bool {
        self.held.contains_key(&event_id)
    }

    /// The newest folded config event: the frontier a new event stamps.
    pub fn head(&self) -> Option<CfgFrontier> {
        self.keys
            .last()
            .map(|&(lamport, event_id)| CfgFrontier { lamport, event_id })
    }

    /// The roster in force now (empty for a log without a base).
    pub fn current(&self) -> &RosterState {
        static EMPTY: std::sync::OnceLock<RosterState> = std::sync::OnceLock::new();
        self.states
            .last()
            .map(|s| &**s)
            .unwrap_or_else(|| EMPTY.get_or_init(RosterState::default))
    }

    /// The roster after every folded config event up to and including
    /// `frontier`. A frontier naming an event this device doesn't hold is
    /// held back ([`HoldReason::ConfigFrontierAhead`]); one that names a held
    /// event under the wrong lamport is forged (`Err(None)`).
    ///
    /// A-14: a hold is bounded. A frontier naming an event this device doesn't
    /// hold, at a lamport the config log has already passed, or more than
    /// [`FRONTIER_SLACK`] past its newest event, can't be waited for: it is
    /// treated like a forged one (the event is left out, not held, so it
    /// blocks no side effect). The fold is re-run as events arrive, so a
    /// genuinely late config event still validates it then.
    pub fn at(&self, frontier: CfgFrontier) -> Result<&RosterState, Option<HoldReason>> {
        match self.held.get(&frontier.event_id) {
            None => {
                let newest = self.held.values().flatten().copied().max().unwrap_or(0);
                if !self.held.is_empty()
                    && (frontier.lamport < newest
                        || frontier.lamport > newest.saturating_add(FRONTIER_SLACK))
                {
                    return Err(None);
                }
                return Err(Some(HoldReason::ConfigFrontierAhead));
            }
            Some(l) if !l.contains(&frontier.lamport) => return Err(None),
            Some(_) => {}
        }
        if self.states.is_empty() {
            return Err(Some(HoldReason::ConfigFrontierAhead));
        }
        let n = self.keys.partition_point(|k| *k <= frontier.key());
        let idx = if n == 0 { 0 } else { self.at[n - 1] as usize };
        Ok(&self.states[idx])
    }
}
