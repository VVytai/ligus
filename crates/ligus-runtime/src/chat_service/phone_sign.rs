//! Events a phone signs with its own key, relayed by a box (Phase B).
//!
//! A box is its own service member: it never signs as the phone's person.
//! For what only a person may do, the box drafts the event **as the phone's
//! person, to be signed by the phone's own P-256 device key**: it fixes the
//! digest fields, the phone confirms with the person's passkey over the
//! presence challenge, then signs the preimage; the box checks the signature
//! against the phone's certificate, judges the event exactly as every fold
//! will, and appends it. The box can withhold such an event; it can't forge
//! or alter one as long as the phone reads the preimage before signing it
//! (`ligus_core::admission::check_phone_admission_preimage`,
//! `ligus_core::phone_action::check_phone_action_preimage`): the bytes come
//! from the box. It carries box admissions (the phone tier allows nothing
//! else about membership) and the typed phone actions
//! ([`ligus_core::phone_action::PhoneAction`]: post, vote, answer, clear a
//! lockdown, ask a host to apply and withdraw that request).

use ligus_core::crypto::{DeviceCertificate, SigAlg};
use ligus_core::presence::PresenceAssertion;
use ligus_core::phone_action::PhoneAction;
use ligus_core::{workspace_config_session_id, ActorStamp, SessionEvent, SessionEventEnvelope, Timestamp};
use uuid::Uuid;

use super::presence::PresenceRequest;
use super::{ChatError, ChatService, Result};

/// A drafted phone-signed event and its presence request.
#[derive(Debug, Clone)]
pub struct PhoneDraft {
    pub env: SessionEventEnvelope,
    pub request: PresenceRequest,
}

impl ChatService {
    /// Certify `device_id`'s P-256 key as a phone of this device's account in
    /// `workspace_id` (the person's presence confirms it). Never from a box.
    pub fn certify_phone(&mut self, workspace_id: Uuid, device_id: Uuid, public_key: &[u8]) -> Result<DeviceCertificate> {
        if self.delegated || self.author.kind == ligus_core::ActorKind::Service {
            return Err(ChatError::Unauthorized("only a person's own device enrolls their phone".into()));
        }
        let account = self.author.account_id.ok_or_else(|| ChatError::Unauthorized("this device has no account".into()))?;
        // A phone's device id is the one its Secure Enclave key derives.
        if device_id != ligus_core::crypto::device_id_for(SigAlg::P256, public_key) {
            return Err(ChatError::Unauthorized("the phone's device id isn't the one its key derives".into()));
        }
        let certificate = DeviceCertificate::issue_p256(&self.account_keypair, account, public_key, Timestamp::now());
        let config_id = self.ensure_workspace_config(workspace_id)?;
        self.append_signed(config_id, workspace_id, SessionEvent::DeviceCertificateAdded { certificate: certificate.clone() })?;
        Ok(certificate)
    }

    /// Draft a box admission for the phone `phone` to sign itself: as the
    /// person the phone is certified for, on the config log, at this box's
    /// head. Nothing is written.
    /// Returns the draft, its invite and the redeem key's seed (for the
    /// admission code only).
    pub fn draft_phone_admission(
        &mut self,
        workspace_id: Uuid,
        phone: Uuid,
        ttl_ms: i64,
        request: Option<&crate::box_admission::JoinRequest>,
    ) -> Result<(PhoneDraft, Uuid, [u8; 32])> {
        self.check_pq_admission(workspace_id, request)?;
        let (payload, invite, seed) = super::box_admission_payload(ttl_ms, request)?;
        Ok((self.draft_for_phone(workspace_id, phone, payload)?, invite, seed))
    }

    /// Draft `payload` on `workspace_id`'s config log as the person phone
    /// `phone` is certified for, to be signed by that phone.
    pub fn draft_for_phone(&mut self, workspace_id: Uuid, phone: Uuid, payload: SessionEvent) -> Result<PhoneDraft> {
        self.draft_for_phone_on(workspace_config_session_id(workspace_id), workspace_id, phone, payload)
    }

    /// The member phone `phone` is certified for here (its actor, stamped
    /// with the phone as its device). Refused for a revoked or unknown
    /// phone, or one whose person isn't a member.
    ///
    /// A phone never vouches on the log (its person's desktop enrolls it),
    /// so when another member also certified its key for themselves (device
    /// keys are public: every certificate on the log carries one), the
    /// fold's holders name both. The phone's person is then, in order:
    ///
    /// 1. the one holder the phone itself has signed as here (its actions,
    ///    verified under its own key): its choice, which no certificate
    ///    changes;
    /// 2. the person this device resolved it to while it had a single
    ///    certifier ([`Self::pin_phone_persons`] records it after every
    ///    sync; device-local).
    ///
    /// Otherwise (both certificates arrived before this device ever saw
    /// the phone with one), or if that person no longer holds it or isn't a
    /// member, the phone names no one: fail closed, never another certifier
    /// (identity model v2, 7.3a; the phone naming its account in its
    /// requests, 0.4, removes this case).
    pub fn phone_person(&self, workspace_id: Uuid, phone: Uuid) -> Result<ligus_core::ActorIdentity> {
        let (config, timeline) = self.store.load_config(workspace_id, self.trusted_founder.as_deref(), self.local_workspace_id)?;
        let config = config.ok_or_else(|| ChatError::Unauthorized("the workspace configuration hasn't synced to this box yet".into()))?;
        let roster = timeline.current();
        let device = roster
            .devices
            .get(&phone)
            .filter(|d| d.phone && !d.revoked)
            .ok_or_else(|| ChatError::Unauthorized("that isn't an enrolled phone of this workspace".into()))?;
        let not_member = || ChatError::Unauthorized("that phone's person isn't a member here".into());
        let account = if device.holders.len() == 1 {
            let only = device.holders.first().copied();
            if let Some(a) = only {
                // Best effort: a failed write only loses the pin.
                let _ = self.store.pin_phone_person(workspace_id, phone, a);
            }
            only
        } else {
            let signed = self.device_chosen_accounts(workspace_id, phone, &device.public_key)?;
            let mut signed = signed.into_iter().filter(|a| device.holders.contains(a));
            match (signed.next(), signed.next()) {
                (Some(a), None) => Some(a),
                // Signed as two holders: no choice to follow.
                (Some(_), Some(_)) => None,
                // A recorded person that no longer holds it names no one
                // (fail closed), never another certifier.
                (None, _) => self.store.phone_person_pin(workspace_id, phone)?.filter(|a| device.holders.contains(a)),
            }
        }
        .ok_or_else(not_member)?;
        let member = config
            .members
            .iter()
            .find(|m| m.actor.kind == ligus_core::ActorKind::Human && m.actor.account_id == Some(account))
            .ok_or_else(not_member)?;
        let mut actor = member.actor.clone();
        // The person's current name (identity model v2, 5.4), never the
        // roster's frozen copy; stamps carry no picture (O2).
        crate::profiles::resolve_actor(&mut actor, &config.profiles);
        actor.avatar_url = None;
        actor.device_id = Some(phone);
        Ok(actor)
    }

    /// Record, for every phone of `workspace_id` that one account alone
    /// certified, that account as its person here ([`Self::phone_person`]):
    /// a certificate someone adds later then changes nothing. Run after
    /// every sync by the devices that act for phones (boxes).
    pub fn pin_phone_persons(&self, workspace_id: Uuid) -> Result<()> {
        let (_, timeline) = self.store.load_config(workspace_id, self.trusted_founder.as_deref(), self.local_workspace_id)?;
        for (id, d) in &timeline.current().devices {
            if d.phone && !d.revoked && d.holders.len() == 1 {
                if let Some(a) = d.holders.first() {
                    self.store.pin_phone_person(workspace_id, *id, *a)?;
                }
            }
        }
        Ok(())
    }

    /// Whether phone `phone`'s certificate for `account` here carries the
    /// phone's own enrollment statement (identity model v2, 7.3a).
    pub fn phone_consented(&self, workspace_id: Uuid, phone: Uuid, account: Uuid) -> Result<bool> {
        let (_, timeline) = self.store.load_config(workspace_id, self.trusted_founder.as_deref(), self.local_workspace_id)?;
        let key = timeline.current().account_keys.get(&account).cloned().unwrap_or_default();
        Ok(self.store.trust_envelopes(workspace_id)?.iter().any(|e| {
            matches!(&e.payload, SessionEvent::DeviceCertificateAdded { certificate: c }
                if c.device_id == phone
                    && c.account_id == account
                    && c.verify(&key).is_ok()
                    && c.phone_consent_ok(workspace_id))
        }))
    }

    /// Publish phone `phone`'s enrollment statement (`signature`, its P-256
    /// key over `ligus_core::crypto::phone_consent_preimage` for `account`
    /// here) with a copy of its certificate for `account`: the phone's own
    /// acceptance, which rules 3 counts. A box relays it for its phones.
    /// Returns `Ok(false)` when it was already published.
    pub fn publish_phone_consent(&mut self, workspace_id: Uuid, phone: Uuid, account: Uuid, signature: &[u8]) -> Result<bool> {
        if self.phone_consented(workspace_id, phone, account)? {
            return Ok(false);
        }
        let (_, timeline) = self.store.load_config(workspace_id, self.trusted_founder.as_deref(), self.local_workspace_id)?;
        let key = timeline.current().account_keys.get(&account).cloned().unwrap_or_default();
        let cert = self.store.trust_envelopes(workspace_id)?.into_iter().find_map(|e| match e.payload {
            SessionEvent::DeviceCertificateAdded { certificate }
                if certificate.device_id == phone
                    && certificate.account_id == account
                    && certificate.alg == SigAlg::P256
                    && certificate.verify(&key).is_ok() =>
            {
                Some(certificate)
            }
            _ => None,
        });
        let Some(mut certificate) = cert else {
            return Err(ChatError::Unauthorized("that phone isn't certified for that account here".into()));
        };
        certificate.phone_consent = Some(signature.to_vec());
        if !certificate.phone_consent_ok(workspace_id) {
            return Err(ChatError::Unauthorized(BAD_CONSENT.into()));
        }
        let config_id = workspace_config_session_id(workspace_id);
        self.append_signed(config_id, workspace_id, SessionEvent::DeviceCertificateAdded { certificate })?;
        Ok(true)
    }

    /// The current members other than its person ([`Self::phone_person`])
    /// who also certified phone `phone`'s key. A revocation goes strictly
    /// down the ranks over every holder, so while one at or above the
    /// person's rank holds it, the person can't revoke their own phone: My
    /// devices says so and who can. Empty for a phone only its person holds.
    pub fn phone_co_holders(&self, workspace_id: Uuid, phone: Uuid) -> Result<Vec<ligus_core::ActorIdentity>> {
        let (config, timeline) = self.store.load_config(workspace_id, self.trusted_founder.as_deref(), self.local_workspace_id)?;
        let Some(config) = config else { return Ok(Vec::new()) };
        let roster = timeline.current();
        let Some(device) = roster.devices.get(&phone).filter(|d| d.phone && !d.revoked) else { return Ok(Vec::new()) };
        let person = self.phone_person(workspace_id, phone).ok().and_then(|p| p.account_id);
        Ok(config
            .members
            .iter()
            .filter(|m| m.actor.kind == ligus_core::ActorKind::Human)
            .filter(|m| m.actor.account_id.is_some_and(|a| Some(a) != person && device.holders.contains(&a)))
            .map(|m| m.actor.clone())
            .collect())
    }

    /// The accounts of the person who admitted this box (repos review F12,
    /// the box owner): the Admins whose `JoinApproved` issued the admission
    /// this box's own `MemberAdded` redeemed, while they are still members
    /// at Admin or above. Empty when this device wasn't admitted that way.
    pub fn box_owner_accounts(&self, workspace_id: Uuid) -> Result<std::collections::BTreeSet<Uuid>> {
        let mut out = std::collections::BTreeSet::new();
        let (config, timeline) = self.store.load_config(workspace_id, self.trusted_founder.as_deref(), self.local_workspace_id)?;
        let Some(config) = config else { return Ok(out) };
        let me = self.author.id.as_str();
        let invite = self.store.config_envelopes(workspace_id)?.into_iter().find_map(|e| match &e.payload {
            SessionEvent::MemberAdded { member, invite: Some(i), .. }
                if member.id == me
                    && e.signer_device_id == Some(self.device_id)
                    && e.actor_stamp.as_ref().is_some_and(|st| st.actor.id == me) =>
            {
                Some(*i)
            }
            _ => None,
        });
        let Some(invite) = invite else { return Ok(out) };
        let roster = timeline.current();
        for approver in config.guards.join_approvals.get(&ligus_core::authorization::invite_subject(invite)).into_iter().flatten() {
            if let Some(m) = roster.members.get(approver).filter(|m| m.role.rank() >= ligus_core::WorkspaceRole::Admin.rank()) {
                out.extend(m.account_id);
            }
        }
        Ok(out)
    }

    /// Whether phone `phone` is certified here (enrolled, not revoked, its
    /// person a member) for one of `accounts`.
    pub fn phone_of_accounts(&self, workspace_id: Uuid, phone: Uuid, accounts: &std::collections::BTreeSet<Uuid>) -> bool {
        let Ok(person) = self.phone_person(workspace_id, phone) else { return false };
        person.account_id.is_some_and(|a| accounts.contains(&a))
    }

    /// Draft `payload` on `session_id` (a chat of `workspace_id`, or its
    /// config log) as the person phone `phone` is certified for, to be signed
    /// by that phone, at this box's head. Nothing is written.
    pub fn draft_for_phone_on(&mut self, session_id: Uuid, workspace_id: Uuid, phone: Uuid, payload: SessionEvent) -> Result<PhoneDraft> {
        let actor = self.phone_person(workspace_id, phone)?;
        let (_, timeline) = self.store.load_config(workspace_id, self.trusted_founder.as_deref(), self.local_workspace_id)?;
        let mut env = SessionEventEnvelope::new(session_id, workspace_id, self.store.max_sequence(workspace_id, session_id)?.unwrap_or(0) + 1, payload);
        // One past the newest event of the log this box holds, named as the
        // stamp's `log_head` (`ligus_core::lamport`): the phone signs a lamport
        // every fold can account for.
        let log_head = self.store.lamport_head(workspace_id, session_id)?;
        env.lamport = ligus_core::lamport::next(log_head);
        env.actor_stamp = Some(ActorStamp {
            actor,
            recorded_at: Timestamp::now(),
            cfg_frontier: timeline.head(),
            presence: None,
            runtime_effect: false,
            prev: self.store.last_signed_by(workspace_id, session_id, phone, env.lamport)?,
            sig_alg: SigAlg::P256,
            log_head,
        });
        let request = self.presence_request(&env)?;
        Ok(PhoneDraft { env, request })
    }

    /// Draft the event a phone asked for (`action`), as its person, and say
    /// whether the rules need the person's passkey presence for it: the box
    /// judges the unsigned draft as every fold will, so anything the fold
    /// would refuse for another reason is refused here, before the phone
    /// signs anything. Nothing is written.
    pub fn draft_phone_action(&mut self, workspace_id: Uuid, phone: Uuid, action: &PhoneAction) -> Result<(PhoneDraft, bool)> {
        if let Some(why) = action.malformed() {
            return Err(ChatError::Unauthorized(why.into()));
        }
        let actor = self.phone_person(workspace_id, phone)?;
        // A grant whose effect needs the person's passkey (agent
        // questions 6.2), whatever the rules say.
        let mut needs_presence = false;
        let chat = self
            .load_in(workspace_id, action.chat_id())?
            .filter(|c| c.workspace_id == workspace_id)
            .ok_or_else(|| ChatError::Unauthorized("no such chat in this workspace".into()))?;
        let payload = match action {
            PhoneAction::Post { text, .. } => {
                let mut m = ligus_core::ChatMessage::new(ligus_core::MessageRole::User, actor.display_name.clone(), text.clone());
                m.actor_identity = Some(actor.clone());
                SessionEvent::MessageAppended { message: m }
            }
            PhoneAction::Vote { proposal_id, diff_digest, approved, .. } => {
                if !chat.proposals.iter().any(|p| p.id == *proposal_id) {
                    return Err(ChatError::Unauthorized("no such proposal in this chat".into()));
                }
                SessionEvent::ProposalVoteCast {
                    proposal_id: *proposal_id,
                    approval: ligus_core::ProposalApproval {
                        actor_id: actor.id.clone(),
                        role: chat.role_of(&actor.id),
                        approved: *approved,
                        created_at: Timestamp::now(),
                        diff_digest: Some(diff_digest.clone()),
                    },
                }
            }
            PhoneAction::Answer { ask_id, answer, option_index, ask_digest, text, decline, grant_v, .. } => {
                let st = chat.flow.asks.get(ask_id).filter(|a| a.is_open()).ok_or_else(|| ChatError::Unauthorized("that question is already answered or closed".into()))?;
                if st.is_v2() {
                    // A v2 card (agent questions 6.3): the phone drew it from
                    // the signed ask and names its digest; the box drafts
                    // nothing for a card the phone didn't see.
                    let choice = super::asks::AskChoice { option: *option_index, text: text.clone(), decline: *decline };
                    let ligus_core::flow::FlowRecord::HumanAnswered(mut a) = super::asks::answer_record(self, &chat, st, &choice)? else {
                        return Err(ChatError::Unauthorized("not an answer".into()));
                    };
                    if a.ask_digest != *ask_digest {
                        return Err(ChatError::Unauthorized("the question isn't the one the phone showed: refresh and answer again".into()));
                    }
                    if a.answer != *answer || a.text != *text {
                        return Err(ChatError::Unauthorized("the answer doesn't match the card's option".into()));
                    }
                    a.by = actor.display_name.clone();
                    // `grantV` only when the phone itself drew the access
                    // card (an older phone's answer counts for nothing).
                    a.grant_v = a.grant_v.filter(|_| grant_v.is_some_and(|v| v >= ligus_core::flow::access::GRANT_V1));
                    needs_presence = st.grant_needs_presence();
                    SessionEvent::FlowRecorded { record: ligus_core::flow::FlowRecord::HumanAnswered(a) }
                } else {
                if *decline || !text.is_empty() {
                    return Err(ChatError::Unauthorized("an older question takes neither Not now nor a separate reply".into()));
                }
                if !ask_digest.is_empty() && self.ask_digest_here(workspace_id, chat.id, *ask_id)?.as_deref() != Some(ask_digest.as_str()) {
                    return Err(ChatError::Unauthorized("the question isn't the one the phone showed: refresh and answer again".into()));
                }
                SessionEvent::FlowRecorded {
                    record: ligus_core::flow::FlowRecord::HumanAnswered(ligus_core::flow::HumanAnswered {
                        ask_id: *ask_id,
                        answer: answer.clone(),
                        option_index: *option_index,
                        by: actor.display_name.clone(),
                        at_ms: ligus_core::flow::now_ms(),
                        ask_digest: ask_digest.clone(),
                        ..Default::default()
                    }),
                }
                }
            }
            PhoneAction::ClearLockdown { chat_id, raises } => {
                // Only lockdowns in force here, each named by its raise: a
                // phone showing an older view prepares again.
                let active: Vec<Uuid> =
                    self.workspace_guards(workspace_id)?.lockdowns_of(*chat_id).iter().filter_map(|l| l.raise_event_id).collect();
                if raises.iter().any(|r| !active.contains(r)) {
                    return Err(ChatError::Unauthorized("a lockdown it names isn't in force here: refresh and prepare again".into()));
                }
                SessionEvent::ChatLockdownCleared { chat_id: *chat_id, raises: raises.clone() }
            }
            PhoneAction::RequestApply { proposal_id, diff_digest, host_device_id, expected_base_commit, repo_id, .. } => {
                SessionEvent::ProposalApplyRequested {
                    request: ligus_core::workspace_repo::ApplyRequest {
                        id: Uuid::new_v4(),
                        proposal_id: *proposal_id,
                        diff_digest: diff_digest.clone(),
                        host_device_id: *host_device_id,
                        expected_base_commit: expected_base_commit.clone(),
                        repo_id: *repo_id,
                    },
                }
            }
            PhoneAction::WithdrawApply { proposal_id, request_id, .. } => {
                SessionEvent::ProposalApplyWithdrawn { request_id: *request_id, proposal_id: *proposal_id }
            }
            PhoneAction::Archive { proposal_id, archived, .. } => {
                let Some(p) = chat.proposals.iter().find(|p| p.id == *proposal_id) else {
                    return Err(ChatError::Unauthorized("no such proposal in this chat".into()));
                };
                // As on a desktop (`archive_proposals`): a proposal that
                // still waits on someone isn't archived.
                if *archived && ligus_core::proposal_archive::waits_on_someone(p, &chat) {
                    return Err(ChatError::Unauthorized("it still waits on a decision, so it can't be archived".into()));
                }
                SessionEvent::ProposalDismissed { proposal_id: *proposal_id, dismissed: *archived }
            }
            PhoneAction::ProposeMemory { chat_id, op, rationale } => {
                // A new entry is named by its proposal; the source chat's
                // egress is recorded (it can only narrow who reads the note).
                let proposal_id = Uuid::new_v4();
                let op = match op {
                    ligus_core::memory::MemoryOp::Create { title, body, tags, .. } => {
                        ligus_core::memory::MemoryOp::Create { entry_id: proposal_id, title: title.clone(), body: body.clone(), tags: tags.clone() }
                    }
                    other => other.clone(),
                };
                let mut source = ligus_core::memory::MemorySource { chat_id: Some(*chat_id), ..Default::default() };
                self.stamp_memory_egress(workspace_id, &mut source);
                SessionEvent::FlowRecorded {
                    record: ligus_core::flow::FlowRecord::MemoryProposed(ligus_core::memory::MemoryProposal {
                        proposal_id,
                        op,
                        proposer: String::new(),
                        source,
                        rationale: rationale.clone(),
                    }),
                }
            }
        };
        let session_id = action.session_id(workspace_id);
        let draft = self.draft_for_phone_on(session_id, workspace_id, phone, payload)?;
        // Judge the unsigned draft as the phone's (the phone tier, the
        // presence table, the action's own rules).
        let mut probe = draft.env.clone();
        probe.signer_device_id = Some(phone);
        let (config, timeline) = self.store.load_config(workspace_id, self.trusted_founder.as_deref(), self.local_workspace_id)?;
        let presence = match self.authorize_as_fold(&probe, config.as_ref(), &timeline) {
            Ok(()) => needs_presence,
            Err(ChatError::Unauthorized(why)) if why == ligus_core::authz::PRESENCE_REQUIRED => true,
            Err(e) => return Err(e),
        };
        Ok((draft, presence))
    }

    /// Whether a phone may name itself in `workspace_id` (workspace model
    /// v3, 17.6): from rules 4 ([`ligus_core::authz::profiles::PHONE_NAMES_ITSELF_FROM`]).
    /// Before it, its person's desktop renames it.
    pub fn phone_can_name_itself(&self, workspace_id: Uuid) -> Result<bool> {
        let (_, timeline) = self.store.load_config(workspace_id, self.trusted_founder.as_deref(), self.local_workspace_id)?;
        Ok(timeline.current().rules >= ligus_core::authz::profiles::PHONE_NAMES_ITSELF_FROM)
    }

    /// Draft phone `phone`'s own name, `label`, as its person, to be signed
    /// by the phone (`DeviceLabelSet` for itself on the config log; workspace
    /// model v3, 17.6), judged as every fold will. Refused with
    /// [`RENAME_ON_DESKTOP`] before rules 4. `label` must already be clean
    /// (the phone checks the draft names exactly what it sent). Nothing is
    /// written.
    pub fn draft_phone_label(&mut self, workspace_id: Uuid, phone: Uuid, label: &str) -> Result<PhoneDraft> {
        if label.trim().is_empty() {
            return Err(ChatError::Unauthorized("a phone's name can't be empty".into()));
        }
        ligus_core::profile::label_ok(label).map_err(|e| ChatError::Unauthorized(e.into()))?;
        let actor = self.phone_person(workspace_id, phone)?;
        if !self.phone_can_name_itself(workspace_id)? {
            return Err(ChatError::Unauthorized(RENAME_ON_DESKTOP.into()));
        }
        let account = actor.account_id.ok_or_else(|| ChatError::Unauthorized("that phone's person has no account here".into()))?;
        let payload = SessionEvent::DeviceLabelSet {
            label: ligus_core::profile::DeviceLabel { device_id: phone, account_id: account, label: label.to_string() },
        };
        let draft = self.draft_for_phone(workspace_id, phone, payload)?;
        let mut probe = draft.env.clone();
        probe.signer_device_id = Some(phone);
        let (config, timeline) = self.store.load_config(workspace_id, self.trusted_founder.as_deref(), self.local_workspace_id)?;
        self.authorize_as_fold(&probe, config.as_ref(), &timeline)?;
        Ok(draft)
    }

    /// The preimage of `draft` without presence (an action the rules don't
    /// need a passkey for), for the phone to check and sign.
    pub fn phone_unconfirmed_preimage(draft: &mut PhoneDraft) -> Vec<u8> {
        if let Some(s) = draft.env.actor_stamp.as_mut() {
            s.presence = None;
        }
        draft.env.clear_raw();
        ligus_core::crypto::envelope_preimage(&draft.env)
    }

    /// Stamp the person's passkey assertion into `draft` and return the
    /// preimage the phone signs.
    pub fn phone_preimage(draft: &mut PhoneDraft, assertion: PresenceAssertion) -> Vec<u8> {
        if let Some(s) = draft.env.actor_stamp.as_mut() {
            s.presence = Some(assertion);
        }
        draft.env.clear_raw();
        ligus_core::crypto::envelope_preimage(&draft.env)
    }

    /// Append `draft` with the phone's signature (64 bytes, P-256), after
    /// checking it against the phone's certificate here and judging it as
    /// every fold will. The box's own key never signs it. Stored under a
    /// fresh local sequence (the phone signed the draft's own), and refused
    /// when this phone signed something else on that log since the draft
    /// (its chain link would fork): prepare again.
    pub fn append_phone_signed(&mut self, draft: PhoneDraft, signature: Vec<u8>) -> Result<SessionEventEnvelope> {
        let mut env = draft.env;
        let phone = env.actor_stamp.as_ref().and_then(|s| s.actor.device_id).ok_or_else(|| ChatError::Unauthorized("no phone".into()))?;
        if self.store.has_event_in(env.workspace_id, env.event_id)? {
            return Err(ChatError::Unauthorized("already committed".into()));
        }
        if env.actor_stamp.as_ref().and_then(|s| s.prev) != self.store.last_signed_by(env.workspace_id, env.session_id, phone, u64::MAX)? {
            return Err(ChatError::Unauthorized(STALE_DRAFT.into()));
        }
        env.signer_device_id = Some(phone);
        env.signature = Some(signature);
        let (config, timeline) = self.store.load_config(env.workspace_id, self.trusted_founder.as_deref(), self.local_workspace_id)?;
        let device = timeline
            .current()
            .devices
            .get(&phone)
            .filter(|d| d.phone && !d.revoked)
            .ok_or_else(|| ChatError::Unauthorized("that isn't an enrolled phone of this workspace".into()))?;
        device.verifying_key(&env).ok_or_else(|| ChatError::Unauthorized("the phone's signature doesn't verify".into()))?;
        self.authorize_as_fold(&env, config.as_ref(), &timeline)?;
        // Under the store's write lock: refused if this phone's chain moved
        // past the draft's link since the check above (another connection).
        match self.store.ingest_authored(&env) {
            Err(crate::event_store::EventStoreError::StaleDraft) => return Err(ChatError::Unauthorized(STALE_DRAFT.into())),
            r => r?,
        };
        self.changes.local(&env);
        Ok(env)
    }
}

// "Add this phone" (`crate::phone_enroll`).
impl ChatService {
    /// Where `code`'s device stands in `workspace_id`.
    pub fn phone_standing(&self, workspace_id: Uuid, code: &crate::phone_enroll::PhoneCode) -> Result<crate::phone_enroll::PhoneStanding> {
        let (_, timeline) = self.store.load_config(workspace_id, self.trusted_founder.as_deref(), self.local_workspace_id)?;
        let account = self.author.account_id;
        Ok(match timeline.current().devices.get(&code.device_id) {
            None => crate::phone_enroll::PhoneStanding::New,
            Some(d) if d.revoked => crate::phone_enroll::PhoneStanding::Revoked,
            Some(d) if !d.phone => crate::phone_enroll::PhoneStanding::Conflict("that device id is a desktop or box of this workspace, not a phone".into()),
            Some(d) if d.public_key != code.public_key => {
                crate::phone_enroll::PhoneStanding::Conflict("that phone is certified here with a different key".into())
            }
            Some(d) if account.is_some_and(|a| d.accounts.contains(&a)) => crate::phone_enroll::PhoneStanding::AlreadyMine,
            Some(_) => crate::phone_enroll::PhoneStanding::Conflict("that phone is someone else's".into()),
        })
    }

    /// "Add this phone": certify the phone `code` names as this person's
    /// phone in `workspace_id` (a P-256 certificate, the phone tier), after
    /// the checks [`Self::phone_standing`] makes. The person's passkey
    /// presence is asked for by the presence provider (the desktop's sheet,
    /// a CLI's recovery key). Returns the certificate's device id.
    pub fn certify_phone_code(&mut self, workspace_id: Uuid, code: &crate::phone_enroll::PhoneCode) -> Result<Uuid> {
        code.verify().map_err(|e| ChatError::Unauthorized(e.to_string()))?;
        crate::phone_enroll::check_device_id(code.device_id, &code.public_key).map_err(ChatError::Unauthorized)?;
        match self.phone_standing(workspace_id, code)? {
            crate::phone_enroll::PhoneStanding::New => {}
            crate::phone_enroll::PhoneStanding::AlreadyMine => {
                // Added again under a new name (or one that never got a
                // synced name, enrolled before 0.5): the name it chose now,
                // synced (10.1, U5). An unchanged or empty choice writes
                // nothing; best effort, as at a first enrolment.
                let chosen = ligus_proto::names::clean_display_name(&code.label);
                let me = self.author.account_id;
                let current = me.and_then(|a| self.device_label_of(workspace_id, code.device_id, a));
                let label = match &current {
                    None => Some(phone_label(&code.label, Timestamp::now())),
                    Some(c) if !chosen.trim().is_empty() && ligus_core::profile::label_ok(&chosen).is_ok() && *c != chosen => Some(chosen),
                    Some(_) => None,
                };
                if let Some(label) = label {
                    if let Err(e) = self.set_device_label(workspace_id, code.device_id, &label) {
                        tracing::warn!(error = %e, "couldn't rename the phone added again");
                    }
                }
                return Ok(code.device_id);
            }
            crate::phone_enroll::PhoneStanding::Revoked => {
                return Err(ChatError::Unauthorized(
                    "this phone was revoked here: in the app, choose Reset this phone's key (on the screen that says it was revoked, or Settings > This phone), then add it again".into(),
                ))
            }
            crate::phone_enroll::PhoneStanding::Conflict(why) => return Err(ChatError::Unauthorized(why)),
        }
        let cert = self.certify_phone(workspace_id, code.device_id, &code.public_key)?;
        // Named in the same step (workspace model v3, 10.1; U5): the name the
        // phone chose, else "Phone · added 24 Nov". Synced, so every desktop
        // and box shows it, and renameable later. Best effort: the phone is
        // enrolled either way.
        let label = phone_label(&code.label, cert.issued_at);
        if let Err(e) = self.set_device_label(workspace_id, cert.device_id, &label) {
            tracing::warn!(error = %e, "couldn't name the phone at enrolment");
        }
        Ok(cert.device_id)
    }
}

/// The synced name a phone gets at enrolment: the one it chose (cleaned),
/// else what it is and the day it was added ("Phone · added 24 Nov").
pub fn phone_label(chosen: &str, added: Timestamp) -> String {
    let chosen = ligus_proto::names::clean_display_name(chosen);
    if !chosen.trim().is_empty() && ligus_core::profile::label_ok(&chosen).is_ok() {
        return chosen;
    }
    let d = added.inner().date();
    let month = d.month().to_string();
    format!("Phone \u{00B7} added {} {}", d.day(), &month[..3])
}

/// The refusal of a phone's own rename before rules 4.
pub const RENAME_ON_DESKTOP: &str = "this workspace's rules don't let a phone rename itself yet: rename it on your desktop, under Settings > Profile > My devices";

/// The refusal of an enrollment statement that doesn't verify.
pub const BAD_CONSENT: &str = "that statement isn't this phone's signature for this account and workspace";

/// The refusal of a phone draft whose chain link went stale.
pub const STALE_DRAFT: &str = "this phone signed something else here since the draft; prepare it again";
