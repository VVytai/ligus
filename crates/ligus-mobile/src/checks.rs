//! What a phone checks before it signs a box's draft: a phone action
//! (`ligus_core::phone_action::check_phone_action_preimage`), a box admission
//! (`ligus_core::admission::check_phone_admission_preimage`), and the digests
//! a vote or an answer binds. These are the box's and every fold's own
//! parsers: the refusal strings are the core's, word for word.

use ligus_core::phone_action::{check_phone_action_preimage, Confirmed, PhoneAction};
use ligus_core::presence::PresenceAssertion;

use crate::{fixed, uuid_arg, CoreError, CoreResult};

/// What the phone confirmed with its person's passkey before the box drafted
/// the presence-stamped event: the 32-byte challenge the passkey signed and
/// the assertion it produced (the JSON of a `PresenceAssertion`:
/// `credentialId`, `authenticatorData`, `clientDataJson`, `signature`,
/// base64url).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PresenceConfirmation {
    pub challenge: Vec<u8>,
    pub assertion_json: Option<String>,
}

/// A checked phone action: what the phone shows and keeps.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CheckedAction {
    pub event_id: String,
    pub session_id: String,
    /// The member the event is stamped as (the phone's person).
    pub actor_id: String,
    /// `post`: the new message's id.
    pub message_id: Option<String>,
    /// `requestApply`: the new apply request's id.
    pub request_id: Option<String>,
    /// `proposeMemory`: the new memory proposal's id.
    pub memory_proposal_id: Option<String>,
    /// The event's lamport on its log: the phone's signed-lamport ledger
    /// refuses to sign below one it already signed there.
    pub lamport: u64,
}

/// The lamport of a preimage the core has checked (its layout is then
/// known: tag, workspace, session, sequence, then the lamport, LE).
fn checked_lamport(preimage: &[u8]) -> u64 {
    const AT: usize = 17 + 16 + 16 + 8;
    u64::from_le_bytes(
        preimage[AT..AT + 8]
            .try_into()
            .expect("a checked preimage holds a lamport"),
    )
}

fn assertion_of(json: &str) -> CoreResult<PresenceAssertion> {
    serde_json::from_str(json).map_err(|_| CoreError::invalid("presence assertion"))
}

/// Check a box's draft (`preimage`, the exact bytes the phone would sign)
/// against the action the phone asked for (`action_json`: the JSON it sent
/// to `POST /v1/phone-actions/prepare`, `{"kind": …}`). `confirmed` is the
/// passkey's challenge and assertion when the box asked for presence, else
/// none (and then the stamp must carry none). `Refused` carries the core's
/// refusal; the phone signs only on `Ok`.
#[uniffi::export]
pub fn check_phone_action(
    preimage: Vec<u8>,
    confirmed: Option<PresenceConfirmation>,
    workspace_id: String,
    phone_device_id: String,
    account_id: String,
    action_json: String,
) -> CoreResult<CheckedAction> {
    let action: PhoneAction =
        serde_json::from_str(&action_json).map_err(|_| CoreError::invalid("phone action"))?;
    let workspace = uuid_arg("workspace id", &workspace_id)?;
    let phone = uuid_arg("phone device id", &phone_device_id)?;
    let account = uuid_arg("account id", &account_id)?;
    let challenge: Option<[u8; 32]> = confirmed
        .as_ref()
        .map(|c| fixed("challenge", &c.challenge))
        .transpose()?;
    let assertion = confirmed
        .as_ref()
        .and_then(|c| c.assertion_json.as_deref())
        .map(assertion_of)
        .transpose()?;
    let conf = challenge.as_ref().map(|c| Confirmed {
        challenge: c,
        assertion: assertion.as_ref(),
    });
    let c = check_phone_action_preimage(&preimage, conf, workspace, phone, account, &action)
        .map_err(CoreError::refused)?;
    Ok(CheckedAction {
        event_id: c.event_id.to_string(),
        session_id: c.session_id.to_string(),
        actor_id: c.actor_id,
        message_id: c.message_id.map(|u| u.to_string()),
        request_id: c.request_id.map(|u| u.to_string()),
        memory_proposal_id: c.memory_proposal_id.map(|u| u.to_string()),
        lamport: checked_lamport(&preimage),
    })
}

/// The `kind` of a phone action's JSON, when it is one this build reads.
/// Every kind but `post` needs a fresh biometric prompt before its signature.
#[uniffi::export]
pub fn phone_action_kind(action_json: String) -> CoreResult<String> {
    let action: PhoneAction =
        serde_json::from_str(&action_json).map_err(|_| CoreError::invalid("phone action"))?;
    Ok(action.kind().to_string())
}

/// The terms of a box admission the phone checked.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AdmissionTerms {
    /// The invite the admission redeems.
    pub invite_id: String,
    /// Unix milliseconds after which a redemption no longer counts.
    pub expires_ms: i64,
    /// The account allowed to redeem it, when bound to one.
    pub account_id: Option<String>,
    /// The box device key it is bound to, when bound to one.
    pub device_key: Option<Vec<u8>>,
    /// The workspace config log the admission goes on, and its lamport there (for the ledger).
    pub session_id: String,
    pub lamport: u64,
}

/// Check a box admission draft (`JoinApproved` on the workspace's config
/// log, stamped for this phone with the presence whose digest is
/// `challenge`) and bound to `device_key`, the device key of the join
/// request the phone itself holds (none for a bearer admission).
#[uniffi::export]
pub fn check_admission(
    preimage: Vec<u8>,
    challenge: Vec<u8>,
    workspace_id: String,
    phone_device_id: String,
    device_key: Option<Vec<u8>>,
) -> CoreResult<AdmissionTerms> {
    let challenge: [u8; 32] = fixed("challenge", &challenge)?;
    let workspace = uuid_arg("workspace id", &workspace_id)?;
    let phone = uuid_arg("phone device id", &phone_device_id)?;
    let (invite, terms) = ligus_core::admission::check_phone_admission_preimage(
        &preimage,
        &challenge,
        workspace,
        phone,
        device_key.as_deref(),
    )
    .map_err(CoreError::refused)?;
    Ok(AdmissionTerms {
        invite_id: invite.to_string(),
        expires_ms: terms.expires_ms,
        account_id: terms.account_id.map(|a| a.to_string()),
        device_key: terms.device_key,
        session_id: ligus_core::workspace_config_session_id(workspace).to_string(),
        lamport: checked_lamport(&preimage),
    })
}

/// The parts of a proposal its content digest covers, as the phone shows
/// them. `attachment_json` is the offered file's reference as the box sent
/// it (`AttachmentRef`); it is read and written back in its declaration
/// order, which is the ninth part.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ProposalParts {
    pub id: String,
    /// The wire kind (`fileDiff`, `decision`, …).
    pub kind: String,
    pub diff: Option<String>,
    pub changed_files: Vec<String>,
    pub repo_id: Option<String>,
    pub base_commit: Option<String>,
    pub attachment_json: Option<String>,
}

/// `ligus_core::authz::votes::diff_digest` over a proposal with no workflow
/// and no command (those two parts empty): what a vote or an apply request
/// binds. Lower-case hex.
#[uniffi::export]
pub fn proposal_digest(parts: ProposalParts) -> CoreResult<String> {
    use ligus_core::{ActionProposal, ProposalKind};
    let kind: ProposalKind = serde_json::from_value(serde_json::Value::String(parts.kind))
        .map_err(|_| CoreError::invalid("proposal kind"))?;
    let mut p = ActionProposal::new("", kind, "");
    p.id = uuid_arg("proposal id", &parts.id)?;
    p.diff = parts.diff;
    p.changed_files = parts.changed_files;
    p.repo_id = parts
        .repo_id
        .as_deref()
        .map(|r| uuid_arg("repo id", r))
        .transpose()?;
    p.base_commit = parts.base_commit;
    p.workflow = None;
    p.command = None;
    p.attachment = match parts.attachment_json {
        Some(a) => Some(Box::new(
            serde_json::from_str(&a).map_err(|_| CoreError::invalid("attachment"))?,
        )),
        None => None,
    };
    Ok(ligus_core::authz::votes::diff_digest(&p))
}

/// The ninth part of a proposal digest: the offered file's reference as the
/// core writes it (fields in declaration order). The phone shows a file
/// only when this is byte for byte what it would show.
#[uniffi::export]
pub fn attachment_canonical_json(attachment_json: String) -> CoreResult<String> {
    let a: ligus_core::attachment::AttachmentRef =
        serde_json::from_str(&attachment_json).map_err(|_| CoreError::invalid("attachment"))?;
    serde_json::to_string(&a).map_err(|_| CoreError::invalid("attachment"))
}

/// What an answer to an agent's question binds (`askDigest`): the digest of
/// the asking event's signed payload in canonical JSON
/// (`ligus_core::flow::asks::ask_digest`).
#[uniffi::export]
pub fn ask_digest(ask_id: String, payload: Vec<u8>) -> CoreResult<String> {
    Ok(ligus_core::flow::asks::ask_digest(
        uuid_arg("ask id", &ask_id)?,
        &payload,
    ))
}

/// The session id of a workspace's config log (UUIDv5 of the workspace).
#[uniffi::export]
pub fn workspace_config_session_id(workspace_id: String) -> CoreResult<String> {
    Ok(
        ligus_core::workspace_config_session_id(uuid_arg("workspace id", &workspace_id)?)
            .to_string(),
    )
}

/// A passkey credential's verification key, as the roster holds it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PasskeyPublicKey {
    /// COSE algorithm (-7 ES256, -8 EdDSA).
    pub alg: i32,
    pub public_key: Vec<u8>,
}

/// Verify a WebAuthn `get` assertion the phone produced, before it sends it:
/// over `challenge`, for `rp_id`, from one of `origins`, user verification
/// required when `require_uv` (`ligus_core::presence::verify_get`).
#[uniffi::export]
pub fn check_assertion_locally(
    assertion_json: String,
    key: PasskeyPublicKey,
    challenge: Vec<u8>,
    rp_id: String,
    origins: Vec<String>,
    require_uv: bool,
) -> CoreResult<()> {
    use ligus_core::presence::{verify_get, PasskeyKey, Policy};
    let a = assertion_of(&assertion_json)?;
    let origins: Vec<&str> = origins.iter().map(String::as_str).collect();
    let policy = Policy {
        rp_id: &rp_id,
        origins: &origins,
        require_uv,
    };
    let k = PasskeyKey {
        alg: key.alg,
        public_key: key.public_key,
        recovery: false,
    };
    verify_get(&a, &k, &challenge, &policy).map_err(|e| CoreError::refused(e.0))
}

/// A checked phone label (`deviceLabelSet`): its event, its log and lamport.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CheckedLabel {
    pub event_id: String,
    pub session_id: String,
    pub lamport: u64,
}

/// Check the box's draft of this phone's own name (`POST /v1/phone-label/prepare`):
/// exactly `deviceLabelSet` naming this phone under its person as `label`,
/// on the workspace config log, with no presence.
#[uniffi::export]
pub fn check_phone_label(
    preimage: Vec<u8>,
    workspace_id: String,
    phone_device_id: String,
    account_id: String,
    label: String,
) -> CoreResult<CheckedLabel> {
    let workspace = uuid_arg("workspace id", &workspace_id)?;
    let event = ligus_core::phone_action::check_phone_label_preimage(
        &preimage,
        workspace,
        uuid_arg("phone device id", &phone_device_id)?,
        uuid_arg("account id", &account_id)?,
        &label,
    )
    .map_err(CoreError::refused)?;
    Ok(CheckedLabel {
        event_id: event.to_string(),
        session_id: ligus_core::workspace_config_session_id(workspace).to_string(),
        lamport: checked_lamport(&preimage),
    })
}
