//! The passkey hand-off's request (`liguspresence1:`, workspace model v3,
//! 17.3; bytes in `docs/design/code-match-wire.md` section 8): one drafted
//! event a person's device without a passkey asks that person's desktop or
//! phone to confirm. The parsing, the code both screens show and the
//! approver's checks live here, shared with the phones; the mailbox
//! sessions are in `ligus-runtime`'s `approval_mailbox`.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::envelope::{MsgError, RequestSubject, VerifiedRequest};
use super::{b64, MatchCode};
use crate::crypto::{device_id_for, verify_envelope, SigAlg};
use crate::match_code as mc;
use crate::presence::PresenceAssertion;
use crate::{SessionEvent, SessionEventEnvelope};

/// Prefix of a hand-off's request code.
pub const PRESENCE_PREFIX: &str = "liguspresence1:";
/// Prefix of the assertion an approved hand-off's result carries (in
/// `grant`): `ligusassert1:<b64u(JSON PresenceAssertion)>`.
pub const ASSERTION_PREFIX: &str = "ligusassert1:";
/// The largest drafted envelope a hand-off carries (its JSON text): the
/// sealed request must fit the relay's 8 KiB request blob.
pub const MAX_DRAFT_BYTES: usize = 4 * 1024;
// ---- The request code ----

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AskWire {
    v: u32,
    /// The requesting device's name (a hint; approvers prefer the log's).
    label: String,
    /// The requesting device's Ed25519 key.
    device_key: String,
    /// The drafted envelope's JSON text, byte for byte.
    draft: String,
}

/// A drafted event one of a person's devices asks that person to confirm.
#[derive(Debug, Clone)]
pub struct PresenceAsk {
    /// A display hint ([`super::hint`] cleans it everywhere it is shown).
    pub label: String,
    /// The requesting device's Ed25519 key (it signed the draft).
    pub device_key: Vec<u8>,
    /// The drafted envelope, parsed from [`Self::draft_text`].
    pub draft: SessionEventEnvelope,
    draft_text: String,
}

impl PresenceAsk {
    /// The ask for `draft`, signed by the device whose key is `device_key`.
    pub fn new(label: &str, device_key: &[u8], draft: &SessionEventEnvelope) -> Result<Self, MsgError> {
        let draft_text = serde_json::to_string(draft).map_err(|_| MsgError::Malformed)?;
        let wire = AskWire { v: 1, label: super::envelope::hint(label), device_key: b64::enc(device_key), draft: draft_text };
        let code = format!("{PRESENCE_PREFIX}{}", b64::enc(&serde_json::to_vec(&wire).map_err(|_| MsgError::Malformed)?));
        Self::decode(&code)
    }

    /// The `liguspresence1:` text.
    pub fn encode(&self) -> String {
        let wire = AskWire { v: 1, label: self.label.clone(), device_key: b64::enc(&self.device_key), draft: self.draft_text.clone() };
        format!("{PRESENCE_PREFIX}{}", b64::enc(&serde_json::to_vec(&wire).expect("serialize an ask")))
    }

    /// Parse and check an ask: the draft is signed by the key it names, that
    /// key derives the draft's signing device, the draft is stamped with an
    /// account, carries no presence yet, and is a change this build can read.
    pub fn decode(code: &str) -> Result<Self, MsgError> {
        let body = code.trim().strip_prefix(PRESENCE_PREFIX).ok_or(MsgError::KindMismatch)?;
        let bytes = b64::dec(body).ok_or(MsgError::Malformed)?;
        let w: AskWire = serde_json::from_slice(&bytes).map_err(|_| MsgError::Malformed)?;
        if w.v != 1 {
            return Err(MsgError::Malformed);
        }
        if w.draft.len() > MAX_DRAFT_BYTES {
            return Err(MsgError::BadCode("the change is too large to confirm from another device".into()));
        }
        let device_key = b64::dec(&w.device_key).ok_or(MsgError::Malformed)?;
        if device_key.len() != 32 {
            return Err(MsgError::Malformed);
        }
        let draft: SessionEventEnvelope = serde_json::from_str(&w.draft).map_err(|_| MsgError::Malformed)?;
        if draft.signer_device_id != Some(device_id_for(SigAlg::Ed25519, &device_key)) {
            return Err(MsgError::WrongDeviceId);
        }
        if verify_envelope(&draft, &device_key).is_err() {
            return Err(MsgError::BadSignature);
        }
        let Some(stamp) = draft.actor_stamp.as_ref() else { return Err(MsgError::BadCode("the change has no author stamp".into())) };
        if stamp.actor.account_id.is_none() {
            return Err(MsgError::BadCode("the change isn't stamped with an account".into()));
        }
        if stamp.presence.is_some() {
            return Err(MsgError::BadCode("the change is already confirmed".into()));
        }
        if matches!(draft.payload, SessionEvent::Unknown) {
            return Err(MsgError::BadCode("this build can't read that change: update Ligus".into()));
        }
        Ok(Self { label: w.label, device_key, draft, draft_text: w.draft })
    }

    /// The draft's passkey challenge (what the approver's passkey signs).
    pub fn challenge(&self) -> [u8; 32] {
        crate::presence::challenge(&self.draft)
    }

    /// The requesting device.
    pub fn device_id(&self) -> Uuid {
        device_id_for(SigAlg::Ed25519, &self.device_key)
    }

    /// The account the draft is stamped with.
    pub fn account_id(&self) -> Uuid {
        self.draft.actor_stamp.as_ref().and_then(|s| s.actor.account_id).unwrap_or_default()
    }

    /// The draft's JSON text, byte for byte.
    pub fn draft_text(&self) -> &str {
        &self.draft_text
    }
}

/// A hand-off's code: the same on the terminal and on the approver, from
/// the request alone. Valid while the request lives (15 minutes).
pub fn presence_code(request: &VerifiedRequest) -> MatchCode {
    MatchCode::new(mc::presence_code40(&request.mailbox, &request.rid, request.code.as_bytes()), request.created_at.saturating_add(mc::REQUEST_TTL_MS))
}

#[doc(hidden)]
pub fn code_for(mailbox: &[u8; 16], rid: &[u8; 16], ask_text: &str, created_at: i64) -> MatchCode {
    MatchCode::new(mc::presence_code40(mailbox, rid, ask_text.as_bytes()), created_at.saturating_add(mc::REQUEST_TTL_MS))
}

// ---- The approver's checks ----

/// Why an approver won't show a hand-off as confirmable.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PresenceRefusal {
    #[error("not a passkey hand-off")]
    NotAHandoff,
    #[error("the change is for another workspace")]
    OtherWorkspace,
    #[error("the change isn't yours: it is stamped with another account")]
    NotYourAccount,
    #[error("the asking device isn't one of your devices here (or it was revoked)")]
    NotYourDevice,
    #[error("{0} can't be confirmed from another device: do it on this one")]
    CantConfirmHere(String),
}

/// A hand-off an approver may show: everything rendered from the draft.
#[derive(Debug, Clone)]
pub struct PresenceView {
    pub rid: String,
    pub workspace_id: Uuid,
    pub device_id: Uuid,
    /// The asking device's label hint (the approver prefers the log's name).
    pub label: String,
    /// The event kind (`workspaceRuntimeUpserted`).
    pub kind: String,
    /// What the change does, in words, from the draft's payload.
    pub summary: String,
    pub code: MatchCode,
    pub challenge: [u8; 32],
}

/// Check a hand-off for the approving device: the draft is for
/// `workspace_id`, stamped with `my_account`, signed by a device
/// `is_my_device` says is that account's (certified, not revoked), and a
/// kind that can be confirmed this way (a new passkey is registered on the
/// device that holds it). The summary is rendered from the draft by
/// `summarize`.
pub fn check_presence_ask(
    request: &VerifiedRequest,
    workspace_id: Uuid,
    my_account: Uuid,
    is_my_device: &dyn Fn(Uuid) -> bool,
    summarize: &dyn Fn(&SessionEvent) -> String,
) -> Result<PresenceView, PresenceRefusal> {
    let RequestSubject::Presence(ask) = &request.subject else { return Err(PresenceRefusal::NotAHandoff) };
    if ask.draft.workspace_id != workspace_id {
        return Err(PresenceRefusal::OtherWorkspace);
    }
    if ask.account_id() != my_account {
        return Err(PresenceRefusal::NotYourAccount);
    }
    if !is_my_device(ask.device_id()) {
        return Err(PresenceRefusal::NotYourDevice);
    }
    if matches!(ask.draft.payload, SessionEvent::PasskeyRegistered { .. }) {
        return Err(PresenceRefusal::CantConfirmHere("Registering a passkey".into()));
    }
    Ok(PresenceView {
        rid: request.rid_hex(),
        workspace_id,
        device_id: ask.device_id(),
        label: super::envelope::hint(&ask.label),
        kind: ask.draft.payload.kind_str().to_string(),
        summary: summarize(&ask.draft.payload),
        code: presence_code(request),
        challenge: ask.challenge(),
    })
}

/// The returned assertion is over `challenge` (a WebAuthn assertion names
/// it in its client data; a recovery key's carries none, and the fold checks
/// its signature over the challenge).
#[doc(hidden)]
pub fn assertion_names(a: &PresenceAssertion, challenge: &[u8; 32]) -> bool {
    a.client_data_json.is_empty() || crate::presence::returned_challenge(&a.client_data_json).as_deref() == Some(challenge.as_slice())
}

#[doc(hidden)]
pub fn encode_assertion(a: &PresenceAssertion) -> String {
    format!("{ASSERTION_PREFIX}{}", b64::enc(&serde_json::to_vec(a).expect("serialize an assertion")))
}

#[doc(hidden)]
pub fn decode_assertion(text: &str) -> Option<PresenceAssertion> {
    let body = text.strip_prefix(ASSERTION_PREFIX)?;
    if body.len() > 8 * 1024 {
        return None;
    }
    serde_json::from_slice(&b64::dec(body)?).ok()
}

