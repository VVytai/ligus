//! Code-match approval over the relay's approval mailbox
//! (`docs/design/code-match-approval.md`; bytes in
//! `docs/design/code-match-wire.md`).
//!
//! A requester (a box asking to join, a computer asking to be one of a
//! person's devices, a phone) posts a sealed, signed request to the
//! workspace's mailbox. An approver (a desktop, a phone through its box, a
//! headless CLI) opens it, and the two run a commit-then-reveal exchange that
//! gives both screens the same 8-symbol code (`K7Q4 M9X2`). The person
//! confirms the match with their passkey, the approval is written to the log
//! exactly as today, and the existing grant (`ligusadmit1:` or
//! `ligusgrant1:`) travels back sealed through the mailbox.
//!
//! The pieces, in the order a flow uses them:
//!
//! * [`ApprovalAddress`] (`ligusaddr1:`): where requests go. Not a secret.
//! * [`MailboxClient`]: every relay route, with member auth
//!   (`X-Ligus-Mailbox-Auth`), the requester's read key and the put cap.
//!   [`MailboxError::exit_code`] maps failures onto the shared exit-code
//!   table (3: no mailbox routes, fall back to paste; 7: offline).
//! * [`Requester`]: post a request, poll, show the code once an approver
//!   opened it, then [`Requester::check_grant`] (design 6.3 checks 1 to 4)
//!   and, after syncing, [`LogApprovalCheck`] (check 5), then
//!   [`Requester::settle`] (delete on settle).
//! * [`list_live`] and [`ApproverSession`]: the approver's side, with the
//!   device-local [`SeenSet`].
//!
//! * [`LinkCodeOffer`] and [`resolve_link_code`]: short link codes (0.5),
//!   a 6-character code a new device types instead of the address.
//! * [`PresenceRequester`] and [`PresenceApproval`]: the passkey hand-off
//!   (0.5), where a terminal asks its person's desktop to confirm one
//!   drafted event with the passkey.
//!
//! Pure functions (the code, the keys, the preimages) are in
//! [`ligus_core::match_code`].

mod address;
mod approver;
mod client;
mod envelope;
mod link_code;
mod log_check;
mod more;
mod notices;
mod presence_ask;
mod requester;
#[cfg(test)]
mod link_code_tests;
#[cfg(test)]
mod more_tests;
#[cfg(test)]
mod presence_tests;
#[cfg(test)]
mod tests;

pub use address::{AddressError, ApprovalAddress, ADDRESS_PREFIX};
pub use approver::{
    claim_view, end_request, list_live, ApproverError, ApproverIdentity, ApproverSession, Approvability, ApproverClassifier, ClaimView, EpochKey,
    LiveRequest, Listing, SeenClaim, SeenSet, ACK_WINDOW_MS, REVEAL_WAIT_MS, SEEN_FILE, SEEN_TTL_MS,
};
pub use client::{current_address, ListedRequest, MailboxAuth, MailboxClient, MailboxError, MailboxMsg, PutAck, MAX_MSG_BLOB, MAX_REQUEST_BLOB, MAX_WAIT_SECS};
pub use envelope::{
    hint, open_blob, seal_blob, AbortBody, AckBody, OfferBody, AbortReason, ApproverPerson, ClaimBody, MsgError, MsgType, OpenBody, Outcome, RequestBody, RequestSubject,
    ResultBody, RevealBody, Signer, ExternalSigner, Verified, VerifiedOpen, VerifiedRequest, CLOCK_SKEW_MS, MAX_HINT_CHARS,
};
pub use link_code::{relay_forgot, resolve as resolve_link_code, CodeState, LinkCodeOffer, LINK_CODE_TTL_SECS};
pub use more::{MoreGrant, MoreGrantCheck, MoreOffer, MAX_MORE};
pub use notices::{Notice, NoticeKind, Notices, NOTICES_FILE, NOTICE_TTL_MS};
pub use log_check::{retry_log_check, LogApproval, LogApprovalCheck, LogSubject, LogVerdict, LOG_CHECK_RETRY_MS};
pub use presence_ask::{
    check_presence_ask, presence_code, AskRate, PresenceAsk, PresenceApproval, PresenceOutcome, PresencePending, PresencePendingStore, PresenceRefusal,
    PresenceRequester, PresenceView, ASK_RATE_PER_HOUR, ASSERTION_PREFIX, MAX_DRAFT_BYTES, PRESENCE_PENDING_FILE, PRESENCE_PREFIX,
};
pub use requester::{
    CheckedGrant, ClaimedApprover, DeadLog, GrantError, GrantTarget, PendingEntry, PendingStore, Requester, RequesterError, RequesterEvent,
    RequestSpec, DEAD_FILE, DEAD_LIMIT, DEAD_WINDOW_MS, PENDING_FILE,
};

pub use ligus_core::approval::MatchCode;

/// The clock every piece reads: unix ms. Tests inject their own.
pub type Clock = std::sync::Arc<dyn Fn() -> i64 + Send + Sync>;

/// The system clock.
pub fn system_clock() -> Clock {
    std::sync::Arc::new(|| {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
    })
}

pub(crate) use ligus_core::approval::{b64, hex_fixed, rand_bytes};
