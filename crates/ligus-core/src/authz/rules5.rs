//! Rules version 5 (0.6): what the fold adds to rules 4 once a workspace
//! sets it. Events before the rules-5 position are judged as before and
//! never re-judged; a build that doesn't know version 5 makes the workspace
//! read-only on its device.
//!
//! | Gate | Rule | Here |
//! |---|---|---|
//! | G15 | a reply from a chat's own Ligus (its primary runtime: an assistant or agent message with no agent id) is signed by a trusted device of the person whose devices run it, as that person | [`primary_reply_refusal`], [`primary_runners`] |
//!
//! `@ligus` is the chat's primary runtime: it has no agent record and no
//! key of its own, and the dispatch gates run it on the chat creator's
//! devices only (`turn_dispatch::runs_here_linked` with the creator as its
//! owner; "Run here this time" never applies to it). Rules 4 holds the
//! default agent's reserved id to those devices (G6), but the primary's
//! replies carry no id, so before rules 5 any member's device could post a
//! reply that answered someone else's `@ligus` turn. G15 holds those
//! replies to the same devices the dispatch gates pick.
//!
//! Which rules judge a reply: the newer of the rules at its own position
//! and at the position of the turn it answers. A reply can stamp an older
//! config position (the frontier is its author's word), but it can't make
//! the turn it answers older.

use std::collections::BTreeSet;

use uuid::Uuid;

use crate::chat::MessageRole;
use crate::events::{SessionEvent, SessionEventEnvelope};
use crate::identity::{ActorKind, WorkspaceRole};
use crate::session::ChatSession;

use super::{RosterState, RULES_V5};

/// The accounts whose devices run chat `fold`'s own Ligus at roster `at`:
/// the creator's, and, when the creator is a member a host of another
/// person acts as (a device link, `DeviceLinks::from_config`: a box that
/// joined as its own member before it was enrolled as its owner's device),
/// that host's owner's too. `None` when the creator isn't a current person
/// with an account (a member who left or retired, a box's service member):
/// then no one's devices are singled out, as before rules 5.
pub fn primary_runners(fold: &ChatSession, at: &RosterState) -> Option<BTreeSet<Uuid>> {
    let creator = fold.creator_actor_id.as_str();
    let m = at.members.get(creator)?;
    if m.kind != ActorKind::Human {
        return None;
    }
    let account = m.account_id?;
    let mut out = BTreeSet::from([account]);
    // The link, as `DeviceLinks::from_config` draws it: the host's device
    // acts as the creator (an Admin or Owner) and is certified for its
    // owner, a person with an account.
    if m.role.rank() >= WorkspaceRole::Admin.rank() {
        for (id, h) in &at.hosts {
            let Ok(device) = Uuid::parse_str(id) else { continue };
            if h.owner == creator {
                continue;
            }
            let Some(owner) = at.members.get(&h.owner).filter(|o| o.kind == ActorKind::Human).and_then(|o| o.account_id) else {
                continue;
            };
            if at.account_holds_device(account, device) && at.account_certified(owner, device) {
                out.insert(owner);
            }
        }
    }
    Some(out)
}

/// The rules a reply is judged by: the newer of `position` (its own) and
/// the rules at the turn it answers (`message`'s `reply_to`, and the user
/// message a system note there follows), when this fold knows them.
fn rules_of(message: &crate::chat::ChatMessage, fold: &ChatSession, position: u32) -> u32 {
    let turn = message.reply_to_message_id.map(|r| {
        let t = crate::dispatch::trigger_of(fold, r);
        let of = |id: Uuid| fold.authz.message_rules.get(&id).copied().unwrap_or(0);
        of(r).max(of(t))
    });
    position.max(turn.unwrap_or(0))
}

/// G15: refuse a reply from chat `fold`'s own Ligus (an assistant or agent
/// message with no agent id) unless a trusted device of a person who runs
/// it ([`primary_runners`]) signed it, stamped as that person. `at`: the
/// roster at the event's position. Other kinds, replies with an agent id
/// (G6 and G14 judge those) and people's own messages pass.
pub fn primary_reply_refusal(env: &SessionEventEnvelope, fold: &ChatSession, at: &RosterState) -> Option<&'static str> {
    let SessionEvent::MessageAppended { message } = &env.payload else { return None };
    if !matches!(message.role, MessageRole::Assistant | MessageRole::Agent) || message.responder_id.is_some() {
        return None;
    }
    if rules_of(message, fold, at.rules) < RULES_V5 {
        return None;
    }
    let runners = primary_runners(fold, at)?;
    let account = env.actor_stamp.as_ref().and_then(|s| s.actor.account_id);
    let ok = env.signer_device_id.is_some_and(|device| {
        at.device_trusted(device) && account.is_some_and(|a| runners.contains(&a) && at.account_holds_device(a, device))
    });
    (!ok).then_some("this chat's Ligus answers on its creator's devices: a reply from Ligus comes from one of them")
}
