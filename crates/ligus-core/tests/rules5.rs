//! Rules version 5 (0.6): G15, a reply from a chat's own Ligus (its
//! primary runtime, no agent id) comes from a device of the person whose
//! devices run it. Each case with the fold that proves it, plus the mixed
//! rules position (events before the switch are judged as before).

use ligus_core::agent_run::{legacy_id, AgentRun, Placement};
use ligus_core::events::Verdict;
use ligus_core::testkit::{Proof, SignedWorld};
use ligus_core::{
    sign_envelope, ChatMessage, DeviceCertificate, HostKind, MessageRole, SessionEvent, SigningKeypair, Timestamp, WorkspaceAgent,
    WorkspaceHost, WorkspaceRole,
};
use uuid::Uuid;

/// Ana (Owner), Cy and Dee (Contributors), on `rules` (3, then 4, then 5
/// as the Owner switches).
fn world(rules: u32) -> SignedWorld {
    let mut w = SignedWorld::genesis(&["ana", "cy", "dee", "bx", "box"], None);
    w.admit("ana", "cy", WorkspaceRole::Contributor);
    w.admit("ana", "dee", WorkspaceRole::Contributor);
    // A box (a service member) with a worker host offering claude-code.
    w.kinds.insert("box".into(), ligus_core::ActorKind::Service);
    let m = w.member_of("box", WorkspaceRole::Contributor);
    w.push("ana", SessionEvent::MemberAdded { member: m, invite: None, proof: None });
    w.publish_identity("box");
    w.push("ana", SessionEvent::WorkspaceRulesSet { version: 3, presence: None });
    let mut h = WorkspaceHost::new(w.people["box"].device_id.to_string(), HostKind::Worker, "box-host");
    h.owner_actor_id = "box".into();
    h.offers = Some(vec![ligus_core::workspace_host::HostOffer {
        name: "claude-code".into(),
        kind: ligus_core::workspace_host::OfferKind::Cli,
        harness: "claude-code".into(),
        wire: String::new(),
    }]);
    w.push_bare("box", SessionEvent::WorkspaceHostUpserted { host: h });
    for v in 4..=rules {
        let id = w.push("ana", SessionEvent::WorkspaceRulesSet { version: v, presence: None });
        assert_eq!(w.verdict(id), Verdict::Allowed);
    }
    assert_eq!(w.roster().rules, rules);
    w
}

fn ask(w: &mut SignedWorld, chat: Uuid, who: &str, body: &str) -> Uuid {
    let q = ChatMessage::new(MessageRole::User, who, body);
    let id = q.id;
    w.say(chat, who, SessionEvent::MessageAppended { message: q });
    id
}

/// A reply from the chat's own Ligus (no agent id) to `trigger`.
fn ligus_reply(who: &str, trigger: Option<Uuid>) -> SessionEvent {
    let mut m = ChatMessage::new(MessageRole::Assistant, "Ligus", format!("from {who}"));
    m.reply_to_message_id = trigger;
    SessionEvent::MessageAppended { message: m }
}

fn answered(w: &SignedWorld, chat: Uuid, trigger: Uuid) -> bool {
    w.state(chat).messages.iter().any(|m| m.role == MessageRole::Assistant && m.reply_to_message_id == Some(trigger))
}

/// A second device of `who`'s account, certified with their presence.
fn second_device(w: &mut SignedWorld, who: &str, seed: u8) -> (Uuid, SigningKeypair) {
    let kp = SigningKeypair::from_seed(&[seed; 32]).unwrap();
    let p = &w.people[who];
    let cert = DeviceCertificate::issue(&p.account, p.account_id, &kp.public_key_bytes(), Timestamp::epoch());
    let id = cert.device_id;
    w.push(who, SessionEvent::DeviceCertificateAdded { certificate: cert.clone() });
    // The device accepts it with its own copy (rules 3).
    say_from(w, None, who, (id, &kp), SessionEvent::DeviceCertificateAdded { certificate: cert });
    (id, kp)
}

/// An event by `who`, signed by their device `dev` (not their first one).
fn say_from(w: &mut SignedWorld, chat: Option<Uuid>, who: &str, dev: (Uuid, &SigningKeypair), payload: SessionEvent) -> Uuid {
    let mut env = w.draft(who, chat, payload, None);
    let s = env.actor_stamp.as_mut().unwrap();
    s.actor.device_id = Some(dev.0);
    s.prev = None;
    env.clear_raw();
    sign_envelope(&mut env, dev.0, dev.1);
    w.push_env(chat, env)
}

#[test]
fn g15_a_teammates_reply_as_ligus_is_refused_on_rules_5_only() {
    for (rules, expect) in [(4, Verdict::Allowed), (5, Verdict::Denied)] {
        let mut w = world(rules);
        let chat = w.chat("cy", "plans");
        let t = ask(&mut w, chat, "cy", "@ligus hi");
        let forged = w.say(chat, "dee", ligus_reply("dee", Some(t)));
        assert_eq!(w.verdict(forged), expect, "rules {rules}");
        assert_eq!(answered(&w, chat, t), rules == 4, "rules {rules}: the turn is answered only when the reply folds");
        // Without naming a turn, it's still not Ligus's reply on rules 5.
        let loose = w.say(chat, "dee", ligus_reply("dee", None));
        assert_eq!(w.verdict(loose), expect, "rules {rules}");
        // The Owner isn't the chat's creator either.
        let owner = w.say(chat, "ana", ligus_reply("ana", Some(t)));
        assert_eq!(w.verdict(owner), expect, "rules {rules}");
        // People's own messages, and the creator's, are untouched.
        let theirs = w.say(chat, "dee", SessionEvent::MessageAppended { message: ChatMessage::new(MessageRole::User, "dee", "mine") });
        assert_eq!(w.verdict(theirs), Verdict::Allowed);
    }
}

#[test]
fn g15_the_creators_own_devices_answer() {
    let mut w = world(5);
    let laptop = second_device(&mut w, "cy", 7);
    let chat = w.chat("cy", "plans");
    let t1 = ask(&mut w, chat, "cy", "@ligus one");
    let t2 = ask(&mut w, chat, "cy", "@ligus two");
    let desk = w.say(chat, "cy", ligus_reply("cy", Some(t1)));
    let other = say_from(&mut w, Some(chat), "cy", (laptop.0, &laptop.1), ligus_reply("cy's laptop", Some(t2)));
    assert_eq!((w.verdict(desk), w.verdict(other)), (Verdict::Allowed, Verdict::Allowed));
    assert!(answered(&w, chat, t1) && answered(&w, chat, t2));
    // A teammate asking in Cy's chat is answered by Cy's devices too.
    let t3 = ask(&mut w, chat, "dee", "@ligus three");
    let r3 = w.say(chat, "cy", ligus_reply("cy", Some(t3)));
    let r3_dee = w.say(chat, "dee", ligus_reply("dee", Some(t3)));
    assert_eq!((w.verdict(r3), w.verdict(r3_dee)), (Verdict::Allowed, Verdict::Denied));
}

#[test]
fn g15_a_reply_cant_stamp_an_older_position_to_answer_a_rules_5_turn() {
    let mut w = world(4);
    let chat = w.chat("cy", "plans");
    let old_turn = ask(&mut w, chat, "cy", "@ligus before");
    let before = w.head();
    w.push("ana", SessionEvent::WorkspaceRulesSet { version: 5, presence: None });
    let new_turn = ask(&mut w, chat, "cy", "@ligus after");
    let backdated = w.write("dee", Some(chat), ligus_reply("dee", Some(new_turn)), before, Proof::None);
    assert_eq!(w.verdict(backdated), Verdict::Denied, "the turn was asked under rules 5");
    // A turn asked before the switch is judged as before.
    let old = w.write("dee", Some(chat), ligus_reply("dee", Some(old_turn)), before, Proof::None);
    assert_eq!(w.verdict(old), Verdict::Allowed);
}

#[test]
fn g15_events_before_the_switch_fold_as_before() {
    let mut w4 = world(4);
    let chat = w4.chat("cy", "plans");
    let t = ask(&mut w4, chat, "cy", "@ligus hi");
    let forged = w4.say(chat, "dee", ligus_reply("dee", Some(t)));
    w4.say(chat, "cy", ligus_reply("cy", Some(t)));
    let before = w4.verdicts();
    let mut w5 = w4.clone();
    w5.push("ana", SessionEvent::WorkspaceRulesSet { version: 5, presence: None });
    let after = w5.verdicts();
    for (id, v) in &before {
        assert_eq!(after.get(id), Some(v), "event {id} folds the same after the switch");
    }
    assert_eq!(after[&forged], Verdict::Allowed, "a rules-4 reply stays as it was");
    let t2 = ask(&mut w5, chat, "cy", "@ligus again");
    let late = w5.say(chat, "dee", ligus_reply("dee", Some(t2)));
    assert_eq!(w5.verdict(late), Verdict::Denied);
    // The switch never goes back.
    let back = w5.push("ana", SessionEvent::WorkspaceRulesSet { version: 4, presence: None });
    assert_eq!(w5.verdict(back), Verdict::Denied);
}

#[test]
fn g15_named_agents_and_delegated_turns_are_unchanged() {
    let mut w = world(5);
    let box_id = w.people["box"].device_id.to_string();
    // Cy's agent, placed on the box.
    let run = AgentRun { harness: "claude-code".into(), source: "claude-code".into(), model: String::new(), resolved: None };
    let mut a = WorkspaceAgent::new("scout", legacy_id(&run));
    a.owner_actor_id = "cy".into();
    a.host_id = box_id.clone();
    a.run = Some(run);
    a.placement = Some(Placement::Host { host_id: box_id });
    let up = w.push("ana", SessionEvent::AgentUpserted { agent: a.clone() });
    assert_eq!(w.verdict(up), Verdict::Allowed);
    // In Ana's chat: the box answers; Cy's computer answers a turn Cy
    // delegated to it ("Run here this time"); Dee's doesn't.
    let chat = w.chat("ana", "plans");
    let reply = |t: Uuid| {
        let mut m = ChatMessage::new(MessageRole::Assistant, "scout", "on it");
        m.responder_id = Some(a.id);
        m.reply_to_message_id = Some(t);
        SessionEvent::MessageAppended { message: m }
    };
    let t1 = ask(&mut w, chat, "ana", "@scout one");
    let by_box = w.say(chat, "box", reply(t1));
    let t2 = ask(&mut w, chat, "ana", "@scout two");
    let undelegated = w.say(chat, "cy", reply(t2));
    let cy_dev = w.people["cy"].device_id;
    let d = w.say(chat, "cy", SessionEvent::TurnDelegated { trigger_id: t2, agent_id: a.id, device_id: cy_dev });
    let by_cy = w.say(chat, "cy", reply(t2));
    let by_dee = w.say(chat, "dee", reply(t2));
    assert_eq!(
        [by_box, undelegated, d, by_cy, by_dee].map(|id| w.verdict(id)),
        [Verdict::Allowed, Verdict::Denied, Verdict::Allowed, Verdict::Allowed, Verdict::Denied]
    );
}

#[test]
fn g15_a_chat_whose_creator_left_is_answered_as_before() {
    let mut w = world(5);
    let chat = w.chat("cy", "plans");
    let id = w.push("cy", SessionEvent::MemberLeft { member_id: "cy".into(), account_id: Some(w.people["cy"].account_id), watermark: Vec::new() });
    assert_eq!(w.verdict(id), Verdict::Allowed);
    let t = ask(&mut w, chat, "dee", "@ligus hi");
    let r = w.say(chat, "dee", ligus_reply("dee", Some(t)));
    assert_eq!(w.verdict(r), Verdict::Allowed, "no one's devices are singled out for a departed creator");
}

#[test]
fn g15_a_linked_box_members_chat_is_answered_by_its_owner() {
    // A box that joined as its own member (an Admin, before it was enrolled
    // as its owner's device): Ana's desktop answers the chats it started.
    let mut w = SignedWorld::genesis(&["ana", "cy", "bx", "box"], None);
    w.admit("ana", "cy", WorkspaceRole::Contributor);
    w.admit("ana", "bx", WorkspaceRole::Admin);
    w.kinds.insert("box".into(), ligus_core::ActorKind::Service);
    let m = w.member_of("box", WorkspaceRole::Contributor);
    w.push("ana", SessionEvent::MemberAdded { member: m, invite: None, proof: None });
    w.publish_identity("box");
    let bx = &w.people["bx"];
    let bx_dev = bx.device_id;
    let ana = &w.people["ana"];
    let cert = DeviceCertificate::issue(&ana.account, ana.account_id, &bx.device.public_key_bytes(), Timestamp::epoch());
    w.push("ana", SessionEvent::DeviceCertificateAdded { certificate: cert });
    // Its host record, owned by Ana, signed by the box as Ana.
    let mut h = WorkspaceHost::new(bx_dev.to_string(), HostKind::Worker, "home box");
    h.owner_actor_id = "ana".into();
    let mut env = w.draft("ana", None, SessionEvent::WorkspaceHostUpserted { host: h }, None);
    env.actor_stamp.as_mut().unwrap().actor.device_id = Some(bx_dev);
    env.actor_stamp.as_mut().unwrap().prev = None;
    env.clear_raw();
    sign_envelope(&mut env, bx_dev, &w.people["bx"].device);
    let host = w.push_env(None, env);
    assert_eq!(w.verdict(host), Verdict::Allowed);
    for v in 3..=5 {
        w.push("ana", SessionEvent::WorkspaceRulesSet { version: v, presence: None });
    }
    assert_eq!(w.roster().rules, 5);
    assert!(w.roster().hosts.contains_key(&bx_dev.to_string()), "a live host");
    // Who runs a chat's Ligus: for a chat the box member started, its
    // owner's devices too (as `DeviceLinks` routes it); otherwise only the
    // creator's.
    let at = w.roster();
    let chat_of = |creator: &str| {
        let mut s = ligus_core::ChatSession::new("plans", w.wid, "anthropic");
        s.creator_actor_id = creator.into();
        s
    };
    let acct = |who: &str| w.people[who].account_id;
    let runners = ligus_core::authz::rules5::primary_runners(&chat_of("bx"), &at).unwrap();
    assert_eq!(runners, [acct("bx"), acct("ana")].into_iter().collect());
    let runners = ligus_core::authz::rules5::primary_runners(&chat_of("cy"), &at).unwrap();
    assert_eq!(runners, [acct("cy")].into_iter().collect());
    // A service member's chat, or a departed creator's: no one's singled out.
    assert!(ligus_core::authz::rules5::primary_runners(&chat_of("box"), &at).is_none());
    assert!(ligus_core::authz::rules5::primary_runners(&chat_of("gone"), &at).is_none());
}
