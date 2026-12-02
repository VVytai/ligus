//! The released 0.5.0 core and this one on the same logs once rules 5
//! exists: rules-4 logs fold alike, and rules 5 is read-only on 0.5.0.

use ligus_core::events::Verdict;
use ligus_core::testkit::SignedWorld;
use ligus_core::{ChatMessage, MessageRole, SessionEvent, SessionEventEnvelope, WorkspaceRole};
use uuid::Uuid;

use ligus_core_v05 as old;

fn to_old(envs: &[SessionEventEnvelope]) -> Vec<old::SessionEventEnvelope> {
    envs.iter()
        .map(|e| serde_json::from_str::<old::SessionEventEnvelope>(&serde_json::to_string(e).unwrap()).expect("0.5 reads every envelope"))
        .collect()
}

/// Ana (Owner), Cy and Dee (Contributors) on rules 4, with Cy's chat:
/// Cy asks `@ligus`, Dee's device posts a reply as Ligus, Cy's answers.
fn rules4() -> (SignedWorld, Uuid, Uuid) {
    let mut w = SignedWorld::genesis(&["ana", "cy", "dee"], None);
    w.admit("ana", "cy", WorkspaceRole::Contributor);
    w.admit("ana", "dee", WorkspaceRole::Contributor);
    w.push("ana", SessionEvent::WorkspaceRulesSet { version: 3, presence: None });
    w.push("ana", SessionEvent::WorkspaceRulesSet { version: 4, presence: None });
    let chat = w.chat("cy", "plans");
    let q = ChatMessage::new(MessageRole::User, "cy", "@ligus hi");
    let t = q.id;
    w.say(chat, "cy", SessionEvent::MessageAppended { message: q });
    let forged = w.say(chat, "dee", reply("dee", t));
    w.say(chat, "cy", reply("cy", t));
    (w, chat, forged)
}

fn reply(who: &str, trigger: Uuid) -> SessionEvent {
    let mut m = ChatMessage::new(MessageRole::Assistant, "Ligus", format!("from {who}"));
    m.reply_to_message_id = Some(trigger);
    SessionEvent::MessageAppended { message: m }
}

fn verdicts_alike(w: &SignedWorld, chat: Uuid, ids: &[Uuid]) {
    let (new_s, new_t) = ligus_core::project_config(&w.cfg, None, None);
    let (old_s, old_t) = old::project_config(&to_old(&w.cfg), None, None);
    let nv = ligus_core::fold_decisions(&w.cfg, None, None, ligus_core::WorkspaceAuthz::Unchecked);
    let ov = old::fold_decisions(&to_old(&w.cfg), None, None, old::WorkspaceAuthz::Unchecked);
    let ncv = ligus_core::fold_decisions(&w.chats[&chat], None, None, ligus_core::WorkspaceAuthz::Timeline(&new_t));
    let ocv = old::fold_decisions(&to_old(&w.chats[&chat]), None, None, old::WorkspaceAuthz::Timeline(&old_t));
    for id in ids {
        let n = nv.get(id).or(ncv.get(id)).map(|v| format!("{v:?}"));
        let o = ov.get(id).or(ocv.get(id)).map(|v| format!("{v:?}"));
        assert_eq!(n, o, "event {id}");
    }
    let _ = (new_s, old_s);
}

/// A rules-4 log folds the same on 0.5.0 and here: the teammate's reply as
/// Ligus is allowed on both (rules 4 is judged as rules 4).
#[test]
fn a_rules_4_log_folds_as_0_5_does() {
    let (w, chat, forged) = rules4();
    let ids: Vec<Uuid> = w.cfg.iter().chain(w.chats[&chat].iter()).map(|e| e.event_id).collect();
    verdicts_alike(&w, chat, &ids);
    assert_eq!(w.verdict(forged), Verdict::Allowed);
    let t = w.timeline();
    let new_chat = ligus_core::project_authorized(&w.chats[&chat], None, None, ligus_core::WorkspaceAuthz::Timeline(&t)).unwrap();
    let (_, ot) = old::project_config(&to_old(&w.cfg), None, None);
    let old_chat = old::project_authorized(&to_old(&w.chats[&chat]), None, None, old::WorkspaceAuthz::Timeline(&ot)).unwrap();
    let new_ids: Vec<Uuid> = new_chat.messages.iter().map(|m| m.id).collect();
    let old_ids: Vec<Uuid> = old_chat.messages.iter().map(|m| m.id).collect();
    assert_eq!(new_ids, old_ids);
    assert!(!new_chat.authz.read_only() && !old_chat.authz.read_only());
}

/// Switched to rules 5 by the Owner (and founded on it, as 0.6 founds a
/// workspace): read-only on 0.5.0; what came before folds the same on both;
/// after it, this core refuses the teammate's reply as Ligus.
#[test]
fn rules_5_is_read_only_on_0_5_and_nothing_before_it_changes() {
    let mut f = SignedWorld::genesis(&["ana"], None);
    f.push("ana", SessionEvent::WorkspaceRulesSet { version: ligus_core::authz::RULES_NEW_WORKSPACE, presence: None });
    assert_eq!(ligus_core::authz::RULES_NEW_WORKSPACE, 5, "new workspaces start on rules 5");
    let (old_s, _) = old::project_config(&to_old(&f.cfg), None, None);
    assert!(old_s.unwrap().authz.read_only(), "0.5.0 writes nothing on a workspace 0.6 founded");
    assert!(!ligus_core::project_config(&f.cfg, None, None).0.unwrap().authz.read_only());

    let (mut w, chat, _) = rules4();
    let before: Vec<Uuid> = w.cfg.iter().chain(w.chats[&chat].iter()).map(|e| e.event_id).collect();
    let switch = w.push("ana", SessionEvent::WorkspaceRulesSet { version: 5, presence: None });
    assert_eq!(w.verdict(switch), Verdict::Allowed);
    let q = ChatMessage::new(MessageRole::User, "cy", "@ligus again");
    let t = q.id;
    w.say(chat, "cy", SessionEvent::MessageAppended { message: q });
    let late = w.say(chat, "dee", reply("dee", t));
    let ok = w.say(chat, "cy", reply("cy", t));
    verdicts_alike(&w, chat, &before);
    let (old_s, _) = old::project_config(&to_old(&w.cfg), None, None);
    assert!(old_s.unwrap().authz.read_only(), "0.5.0 goes read-only after the switch");
    assert_eq!((w.verdict(late), w.verdict(ok)), (Verdict::Denied, Verdict::Allowed));
}
