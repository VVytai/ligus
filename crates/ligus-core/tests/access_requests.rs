//! Agent access requests (0.6): an access card is a `HumanAsk` whose effect
//! kind is `access`, put to the person at the root of the turn. Every rule
//! is fold-local: every record here is accepted exactly as an older build
//! accepts it, and one that doesn't qualify is kept and counts for nothing.

use ligus_core::flow::access::{self, AccessEffect, AccessItem, GrantScope, CHAT_GRANT_MS, GRANT_V1};
use ligus_core::flow::asks::{ask_digest, signed_payload};
use ligus_core::flow::{AskAudience, AskEffect, FlowRecord, HumanAnswered, HumanAsk, ASK_V2, EFFECT_ACCESS, PRESENCE_REQUIRED, PRIMARY};
use ligus_core::testkit::{Proof, SignedWorld};
use ligus_core::{ChatMessage, MessageRole, SessionEvent, Verdict, WorkspaceRole};
use uuid::Uuid;

/// Ana (Owner) hosts a turn of the chat's runtime on her device; Bo
/// (Contributor) started it; Dee is an Admin.
struct Room {
    w: SignedWorld,
    chat: Uuid,
    turn: Uuid,
}

fn room() -> Room {
    let mut w = SignedWorld::genesis(&["ana", "bo", "dee"], None);
    w.admit("ana", "bo", WorkspaceRole::Contributor);
    w.admit("ana", "dee", WorkspaceRole::Admin);
    let chat = w.chat("ana", "Shopping");
    let mut ask = ChatMessage::new(MessageRole::User, "bo", "compare the two adapters");
    ask.actor_identity = Some(w.people["bo"].actor());
    let trigger = ask.id;
    w.say(chat, "bo", SessionEvent::MessageAppended { message: ask });
    let mut reply = ChatMessage::new(MessageRole::Assistant, "Ligus", "");
    reply.reply_to_message_id = Some(trigger);
    reply.origin_device_id = Some(w.people["ana"].device_id);
    reply.is_streaming = true;
    let turn = reply.id;
    w.say(chat, "ana", SessionEvent::MessageAppended { message: reply });
    Room { w, chat, turn }
}

fn card(r: &Room, grantee: &str, items: Vec<AccessItem>, presence: &str) -> HumanAsk {
    let host = r.w.people["ana"].device_id;
    HumanAsk {
        ask_id: Uuid::new_v4(),
        turn_id: r.turn,
        agent_key: PRIMARY.into(),
        question: "Ligus asks for access (open Ligus 0.6 or later to answer)".into(),
        options: ligus_proto::ask_text::ACCESS_LABELS.iter().map(|s| s.to_string()).collect(),
        at_ms: 1_000,
        expires_at_ms: 10_000,
        v: ASK_V2,
        audience: Some(AskAudience::people(vec![grantee.into()])),
        effect: Some(AskEffect {
            kind: EFFECT_ACCESS.into(),
            title: "to look up the two adapters you linked".into(),
            host_device_id: Some(host),
            presence: presence.into(),
            access: Some(AccessEffect { v: 1, items, agent_id: None, grantee: grantee.into(), expires_after_ms: CHAT_GRANT_MS }),
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn amazon() -> Vec<AccessItem> {
    vec![AccessItem { found: Some("linked".into()), ..AccessItem::host("www.amazon.com") }]
}

fn answer(a: &HumanAsk, option: Option<u32>, digest: &str, grant_v: Option<u8>) -> FlowRecord {
    FlowRecord::HumanAnswered(HumanAnswered {
        ask_id: a.ask_id,
        answer: option.map(|i| a.options[i as usize].clone()).unwrap_or_default(),
        option_index: option,
        by: "x".into(),
        at_ms: 2_000,
        ask_digest: digest.into(),
        grant_v,
        ..Default::default()
    })
}

fn revoke(a: &HumanAsk, digest: &str) -> FlowRecord {
    FlowRecord::HumanAnswered(HumanAnswered { ask_id: a.ask_id, by: "x".into(), at_ms: 3_000, ask_digest: digest.into(), revokes: true, ..Default::default() })
}

impl Room {
    fn record(&mut self, by: &str, rec: FlowRecord) -> Uuid {
        let id = self.w.say(self.chat, by, SessionEvent::FlowRecorded { record: rec });
        assert_eq!(self.w.verdict(id), Verdict::Allowed, "every record is accepted, as before");
        id
    }
    fn record_present(&mut self, by: &str, rec: FlowRecord) -> Uuid {
        let chat = self.chat;
        let id = self.w.write(by, Some(chat), SessionEvent::FlowRecorded { record: rec }, None, Proof::Recovery);
        assert_eq!(self.w.verdict(id), Verdict::Allowed);
        id
    }
    fn post(&mut self, by: &str, a: &HumanAsk) -> String {
        let id = self.record(by, FlowRecord::HumanAsk(a.clone()));
        let env = self.w.chats[&self.chat].iter().find(|e| e.event_id == id).unwrap();
        ask_digest(a.ask_id, &signed_payload(env))
    }
    fn st(&self, a: &HumanAsk) -> ligus_core::flow::AskState {
        self.w.state(self.chat).flow.asks[&a.ask_id].clone()
    }
}

/// The root person allows for the chat, from a device of theirs, over the
/// card's digest, with `grantV`: it reads as a chat grant on the host.
#[test]
fn the_grantee_allows_and_it_reads_as_a_grant() {
    let mut r = room();
    let c = card(&r, "bo", amazon(), "none");
    let d = r.post("ana", &c);
    assert!(r.st(&c).grant().is_some_and(|e| e.kind == EFFECT_ACCESS), "the host's access card keeps its effect");
    r.record("bo", answer(&c, Some(1), &d, Some(GRANT_V1)));
    let st = r.st(&c);
    let g = access::grant_of(&st).expect("a grant");
    assert_eq!(g.scope, GrantScope::Chat);
    assert_eq!(g.grantor, "bo");
    assert_eq!(g.host, r.w.people["ana"].device_id);
    assert_eq!(g.expires_at_ms(), 1_000 + CHAT_GRANT_MS, "on the host's own clock, from when it posted");
    assert!(!g.revoked);
}

/// P-T7 / T6: a teammate's answer to someone else's card is inert, even an
/// Owner's or the host's own person's.
#[test]
fn only_the_root_person_answers_an_access_card() {
    let mut r = room();
    let c = card(&r, "bo", amazon(), "none");
    let d = r.post("ana", &c);
    r.record("ana", answer(&c, Some(1), &d, Some(GRANT_V1)));
    r.record("dee", answer(&c, Some(0), &d, Some(GRANT_V1)));
    let st = r.st(&c);
    assert!(st.is_open() && access::grant_of(&st).is_none());
    assert!(st.uncounted.iter().all(|v| v.why == "not asked"), "{:?}", st.uncounted);
}

/// P-T9 / T8: an older device's answer (no `grantV`) never counts, nor one
/// over another digest (a card a box rewrote), nor one without the
/// passkey a card needs.
#[test]
fn older_tampered_and_presence_less_answers_are_inert() {
    let mut r = room();
    let c = card(&r, "bo", amazon(), "none");
    let d = r.post("ana", &c);
    r.record("bo", answer(&c, Some(1), &d, None));
    r.record("bo", answer(&c, Some(1), &"0".repeat(64), Some(GRANT_V1)));
    r.record("bo", answer(&c, Some(1), "", Some(GRANT_V1)));
    let st = r.st(&c);
    assert!(st.is_open());
    let whys: Vec<&str> = st.uncounted.iter().map(|v| v.why.as_str()).collect();
    assert_eq!(whys, vec!["answered on an older version", "answers another question", "answered on an older version"]);
    // A decline from an older device doesn't count either.
    let mut dec = answer(&c, None, &d, None);
    if let FlowRecord::HumanAnswered(a) = &mut dec {
        a.decline = true;
    }
    r.record("bo", dec);
    assert!(r.st(&c).is_open() && !r.st(&c).declined);

    // A host the agent found: the passkey.
    let found = card(&r, "bo", vec![AccessItem { found: Some("agent".into()), ..AccessItem::host("docs.rs") }], PRESENCE_REQUIRED);
    let d = r.post("ana", &found);
    r.record("bo", answer(&found, Some(0), &d, Some(GRANT_V1)));
    assert_eq!(r.st(&found).uncounted[0].why, "no passkey");
    r.record_present("bo", answer(&found, Some(0), &d, Some(GRANT_V1)));
    let g = access::grant_of(&r.st(&found)).expect("allowed with the passkey");
    assert_eq!(g.scope, GrantScope::Turn);
}

/// P-T4 / T3: a forged effect draws as a plain question on this build: one
/// naming a private address or a never-requestable site, one not from the
/// turn's host, one put to someone other than its grantee, one with the
/// agent's own labels.
#[test]
fn forged_effects_draw_as_questions() {
    let mut r = room();
    let mut private = card(&r, "bo", amazon(), "none");
    private.effect.as_mut().unwrap().access.as_mut().unwrap().items = vec![AccessItem::host("10.0.0.5")];
    r.post("ana", &private);
    assert!(r.st(&private).grant().is_none(), "a private address draws as a question");
    for bad in ["pastebin.com", "*.amazon.com", "printer.local", "x.ngrok-free.app"] {
        let mut f = card(&r, "bo", amazon(), "none");
        f.effect.as_mut().unwrap().access.as_mut().unwrap().items = vec![AccessItem::host(bad)];
        r.post("ana", &f);
        assert!(r.st(&f).grant().is_none(), "{bad}");
    }
    // Signed by Bo, not the turn's host.
    let theirs = card(&r, "bo", amazon(), "none");
    r.post("bo", &theirs);
    assert!(r.st(&theirs).grant().is_none());
    // Its audience isn't its grantee.
    let mut swapped = card(&r, "bo", amazon(), "none");
    swapped.audience = Some(AskAudience::people(vec!["dee".into()]));
    r.post("ana", &swapped);
    assert!(r.st(&swapped).grant().is_none());
    // Four items, or the agent's own option labels.
    let four = card(&r, "bo", ["a.com", "b.com", "c.com", "d.com"].iter().map(|h| AccessItem::host(h)).collect(), "none");
    r.post("ana", &four);
    assert!(r.st(&four).grant().is_none());
    let mut labels = card(&r, "bo", amazon(), "none");
    labels.options = vec!["Yes".into(), "No".into()];
    r.post("ana", &labels);
    assert!(r.st(&labels).grant().is_none());
    // An access effect this build can't read: inert.
    let raw = serde_json::json!({
        "type": "humanAsk", "askId": Uuid::new_v4(), "turnId": r.turn, "agentKey": "primary", "question": "q", "atMs": 1, "v": 2,
        "options": ["Allow for this turn", "Allow for this chat", "Not now"],
        "audience": {"kind": "people", "memberIds": ["bo"]},
        "effect": {"kind": "access", "hostDeviceId": r.w.people["ana"].device_id, "access": {"v": "one"}}
    });
    let rec: FlowRecord = serde_json::from_value(raw).unwrap();
    let FlowRecord::HumanAsk(a) = rec.clone() else { panic!() };
    assert!(a.effect.as_ref().is_some_and(|e| e.access.is_none()), "a malformed access value folds as absent");
    r.record("ana", rec);
    assert!(r.st(&a).grant().is_none());
}

/// Revoking: only the grantor, and it never re-opens the card.
#[test]
fn only_the_grantor_revokes() {
    let mut r = room();
    let c = card(&r, "bo", amazon(), "none");
    let d = r.post("ana", &c);
    // A revoke before anything was allowed is nothing.
    r.record("bo", revoke(&c, &d));
    assert!(r.st(&c).revoked.is_none());
    r.record("bo", answer(&c, Some(1), &d, Some(GRANT_V1)));
    r.record("ana", revoke(&c, &d));
    r.record("dee", revoke(&c, &d));
    let st = r.st(&c);
    assert!(st.revoked.is_none());
    assert!(st.uncounted.iter().filter(|v| v.why == "not the grantor").count() == 2);
    r.record("bo", revoke(&c, &d));
    let st = r.st(&c);
    assert_eq!(st.revoked.as_ref().map(|v| v.member_id.as_str()), Some("bo"));
    let g = access::grant_of(&st).unwrap();
    assert!(g.revoked);
    assert!(!st.is_open() && st.answer.is_some(), "the answer stands; the grant is revoked");
}

/// P-T1: the new fields change no verdict. Every access record (asks,
/// answers, revokes, forged effects) is accepted, and accepted alike with
/// the 0.6 fields stripped (what an older build reads), with the same
/// `optionIndex` bound: three labels, so "this chat" (1) and "Not now" (2)
/// pass ingest everywhere.
#[test]
fn verdicts_are_the_same_with_and_without_the_new_fields() {
    let strip = |rec: &FlowRecord| -> FlowRecord {
        let mut v = serde_json::to_value(rec).unwrap();
        if let Some(e) = v.get_mut("effect").and_then(|e| e.as_object_mut()) {
            e.remove("access");
        }
        if let Some(o) = v.as_object_mut() {
            o.remove("grantV");
            o.remove("revokes");
        }
        serde_json::from_value(v).unwrap()
    };
    let run = |stripped: bool| -> Vec<Verdict> {
        let mut r = room();
        let c = card(&r, "bo", amazon(), "none");
        let mut forged = card(&r, "bo", amazon(), "none");
        forged.effect.as_mut().unwrap().access.as_mut().unwrap().items = vec![AccessItem::host("10.0.0.5")];
        let f = |rec: FlowRecord| if stripped { strip(&rec) } else { rec };
        let mut out = Vec::new();
        let mut say = |r: &mut Room, by: &str, rec: FlowRecord| {
            let chat = r.chat;
            let id = r.w.say(chat, by, SessionEvent::FlowRecorded { record: rec });
            out.push(r.w.verdict(id));
        };
        say(&mut r, "ana", f(FlowRecord::HumanAsk(c.clone())));
        say(&mut r, "bo", f(FlowRecord::HumanAsk(forged.clone())));
        let d = "d".repeat(64);
        for (by, opt) in [("bo", Some(1)), ("dee", Some(2)), ("ana", Some(0)), ("bo", None)] {
            say(&mut r, by, f(answer(&c, opt, &d, Some(GRANT_V1))));
        }
        say(&mut r, "bo", f(revoke(&c, &d)));
        say(&mut r, "dee", f(revoke(&forged, &d)));
        // One past the labels is refused alike (the older bound).
        say(&mut r, "bo", f(answer(&HumanAsk { options: vec!["a".into(); 4], ..c.clone() }, Some(3), &d, Some(GRANT_V1))));
        out
    };
    let new = run(false);
    let old = run(true);
    assert_eq!(new, old);
    assert!(new[..new.len() - 1].iter().all(|v| *v == Verdict::Allowed), "{new:?}");
    assert_ne!(*new.last().unwrap(), Verdict::Allowed, "an optionIndex past the options stays refused");
}

/// A "Not now" (the third label) from the grantee closes it: the host
/// reads it as declined, never as a grant.
#[test]
fn not_now_is_never_a_grant() {
    let mut r = room();
    let c = card(&r, "bo", amazon(), "none");
    let d = r.post("ana", &c);
    r.record("bo", answer(&c, Some(2), &d, Some(GRANT_V1)));
    let st = r.st(&c);
    assert!(access::grant_of(&st).is_none() && access::declined(&st));
}

/// Hosts an access card may name, as the core judges them: what the phone
/// apps check again on every card they draw. Regenerate with
/// `LIGUS_GOLDEN_OUT=<path> --ignored access_hosts_goldens` (only when
/// adding cases).
const HOST_CASES: &[&str] = &[
    "docs.rs", "www.amazon.com", "www.amazon.com.evil.net", "shop.example.co.uk", "someone.github.io", "api.github.com", "xn--e1afmkfd.xn--p1ai",
    "amazon", "localhost", "printer.local", "box.internal", "nas.lan", "x.home.arpa", "mbp.tail1234.ts.net", "a.b.localdomain", "1.2.3.4",
    "127.1", "0x7f.0x1", "10.0.0.5.nip.io", "me.duckdns.org", "pastebin.com", "gist.github.com", "gist.githubusercontent.com",
    "abc.ngrok-free.app", "x.trycloudflare.com", "webhook.site", "eo1.m.pipedream.net", "bit.ly", "t.co", "http-intake.logs.us5.datadoghq.com",
    "o1.ingest.sentry.io", "statsig.anthropic.com", "mcp-proxy.anthropic.com", "mcp-proxy.anthropic.com.evil.net", "-bad-.com", "a..com",
    "exa_mple.com", "1password.com", "365.cafe", "co.uk", "notgist.github.com.example.org",
];

#[test]
#[ignore]
fn access_hosts_goldens() {
    let Ok(path) = std::env::var("LIGUS_GOLDEN_OUT") else { return };
    let cases: Vec<serde_json::Value> = HOST_CASES
        .iter()
        .map(|h| {
            let ok = access::normalize_host(h).ok().filter(|n| n == h);
            serde_json::json!({ "host": h, "requestable": ok.is_some(), "site": ok.map(|n| access::site_of(&n)) })
        })
        .collect();
    std::fs::write(path, serde_json::to_string_pretty(&serde_json::json!({ "version": 1, "cases": cases })).unwrap() + "\n").unwrap();
}

#[test]
fn access_hosts_golden_holds() {
    let v: serde_json::Value = serde_json::from_str(include_str!("golden/access_hosts_v1.json")).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), HOST_CASES.len());
    for c in cases {
        let h = c["host"].as_str().unwrap();
        let ok = access::normalize_host(h).ok().filter(|n| n == h);
        assert_eq!(ok.is_some(), c["requestable"].as_bool().unwrap(), "{h}");
        assert_eq!(ok.map(|n| access::site_of(&n)).as_deref(), c["site"].as_str(), "{h}");
    }
}
