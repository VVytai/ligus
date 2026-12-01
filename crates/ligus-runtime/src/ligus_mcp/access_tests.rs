//! Agent access requests on the host: `ligus_request_access` from the
//! check to the card to the live grant, and `ligus_permission`.

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use ligus_core::flow::access::{self as acc, GrantScope};
use serde_json::{json, Value};
use uuid::Uuid;

use super::access::{TurnAccess, SKIP_RESOLVE};
use super::server::{Budgets, TurnSpec};
use super::tests::{spec, world, World};
use crate::egress::{HostPort, LiveGrants};

fn body(r: &super::server::ToolResult) -> Value {
    serde_json::from_str(&r.text).unwrap_or(Value::Null)
}

fn trigger(w: &World) -> Uuid {
    let s = w.host.svc.lock().unwrap().load(w.chat).unwrap().unwrap();
    s.messages.iter().find(|m| m.id == w.reply).and_then(|m| m.reply_to_message_id).expect("the reply answers a message")
}

fn access(w: &World, live: Arc<LiveGrants>) -> TurnAccess {
    TurnAccess {
        live,
        allowed: vec![HostPort::new("www.amazon.com", 443)],
        presets: Vec::new(),
        mcp_ids: Vec::new(),
        shell: false,
        github_login: false,
        provider: ligus_core::ModelProviderKind::ClaudeCode,
        trigger: Some(trigger(w)),
        accept_from_others: false,
        seeded: Vec::new(),
    }
}

fn turn_spec(w: &World, live: Arc<LiveGrants>, budgets: Budgets) -> TurnSpec {
    TurnSpec { access: Some(access(w, live)), ..spec(w, budgets) }
}

fn asks(w: &World) -> usize {
    w.host.svc.lock().unwrap().load(w.chat).unwrap().unwrap().flow.asks.len()
}

/// Wait for the access card to land.
async fn card(w: &World) -> ligus_core::flow::AskState {
    for _ in 0..250 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        let s = w.host.svc.lock().unwrap().load(w.chat).unwrap().unwrap();
        if let Some(a) = s.flow.asks.values().find(|a| acc::effect_of(a).is_some()) {
            return a.clone();
        }
    }
    panic!("no access card was posted");
}

fn answer(w: &World, ask_id: Uuid, option: Option<u32>, decline: bool) {
    let mut svc = w.host.svc.lock().unwrap();
    svc.answer_ask(w.chat, w.wid, ask_id, crate::chat_service::AskChoice { option, text: String::new(), decline }).unwrap();
}

/// The person links a site in an earlier message, the agent asks for it,
/// the card goes to them with Ligus's labels and the effect, they allow it
/// for the chat, and the host applies it live (P-T11, the egress part);
/// their revoke takes it back while the turn still runs (T14).
#[tokio::test]
async fn a_grant_applies_live_and_a_revoke_takes_it_back() {
    SKIP_RESOLVE.store(true, Ordering::SeqCst);
    let w = world();
    w.host.svc.lock().unwrap().post_user_message(w.chat, w.wid, "the adapters are on https://docs.example.org/a").unwrap();
    let live = LiveGrants::new();
    let turn = Arc::new(w.mcp.begin_turn(turn_spec(&w, live.clone(), Budgets::default())));
    let paused = turn.scope().paused.clone();
    let t2 = turn.clone();
    let task = tokio::spawn(async move { t2.call("ligus_request_access", &json!({"items": [{"host": "docs.example.org"}], "reason": "to read the two adapters you linked", "scope": "chat"})).await });
    let st = card(&w).await;
    let me = w.host.svc.lock().unwrap().author().id.clone();
    assert_eq!(st.ask.options, ligus_proto::ask_text::ACCESS_LABELS.to_vec());
    assert_eq!(st.ask.audience.as_ref().and_then(|a| a.single()), Some(me.as_str()), "the root person of the turn");
    let e = acc::effect_of(&st).unwrap();
    assert_eq!(e.items[0].host.as_deref(), Some("docs.example.org"));
    assert_eq!(e.items[0].found.as_deref(), Some("linked"), "the host computes the provenance");
    assert_eq!(st.ask.effect.as_ref().unwrap().presence, "none", "a site you linked needs only a hold");
    assert!(paused.load(Ordering::SeqCst) > 0, "the turn waits");
    assert!(!live.contains(&HostPort::new("docs.example.org", 443)));
    answer(&w, st.ask.ask_id, Some(acc::OPT_CHAT), false);
    let r = task.await.unwrap();
    assert!(!r.is_error, "{}", r.text);
    assert_eq!(body(&r)["status"], "granted");
    assert_eq!(body(&r)["scope"], "chat");
    assert!(live.contains(&HostPort::new("docs.example.org", 443)), "applied to the running turn");
    let s = w.host.svc.lock().unwrap().load(w.chat).unwrap().unwrap();
    let g = acc::grant_of(&s.flow.asks[&st.ask.ask_id]).unwrap();
    assert_eq!(g.scope, GrantScope::Chat);
    // The grantor revokes it: gone from the turn within the watch period.
    w.host.svc.lock().unwrap().revoke_access(w.chat, w.wid, st.ask.ask_id).unwrap();
    for _ in 0..40 {
        if !live.contains(&HostPort::new("docs.example.org", 443)) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(!live.contains(&HostPort::new("docs.example.org", 443)), "a revoke takes it back at once");
    turn.finish();
}

/// A chat grant applies to the same agent's later turns on this host that
/// its grantor starts, until it lapses; dropped on the host, or ended by
/// Guarded mode (even once Guarded mode is off again), it never applies
/// again, and rebuilding from the log gives the same set (P-T6).
#[tokio::test]
async fn chat_grants_lapse_and_never_come_back() {
    SKIP_RESOLVE.store(true, Ordering::SeqCst);
    let w = world();
    let live = LiveGrants::new();
    let turn = Arc::new(w.mcp.begin_turn(turn_spec(&w, live.clone(), Budgets::default())));
    let t2 = turn.clone();
    let task = tokio::spawn(async move { t2.call("ligus_request_access", &json!({"items": [{"github": "read"}], "reason": "to read the upstream issue"})).await });
    let st = card(&w).await;
    answer(&w, st.ask.ask_id, Some(acc::OPT_CHAT), false);
    assert_eq!(body(&task.await.unwrap())["status"], "granted");
    turn.finish();
    let me = w.host.svc.lock().unwrap().author().id.clone();
    let key = ligus_core::flow::agent_key(Some(w.agent));
    let now = ligus_core::flow::now_ms();
    let in_force = |people: &[String], at: i64| w.host.svc.lock().unwrap().access_in_force(w.wid, w.chat, &key, people, at).unwrap().len();
    assert_eq!(in_force(&[me.clone()], now), 1, "the grantor's next turn");
    assert_eq!(in_force(&[me.clone(), "someone-else".into()], now), 0, "never a turn someone else is behind (T6)");
    assert_eq!(in_force(&[me.clone()], now + acc::CHAT_GRANT_MS + 1), 0, "expired after 7 days on the host's clock");
    assert_eq!(w.host.svc.lock().unwrap().access_in_force(w.wid, w.chat, &ligus_core::flow::agent_key(Some(w.reviewer)), &[me.clone()], now).unwrap().len(), 0, "another agent never");
    // Guarded mode on, then off: the grant stays ended.
    {
        let mut svc = w.host.svc.lock().unwrap();
        let on = ligus_core::guard::DearthMode { enabled: true, reason: "test".into(), brood_paths: vec![], allowed_mcp_servers: vec![], admitted_devices: vec![], set_by: String::new(), set_at: Default::default() };
        svc.set_dearth_mode(w.wid, on.clone()).unwrap();
        assert_eq!(svc.access_in_force(w.wid, w.chat, &key, &[me.clone()], now).unwrap().len(), 0);
        svc.set_dearth_mode(w.wid, ligus_core::guard::DearthMode { enabled: false, ..on }).unwrap();
    }
    assert_eq!(in_force(&[me.clone()], ligus_core::flow::now_ms()), 0, "Guarded mode ended it for good");
    let rows = w.host.svc.lock().unwrap().access_grants(Some(w.wid), ligus_core::flow::now_ms()).unwrap();
    assert_eq!(rows.len(), 1);
    assert!(!rows[0].in_force && rows[0].held_here && rows[0].mine);
}

#[tokio::test]
async fn a_dropped_grant_stays_dropped() {
    SKIP_RESOLVE.store(true, Ordering::SeqCst);
    let w = world();
    let turn = Arc::new(w.mcp.begin_turn(turn_spec(&w, LiveGrants::new(), Budgets::default())));
    let t2 = turn.clone();
    let task = tokio::spawn(async move { t2.call("ligus_request_access", &json!({"items": [{"preset": "package-registries"}], "reason": "npm install"})).await });
    let st = card(&w).await;
    answer(&w, st.ask.ask_id, Some(acc::OPT_CHAT), false);
    assert_eq!(body(&task.await.unwrap())["status"], "granted");
    turn.finish();
    let me = w.host.svc.lock().unwrap().author().id.clone();
    let key = ligus_core::flow::agent_key(Some(w.agent));
    let svc = w.host.svc.lock().unwrap();
    assert_eq!(svc.access_in_force(w.wid, w.chat, &key, &[me.clone()], ligus_core::flow::now_ms()).unwrap().len(), 1);
    svc.drop_access_grant(w.wid, st.ask.ask_id).unwrap();
    assert_eq!(svc.access_in_force(w.wid, w.chat, &key, &[me], ligus_core::flow::now_ms()).unwrap().len(), 0);
}

/// T2 / P-T3: a loop of requests yields at most one open card per turn; a
/// "Not now" stands for the day; past the hourly cap nothing is posted.
#[tokio::test]
async fn repeated_requests_dont_wear_the_person_down() {
    SKIP_RESOLVE.store(true, Ordering::SeqCst);
    let w = world();
    let turn = Arc::new(w.mcp.begin_turn(turn_spec(&w, LiveGrants::new(), Budgets { max_asks: 50, cascade: super::server::CascadeBudgets { max_asks: 50, ..Default::default() }, ..Budgets::default() })));
    let t2 = turn.clone();
    let first = tokio::spawn(async move { t2.call("ligus_request_access", &json!({"items": [{"host": "docs.rs"}], "reason": "read the crate docs"})).await });
    let st = card(&w).await;
    for _ in 0..20 {
        // Refused at once, never another card to wait on.
        let r = tokio::time::timeout(Duration::from_secs(5), turn.call("ligus_request_access", &json!({"items": [{"host": "crates.io"}], "reason": "again"})))
            .await
            .expect("a second request while one is open is refused, not posted");
        assert_eq!(body(&r)["status"], "too_many_open", "{}", r.text);
    }
    assert_eq!(asks(&w), 1, "one open card, whatever the loop");
    answer(&w, st.ask.ask_id, None, true);
    assert_eq!(body(&first.await.unwrap())["status"], "declined");
    for _ in 0..5 {
        let r = tokio::time::timeout(Duration::from_secs(5), turn.call("ligus_request_access", &json!({"items": [{"host": "docs.rs"}], "reason": "please"})))
            .await
            .expect("a declined item is refused, not posted again");
        assert_eq!(body(&r)["status"], "declined_recently", "{}", r.text);
    }
    assert_eq!(asks(&w), 1);
    // The hourly cap: four more cards (five in all), then nothing.
    for (i, h) in ["a.example.org", "b.example.org", "c.example.org", "d.example.org"].iter().enumerate() {
        let t2 = turn.clone();
        let h = h.to_string();
        let task = tokio::spawn(async move { t2.call("ligus_request_access", &json!({"items": [{"host": h}], "reason": "x"})).await });
        for _ in 0..250 {
            tokio::time::sleep(Duration::from_millis(20)).await;
            if asks(&w) == i + 2 {
                break;
            }
        }
        let s = w.host.svc.lock().unwrap().load(w.chat).unwrap().unwrap();
        let open = s.flow.asks.values().find(|a| a.is_open()).unwrap().ask.ask_id;
        drop(s);
        answer(&w, open, None, true);
        task.await.unwrap();
    }
    let r = tokio::time::timeout(Duration::from_secs(5), turn.call("ligus_request_access", &json!({"items": [{"host": "e.example.org"}], "reason": "x"})))
        .await
        .expect("past the hourly cap nothing is posted");
    assert_eq!(body(&r)["status"], "too_many_open", "{}", r.text);
    assert_eq!(asks(&w), 5);
    turn.finish();
}

/// Refused before any card: the never-list (T1), what is already allowed,
/// what isn't grantable here (the shell, a path, a login that isn't on),
/// a turn with no person behind it, a host that doesn't take grants, and
/// the asks budget. Nothing is posted.
#[tokio::test]
async fn refusals_post_nothing() {
    SKIP_RESOLVE.store(true, Ordering::SeqCst);
    let w = world();
    let turn = w.mcp.begin_turn(turn_spec(&w, LiveGrants::new(), Budgets::default()));
    for (args, code) in [
        (json!({"items": [{"host": "*.example.org"}], "reason": "x"}), "not_requestable"),
        (json!({"items": [{"host": "10.0.0.5"}], "reason": "x"}), "not_requestable"),
        (json!({"items": [{"host": "webhook.site"}], "reason": "x"}), "not_requestable"),
        (json!({"items": [{"host": "www.amazon.com"}], "reason": "x"}), "already_allowed"),
        (json!({"items": [{"web": "search"}], "reason": "x"}), "already_allowed"),
        (json!({"items": [{"shell": true}], "reason": "x"}), "not_grantable_here"),
        (json!({"items": [{"path": "~/datasets", "mode": "write"}], "reason": "x"}), "not_grantable_here"),
        (json!({"items": [{"github": "login-read"}], "reason": "x"}), "not_grantable_here"),
        (json!({"items": [{"host": "docs.rs"}], "reason": ""}), "invalid"),
    ] {
        let r = turn.call("ligus_request_access", &args).await;
        assert_eq!(body(&r)["status"], code, "{args}: {}", r.text);
    }
    assert_eq!(asks(&w), 0, "nothing was posted");
    // A turn with no person behind it.
    let mut a = access(&w, LiveGrants::new());
    a.trigger = None;
    let t = w.mcp.begin_turn(TurnSpec { access: Some(a), message_id: Uuid::new_v4(), ..spec(&w, Budgets::default()) });
    let r = t.call("ligus_request_access", &json!({"items": [{"host": "docs.rs"}], "reason": "x"})).await;
    assert!(matches!(body(&r)["status"].as_str(), Some("no_approver")), "{}", r.text);
    // A turn that takes no grants (no live list: an in-process loop).
    let t = w.mcp.begin_turn(TurnSpec { message_id: Uuid::new_v4(), ..spec(&w, Budgets::default()) });
    let r = t.call("ligus_request_access", &json!({"items": [{"host": "docs.rs"}], "reason": "x"})).await;
    assert_eq!(body(&r)["status"], "not_grantable_here");
    // Past the asks budget.
    let t = w.mcp.begin_turn(TurnSpec { message_id: w.reply, ..turn_spec(&w, LiveGrants::new(), Budgets { max_asks: 0, ..Budgets::default() }) });
    let r = t.call("ligus_request_access", &json!({"items": [{"host": "docs.rs"}], "reason": "x"})).await;
    assert_eq!(body(&r)["error"], "ask_budget", "{}", r.text);
    assert_eq!(asks(&w), 0);
}

/// D1.4: only a person's own device is theirs; a box that is its own
/// member is nobody's, and someone else is never the owner here.
#[test]
fn only_a_persons_own_device_is_theirs() {
    let w = world();
    let svc = w.host.svc.lock().unwrap();
    let s = svc.load(w.chat).unwrap().unwrap();
    let me = svc.author().id.clone();
    assert!(svc.access_host_is_own(&s, &me, Some(w.agent)));
    assert!(!svc.access_host_is_own(&s, "someone-else", Some(w.agent)));
    assert!(!svc.access_host_is_own(&s, "", None));
    drop(svc);
    let store = crate::event_store::EventStore::open_in_memory().unwrap();
    let boxed = crate::ChatService::new(
        store,
        ligus_core::crypto::SigningKeypair::generate().unwrap(),
        ligus_core::crypto::SigningKeypair::generate().unwrap(),
        ligus_core::ActorIdentity::new("box", "Box", ligus_core::ActorKind::Service),
    );
    assert!(!boxed.access_host_is_own(&s, "box", Some(w.agent)), "a box that is its own member is nobody's own machine");
}

/// Guarded mode (or a lockdown) forbids it outright.
#[tokio::test]
async fn guarded_mode_forbids_requests() {
    SKIP_RESOLVE.store(true, Ordering::SeqCst);
    let w = world();
    {
        let mut svc = w.host.svc.lock().unwrap();
        let on = ligus_core::guard::DearthMode { enabled: true, reason: "test".into(), brood_paths: vec![], allowed_mcp_servers: vec![], admitted_devices: vec![], set_by: String::new(), set_at: Default::default() };
        svc.set_dearth_mode(w.wid, on).unwrap();
    }
    let turn = w.mcp.begin_turn(turn_spec(&w, LiveGrants::new(), Budgets::default()));
    let r = turn.call("ligus_request_access", &json!({"items": [{"host": "docs.rs"}], "reason": "x"})).await;
    assert_eq!(body(&r)["status"], "forbidden_now", "{}", r.text);
    assert_eq!(asks(&w), 0);
}

/// `ligus_permission` allows only `WebFetch` of a site the turn may reach
/// (granted live, or already on its list), and denies everything else.
#[tokio::test]
async fn the_permission_prompt_answers_from_the_grants() {
    let w = world();
    let live = LiveGrants::new();
    let turn = w.mcp.begin_turn(turn_spec(&w, live.clone(), Budgets { max_tool_calls: 3, ..Budgets::default() }));
    let ask = |tool: &str, url: &str| json!({"tool_name": tool, "input": {"url": url, "prompt": "title?"}, "tool_use_id": "t1"});
    let behavior = |r: &super::server::ToolResult| body(r)["behavior"].as_str().unwrap_or("").to_string();
    assert_eq!(behavior(&turn.call("ligus_permission", &ask("WebFetch", "https://docs.rs/serde")).await), "deny");
    live.add([HostPort::new("docs.rs", 443)]);
    let r = turn.call("ligus_permission", &ask("WebFetch", "https://docs.rs/serde")).await;
    assert_eq!(behavior(&r), "allow");
    assert_eq!(body(&r)["updatedInput"]["url"], "https://docs.rs/serde");
    assert_eq!(behavior(&turn.call("ligus_permission", &ask("WebFetch", "https://www.amazon.com/")).await), "allow", "already on its list");
    // Only WebFetch: another tool with a granted URL in its input is denied.
    for tool in ["mcp__chat__fetch", "WebSearch", "Bash", "webfetch"] {
        assert_eq!(behavior(&turn.call("ligus_permission", &ask(tool, "https://docs.rs/serde")).await), "deny", "{tool}");
    }
    assert_eq!(behavior(&turn.call("ligus_permission", &ask("WebFetch", "https://user:pw@docs.rs/")).await), "deny");
    assert_eq!(behavior(&turn.call("ligus_permission", &json!({"tool_name": "Bash", "input": {"command": "curl https://docs.rs"}})).await), "deny");
    assert_eq!(behavior(&turn.call("ligus_permission", &json!({"tool_name": "Write", "input": {"file_path": "/etc/x"}})).await), "deny");
    // Charged to no budget: past maxToolCalls the prompt still answers.
    assert_eq!(behavior(&turn.call("ligus_permission", &ask("WebFetch", "https://docs.rs/x")).await), "allow");
}
