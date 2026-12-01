//! Golden vectors for phone-signed actions (Phase B): what a phone client
//! (the iOS app) must accept and refuse before it signs a box's draft.
//!
//! `golden/phone_actions_v1.jsonl`: one line per case, with `label`,
//! `workspaceId`, `phoneDeviceId`, `accountId`, the `action` the phone asked
//! for (the `POST /v1/phone-actions/prepare` JSON), the passkey `challenge`
//! (base64url) and `assertion` when the phone ran its passkey, the box's
//! `preimage` (base64url), the phone's `publicKey` (SEC1 uncompressed, hex),
//! its `signature` (base64url, ECDSA P-256 / SHA-256, `r || s`, low S) over
//! the preimage for the accepted cases, and `expect`: `"ok"` or the exact
//! refusal of `ligus_core::phone_action::check_phone_action_preimage`.
//! Regenerate with `LIGUS_GOLDEN_OUT=<path> --ignored phone_action_goldens`
//! (only when adding cases: existing lines are frozen). Regenerated once
//! before 0.1 shipped, when every stamp gained its `logHead` (the lamport is
//! one past it, `ligus_core::lamport`) and `clearLockdown` its `raises`.

use ligus_core::crypto::{envelope_preimage, sign_p256, verify_p256, SigAlg};
use ligus_core::flow::{FlowRecord, HumanAnswered};
use ligus_core::phone_action::{check_phone_action_preimage, Confirmed, PhoneAction};
use ligus_core::presence::{b64url, unb64url, PresenceAssertion};
use ligus_core::workspace_repo::ApplyRequest;
use ligus_core::{
    workspace_config_session_id, ActorIdentity, ActorKind, ActorStamp, CfgFrontier, ChatMessage, MessageRole, ProposalApproval, SessionEvent,
    SessionEventEnvelope, Timestamp, WorkspaceRole,
};
use uuid::Uuid;

const GOLDEN: &str = include_str!("golden/phone_actions_v1.jsonl");

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn phone_action_vectors_check_as_frozen() {
    let mut n = 0;
    for line in GOLDEN.lines().filter(|l| !l.trim().is_empty()) {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        let label = v["label"].as_str().unwrap();
        let uuid = |k: &str| Uuid::parse_str(v[k].as_str().unwrap()).unwrap();
        let action: PhoneAction = serde_json::from_value(v["action"].clone()).unwrap();
        let preimage = unb64url(v["preimage"].as_str().unwrap()).unwrap();
        let challenge: Option<[u8; 32]> = v["challenge"].as_str().map(|c| unb64url(c).unwrap().try_into().unwrap());
        let assertion: Option<PresenceAssertion> = v.get("assertion").filter(|a| !a.is_null()).map(|a| serde_json::from_value(a.clone()).unwrap());
        let confirmed = challenge.as_ref().map(|c| Confirmed { challenge: c, assertion: assertion.as_ref() });
        let got = check_phone_action_preimage(&preimage, confirmed, uuid("workspaceId"), uuid("phoneDeviceId"), uuid("accountId"), &action);
        let expect = v["expect"].as_str().unwrap();
        match got {
            Ok(_) => {
                assert_eq!(expect, "ok", "{label}");
                let pk = unhex(v["publicKey"].as_str().unwrap());
                let sig = unb64url(v["signature"].as_str().unwrap()).unwrap();
                verify_p256(&pk, &preimage, &sig).unwrap_or_else(|e| panic!("{label}: {e:?}"));
            }
            Err(why) => assert_eq!(why, expect, "{label}"),
        }
        n += 1;
    }
    assert!(n >= 29, "{n} vectors");
}

// ---- the generator ----

fn u(n: u128) -> Uuid {
    Uuid::from_u128(0x5555_0000_0000_4000_8000_0000_0000_0000 | n)
}

struct Ids {
    ws: Uuid,
    chat: Uuid,
    phone: Uuid,
    account: Uuid,
    proposal: Uuid,
    host: Uuid,
}

fn ids() -> Ids {
    Ids { ws: u(1), chat: u(2), phone: u(3), account: u(4), proposal: u(5), host: u(6) }
}

fn actor(i: &Ids) -> ActorIdentity {
    let mut a = ActorIdentity::new(i.account.to_string(), "Mara", ActorKind::Human);
    a.account_id = Some(i.account);
    a.device_id = Some(i.phone);
    a
}

const DIGEST: &str = "1f6c3a3c62b9f0a4f2a7f8f7a1a5c6d3e2b1a0f9e8d7c6b5a4f3e2d1c0b9a8f7";
const BASE: &str = "0123456789abcdef0123456789abcdef01234567";

fn action(i: &Ids, kind: &str) -> PhoneAction {
    match kind {
        "post" => PhoneAction::Post { chat_id: i.chat, text: "Ship it after lunch.".into() },
        "vote" => PhoneAction::Vote { chat_id: i.chat, proposal_id: i.proposal, diff_digest: DIGEST.into(), approved: true },
        "answer" => PhoneAction::Answer { chat_id: i.chat, ask_id: u(7), answer: "yes".into(), option_index: Some(0), ask_digest: String::new(), text: String::new(), decline: false, grant_v: None },
        "clearLockdown" => PhoneAction::ClearLockdown { chat_id: i.chat, raises: vec![u(0x20), u(0x21)] },
        "requestApply" => PhoneAction::RequestApply {
            chat_id: i.chat,
            proposal_id: i.proposal,
            diff_digest: DIGEST.into(),
            host_device_id: i.host,
            expected_base_commit: Some(BASE.into()),
            repo_id: None,
        },
        _ => PhoneAction::WithdrawApply { chat_id: i.chat, proposal_id: i.proposal, request_id: u(8) },
    }
}

/// The event a box drafts for `a` (box-chosen ids fixed for the vector).
fn payload(i: &Ids, a: &PhoneAction) -> SessionEvent {
    match a {
        PhoneAction::Post { text, .. } => {
            let mut m = ChatMessage::new(MessageRole::User, "Mara", text.clone());
            m.id = u(0x10);
            m.created_at = Timestamp::epoch();
            m.actor_identity = Some(actor(i));
            SessionEvent::MessageAppended { message: m }
        }
        PhoneAction::Vote { proposal_id, diff_digest, approved, .. } => SessionEvent::ProposalVoteCast {
            proposal_id: *proposal_id,
            approval: ProposalApproval {
                actor_id: i.account.to_string(),
                role: WorkspaceRole::Contributor,
                approved: *approved,
                created_at: Timestamp::epoch(),
                diff_digest: Some(diff_digest.clone()),
            },
        },
        PhoneAction::Answer { ask_id, answer, option_index, ask_digest, text, decline, grant_v, .. } => SessionEvent::FlowRecorded {
            record: FlowRecord::HumanAnswered(HumanAnswered {
                ask_id: *ask_id,
                answer: answer.clone(),
                option_index: *option_index,
                by: "Mara".into(),
                at_ms: 1_700_000_000_000,
                text: text.clone(),
                ask_digest: ask_digest.clone(),
                decline: *decline,
                grant_v: *grant_v,
                revokes: false,
            }),
        },
        PhoneAction::ClearLockdown { chat_id, raises } => SessionEvent::ChatLockdownCleared { chat_id: *chat_id, raises: raises.clone() },
        PhoneAction::RequestApply { proposal_id, diff_digest, host_device_id, expected_base_commit, repo_id, .. } => SessionEvent::ProposalApplyRequested {
            request: ApplyRequest {
                id: u(0x11),
                proposal_id: *proposal_id,
                diff_digest: diff_digest.clone(),
                host_device_id: *host_device_id,
                expected_base_commit: expected_base_commit.clone(),
                repo_id: *repo_id,
            },
        },
        PhoneAction::WithdrawApply { proposal_id, request_id, .. } => SessionEvent::ProposalApplyWithdrawn { request_id: *request_id, proposal_id: *proposal_id },
        PhoneAction::Archive { proposal_id, archived, .. } => SessionEvent::ProposalDismissed { proposal_id: *proposal_id, dismissed: *archived },
        PhoneAction::ProposeMemory { chat_id, op, rationale } => SessionEvent::FlowRecorded {
            record: FlowRecord::MemoryProposed(ligus_core::memory::MemoryProposal {
                proposal_id: u(0x12),
                op: op.clone(),
                proposer: String::new(),
                source: ligus_core::memory::MemorySource { chat_id: Some(*chat_id), message_id: None, turn_id: None, egress: None },
                rationale: rationale.clone(),
            }),
        },
    }
}

fn draft(i: &Ids, a: &PhoneAction, n: u128, ev: SessionEvent) -> SessionEventEnvelope {
    let mut e = SessionEventEnvelope::new(a.session_id(i.ws), i.ws, 40 + n as i64, ev);
    e.id = u(0x100 + n);
    e.event_id = u(0x200 + n);
    e.timestamp = Timestamp::epoch();
    e.actor_stamp = Some(ActorStamp {
        actor: actor(i),
        recorded_at: Timestamp::epoch(),
        cfg_frontier: Some(CfgFrontier { lamport: 899, event_id: u(0x300) }),
        presence: None,
        runtime_effect: false,
        prev: Some(u(0x301)),
        sig_alg: SigAlg::P256,
        log_head: None,
    });
    // The box's log head when it drafted: the lamport is one past it.
    ligus_core::lamport::stamp_next(&mut e, Some(CfgFrontier { lamport: 899 + n as u64, event_id: u(0x400 + n) }));
    e
}

#[test]
#[ignore]
fn phone_action_goldens() {
    let Ok(path) = std::env::var("LIGUS_GOLDEN_OUT") else { return };
    let i = ids();
    let key = p256::ecdsa::SigningKey::from_slice(&[0x11; 32]).unwrap();
    let pk = hex(&ligus_core::crypto::p256_public_key(&key));
    let mut out = String::new();
    let mut n = 0u128;
    // (label, kind, with presence, tweak) — tweak 0: as drafted.
    let cases: &[(&str, &str, bool, u8)] = &[
        ("post", "post", false, 0),
        ("vote", "vote", false, 0),
        ("vote/presence", "vote", true, 0),
        ("answer", "answer", false, 0),
        ("clearLockdown/presence", "clearLockdown", true, 0),
        ("requestApply", "requestApply", false, 0),
        ("requestApply/presence", "requestApply", true, 0),
        ("withdrawApply", "withdrawApply", false, 0),
        ("refuse/vote-flipped", "vote", false, 1),
        ("refuse/post-extra-field", "post", false, 2),
        ("refuse/presence-not-run", "vote", true, 3),
        ("refuse/trailing-byte", "post", false, 4),
        ("refuse/other-host", "requestApply", false, 5),
        ("refuse/clearLockdown-on-chat-log", "clearLockdown", false, 6),
        ("refuse/vote-for-someone-else", "vote", false, 7),
        ("refuse/clearLockdown-other-raises", "clearLockdown", true, 8),
        ("refuse/lamport-past-head", "post", false, 9),
        ("refuse/clearLockdown-names-none", "clearLockdown", true, 10),
    ];
    for (label, kind, presence, tweak) in cases {
        n += 1;
        let mut asked = action(&i, kind);
        if *tweak == 10 {
            asked = PhoneAction::ClearLockdown { chat_id: i.chat, raises: Vec::new() };
        }
        let mut ev = payload(&i, &asked);
        match tweak {
            1 => {
                if let SessionEvent::ProposalVoteCast { approval, .. } = &mut ev {
                    approval.approved = false;
                }
            }
            5 => {
                if let SessionEvent::ProposalApplyRequested { request } = &mut ev {
                    request.host_device_id = u(0x66);
                }
            }
            7 => {
                if let SessionEvent::ProposalVoteCast { approval, .. } = &mut ev {
                    approval.actor_id = "someone-else".into();
                }
            }
            8 => {
                // The box drops one of the raises the phone asked to clear.
                if let SessionEvent::ChatLockdownCleared { raises, .. } = &mut ev {
                    raises.pop();
                }
            }
            _ => {}
        }
        let mut env = draft(&i, &asked, n, ev);
        if *tweak == 6 {
            env.session_id = i.chat;
        }
        if *tweak == 9 {
            // Past the head it names: sorts after events newer than the draft.
            env.lamport += 1000;
        }
        let mut challenge = None;
        let mut assertion = None;
        if *presence {
            let c = ligus_core::presence::challenge(&env);
            let a = ligus_core::testkit::test_recovery_key(i.account).assert(&c);
            env.actor_stamp.as_mut().unwrap().presence = Some(a.clone());
            env.clear_raw();
            challenge = Some(c);
            if *tweak != 3 {
                assertion = Some(a);
            } else {
                challenge = None;
            }
        }
        let mut preimage = envelope_preimage(&env);
        if *tweak == 2 {
            // `"zz": 1` in the payload, lengths fixed up.
            preimage = with_extra_payload_field(&preimage);
        }
        if *tweak == 4 {
            preimage.push(0);
        }
        let confirmed = challenge.as_ref().map(|c| Confirmed { challenge: c, assertion: assertion.as_ref() });
        let expect = match check_phone_action_preimage(&preimage, confirmed, i.ws, i.phone, i.account, &asked) {
            Ok(_) => "ok".to_string(),
            Err(why) => why.to_string(),
        };
        assert_eq!(expect == "ok", *tweak == 0, "{label}: {expect}");
        let mut line = serde_json::json!({
            "label": label,
            "workspaceId": i.ws,
            "phoneDeviceId": i.phone,
            "accountId": i.account,
            "action": asked,
            "preimage": b64url(&preimage),
            "publicKey": pk,
            "expect": expect,
        });
        if let Some(c) = challenge {
            line["challenge"] = serde_json::json!(b64url(&c));
        }
        if let Some(a) = assertion {
            line["assertion"] = serde_json::to_value(a).unwrap();
        }
        if *tweak == 0 {
            line["signature"] = serde_json::json!(b64url(&sign_p256(&key, &preimage)));
        }
        out.push_str(&serde_json::to_string(&line).unwrap());
        out.push('\n');
    }
    let _ = workspace_config_session_id(i.ws);
    std::fs::write(path, out).unwrap();
}

fn with_extra_payload_field(preimage: &[u8]) -> Vec<u8> {
    let head = b"hive-envelope-v3\0".len() + 16 + 16 + 8 + 8 + 16;
    let mut out = preimage[..head].to_vec();
    let mut rest = &preimage[head..];
    for k in 0..4 {
        let len = u32::from_le_bytes(rest[..4].try_into().unwrap()) as usize;
        let mut json = rest[4..4 + len].to_vec();
        rest = &rest[4 + len..];
        if k == 3 {
            let mut v: serde_json::Value = serde_json::from_slice(&json).unwrap();
            v.as_object_mut().unwrap().insert("zz".into(), serde_json::json!(1));
            json = serde_json::to_vec(&v).unwrap();
        }
        out.extend_from_slice(&(json.len() as u32).to_le_bytes());
        out.extend_from_slice(&json);
    }
    out
}

/// The `proposeMemory` lines (workspace memory, `docs/design/v2/workspace-memory.md`).
/// Run with `LIGUS_GOLDEN_OUT=<path> --ignored phone_memory_goldens`, then
/// append the lines (the earlier lines stay frozen).
#[test]
#[ignore]
fn phone_memory_goldens() {
    use ligus_core::memory::MemoryOp;
    let Ok(path) = std::env::var("LIGUS_GOLDEN_OUT") else { return };
    let i = ids();
    let key = p256::ecdsa::SigningKey::from_slice(&[0x11; 32]).unwrap();
    let pk = hex(&ligus_core::crypto::p256_public_key(&key));
    let asked = PhoneAction::ProposeMemory {
        chat_id: i.chat,
        op: MemoryOp::Create { entry_id: u(0x13), title: "Deploy day".into(), body: "We ship on Thursdays.".into(), tags: vec!["process".into()] },
        rationale: "Said in standup".into(),
    };
    let mut out = String::new();
    // (label, tweak): 0 as drafted; 1 the box changes the body; 2 the box
    // files it under an agent's name; 3 on the chat's log; 4 under a
    // proposal id that isn't the event's (`memory::bound_event_id`); 5 a new
    // entry not named by its proposal; 6 the box records the chat's closed
    // egress (accepted: it only narrows who reads the note). The phone's own
    // entry id for a create (0x13) is never used: the box names the entry by
    // the proposal.
    for (n, (label, tweak)) in [
        ("proposeMemory", 0u8),
        ("refuse/proposeMemory-other-body", 1),
        ("refuse/proposeMemory-as-agent", 2),
        ("refuse/proposeMemory-on-chat-log", 3),
        ("refuse/proposeMemory-unbound-id", 4),
        ("refuse/proposeMemory-unbound-entry", 5),
        ("proposeMemory-closed-egress", 6),
    ]
        .into_iter()
        .enumerate()
    {
        let mut ev = payload(&i, &asked);
        if let SessionEvent::FlowRecorded { record: FlowRecord::MemoryProposed(p) } = &mut ev {
            // The proposal is known by the event that files it (`draft`'s id).
            p.proposal_id = if tweak == 4 { u(0x12) } else { u(0x200 + 40 + n as u128) };
            if let MemoryOp::Create { entry_id, .. } = &mut p.op {
                *entry_id = if tweak == 5 { u(0x13) } else { p.proposal_id };
            }
            match tweak {
                1 => {
                    if let MemoryOp::Create { body, .. } = &mut p.op {
                        *body = "We ship on Fridays.".into();
                    }
                }
                2 => p.proposer = u(0x14).to_string(),
                6 => p.source.egress = Some(ligus_core::sandbox::EgressPolicy::Closed),
                _ => {}
            }
        }
        let mut env = draft(&i, &asked, 40 + n as u128, ev);
        if tweak == 3 {
            env.session_id = i.chat;
        }
        let preimage = envelope_preimage(&env);
        let expect = match check_phone_action_preimage(&preimage, None, i.ws, i.phone, i.account, &asked) {
            Ok(_) => "ok".to_string(),
            Err(why) => why.to_string(),
        };
        assert_eq!(expect == "ok", tweak == 0 || tweak == 6, "{label}: {expect}");
        let mut line = serde_json::json!({
            "label": label,
            "workspaceId": i.ws,
            "phoneDeviceId": i.phone,
            "accountId": i.account,
            "action": asked,
            "preimage": b64url(&preimage),
            "publicKey": pk,
            "expect": expect,
        });
        if expect == "ok" {
            line["signature"] = serde_json::json!(b64url(&sign_p256(&key, &preimage)));
        }
        out.push_str(&serde_json::to_string(&line).unwrap());
        out.push('\n');
    }
    std::fs::write(path, out).unwrap();
}

#[test]
fn propose_memory_vectors_are_present() {
    let labels: Vec<String> = GOLDEN
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()["label"].as_str().unwrap().to_string())
        .collect();
    for want in [
        "proposeMemory",
        "refuse/proposeMemory-other-body",
        "refuse/proposeMemory-as-agent",
        "refuse/proposeMemory-on-chat-log",
        "refuse/proposeMemory-unbound-id",
        "refuse/proposeMemory-unbound-entry",
        "proposeMemory-closed-egress",
    ] {
        assert!(labels.iter().any(|l| l == want), "missing {want}");
    }
}

/// The access-card answer lines (0.6) are in the frozen file, so a phone
/// checks the box can neither add, drop nor repurpose `grantV`.
#[test]
fn access_answer_vectors_are_present() {
    let labels: Vec<String> = GOLDEN
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()["label"].as_str().unwrap().to_string())
        .collect();
    for want in ["answer/access-chat", "refuse/answer-access-grantv-added", "refuse/answer-access-grantv-dropped", "refuse/answer-access-made-revoke"] {
        assert!(labels.iter().any(|l| l == want), "missing {want}");
    }
}

/// The v2 answer lines (agent questions, `docs/design/agent-questions.md`
/// 6.3): the answer names the ask's digest, and may carry free text or say
/// Not now. Run with `LIGUS_GOLDEN_OUT=<path> --ignored phone_answer_v2_goldens`,
/// then append the lines (the earlier lines stay frozen).
#[test]
#[ignore]
fn phone_answer_v2_goldens() {
    let Ok(path) = std::env::var("LIGUS_GOLDEN_OUT") else { return };
    let i = ids();
    let key = p256::ecdsa::SigningKey::from_slice(&[0x11; 32]).unwrap();
    let pk = hex(&ligus_core::crypto::p256_public_key(&key));
    let digest = "8c1d6e3f0a2b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5";
    let mut out = String::new();
    // (label, the phone's answer, tweak): 0 as drafted; 1 the box names
    // another digest; 2 the box drops the free text; 3 the box turns Not now
    // into the first option.
    let answer = |answer: &str, option: Option<u32>, text: &str, decline: bool| PhoneAction::Answer {
        chat_id: i.chat,
        ask_id: u(9),
        answer: answer.into(),
        option_index: option,
        ask_digest: digest.into(),
        text: text.into(),
        decline,
        grant_v: None,
    };
    for (n, (label, asked, tweak)) in [
        ("answer/v2", answer("Postgres", Some(0), "keep the dev db", false), 0u8),
        ("answer/v2-not-now", answer("Not now", None, "", true), 0),
        ("refuse/answer-other-digest", answer("Postgres", Some(0), "", false), 1),
        ("refuse/answer-dropped-text", answer("Postgres", Some(0), "keep the dev db", false), 2),
        ("refuse/answer-not-now-as-yes", answer("Not now", None, "", true), 3),
    ]
    .into_iter()
    .enumerate()
    {
        let mut ev = payload(&i, &asked);
        if let SessionEvent::FlowRecorded { record: FlowRecord::HumanAnswered(a) } = &mut ev {
            match tweak {
                1 => a.ask_digest = "0".repeat(64),
                2 => a.text.clear(),
                3 => {
                    a.decline = false;
                    a.option_index = Some(0);
                    a.answer = "Postgres".into();
                }
                _ => {}
            }
        }
        let env = draft(&i, &asked, 60 + n as u128, ev);
        let preimage = envelope_preimage(&env);
        let expect = match check_phone_action_preimage(&preimage, None, i.ws, i.phone, i.account, &asked) {
            Ok(_) => "ok".to_string(),
            Err(why) => why.to_string(),
        };
        assert_eq!(expect == "ok", tweak == 0, "{label}: {expect}");
        let mut line = serde_json::json!({
            "label": label,
            "workspaceId": i.ws,
            "phoneDeviceId": i.phone,
            "accountId": i.account,
            "action": asked,
            "preimage": b64url(&preimage),
            "publicKey": pk,
            "expect": expect,
        });
        if expect == "ok" {
            line["signature"] = serde_json::json!(b64url(&sign_p256(&key, &preimage)));
        }
        out.push_str(&serde_json::to_string(&line).unwrap());
        out.push('\n');
    }
    std::fs::write(path, out).unwrap();
}

/// The access-card answer lines (agent access requests, 0.6): the phone
/// that drew an access card asks for `grantV`; the box may neither add it
/// (an answer the phone didn't make a grant) nor drop it (one that would
/// count for nothing), nor turn the answer into a revoke. Run with
/// `LIGUS_GOLDEN_OUT=<path> --ignored phone_answer_access_goldens`, then
/// append the lines (the earlier lines stay frozen).
#[test]
#[ignore]
fn phone_answer_access_goldens() {
    let Ok(path) = std::env::var("LIGUS_GOLDEN_OUT") else { return };
    let i = ids();
    let key = p256::ecdsa::SigningKey::from_slice(&[0x11; 32]).unwrap();
    let pk = hex(&ligus_core::crypto::p256_public_key(&key));
    let digest = "5a1d6e3f0a2b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5";
    let mut out = String::new();
    let answer = |answer: &str, option: Option<u32>, grant_v: Option<u8>| PhoneAction::Answer {
        chat_id: i.chat,
        ask_id: u(0x21),
        answer: answer.into(),
        option_index: option,
        ask_digest: digest.into(),
        text: String::new(),
        decline: false,
        grant_v,
    };
    // (label, the phone's answer, tweak): 0 as drafted; 1 the box adds
    // grantV; 2 the box drops it; 3 the box makes it a revoke.
    for (n, (label, asked, tweak)) in [
        ("answer/access-chat", answer("Allow for this chat", Some(1), Some(1)), 0u8),
        ("refuse/answer-access-grantv-added", answer("Allow for this turn", Some(0), None), 1),
        ("refuse/answer-access-grantv-dropped", answer("Allow for this chat", Some(1), Some(1)), 2),
        ("refuse/answer-access-made-revoke", answer("Allow for this chat", Some(1), Some(1)), 3),
    ]
    .into_iter()
    .enumerate()
    {
        let mut ev = payload(&i, &asked);
        if let SessionEvent::FlowRecorded { record: FlowRecord::HumanAnswered(a) } = &mut ev {
            match tweak {
                1 => a.grant_v = Some(1),
                2 => a.grant_v = None,
                3 => a.revokes = true,
                _ => {}
            }
        }
        let env = draft(&i, &asked, 90 + n as u128, ev);
        let preimage = envelope_preimage(&env);
        let expect = match check_phone_action_preimage(&preimage, None, i.ws, i.phone, i.account, &asked) {
            Ok(_) => "ok".to_string(),
            Err(why) => why.to_string(),
        };
        assert_eq!(expect == "ok", tweak == 0, "{label}: {expect}");
        let mut line = serde_json::json!({
            "label": label,
            "workspaceId": i.ws,
            "phoneDeviceId": i.phone,
            "accountId": i.account,
            "action": asked,
            "preimage": b64url(&preimage),
            "publicKey": pk,
            "expect": expect,
        });
        if expect == "ok" {
            line["signature"] = serde_json::json!(b64url(&sign_p256(&key, &preimage)));
        }
        out.push_str(&serde_json::to_string(&line).unwrap());
        out.push('\n');
    }
    std::fs::write(path, out).unwrap();
}

/// The `archive` lines (proposal archiving, 0.4). Run with
/// `LIGUS_GOLDEN_OUT=<path> --ignored phone_archive_goldens`, then append
/// the lines (the earlier lines stay frozen).
#[test]
#[ignore]
fn phone_archive_goldens() {
    let Ok(path) = std::env::var("LIGUS_GOLDEN_OUT") else { return };
    let i = ids();
    let key = p256::ecdsa::SigningKey::from_slice(&[0x11; 32]).unwrap();
    let pk = hex(&ligus_core::crypto::p256_public_key(&key));
    let mut out = String::new();
    // (label, archived, tweak): 0 as drafted; 1 the box flips it; 2 another proposal.
    for (n, (label, archived, tweak)) in [
        ("archive", true, 0u8),
        ("archive/restore", false, 0),
        ("refuse/archive-flipped", true, 1),
        ("refuse/archive-other-proposal", true, 2),
    ]
        .into_iter()
        .enumerate()
    {
        let asked = PhoneAction::Archive { chat_id: i.chat, proposal_id: i.proposal, archived };
        let ev = match tweak {
            1 => SessionEvent::ProposalDismissed { proposal_id: i.proposal, dismissed: !archived },
            2 => SessionEvent::ProposalDismissed { proposal_id: u(0x55), dismissed: archived },
            _ => payload(&i, &asked),
        };
        let env = draft(&i, &asked, 60 + n as u128, ev);
        let preimage = envelope_preimage(&env);
        let expect = match check_phone_action_preimage(&preimage, None, i.ws, i.phone, i.account, &asked) {
            Ok(_) => "ok".to_string(),
            Err(why) => why.to_string(),
        };
        assert_eq!(expect == "ok", tweak == 0, "{label}: {expect}");
        let mut line = serde_json::json!({
            "label": label,
            "workspaceId": i.ws,
            "phoneDeviceId": i.phone,
            "accountId": i.account,
            "action": asked,
            "preimage": b64url(&preimage),
            "publicKey": pk,
            "expect": expect,
        });
        if expect == "ok" {
            line["signature"] = serde_json::json!(b64url(&sign_p256(&key, &preimage)));
        }
        out.push_str(&serde_json::to_string(&line).unwrap());
        out.push('\n');
    }
    std::fs::write(path, out).unwrap();
}

#[test]
fn archive_vectors_are_present() {
    let labels: Vec<String> = GOLDEN
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()["label"].as_str().unwrap().to_string())
        .collect();
    for want in ["archive", "archive/restore", "refuse/archive-flipped", "refuse/archive-other-proposal"] {
        assert!(labels.iter().any(|l| l == want), "missing {want}");
    }
}
