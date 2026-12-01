//! Two corpora both phone apps read (first written for the iPhone's Swift
//! port, now kept here so every phone reads one copy):
//!
//! * `golden/rust_parity_v1.jsonl`: mutated golden preimages (bytes, keys,
//!   numbers, escapes, duplicate keys, nesting, trailing data, uuid and
//!   timestamp spellings, admission subjects) and raw JSON, each with the
//!   core's answer in `rust`: `check_phone_action_preimage`,
//!   `check_phone_admission_preimage`, or `serde_json` accepting or refusing
//!   the bytes as a `Value`. A line may also carry `phone` and `note`: a
//!   deliberate difference of the Swift port (it refuses a duplicate key in
//!   raw JSON at any depth), which the core doesn't share.
//! * `golden/phone_label_clamp_v1.jsonl`: labels (hex UTF-8 in `in`) and
//!   their clamp (`rust`, `ligus_core::phone_enroll::clamp_label`) over
//!   control, format, bidi, combining, ZWJ emoji, RTL, replaced lone
//!   surrogate and over-length labels.
//!
//! Each line's `rust` must stay the core's answer. When a deliberate change
//! moves one, regenerate with `LIGUS_GOLDEN_OUT=<dir> cargo test -p
//! ligus-core --test phone_parity_vectors` (it writes both files with the
//! current answers, every other field kept), review the diff, and copy them
//! back.

use ligus_core::phone_action::{check_phone_action_preimage, Confirmed, PhoneAction};
use ligus_core::presence::{unb64url, PresenceAssertion};
use serde_json::Value;
use uuid::Uuid;

const PARITY: &str = include_str!("golden/rust_parity_v1.jsonl");
const CLAMP: &str = include_str!("golden/phone_label_clamp_v1.jsonl");

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The core's answer to one parity case, in the corpus's spelling.
fn answer(v: &Value) -> String {
    let s = |k: &str| v[k].as_str().unwrap_or_else(|| panic!("{k}"));
    let uuid = |k: &str| Uuid::parse_str(s(k)).unwrap();
    match s("mode") {
        "json" => {
            let ok = serde_json::from_slice::<Value>(&unb64url(s("bytes")).unwrap()).is_ok();
            (if ok { "ok" } else { "refuse" }).into()
        }
        "action" => {
            let Ok(action) = serde_json::from_value::<PhoneAction>(v["action"].clone()) else {
                return "badaction".into();
            };
            let challenge: Option<[u8; 32]> = v["challenge"]
                .as_str()
                .map(|c| unb64url(c).unwrap().try_into().unwrap());
            let assertion: Option<PresenceAssertion> = v
                .get("assertion")
                .filter(|a| !a.is_null())
                .map(|a| serde_json::from_value(a.clone()).unwrap());
            let confirmed = challenge.as_ref().map(|c| Confirmed {
                challenge: c,
                assertion: assertion.as_ref(),
            });
            match check_phone_action_preimage(
                &unb64url(s("preimage")).unwrap(),
                confirmed,
                uuid("workspaceId"),
                uuid("phoneDeviceId"),
                uuid("accountId"),
                &action,
            ) {
                Ok(c) => format!("ok {} {}", c.event_id, c.actor_id),
                Err(why) => format!("refuse {why}"),
            }
        }
        _ => {
            let challenge: [u8; 32] = unb64url(s("challenge")).unwrap().try_into().unwrap();
            let key = v
                .get("deviceKey")
                .and_then(Value::as_str)
                .map(|k| unb64url(k).unwrap());
            match ligus_core::admission::check_phone_admission_preimage(
                &unb64url(s("preimage")).unwrap(),
                &challenge,
                uuid("workspaceId"),
                uuid("phoneDeviceId"),
                key.as_deref(),
            ) {
                Ok((invite, _)) => format!("ok {invite}"),
                Err(why) => format!("refuse {why}"),
            }
        }
    }
}

fn regenerate(name: &str, rows: &[Value]) {
    if let Ok(dir) = std::env::var("LIGUS_GOLDEN_OUT") {
        let text: String = rows
            .iter()
            .map(|r| format!("{}\n", serde_json::to_string(r).unwrap()))
            .collect();
        std::fs::write(format!("{dir}/{name}"), text).unwrap();
    }
}

#[test]
fn parity_corpus_holds_the_cores_answers() {
    let mut rows: Vec<Value> = PARITY
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(rows.len() >= 240);
    let mut modes = std::collections::BTreeMap::<String, usize>::new();
    let mut moved = vec![];
    for v in rows.iter_mut() {
        let got = answer(v);
        if v["rust"].as_str() != Some(got.as_str()) {
            moved.push(format!("case {}: {} -> {got}", v["id"], v["rust"]));
        }
        *modes
            .entry(v["mode"].as_str().unwrap().to_string())
            .or_default() += 1;
        v["rust"] = Value::String(got);
    }
    regenerate("rust_parity_v1.jsonl", &rows);
    assert!(
        moved.is_empty(),
        "the core's answer moved:\n{}",
        moved.join("\n")
    );
    assert!(
        modes["json"] >= 100 && modes["action"] >= 50 && modes["admission"] >= 30,
        "{modes:?}"
    );
}

#[test]
fn label_clamp_corpus_holds_the_cores_clamp() {
    let mut rows: Vec<Value> = CLAMP
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(rows.len() >= 600);
    let mut moved = 0;
    for v in rows.iter_mut() {
        let input = String::from_utf8(unhex(v["in"].as_str().unwrap())).unwrap();
        let got = ligus_core::phone_enroll::clamp_label(&input);
        assert_eq!(
            ligus_core::phone_enroll::clamp_label(&got),
            got,
            "{input:?}: a clamp is a fixed point"
        );
        if v["rust"].as_str() != Some(hex(got.as_bytes()).as_str()) {
            moved += 1;
        }
        v["rust"] = Value::String(hex(got.as_bytes()));
    }
    regenerate("phone_label_clamp_v1.jsonl", &rows);
    assert_eq!(moved, 0, "the core's clamp moved on {moved} labels");
}
