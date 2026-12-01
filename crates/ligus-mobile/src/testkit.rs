//! Test-only exports (`--features testkit`; built only as the
//! `ligus_mobile_testkit` host library for JVM tests, never shipped):
//!
//! * [`boundary_cases`]: the boundary-parity corpus. The parity corpus and
//!   the phone-action vectors plus seeded mutations of them (bit flips,
//!   truncations, length-field edits, JSON edits), each with the verdict the
//!   core gives when called directly here. The app's test passes every case
//!   through the bindings' `checkPhoneAction` / `checkAdmission` and must
//!   get the same verdict, refusal wording included: any difference is a
//!   fault in the FFI layer (bytes, strings, options, errors).
//! * [`SoftPasskey`]: a software WebAuthn authenticator
//!   (`ligus_core::presence::soft`), behind the app's passkey interface in
//!   tests: real ES256 assertions for a test origin.

use std::sync::Arc;

use ligus_core::phone_action::{check_phone_action_preimage, Confirmed, PhoneAction};
use ligus_core::presence::{self, soft::SoftAuthenticator, PresenceAssertion};
use serde_json::Value;
use uuid::Uuid;

use crate::{CoreError, CoreResult};

const PARITY: &str = include_str!("../../ligus-core/tests/golden/rust_parity_v1.jsonl");
const ACTIONS: &str = include_str!("../../ligus-core/tests/golden/phone_actions_v1.jsonl");

/// One boundary case: the inputs of `check_phone_action` (`mode` "action")
/// or `check_admission` ("admission"), and the core's direct verdict:
/// `ok <eventId> <actorId>`, `ok <inviteId>`, `refuse <reason>` or
/// `badaction`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct BoundaryCase {
    pub mode: String,
    pub preimage: Vec<u8>,
    pub challenge: Option<Vec<u8>>,
    pub assertion_json: Option<String>,
    pub workspace_id: String,
    pub phone_device_id: String,
    pub account_id: String,
    pub action_json: String,
    pub device_key: Option<Vec<u8>>,
    pub expect: String,
}

/// splitmix64: the same sequence on every platform for a seed.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }
}

fn b64(s: &str) -> Vec<u8> {
    presence::unb64url(s).unwrap_or_default()
}

fn base_cases() -> Vec<BoundaryCase> {
    let mut out = Vec::new();
    for line in PARITY.lines().chain(ACTIONS.lines()).filter(|l| !l.trim().is_empty()) {
        let v: Value = serde_json::from_str(line).expect("corpus line");
        let mode = v["mode"].as_str().unwrap_or("action").to_string();
        if mode == "json" {
            continue;
        }
        let s = |k: &str| v[k].as_str().unwrap_or_default().to_string();
        let mut c = BoundaryCase {
            mode,
            preimage: b64(&s("preimage")),
            challenge: v["challenge"].as_str().map(b64),
            assertion_json: v.get("assertion").filter(|a| !a.is_null()).map(|a| a.to_string()),
            workspace_id: s("workspaceId"),
            phone_device_id: s("phoneDeviceId"),
            account_id: s("accountId"),
            action_json: v.get("action").map(|a| a.to_string()).unwrap_or_default(),
            device_key: v.get("deviceKey").and_then(Value::as_str).map(b64),
            expect: String::new(),
        };
        c.expect = direct(&c);
        out.push(c);
    }
    out
}

/// The core's verdict, called directly (not through the exported wrappers).
fn direct(c: &BoundaryCase) -> String {
    let uuid = |s: &str| Uuid::parse_str(s).ok();
    if c.mode == "admission" {
        let (Some(ws), Some(phone)) = (uuid(&c.workspace_id), uuid(&c.phone_device_id)) else { return "invalid".into() };
        let Some(ch) = c.challenge.as_deref().and_then(|ch| <[u8; 32]>::try_from(ch).ok()) else { return "invalid".into() };
        return match ligus_core::admission::check_phone_admission_preimage(&c.preimage, &ch, ws, phone, c.device_key.as_deref()) {
            Ok((invite, _)) => format!("ok {invite}"),
            Err(why) => format!("refuse {why}"),
        };
    }
    let Ok(action) = serde_json::from_str::<PhoneAction>(&c.action_json) else { return "badaction".into() };
    let (Some(ws), Some(phone), Some(account)) = (uuid(&c.workspace_id), uuid(&c.phone_device_id), uuid(&c.account_id)) else { return "invalid".into() };
    let ch: Option<[u8; 32]> = match c.challenge.as_deref() {
        Some(ch) => match <[u8; 32]>::try_from(ch) {
            Ok(a) => Some(a),
            Err(_) => return "invalid".into(),
        },
        None => None,
    };
    let assertion: Option<PresenceAssertion> = match c.assertion_json.as_deref() {
        Some(a) => match serde_json::from_str(a) {
            Ok(a) => Some(a),
            Err(_) => return "invalid".into(),
        },
        None => None,
    };
    let conf = ch.as_ref().map(|c| Confirmed { challenge: c, assertion: assertion.as_ref() });
    match check_phone_action_preimage(&c.preimage, conf, ws, phone, account, &action) {
        Ok(r) => format!("ok {} {}", r.event_id, r.actor_id),
        Err(why) => format!("refuse {why}"),
    }
}

/// The offsets of a preimage's four length fields (scope, timestamp, stamp,
/// payload), as far as the bytes go.
fn length_fields(p: &[u8]) -> Vec<usize> {
    let mut out = Vec::new();
    let mut at = b"hive-envelope-v3\0".len() + 16 + 16 + 8 + 8 + 16;
    for _ in 0..4 {
        if at + 4 > p.len() {
            break;
        }
        out.push(at);
        let len = u32::from_le_bytes(p[at..at + 4].try_into().expect("4 bytes")) as usize;
        at = at.saturating_add(4).saturating_add(len);
    }
    out
}

fn mutate(base: &BoundaryCase, rng: &mut Rng) -> BoundaryCase {
    let mut c = base.clone();
    let p = &mut c.preimage;
    match rng.below(6) {
        0 if !p.is_empty() => {
            let i = rng.below(p.len());
            p[i] ^= 1 << rng.below(8);
        }
        1 => {
            let n = rng.below(p.len() + 1);
            p.truncate(n);
        }
        2 => {
            let fields = length_fields(p);
            if !fields.is_empty() {
                let at = fields[rng.below(fields.len())];
                let len = u32::from_le_bytes(p[at..at + 4].try_into().expect("4 bytes"));
                let delta = [1i64, -1, 2, -2, 1 << 16, -(1 << 20)][rng.below(6)];
                let edited = (len as i64 + delta).clamp(0, u32::MAX as i64) as u32;
                p[at..at + 4].copy_from_slice(&edited.to_le_bytes());
            }
        }
        3 if !p.is_empty() => {
            // A JSON edit inside the fields (past the fixed header).
            let start = 81.min(p.len());
            let i = start + rng.below(p.len() - start);
            const SUBST: &[u8] = b"\"{}[],:0-9aZ\\ \x00\xff.eE+";
            if i < p.len() {
                p[i] = SUBST[rng.below(SUBST.len())];
            }
        }
        4 => {
            // The action the phone asked for, edited: one character of its JSON.
            if !c.action_json.is_empty() {
                let mut b = c.action_json.clone().into_bytes();
                let i = rng.below(b.len());
                b[i] = b"0af-\"x1"[rng.below(7)];
                c.action_json = String::from_utf8_lossy(&b).into_owned();
            }
        }
        _ => {
            // Trailing or duplicated bytes.
            let extra = rng.below(4) + 1;
            let from = rng.below(p.len().max(1));
            let tail: Vec<u8> = p.iter().skip(from).take(extra).copied().collect();
            p.extend(if tail.is_empty() { vec![0u8] } else { tail });
        }
    }
    c.expect = direct(&c);
    c
}

/// The corpus (every base case) followed by `mutations` seeded mutations.
#[uniffi::export]
pub fn boundary_cases(seed: u64, mutations: u32) -> Vec<BoundaryCase> {
    let base = base_cases();
    let mut rng = Rng(seed);
    let mut out = base.clone();
    for _ in 0..mutations {
        let b = &base[rng.below(base.len())];
        out.push(mutate(b, &mut rng));
    }
    out
}

/// A software passkey (ES256) for an RP id and origin: real assertions,
/// no hardware. The app's passkey interface uses it in tests only.
#[derive(uniffi::Object)]
pub struct SoftPasskey {
    inner: SoftAuthenticator,
}

#[uniffi::export]
impl SoftPasskey {
    #[uniffi::constructor]
    pub fn new(rp_id: String, origin: String) -> Arc<Self> {
        let mut inner = SoftAuthenticator::es256();
        inner.rp_id = rp_id;
        inner.origin = origin;
        Arc::new(Self { inner })
    }

    /// COSE algorithm (-7).
    pub fn alg(&self) -> i32 {
        self.inner.alg()
    }

    /// 65-byte SEC1 uncompressed key.
    pub fn public_key(&self) -> Vec<u8> {
        self.inner.public_key()
    }

    /// base64url.
    pub fn credential_id(&self) -> String {
        presence::b64url(&self.inner.credential_id)
    }

    /// A `get` assertion over `challenge`, as JSON (`PresenceAssertion`).
    pub fn assert(&self, challenge: Vec<u8>) -> CoreResult<String> {
        serde_json::to_string(&self.inner.get(&challenge)).map_err(|_| CoreError::invalid("assertion"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_corpus_is_deterministic_and_the_exports_agree() {
        let a = boundary_cases(7, 500);
        assert_eq!(a, boundary_cases(7, 500));
        assert_ne!(a, boundary_cases(8, 500));
        let mut refusals = std::collections::BTreeSet::new();
        for c in &a {
            let got = if c.mode == "admission" {
                match crate::check_admission(c.preimage.clone(), c.challenge.clone().unwrap_or_default(), c.workspace_id.clone(), c.phone_device_id.clone(), c.device_key.clone()) {
                    Ok(t) => format!("ok {}", t.invite_id),
                    Err(CoreError::Refused { reason }) => format!("refuse {reason}"),
                    Err(CoreError::Invalid { .. }) => "invalid".into(),
                }
            } else {
                let confirmed = c.challenge.clone().map(|ch| crate::PresenceConfirmation { challenge: ch, assertion_json: c.assertion_json.clone() });
                match crate::check_phone_action(c.preimage.clone(), confirmed, c.workspace_id.clone(), c.phone_device_id.clone(), c.account_id.clone(), c.action_json.clone()) {
                    Ok(r) => format!("ok {} {}", r.event_id, r.actor_id),
                    Err(CoreError::Refused { reason }) => format!("refuse {reason}"),
                    Err(CoreError::Invalid { what }) if what == "phone action" => "badaction".into(),
                    Err(CoreError::Invalid { .. }) => "invalid".into(),
                }
            };
            assert_eq!(got, c.expect);
            refusals.insert(c.expect.split(' ').take(2).collect::<Vec<_>>().join(" "));
        }
        assert!(refusals.len() > 10, "the mutations reach many refusals: {refusals:?}");
    }

    #[test]
    fn a_soft_passkey_assertion_verifies_locally() {
        let p = SoftPasskey::new("example.org".into(), "android:apk-key-hash:test".into());
        let challenge = vec![3u8; 32];
        let a = p.assert(challenge.clone()).unwrap();
        crate::check_assertion_locally(
            a,
            crate::PasskeyPublicKey { alg: p.alg(), public_key: p.public_key() },
            challenge,
            "example.org".into(),
            vec!["android:apk-key-hash:test".into()],
            true,
        )
        .unwrap();
    }
}
