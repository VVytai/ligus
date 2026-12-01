//! Who this phone is on a box's workspace: the box's `GET /v1/me` answer,
//! read strictly into the binding the phone pins (the workspace, account,
//! member and passkey relying party it signs for), and the rule that a
//! later answer may not move the phone to another one.

use serde::Deserialize;
use serde_json::Value;
use uuid::Uuid;

/// What the phone keeps about itself on one box's workspace.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PhoneBinding {
    pub workspace_id: String,
    pub account_id: String,
    /// The phone device `/v1/me` described: this phone's derived id.
    pub device_id: String,
    /// The person's member id: recognises this person's own messages.
    pub member_id: String,
    pub display_name: Option<String>,
    /// `owner`, `admin`, `contributor` or `viewer`.
    pub role: Option<String>,
    /// The workspace config log id (UUIDv5 of the workspace).
    pub config_log_id: String,
    pub room: Option<String>,
    pub workspace_name: Option<String>,
    /// The workspace's passkey relying party, when the box named one.
    pub rp_id: Option<String>,
    /// Its allowed origins (`https://…`, or an Android app's
    /// `android:apk-key-hash:…`); `https://<rp>` when the box listed none.
    pub origins: Option<Vec<String>>,
    /// This phone's synced name under its person. Shown only.
    pub device_label: Option<String>,
    /// The workspace already holds this phone's enrollment statement for this account.
    pub consented: bool,
    /// The box takes the phone's enrollment statement.
    pub accepts_phone_consent: bool,
    /// This phone may rename itself there.
    pub offers_phone_label: bool,
}

/// Why `/v1/me` gave this phone no binding.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum MeRefusal {
    /// The box doesn't know this phone's certificate (yet).
    #[error("Add this phone to your devices first (This phone > Add to my devices), then let the box sync.")]
    NotCertified { detail: String },
    /// The box described another device than this phone.
    #[error("This box's pairing belongs to another device ({device_id}), not this phone. Add this phone on your desktop, then pair again.")]
    OtherDevice { device_id: String },
    /// The box's fingerprint for this phone's key isn't this phone's.
    #[error("The box's key fingerprint for this phone ({box_fingerprint}) isn't this phone's ({phone_fingerprint}). Don't sign anything on this box until you've checked My devices on your desktop.")]
    FingerprintMismatch {
        box_fingerprint: String,
        phone_fingerprint: String,
    },
    #[error("The box's answer about this phone can't be used: {why}.")]
    Malformed { why: String },
    /// The box now names another workspace, account, member or passkey
    /// relying party than the one this phone kept: the kept one stands.
    #[error("This box now names another {what} for this phone than it did before. This phone signs there only for the one it knew. If you moved this box to another workspace, forget it and pair again.")]
    Changed { what: String },
}

fn malformed(why: &str) -> MeRefusal {
    MeRefusal::Malformed { why: why.into() }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Me {
    workspace_id: String,
    #[serde(default)]
    room: Option<String>,
    #[serde(default)]
    workspace_name: Option<String>,
    #[serde(default)]
    config_log_id: Option<String>,
    device: Value,
    account: Value,
    #[serde(default)]
    rp_id: Option<String>,
    #[serde(default)]
    origins: Option<Vec<String>>,
    #[serde(default)]
    capabilities: Option<Value>,
}

/// `Uuid::parse_str`'s spellings, written back canonically.
fn uuid(s: &str, what: &str) -> Result<String, MeRefusal> {
    Uuid::parse_str(s)
        .map(|u| u.to_string())
        .map_err(|_| malformed(what))
}

fn clean(s: Option<&str>) -> Option<String> {
    s.map(ligus_proto::names::clean_display_name)
        .filter(|c| !c.is_empty())
}

/// `XXXX-XXXX-XXXX-XXXX-XXXX`, upper-case hex.
fn is_fingerprint(s: &str) -> bool {
    let g: Vec<&str> = s.split('-').collect();
    g.len() == 5
        && g.iter().all(|p| {
            p.len() == 4
                && p.bytes()
                    .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
        })
}

/// A WebAuthn RP id: a lower-case host name (no scheme, port or path).
fn is_rp_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && !s.starts_with('.')
        && !s.ends_with('.')
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
}

/// `https://<rp or a subdomain>[:port]` (plain http only for localhost), or
/// an Android app's `android:apk-key-hash:<b64url SHA-256>`.
fn is_origin(s: &str, rp: &str) -> bool {
    if let Some(h) = s.strip_prefix("android:apk-key-hash:") {
        return ligus_core::tunnel::b64u_fixed::<32>(h).is_ok();
    }
    let (scheme, rest) = match s.split_once("://") {
        Some(x) => x,
        None => return false,
    };
    if rest.is_empty() || rest.contains(['/', '?', '#', '@']) {
        return false;
    }
    let host = match rest.rsplit_once(':') {
        Some((h, port))
            if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) && port.len() <= 5 =>
        {
            h
        }
        Some(_) => return false,
        None => rest,
    };
    let host = host.to_ascii_lowercase();
    if host != rp && !host.ends_with(&format!(".{rp}")) {
        return false;
    }
    scheme == "https" || (scheme == "http" && host == "localhost")
}

/// Read a box's `/v1/me` answer (`status` its HTTP status, `body` its
/// bytes) into the binding for this phone (`device_id`, `public_key`): it
/// must describe exactly this phone (its derived id, a phone, its key's
/// fingerprint), with canonical ids, the config log of that workspace and a
/// sane passkey relying party. A 403 `device_not_certified` is its own
/// refusal. Names are cleaned for display.
#[uniffi::export]
pub fn me_binding(
    status: u16,
    body: Vec<u8>,
    device_id: String,
    public_key: Vec<u8>,
) -> Result<PhoneBinding, MeRefusal> {
    if status == 403 {
        let v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
        if v.get("error").and_then(Value::as_str) == Some("device_not_certified") {
            let detail = clean(v.get("message").and_then(Value::as_str)).unwrap_or_default();
            return Err(MeRefusal::NotCertified { detail });
        }
    }
    if !(200..300).contains(&status) {
        return Err(malformed(&format!("HTTP {status}")));
    }
    if body.len() > 64 * 1024 {
        return Err(malformed("too long"));
    }
    let me: Me = serde_json::from_slice(&body).map_err(|_| malformed("not a /v1/me answer"))?;
    let s = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).map(str::to_string);

    let mine = uuid(&device_id, "this phone's device id")?;
    let theirs = uuid(
        &s(&me.device, "id").ok_or_else(|| malformed("device id"))?,
        "device id",
    )?;
    if theirs != mine {
        return Err(MeRefusal::OtherDevice { device_id: theirs });
    }
    if let Some(tier) = s(&me.device, "tier") {
        if tier != "phone" {
            return Err(malformed("this phone isn't a phone there"));
        }
    }
    let my_fp = ligus_core::phone_enroll::fingerprint(&public_key);
    if let Some(fp) = s(&me.device, "fingerprint").filter(|f| !f.is_empty()) {
        if fp.to_ascii_uppercase() != my_fp {
            let shown = if is_fingerprint(&fp.to_ascii_uppercase()) {
                fp.to_ascii_uppercase()
            } else {
                "not a fingerprint".into()
            };
            return Err(MeRefusal::FingerprintMismatch {
                box_fingerprint: shown,
                phone_fingerprint: my_fp,
            });
        }
    }
    let workspace = uuid(&me.workspace_id, "workspace id")?;
    let account = uuid(
        &s(&me.account, "id").ok_or_else(|| malformed("account id"))?,
        "account id",
    )?;
    let member = uuid(
        &s(&me.account, "memberId").ok_or_else(|| malformed("member id"))?,
        "member id",
    )?;
    let cfg =
        ligus_core::workspace_config_session_id(Uuid::parse_str(&workspace).expect("canonical"))
            .to_string();
    if let Some(c) = &me.config_log_id {
        if Uuid::parse_str(c).map(|u| u.to_string()).ok().as_deref() != Some(cfg.as_str()) {
            return Err(malformed("config log id"));
        }
    }
    let (rp_id, origins) = match me.rp_id.filter(|r| !r.is_empty()) {
        Some(r) => {
            if !is_rp_id(&r) {
                return Err(malformed("passkey relying party"));
            }
            let o: Vec<String> = me
                .origins
                .unwrap_or_default()
                .into_iter()
                .filter(|o| !o.is_empty())
                .collect();
            if !o.iter().all(|x| is_origin(x, &r)) {
                return Err(malformed("passkey origins"));
            }
            let o = if o.is_empty() {
                vec![format!("https://{r}")]
            } else {
                o
            };
            (Some(r), Some(o))
        }
        None => (None, None),
    };
    let role = s(&me.account, "role")
        .filter(|r| ["owner", "admin", "contributor", "viewer"].contains(&r.as_str()));
    let caps = me.capabilities.unwrap_or(Value::Null);
    Ok(PhoneBinding {
        workspace_id: workspace,
        account_id: account,
        device_id: mine,
        member_id: member,
        display_name: clean(me.account.get("displayName").and_then(Value::as_str)),
        role,
        config_log_id: cfg,
        room: clean(me.room.as_deref()),
        workspace_name: clean(me.workspace_name.as_deref()),
        rp_id,
        origins,
        device_label: clean(me.device.get("label").and_then(Value::as_str)),
        consented: me
            .account
            .get("consented")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        accepts_phone_consent: caps.get("phoneConsent").and_then(Value::as_i64) == Some(1),
        offers_phone_label: caps.get("phoneLabel").and_then(Value::as_i64) == Some(1),
    })
}

/// What a later `/v1/me` may not change for the same device: the workspace,
/// the account, the member, and the passkey relying party and origins once
/// named. The role and names may.
#[uniffi::export]
pub fn check_kept_binding(kept: PhoneBinding, new: PhoneBinding) -> Result<(), MeRefusal> {
    let changed = |what: &str| Err(MeRefusal::Changed { what: what.into() });
    if kept.workspace_id != new.workspace_id {
        return changed("workspace");
    }
    if kept.account_id != new.account_id {
        return changed("account");
    }
    if kept.member_id != new.member_id {
        return changed("member");
    }
    if let Some(rp) = &kept.rp_id {
        if Some(rp) != new.rp_id.as_ref() {
            return changed("passkey relying party");
        }
        if kept.origins.is_some() && kept.origins != new.origins {
            return changed("passkey origins");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn phone() -> (String, Vec<u8>) {
        let p = ligus_core::testkit::Phone::new();
        (p.device_id.to_string(), p.public_key())
    }

    fn body(device: &str, fp: &str, extra: &str) -> Vec<u8> {
        format!(
            r#"{{"workspaceId":"{{55550000-0000-4000-8000-000000000001}}","room":"Comb\u202e Council","device":{{"id":"{device}","fingerprint":"{fp}","tier":"phone","label":" Ana's Pixel "}},"account":{{"id":"55550000-0000-4000-8000-000000000004","memberId":"URN:UUID:55550000-0000-4000-8000-000000000009","displayName":"Ana","role":"contributor","consented":true}},"capabilities":{{"phoneConsent":1}}{extra}}}"#
        )
        .into_bytes()
    }

    #[test]
    fn a_binding_names_exactly_this_phone() {
        let (id, key) = phone();
        let fp = ligus_core::phone_enroll::fingerprint(&key);
        let b = me_binding(200, body(&id.to_uppercase(), &fp.to_lowercase(), r#","rpId":"ligus.ai","origins":["https://ligus.ai","android:apk-key-hash:47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU"]"#), id.clone(), key.clone()).unwrap();
        assert_eq!(b.workspace_id, "55550000-0000-4000-8000-000000000001");
        assert_eq!(b.member_id, "55550000-0000-4000-8000-000000000009");
        assert_eq!(b.room.as_deref(), Some("Comb Council"), "names are cleaned");
        assert_eq!(b.device_label.as_deref(), Some("Ana's Pixel"));
        assert!(b.consented && b.accepts_phone_consent && !b.offers_phone_label);
        assert_eq!(
            b.config_log_id,
            ligus_core::workspace_config_session_id(Uuid::parse_str(&b.workspace_id).unwrap())
                .to_string()
        );
        let b2 = me_binding(
            200,
            body(&id, "", r#","rpId":"ligus.ai""#),
            id.clone(),
            key.clone(),
        )
        .unwrap();
        assert_eq!(b2.origins, Some(vec!["https://ligus.ai".to_string()]));
    }

    #[test]
    fn anything_else_is_refused() {
        let (id, key) = phone();
        let (other, _) = phone();
        assert!(matches!(
            me_binding(200, body(&other, "", ""), id.clone(), key.clone()),
            Err(MeRefusal::OtherDevice { .. })
        ));
        assert!(matches!(
            me_binding(
                200,
                body(&id, "0000-0000-0000-0000-0000", ""),
                id.clone(),
                key.clone()
            ),
            Err(MeRefusal::FingerprintMismatch { .. })
        ));
        for (extra, why) in [
            (r#","rpId":"Ligus.AI""#, "passkey relying party"),
            (
                r#","rpId":"ligus.ai","origins":["https://evil.example"]"#,
                "passkey origins",
            ),
            (
                r#","rpId":"ligus.ai","origins":["http://ligus.ai"]"#,
                "passkey origins",
            ),
            (
                r#","rpId":"ligus.ai","origins":["android:apk-key-hash:short"]"#,
                "passkey origins",
            ),
            (
                r#","configLogId":"55550000-0000-4000-8000-000000000001""#,
                "config log id",
            ),
        ] {
            assert_eq!(
                me_binding(200, body(&id, "", extra), id.clone(), key.clone()),
                Err(malformed(why)),
                "{extra}"
            );
        }
        let tier = String::from_utf8(body(&id, "", ""))
            .unwrap()
            .replace(r#""tier":"phone""#, r#""tier":"desktop""#);
        assert!(matches!(
            me_binding(200, tier.into_bytes(), id.clone(), key.clone()),
            Err(MeRefusal::Malformed { .. })
        ));
        assert_eq!(
            me_binding(
                403,
                br#"{"error":"device_not_certified","message":"sync\u202e first"}"#.to_vec(),
                id.clone(),
                key.clone()
            ),
            Err(MeRefusal::NotCertified {
                detail: "sync first".into()
            })
        );
        assert!(me_binding(500, vec![], id, key).is_err());
    }

    #[test]
    fn a_kept_binding_stands() {
        let (id, key) = phone();
        let kept = me_binding(
            200,
            body(&id, "", r#","rpId":"ligus.ai""#),
            id.clone(),
            key.clone(),
        )
        .unwrap();
        let mut renamed = kept.clone();
        renamed.role = Some("admin".into());
        renamed.workspace_name = Some("New name".into());
        assert_eq!(check_kept_binding(kept.clone(), renamed), Ok(()));
        for (field, what) in [
            ("workspace", "workspace"),
            ("account", "account"),
            ("member", "member"),
            ("rp", "passkey relying party"),
        ] {
            let mut moved = kept.clone();
            match field {
                "workspace" => moved.workspace_id = Uuid::new_v4().to_string(),
                "account" => moved.account_id = Uuid::new_v4().to_string(),
                "member" => moved.member_id = Uuid::new_v4().to_string(),
                _ => moved.rp_id = Some("evil.example".into()),
            }
            assert_eq!(
                check_kept_binding(kept.clone(), moved),
                Err(MeRefusal::Changed { what: what.into() })
            );
        }
    }
}
