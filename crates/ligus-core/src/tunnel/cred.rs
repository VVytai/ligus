//! Phone credentials, `hpc1` (§5).
//!
//! `hpc1.<b64u(claims_json)>.<b64u(sig)>`, the signature over the exact ASCII
//! `"hpc1." + b64u(claims_json)`. The host issues them (`ligus-cli`); the
//! relay and the tests verify them with [`verify`]; the phone reads its own
//! with [`read_own`] to know when to renew it.

use std::collections::BTreeMap;
use std::fmt;

use ed25519_dalek::{Signature, VerifyingKey};
use serde::de::{Deserializer, MapAccess, Visitor};
use serde::Deserialize;
use serde_json::Value;

use super::{b64u, b64u_decode, b64u_fixed, is_id22, SKEW_SECS};

/// Relay cap on `exp − iat` (§5 step 5).
pub const MAX_LIFETIME_SECS: u64 = 400 * 86_400;
/// A credential token is never longer than this (the relay's text frames are
/// at most 8 KiB, and an `auth` message carries one).
pub const MAX_TOKEN_LEN: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claims {
    pub hid: String,
    pub pid: String,
    pub pk: [u8; 32],
    pub iat: u64,
    pub exp: u64,
}

impl Claims {
    /// The claims JSON, keys in the spec's order.
    pub fn to_json(&self) -> String {
        format!(
            "{{\"hid\":{},\"pid\":{},\"pk\":{},\"iat\":{},\"exp\":{}}}",
            Value::from(self.hid.as_str()),
            Value::from(self.pid.as_str()),
            Value::from(b64u(self.pk)),
            self.iat,
            self.exp
        )
    }

    /// The bytes the host signs: `"hpc1." + b64u(claims_json)`.
    pub fn signed_part(&self) -> String {
        format!("hpc1.{}", b64u(self.to_json()))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredError {
    /// 4001
    Unauthorized,
    /// 4004
    HostUnknown,
    /// 4002
    Expired,
}

impl CredError {
    pub fn code(self) -> &'static str {
        match self {
            CredError::Unauthorized => "unauthorized",
            CredError::HostUnknown => "host_unknown",
            CredError::Expired => "credential_expired",
        }
    }
}

impl fmt::Display for CredError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for CredError {}

/// A JSON object that refuses duplicate keys (§2: verifiers of signed JSON
/// MUST reject duplicates; serde_json silently keeps the last one).
struct NoDupObject(BTreeMap<String, Value>);

impl<'de> Deserialize<'de> for NoDupObject {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = NoDupObject;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON object without duplicate keys")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<NoDupObject, A::Error> {
                let mut out = BTreeMap::new();
                while let Some((k, v)) = map.next_entry::<String, Value>()? {
                    if out.insert(k.clone(), v).is_some() {
                        return Err(serde::de::Error::custom(format!("duplicate key {k}")));
                    }
                }
                Ok(NoDupObject(out))
            }
        }
        d.deserialize_map(V)
    }
}

/// The three parts of a token: the signed prefix's claims bytes, the
/// signature, and the claims object. Shape only; nothing is trusted yet.
fn split(token: &str) -> Result<(&str, Signature, NoDupObject), CredError> {
    use CredError::Unauthorized;
    if token.len() > MAX_TOKEN_LEN {
        return Err(Unauthorized);
    }
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 || parts[0] != "hpc1" {
        return Err(Unauthorized);
    }
    let sig_bytes = b64u_decode(parts[2]).map_err(|_| Unauthorized)?;
    let sig = Signature::from_slice(&sig_bytes).map_err(|_| Unauthorized)?;
    let claims_raw = b64u_decode(parts[1]).map_err(|_| Unauthorized)?;
    let obj: NoDupObject = serde_json::from_slice(&claims_raw).map_err(|_| Unauthorized)?;
    Ok((parts[1], sig, obj))
}

/// Step 4 of §5: the claims are present and well-formed.
fn claims_of(obj: &NoDupObject) -> Result<Claims, CredError> {
    use CredError::Unauthorized;
    let s = |k: &str| {
        obj.0
            .get(k)
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or(Unauthorized)
    };
    let n = |k: &str| obj.0.get(k).and_then(Value::as_u64).ok_or(Unauthorized);
    let hid = s("hid")?;
    let pid = s("pid")?;
    if !is_id22(&pid) {
        return Err(Unauthorized);
    }
    let pk: [u8; 32] = b64u_fixed(&s("pk")?).map_err(|_| Unauthorized)?;
    Ok(Claims {
        hid,
        pid,
        pk,
        iat: n("iat")?,
        exp: n("exp")?,
    })
}

/// Verify `token` for `host` (the `host` query parameter) against the host
/// signing key, in the order of §5. `None` = host not registered.
pub fn verify(
    token: &str,
    host: &str,
    host_key: Option<(&str, &VerifyingKey)>,
    now: u64,
) -> Result<Claims, CredError> {
    use CredError::*;
    // 1. Shape.
    let (claims_b64, sig, obj) = split(token)?;
    // 2. hid == host, and the host is registered. The hid is read before the
    //    signature check only to route the lookup; nothing else is trusted yet.
    let hid = obj
        .0
        .get("hid")
        .and_then(Value::as_str)
        .ok_or(Unauthorized)?;
    if hid != host {
        return Err(Unauthorized);
    }
    let Some((registered_hid, key)) = host_key else {
        return Err(HostUnknown);
    };
    if registered_hid != host {
        return Err(HostUnknown);
    }
    // 3. Signature over the exact transmitted bytes.
    let signed = format!("hpc1.{claims_b64}");
    key.verify_strict(signed.as_bytes(), &sig)
        .map_err(|_| Unauthorized)?;
    // 4. Claims well-formed.
    let claims = claims_of(&obj)?;
    // 5. Times.
    if claims.iat > now + SKEW_SECS {
        return Err(Unauthorized);
    }
    if claims.exp <= now {
        return Err(Expired);
    }
    if claims.exp.saturating_sub(claims.iat) > MAX_LIFETIME_SECS {
        return Err(Unauthorized);
    }
    Ok(claims)
}

/// The phone reading a credential its own host issued it (msg2 of an
/// enrollment, or `POST /v1/tunnel/credential`): the same shape and claims
/// checks as [`verify`] minus the signature, which only the relay can check
/// (the phone doesn't hold the host's signing key). It must be for `host`,
/// for the phone's own auth key `pk`, and, when `pid` is given, for that
/// `pid`. The phone uses `iat`/`exp` to decide when to renew (§13.1).
pub fn read_own(
    token: &str,
    host: &str,
    pk: &[u8; 32],
    pid: Option<&str>,
) -> Result<Claims, CredError> {
    let (_, _, obj) = split(token)?;
    let claims = claims_of(&obj)?;
    if claims.hid != host || &claims.pk != pk || pid.is_some_and(|p| p != claims.pid) {
        return Err(CredError::Unauthorized);
    }
    if claims.exp <= claims.iat || claims.exp - claims.iat > MAX_LIFETIME_SECS {
        return Err(CredError::Unauthorized);
    }
    Ok(claims)
}
