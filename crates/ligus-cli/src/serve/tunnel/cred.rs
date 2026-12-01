//! Phone credentials, `hpc1` (§5): the host issues them. The format, the
//! relay's verification and the phone's reading live in
//! [`ligus_core::tunnel::cred`], shared with the phone apps.

pub use ligus_core::tunnel::cred::*;

use super::{HostKeys, CRED_LIFETIME_SECS};

/// Sign `claims` as an `hpc1` token.
pub fn sign(keys: &HostKeys, claims: &Claims) -> String {
    let signed = claims.signed_part();
    let sig = keys.sign(signed.as_bytes());
    format!("{signed}.{}", super::b64u(sig))
}

/// Issue a credential for `(pid, pk)` at `iat` with the default lifetime.
/// Returns the token and its `exp`.
pub fn issue(keys: &HostKeys, pid: &str, pk: &[u8; 32], iat: u64) -> (String, u64) {
    let claims = Claims { hid: keys.host_id().to_string(), pid: pid.to_string(), pk: *pk, iat, exp: iat + CRED_LIFETIME_SECS };
    (sign(keys, &claims), claims.exp)
}
