//! A box's join request (`ligusjoin1:`), read on the phone: the request the
//! person pasted or scanned, decoded and checked by the core (version, key
//! sizes, the device id its key derives, a label that is its own clamp),
//! and the fingerprint the box prints for the person to compare.

use crate::{CoreError, CoreResult};

/// A checked join request.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct BoxJoinRequest {
    /// The code as given, trimmed (what `POST /v1/admissions/prepare` takes).
    pub code: String,
    pub account_id: String,
    pub device_id: String,
    /// The box's Ed25519 key: the admission binds exactly this key.
    pub device_public_key: Vec<u8>,
    pub ka_public: Vec<u8>,
    pub label: String,
    /// `XXXX-XXXX-XXXX-XXXX-XXXX`, over the account, device and both keys.
    pub fingerprint: String,
}

/// Decode and check a `ligusjoin1:` join request. `Refused` carries why.
#[uniffi::export]
pub fn decode_join_request(code: String) -> CoreResult<BoxJoinRequest> {
    let r = ligus_core::box_admission::JoinRequest::decode(&code).map_err(CoreError::refused)?;
    Ok(BoxJoinRequest {
        code: code.trim().to_string(),
        account_id: r.account_id.to_string(),
        device_id: r.device_id.to_string(),
        fingerprint: r.fingerprint(),
        device_public_key: r.device_public_key,
        ka_public: r.ka_public,
        label: r.label,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ligus_core::box_admission::JoinRequest;

    #[test]
    fn a_request_round_trips_and_a_tampered_one_is_refused() {
        let key = [3u8; 32];
        let device = ligus_core::crypto::device_id_for(ligus_core::crypto::SigAlg::Ed25519, &key);
        let r = JoinRequest::new(uuid::Uuid::from_u128(7), device, &key, &[4; 32], "rack-1");
        let d = decode_join_request(format!("  {}\n", r.encode())).unwrap();
        assert_eq!(d.fingerprint, r.fingerprint());
        assert_eq!(d.label, "rack-1");
        assert_eq!(d.device_public_key, key.to_vec());
        let mut bad = r.clone();
        bad.device_id = uuid::Uuid::from_u128(9);
        assert!(matches!(
            decode_join_request(bad.encode()),
            Err(CoreError::Refused { .. })
        ));
        assert!(decode_join_request("ligusadmit1:xyz".into()).is_err());
    }
}
