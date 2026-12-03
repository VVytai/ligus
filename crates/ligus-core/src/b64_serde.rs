//! Serde for byte fields as unpadded base64url strings: the wire form of the
//! hybrid seal's ML-KEM fields (`docs/design/hybrid-key-seal.md`), which as
//! JSON number arrays would be three to four times larger.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde::{Deserialize, Deserializer, Serializer};

pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&URL_SAFE_NO_PAD.encode(v))
}

pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
    let t = String::deserialize(d)?;
    URL_SAFE_NO_PAD.decode(t.as_bytes()).map_err(serde::de::Error::custom)
}

pub mod opt {
    use super::*;

    pub fn serialize<S: Serializer>(v: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            Some(b) => super::serialize(b, s),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
        let t: Option<String> = Option::deserialize(d)?;
        t.map(|t| URL_SAFE_NO_PAD.decode(t.as_bytes()).map_err(serde::de::Error::custom)).transpose()
    }
}
