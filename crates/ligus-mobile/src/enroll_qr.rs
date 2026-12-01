//! "Add to my devices": the phone's side of the reverse-QR enrollment
//! (`ligus_core::phone_enroll_qr`). The phone scans the desktop's offer,
//! signs a request with its device key, and checks the answer the box
//! relays.

use std::sync::Arc;

use ligus_core::phone_enroll::PhoneCode as CorePhoneCode;
use ligus_core::phone_enroll_qr::{self as qr, Outcome, PhoneVerdict, RequestExt};

use crate::{fixed, uuid_arg, CoreError, CoreResult};

fn refused(e: qr::EnrollError) -> CoreError {
    CoreError::refused(e.code())
}

/// What an offer names, for `POST /v1/phone-enroll/check` and to pick the
/// host profile.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct OfferFields {
    pub workspace_id: String,
    pub desktop_device_id: String,
    /// base64url, 16 bytes.
    pub rid: String,
    /// Unix seconds.
    pub exp: u64,
}

/// What the box's answer says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum EnrollOutcome {
    Certified,
    Declined,
    /// A conflict, or the device is revoked.
    Refused,
}

impl From<Outcome> for EnrollOutcome {
    fn from(o: Outcome) -> Self {
        match o {
            Outcome::Certified => EnrollOutcome::Certified,
            Outcome::Declined => EnrollOutcome::Declined,
            Outcome::Refused => EnrollOutcome::Refused,
        }
    }
}

/// An answer, checked: about this phone, or (the tripwire) about another
/// phone that used the same code. `AnotherPhone` with `Certified` means
/// "Another phone was added with this code": tell the person at the desktop
/// to revoke it, and don't retry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum EnrollVerdict {
    Mine { outcome: EnrollOutcome },
    AnotherPhone { outcome: EnrollOutcome },
}

/// A scanned desktop offer (`ligusenroll1:…`). Holds the offer's secret
/// keys; they are wiped when it is dropped.
#[derive(uniffi::Object)]
pub struct PhoneOffer {
    inner: qr::PhoneOffer,
}

impl PhoneOffer {
    fn request(
        &self,
        code: &CorePhoneCode,
        previous: Option<uuid::Uuid>,
        sig: [u8; 64],
    ) -> qr::EnrollRequest {
        let ext = previous.map(RequestExt::previous).unwrap_or_default();
        self.inner.build_request_with(code, ext, |_| sig)
    }
}

fn code_of(code_text: &str) -> CoreResult<CorePhoneCode> {
    CorePhoneCode::decode(code_text).map_err(|e| CoreError::refused(e.to_string()))
}

#[uniffi::export]
impl PhoneOffer {
    /// Decode a scanned offer and check its expiry on the phone's clock
    /// (Unix milliseconds).
    #[uniffi::constructor]
    pub fn scan(text: String, now_ms: i64) -> CoreResult<Arc<Self>> {
        Ok(Arc::new(Self {
            inner: qr::PhoneOffer::scan(&text, now_ms).map_err(refused)?,
        }))
    }

    pub fn fields(&self) -> OfferFields {
        let f = self.inner.fields();
        OfferFields {
            workspace_id: f.workspace_id.to_string(),
            desktop_device_id: f.desktop_device_id.to_string(),
            rid: f.rid.to_b64u(),
            exp: f.exp,
        }
    }

    /// Past the phone's tolerance: show "Show a new code".
    pub fn is_expired(&self, now_ms: i64) -> bool {
        self.inner.is_expired(now_ms)
    }

    /// The bytes the phone's device key signs for a request carrying its
    /// code (`code_text`, the phone's own `ligusphone1:` code).
    /// `previous_device_id` names the device a key reset replaces.
    pub fn request_to_sign(
        &self,
        code_text: String,
        previous_device_id: Option<String>,
    ) -> CoreResult<Vec<u8>> {
        let code = code_of(&code_text)?;
        let previous = previous_device_id
            .as_deref()
            .map(|d| uuid_arg("previous device id", d))
            .transpose()?;
        Ok(self.request(&code, previous, [0u8; 64]).signed())
    }

    /// The request text (`ligusenrollreq1:` or `…2:`), carrying `signature`
    /// (64 bytes `r ‖ s`, low S) over [`PhoneOffer::request_to_sign`] of the
    /// same arguments. Refused unless the signature verifies under the
    /// code's key.
    pub fn encode_request(
        &self,
        code_text: String,
        previous_device_id: Option<String>,
        signature: Vec<u8>,
    ) -> CoreResult<String> {
        let code = code_of(&code_text)?;
        let previous = previous_device_id
            .as_deref()
            .map(|d| uuid_arg("previous device id", d))
            .transpose()?;
        let sig: [u8; 64] = fixed("signature", &signature)?;
        let req = self.request(&code, previous, sig);
        ligus_core::crypto::verify_p256(&code.public_key, &req.signed(), &sig).map_err(|_| {
            CoreError::refused("the signature doesn't verify under this phone's key")
        })?;
        Ok(req.encode())
    }

    /// Check the answer the box relayed: its format, `rid` and tag, then
    /// whose phone it is about.
    pub fn check_answer(&self, text: String, my_device_id: String) -> CoreResult<EnrollVerdict> {
        let me = uuid_arg("device id", &my_device_id)?;
        Ok(match self.inner.check_answer(&text, me).map_err(refused)? {
            PhoneVerdict::Mine(o) => EnrollVerdict::Mine { outcome: o.into() },
            PhoneVerdict::AnotherPhone(o) => EnrollVerdict::AnotherPhone { outcome: o.into() },
        })
    }
}
