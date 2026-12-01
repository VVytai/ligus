//! `ligus-mobile`: the phone apps' shared core.
//!
//! Everything a phone must read exactly as the box does lives here, not in
//! the app: the checks a phone runs on a box's draft before it signs it, the
//! phone code and the reverse-QR enrollment, the pairing link, the relay
//! tunnel's Noise session and stream mux, and the end-to-end push. Each
//! function wraps the code the box and every fold run (`ligus-core`), so a
//! new event field or a protocol edge is read the same way on both ends.
//!
//! The app keeps I/O and platform keys: the WebSocket, HTTP over the mux,
//! the hardware-backed device key (it signs only bytes this crate approved,
//! and [`der_to_raw_low_s`] turns its DER output into the wire's form), the
//! passkey and biometric prompts, and push delivery.
//!
//! The surface is byte-oriented and exported through UniFFI (Kotlin today).
//! Secret inputs (the tunnel's software keys, the push key) arrive as byte
//! arrays and are wiped here once used.

uniffi::setup_scaffolding!();

pub mod admission;
pub mod checks;
pub mod enroll_qr;
pub mod identity;
pub mod links;
pub mod me;
pub mod mux;
pub mod tunnel;

#[cfg(feature = "testkit")]
pub mod testkit;

pub use checks::*;
pub use enroll_qr::*;
pub use identity::*;
pub use links::*;
pub use me::*;
pub use mux::*;
pub use tunnel::*;

/// A refusal or a malformed input. `Refused` carries the core's exact
/// refusal (the strings the box and the golden vectors use); `Invalid` names
/// what was malformed in a caller's input.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum CoreError {
    #[error("refused: {reason}")]
    Refused { reason: String },
    #[error("invalid {what}")]
    Invalid { what: String },
}

impl CoreError {
    pub(crate) fn refused(reason: impl Into<String>) -> Self {
        CoreError::Refused {
            reason: reason.into(),
        }
    }
    pub(crate) fn invalid(what: impl Into<String>) -> Self {
        CoreError::Invalid { what: what.into() }
    }
}

pub type CoreResult<T> = Result<T, CoreError>;

/// This library's version (the `ligus` workspace version it was built from).
#[uniffi::export]
pub fn core_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

pub(crate) fn uuid_arg(what: &str, s: &str) -> CoreResult<uuid::Uuid> {
    uuid::Uuid::parse_str(s).map_err(|_| CoreError::invalid(what))
}

pub(crate) fn fixed<const N: usize>(what: &str, b: &[u8]) -> CoreResult<[u8; N]> {
    b.try_into().map_err(|_| CoreError::invalid(what))
}
