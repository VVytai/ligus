//! Local presence on a Mac: Touch ID, a paired Apple Watch or the login
//! password (LocalAuthentication, `LAPolicyDeviceOwnerAuthentication`), for
//! a device-local setting that only this device's person may change (the
//! sandbox off-switch). The system shows its own sheet with `reason`; an
//! agent can't answer it, and nothing about it is written to a workspace.
//!
//! Never exercised by the test suite (it would show the system sheet); the
//! docs describe the manual check.

use std::sync::mpsc;
use std::time::Duration;

use objc2::rc::Retained;
use objc2::runtime::{AnyClass, AnyObject, Bool};
use objc2::msg_send;
use objc2_foundation::{NSError, NSString};

#[link(name = "LocalAuthentication", kind = "framework")]
unsafe extern "C" {}

/// `LAPolicyDeviceOwnerAuthentication`: biometrics, a watch, or the password.
const POLICY: isize = 2;
/// How long the sheet may stay up.
const WAIT: Duration = Duration::from_secs(180);

/// Ask this Mac's person to confirm `reason` (Touch ID or the login
/// password). Blocks the calling thread (never the main thread) until they
/// answer.
pub(crate) fn confirm(reason: &str) -> Result<(), String> {
    let cls = AnyClass::get(c"LAContext").ok_or("this Mac can't confirm it's you: LocalAuthentication isn't available")?;
    // SAFETY: `+[LAContext new]` returns a retained, initialised context.
    let ctx: Retained<AnyObject> = unsafe { msg_send![cls, new] };
    let none: *mut *mut NSError = std::ptr::null_mut();
    // SAFETY: `-canEvaluatePolicy:error:` takes an NSInteger and an optional
    // NSError** (null: not wanted).
    let can: Bool = unsafe { msg_send![&*ctx, canEvaluatePolicy: POLICY, error: none] };
    if !can.as_bool() {
        return Err("this Mac can't confirm it's you (no Touch ID, watch or login password is available)".into());
    }
    let (tx, rx) = mpsc::channel::<bool>();
    let reply = block2::RcBlock::new(move |ok: Bool, _err: *mut NSError| {
        let _ = tx.send(ok.as_bool());
    });
    let reason = NSString::from_str(reason);
    // SAFETY: `-evaluatePolicy:localizedReason:reply:` copies the block and
    // calls it once, on a queue of its own.
    unsafe {
        let _: () = msg_send![&*ctx, evaluatePolicy: POLICY, localizedReason: &*reason, reply: &*reply];
    }
    match rx.recv_timeout(WAIT) {
        Ok(true) => Ok(()),
        Ok(false) => Err("not confirmed: the sandbox stays on".into()),
        Err(_) => {
            // SAFETY: `-invalidate` cancels a pending evaluation.
            unsafe {
                let _: () = msg_send![&*ctx, invalidate];
            }
            Err("no answer in time: the sandbox stays on".into())
        }
    }
}
