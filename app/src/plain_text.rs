//! Plain text in the desktop's webview: no smart quotes or dashes, no text
//! replacement, no autocorrect and no spell-check underlines. Code, paths,
//! @mentions and model names get mangled otherwise (a typed `--yes` turning
//! into an em dash, `"` into a curly quote).
//!
//! The web side turns the HTML attributes off (web/index.html and
//! web/src/lib/plainText.ts). macOS's substitutions aren't attributes: WebKit
//! reads them from the app's user defaults (falling back to the system-wide
//! Keyboard settings), so the app sets its own to off at launch, before any
//! webview exists.

/// The app-domain defaults set to off, each read by WebKit's text checker
/// (the `Web…` keys) or by native text fields (the `NS…` keys).
pub(crate) const OFF_KEYS: &[&str] = &[
    "WebAutomaticQuoteSubstitutionEnabled",
    "WebAutomaticDashSubstitutionEnabled",
    "WebAutomaticTextReplacementEnabled",
    "WebAutomaticSpellingCorrectionEnabled",
    "WebContinuousSpellCheckingEnabled",
    "WebGrammarCheckingEnabled",
    "NSAutomaticQuoteSubstitutionEnabled",
    "NSAutomaticDashSubstitutionEnabled",
    "NSAutomaticTextReplacementEnabled",
    "NSAutomaticSpellingCorrectionEnabled",
    "NSAutomaticCapitalizationEnabled",
    "NSAutomaticPeriodSubstitutionEnabled",
];

/// Turn the substitutions off for this app (macOS; nothing elsewhere).
pub(crate) fn turn_off_text_substitutions() {
    #[cfg(target_os = "macos")]
    macos::set_off(OFF_KEYS);
}

#[cfg(target_os = "macos")]
mod macos {
    use objc2::runtime::AnyObject;
    use objc2::{class, msg_send};
    use objc2_foundation::NSString;

    pub(super) fn set_off(keys: &[&str]) {
        // SAFETY: `+[NSUserDefaults standardUserDefaults]` returns the shared
        // instance (never nil, thread-safe), and `setBool:forKey:` takes a
        // BOOL and an NSString.
        unsafe {
            let defaults: *mut AnyObject = msg_send![class!(NSUserDefaults), standardUserDefaults];
            let Some(defaults) = defaults.as_ref() else { return };
            for key in keys {
                let k = NSString::from_str(key);
                let _: () = msg_send![defaults, setBool: false, forKey: &*k];
            }
        }
    }

    #[cfg(test)]
    pub(super) fn get(key: &str) -> Option<bool> {
        // SAFETY: as above; `objectForKey:` returns nil for an unset key.
        unsafe {
            let defaults: *mut AnyObject = msg_send![class!(NSUserDefaults), standardUserDefaults];
            let defaults = defaults.as_ref()?;
            let k = NSString::from_str(key);
            let obj: *mut AnyObject = msg_send![defaults, objectForKey: &*k];
            if obj.is_null() {
                return None;
            }
            Some(msg_send![defaults, boolForKey: &*k])
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn covers_smart_quotes_dashes_replacement_and_spelling() {
        for k in [
            "WebAutomaticQuoteSubstitutionEnabled",
            "WebAutomaticDashSubstitutionEnabled",
            "WebAutomaticTextReplacementEnabled",
            "WebAutomaticSpellingCorrectionEnabled",
            "WebContinuousSpellCheckingEnabled",
        ] {
            assert!(OFF_KEYS.contains(&k), "{k}");
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_app_reads_them_as_off() {
        turn_off_text_substitutions();
        for k in OFF_KEYS {
            assert_eq!(macos::get(k), Some(false), "{k}");
        }
    }

    #[test]
    fn run_turns_them_off_before_the_webview() {
        let src = include_str!("lib.rs");
        let run = &src[src.find("pub fn run()").expect("run()")..];
        let call = run.find("plain_text::turn_off_text_substitutions()").expect("run() turns substitutions off");
        assert!(call < run.find("tauri::Builder::default()").unwrap(), "before the builder makes a webview");
    }
}
