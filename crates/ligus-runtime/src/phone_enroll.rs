//! "Add this phone": the phone code lives in [`ligus_core::phone_enroll`]
//! (shared with the phone apps through `ligus-mobile`); certifying one is
//! [`crate::ChatService::certify_phone_code`].

pub use ligus_core::phone_enroll::*;

#[allow(unused_imports)]
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
#[allow(unused_imports)]
use base64::Engine as _;
#[allow(unused_imports)]
use uuid::Uuid;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_code_round_trips_and_verifies() {
        let p = ligus_core::testkit::Phone::new();
        let c = PhoneCode::new(p.device_id, &p, "  Mara's iPhone\n");
        assert_eq!(c.label, "Mara's iPhone");
        let text = c.encode();
        assert!(text.starts_with(CODE_PREFIX));
        // A copy with line breaks still parses.
        let wrapped: String = text.chars().enumerate().flat_map(|(i, ch)| if i % 20 == 19 { vec![ch, '\n'] } else { vec![ch] }).collect();
        let d = PhoneCode::decode(&wrapped).unwrap();
        assert_eq!(d, c);
        assert_eq!(d.public_key, p.public_key());
        assert_eq!(d.fingerprint(), crate::device_enroll::fingerprint(&p.public_key()));
    }

    /// The golden fingerprint the iOS app's own computation must match
    /// (docs/ios-app.md): SHA-256 of the 65-byte key 04 01 02 .. 40, first
    /// 10 bytes, upper-case hex in five groups of four.
    #[test]
    fn the_fingerprint_is_80_bits_in_five_groups() {
        let key: Vec<u8> = std::iter::once(4u8).chain(1..=64u8).collect();
        let c = PhoneCode::new_signed(Uuid::nil(), key, "p", |_| [0u8; 64]);
        assert_eq!(c.fingerprint(), "0ED3-A6AB-957F-F6F5-9A96");
    }

    #[test]
    fn a_forged_or_damaged_code_is_refused() {
        let p = ligus_core::testkit::Phone::new();
        let mallory = ligus_core::testkit::Phone::new();
        let c = PhoneCode::new(p.device_id, &p, "phone");
        // Another key, same signature: refused.
        let mut forged = c.clone();
        forged.public_key = mallory.public_key();
        assert_eq!(PhoneCode::decode(&forged.encode()), Err(PhoneCodeError::BadSignature));
        // Another device id under the same signature: refused.
        let mut moved = c.clone();
        moved.device_id = Uuid::new_v4();
        assert_eq!(PhoneCode::decode(&moved.encode()), Err(PhoneCodeError::BadSignature));
        // A relabelled code: refused.
        let mut relabelled = c.clone();
        relabelled.label = "Boss's phone".into();
        assert_eq!(PhoneCode::decode(&relabelled.encode()), Err(PhoneCodeError::BadSignature));
        // Not a P-256 key.
        let mut bad = c.clone();
        bad.public_key = vec![4u8; 65];
        assert_eq!(PhoneCode::decode(&bad.encode()), Err(PhoneCodeError::BadKey));
        assert_eq!(PhoneCode::decode("hivedev1:abc"), Err(PhoneCodeError::NotACode));
        assert_eq!(PhoneCode::decode("ligusphone1:!!"), Err(PhoneCodeError::Malformed));
        assert_eq!(PhoneCode::decode(&format!("{CODE_PREFIX}{}", URL_SAFE_NO_PAD.encode([0u8; 40]))), Err(PhoneCodeError::Malformed));
    }

    /// A code's device id is the one its key derives. A chosen id, another
    /// device's id, the Ed25519 derivation of the same key bytes or the id
    /// of the key's compressed form: each refused on decode and by
    /// `certify_phone_code`, even though the phone's signature covers it.
    #[test]
    fn a_code_names_only_the_id_its_key_derives() {
        use ligus_core::crypto::{device_id_for, SigAlg};
        let p = ligus_core::testkit::Phone::new();
        let key = p.public_key();
        assert_eq!(p.device_id, device_id_for(SigAlg::P256, &key));
        assert!(PhoneCode::decode(&PhoneCode::new(p.device_id, &p, "phone").encode()).is_ok());
        let other = ligus_core::testkit::Phone::new();
        let compressed = {
            let mut c = vec![if key[64] & 1 == 0 { 2u8 } else { 3u8 }];
            c.extend_from_slice(&key[1..33]);
            c
        };
        for (why, id) in [
            ("a chosen id", Uuid::new_v4()),
            ("the nil id", Uuid::nil()),
            ("another phone's id", other.device_id),
            ("the Ed25519 derivation of the same bytes", device_id_for(SigAlg::Ed25519, &key)),
            ("the compressed key's id", device_id_for(SigAlg::P256, &compressed)),
            ("the derived id with the version cleared", {
                let mut b = *p.device_id.as_bytes();
                b[6] &= 0x0f;
                Uuid::from_bytes(b)
            }),
        ] {
            let code = PhoneCode::new(id, &p, "phone");
            assert!(code.verify().is_ok(), "{why}: the phone signed it");
            assert!(matches!(PhoneCode::decode(&code.encode()), Err(PhoneCodeError::DeviceIdMismatch(_))), "{why}");
            let (mut svc, wid) = desktop();
            assert!(svc.certify_phone_code(wid, &code).is_err(), "{why}");
            assert!(certs(&svc, wid).is_empty(), "{why}");
        }
        assert!(check_device_id(device_id_for(SigAlg::P256, &compressed), &compressed).is_err(), "a compressed key is refused");
    }

    /// A label can't carry bidi overrides, isolates or invisible format
    /// characters: on the confirmation sheet (and in a terminal) they can
    /// reorder or hide what the person reads next to the fingerprint.
    #[test]
    fn a_label_carries_no_bidi_or_invisible_characters() {
        let p = ligus_core::testkit::Phone::new();
        for bad in ["\u{202E}", "\u{2066}", "\u{2069}", "\u{200B}", "\u{200F}", "\u{FEFF}", "\u{061C}", "\u{2060}"] {
            let c = PhoneCode::new(p.device_id, &p, &format!("Ana{bad}enohp"));
            assert_eq!(c.label, "Anaenohp", "{bad:?} dropped when signing");
            // A phone that signs one anyway: refused, not shown.
            let label = format!("Ana{bad}enohp");
            let raw = PhoneCode {
                device_id: p.device_id,
                public_key: p.public_key(),
                signature: ligus_core::crypto::sign_p256(&p.key, &preimage(p.device_id, &p.public_key(), &label)),
                label,
            };
            assert_eq!(PhoneCode::decode(&raw.encode()), Err(PhoneCodeError::Malformed), "{bad:?}");
        }
        // Whatever a phone is named, the code it signs decodes.
        let long = format!("{} tail", "x".repeat(MAX_LABEL - 1));
        for name in ["\u{200B} Ana", "\u{7} Ana", "Ana \u{202E}", "Ana\u{7} ", long.as_str(), "\u{2066}\u{2069}"] {
            let c = PhoneCode::new(p.device_id, &p, name);
            assert_eq!(PhoneCode::decode(&c.encode()).map(|d| d.label), Ok(c.label.clone()), "{name:?}");
        }
    }

    #[test]
    fn preimage_layout_is_pinned() {
        let id = Uuid::from_bytes([7u8; 16]);
        let m = preimage(id, &[4u8; 65], "L");
        let mut want = b"ligus-phone-code-v1\0".to_vec();
        want.extend_from_slice(&[7u8; 16]);
        want.extend_from_slice(&[4u8; 65]);
        want.push(b'L');
        assert_eq!(m, want);
    }

    // ── Certifying through ChatService ─────────────────────────────────────

    use crate::chat_service::{ChatError, ChatService, PresenceProvider, PresenceRequest};
    use ligus_core::{workspace_config_session_id, ActorIdentity, ActorKind, SessionEvent, SigningKeypair};

    /// A person's desktop (test presence: the account's test recovery key)
    /// on a fresh workspace.
    fn desktop() -> (ChatService, Uuid) {
        desktop_on(None)
    }

    /// [`desktop`], founded on `rules` (this build's default when `None`).
    fn desktop_on(rules: Option<u32>) -> (ChatService, Uuid) {
        let store = crate::EventStore::open_in_memory().unwrap();
        let account = Uuid::new_v4();
        let mut author = ActorIdentity::new(account.to_string(), "Ana", ActorKind::Human);
        author.account_id = Some(account);
        let mut svc = ChatService::new(store, SigningKeypair::generate().unwrap(), SigningKeypair::generate().unwrap(), author);
        if let Some(r) = rules {
            svc.set_founding_rules(r);
        }
        let wid = Uuid::new_v4();
        svc.ensure_workspace_config(wid).unwrap();
        (svc, wid)
    }

    fn certs(svc: &ChatService, wid: Uuid) -> Vec<ligus_core::crypto::DeviceCertificate> {
        svc.store()
            .list(workspace_config_session_id(wid))
            .unwrap()
            .into_iter()
            .filter_map(|e| match e.payload {
                SessionEvent::DeviceCertificateAdded { certificate } if certificate.alg == ligus_core::crypto::SigAlg::P256 => Some(certificate),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn add_this_phone_certifies_the_presented_id_at_the_phone_tier() {
        let (mut svc, wid) = desktop();
        let phone = ligus_core::testkit::Phone::new();
        let code = PhoneCode::decode(&PhoneCode::new(phone.device_id, &phone, "Ana's iPhone").encode()).unwrap();
        assert_eq!(svc.phone_standing(wid, &code).unwrap(), PhoneStanding::New);
        assert_eq!(svc.certify_phone_code(wid, &code).unwrap(), phone.device_id);
        let c = certs(&svc, wid);
        assert_eq!(c.len(), 1);
        assert_eq!((c[0].device_id, &c[0].device_public_key), (phone.device_id, &phone.public_key()));
        assert_eq!(c[0].account_id, svc.author().account_id.unwrap());
        // The fold took it, as a phone (the capped tier), with presence.
        let (_, t) = svc.store().load_config(wid, None, None).unwrap();
        let d = t.current().devices.get(&phone.device_id).expect("on the roster");
        assert!(d.phone && !d.revoked);
        let env = svc
            .store()
            .list(workspace_config_session_id(wid))
            .unwrap()
            .into_iter()
            .find(|e| matches!(&e.payload, SessionEvent::DeviceCertificateAdded { certificate } if certificate.device_id == phone.device_id))
            .unwrap();
        assert!(env.actor_stamp.as_ref().and_then(|s| s.presence.as_ref()).is_some(), "confirmed with the person's presence");
        // U5: named in the same step, a synced name every device shows.
        let me = svc.author().account_id.unwrap();
        assert_eq!(svc.device_label_of(wid, phone.device_id, me).as_deref(), Some("Ana's iPhone"));
        // Again: nothing new.
        assert_eq!(svc.phone_standing(wid, &code).unwrap(), PhoneStanding::AlreadyMine);
        svc.certify_phone_code(wid, &code).unwrap();
        assert_eq!(certs(&svc, wid).len(), 1);
    }

    /// U5: a phone that chose no name is "Phone · added 24 Nov", never
    /// "Device 1a2b3c4d", and renameable afterwards.
    #[test]
    fn a_phone_without_a_name_gets_a_dated_one_at_enrolment() {
        let (mut svc, wid) = desktop();
        let phone = ligus_core::testkit::Phone::new();
        let code = PhoneCode::decode(&PhoneCode::new(phone.device_id, &phone, "  ").encode()).unwrap();
        svc.certify_phone_code(wid, &code).unwrap();
        let me = svc.author().account_id.unwrap();
        let label = svc.device_label_of(wid, phone.device_id, me).expect("named at enrolment");
        assert!(label.starts_with("Phone \u{00B7} added "), "{label}");
        assert!(!label.contains("Device"));
        assert!(svc.set_device_label(wid, phone.device_id, "Work phone").unwrap());
        assert_eq!(svc.device_label_of(wid, phone.device_id, me).as_deref(), Some("Work phone"));
        let at = ligus_core::Timestamp::from_unix_seconds(1_795_521_600); // 24 Nov 2026
        assert_eq!(crate::chat_service::phone_label("", at), "Phone \u{00B7} added 24 Nov");
        assert_eq!(crate::chat_service::phone_label("Ana's iPhone", at), "Ana's iPhone");
    }

    /// U5 for a phone added again: the name it chose now is synced (a phone
    /// enrolled before names were synced gets one too); the same name writes
    /// nothing.
    #[test]
    fn a_phone_added_again_under_a_new_name_is_renamed() {
        let (mut svc, wid) = desktop();
        let phone = ligus_core::testkit::Phone::new();
        let me = svc.author().account_id.unwrap();
        let code = |l: &str| PhoneCode::decode(&PhoneCode::new(phone.device_id, &phone, l).encode()).unwrap();
        svc.certify_phone_code(wid, &code("Ana's iPhone")).unwrap();
        let labels = |svc: &ChatService| {
            svc.store()
                .list(workspace_config_session_id(wid))
                .unwrap()
                .into_iter()
                .filter(|e| matches!(e.payload, SessionEvent::DeviceLabelSet { .. }))
                .count()
        };
        let before = labels(&svc);
        svc.certify_phone_code(wid, &code("Ana's iPhone")).unwrap();
        assert_eq!(labels(&svc), before, "the same name writes nothing");
        svc.certify_phone_code(wid, &code("Work phone")).unwrap();
        assert_eq!(svc.device_label_of(wid, phone.device_id, me).as_deref(), Some("Work phone"));
        assert_eq!(certs(&svc, wid).len(), 1, "no second certificate");
        // An empty choice keeps the synced name.
        svc.certify_phone_code(wid, &code(" ")).unwrap();
        assert_eq!(svc.device_label_of(wid, phone.device_id, me).as_deref(), Some("Work phone"));
    }

    /// 17.6: a phone renames itself only from rules 4; before, the box
    /// refuses the draft and says where to rename it.
    #[test]
    fn a_phone_renames_itself_only_from_rules_4() {
        let add = |svc: &mut ChatService, wid: Uuid, phone: &ligus_core::testkit::Phone| {
            svc.certify_phone_code(wid, &PhoneCode::decode(&PhoneCode::new(phone.device_id, phone, "Ana's iPhone").encode()).unwrap()).unwrap();
        };
        // A workspace this build founds is on rules 4 from its first
        // passkey (adding the phone): its phones name themselves.
        let (mut svc, wid) = desktop();
        add(&mut svc, wid, &ligus_core::testkit::Phone::new());
        assert!(svc.phone_can_name_itself(wid).unwrap());
        // One founded on rules 3 refuses the draft.
        let (mut svc, wid) = desktop_on(Some(ligus_core::authz::RULES_V3));
        let phone = ligus_core::testkit::Phone::new();
        add(&mut svc, wid, &phone);
        assert!(!svc.phone_can_name_itself(wid).unwrap());
        match svc.draft_phone_label(wid, phone.device_id, "Work phone") {
            Err(ChatError::Unauthorized(m)) => assert_eq!(m, crate::chat_service::RENAME_ON_DESKTOP),
            other => panic!("{other:?}"),
        }
        // Malformed names are refused first, whatever the rules.
        let long = "w".repeat(49);
        for bad in ["", " Work", "Work\u{202E}", long.as_str()] {
            assert!(svc.draft_phone_label(wid, phone.device_id, bad).is_err(), "{bad:?}");
        }
        // Not a phone of this workspace.
        assert!(svc.draft_phone_label(wid, Uuid::new_v4(), "Work phone").is_err());
    }

    #[test]
    fn a_phone_code_cannot_take_over_a_device() {
        let (mut svc, wid) = desktop();
        let phone = ligus_core::testkit::Phone::new();
        svc.certify_phone_code(wid, &PhoneCode::new(phone.device_id, &phone, "p")).unwrap();
        // Same id, another key.
        let other = ligus_core::testkit::Phone::new();
        let swap = PhoneCode::new(phone.device_id, &other, "p");
        assert!(matches!(svc.phone_standing(wid, &swap).unwrap(), PhoneStanding::Conflict(_)));
        assert!(svc.certify_phone_code(wid, &swap).is_err());
        // This desktop's own id.
        let me = PhoneCode::new(svc.device_id(), &other, "p");
        assert!(svc.certify_phone_code(wid, &me).is_err());
        assert_eq!(certs(&svc, wid).len(), 1);
        // A revoked phone needs a new key and id.
        svc.revoke_device(Uuid::nil(), wid, phone.device_id).unwrap();
        let again = PhoneCode::new(phone.device_id, &phone, "p");
        assert_eq!(svc.phone_standing(wid, &again).unwrap(), PhoneStanding::Revoked);
        assert!(svc.certify_phone_code(wid, &again).unwrap_err().to_string().contains("revoked"));
    }

    struct Cancel;
    impl PresenceProvider for Cancel {
        fn assert(&self, _: &PresenceRequest) -> std::result::Result<ligus_core::presence::PresenceAssertion, String> {
            Err("cancelled".into())
        }
    }

    #[test]
    fn no_passkey_no_phone() {
        let (mut svc, wid) = desktop();
        // Register the account's recovery key first (test presence), then
        // put a provider that cancels in its place.
        let first = ligus_core::testkit::Phone::new();
        svc.certify_phone_code(wid, &PhoneCode::new(first.device_id, &first, "p")).unwrap();
        svc.set_presence_provider(Some(std::sync::Arc::new(Cancel)));
        let phone = ligus_core::testkit::Phone::new();
        let err = svc.certify_phone_code(wid, &PhoneCode::new(phone.device_id, &phone, "p")).unwrap_err();
        assert!(matches!(err, ChatError::Unauthorized(_)), "{err}");
        assert_eq!(certs(&svc, wid).len(), 1, "nothing appended without presence");
    }

    /// The passkey sheet names the key being certified, by the fingerprint
    /// the person compared with the phone's screen: what the passkey
    /// confirms reads as that phone, not just an id.
    #[test]
    fn the_passkey_sheet_names_the_fingerprint() {
        struct Rec(ligus_core::presence::RecoveryKey, std::sync::Mutex<Vec<String>>);
        impl PresenceProvider for Rec {
            fn assert(&self, req: &PresenceRequest) -> std::result::Result<ligus_core::presence::PresenceAssertion, String> {
                self.1.lock().unwrap().push(req.summary.clone());
                Ok(self.0.assert(&req.challenge))
            }
        }
        let (mut svc, wid) = desktop();
        let first = ligus_core::testkit::Phone::new();
        svc.certify_phone_code(wid, &PhoneCode::new(first.device_id, &first, "p")).unwrap();
        let account = svc.author().account_id.unwrap();
        let rec = std::sync::Arc::new(Rec(ligus_core::testkit::test_recovery_key(account), Default::default()));
        svc.set_presence_provider(Some(rec.clone()));
        let phone = ligus_core::testkit::Phone::new();
        let code = PhoneCode::new(phone.device_id, &phone, "p");
        svc.certify_phone_code(wid, &code).unwrap();
        let asked = rec.1.lock().unwrap().clone();
        assert_eq!(asked.len(), 1);
        assert!(asked[0].contains(&code.fingerprint()), "{}", asked[0]);
    }

    /// A P-256 certificate for a device id already certified here (as a
    /// desktop or box, or as a phone with another key) is refused, with or
    /// without presence. Before ids were derived it counted as re-publishing
    /// a certificate in force, so it needed no passkey, and it turned the
    /// device into a phone with the new key: a holder of the account key (a
    /// copied data dir) could swap a key of their own onto another of the
    /// person's devices and keep it past the copied device's revocation. Now
    /// such a certificate names an id its key doesn't derive, refused here
    /// and by the fold wherever it sorts (ligus-core
    /// `a_phone_certificate_never_takes_over_a_device_in_the_fold`).
    #[test]
    fn the_fold_refuses_a_phone_certificate_over_an_existing_device() {
        let (mut svc, wid) = desktop();
        let first = ligus_core::testkit::Phone::new();
        svc.certify_phone_code(wid, &PhoneCode::new(first.device_id, &first, "p")).unwrap();
        let me = svc.device_id();
        let mallory = ligus_core::testkit::Phone::new();
        let roster = |svc: &ChatService| svc.store().load_config(wid, None, None).unwrap().1.current().devices.clone();
        let before = roster(&svc);
        // No passkey at hand.
        svc.set_presence_provider(Some(std::sync::Arc::new(Cancel)));
        assert!(svc.certify_phone(wid, me, &mallory.public_key()).is_err(), "this desktop's id, another key, no passkey");
        assert!(svc.certify_phone(wid, first.device_id, &mallory.public_key()).is_err(), "a phone's id, another key, no passkey");
        // Even with the person's passkey.
        svc.set_presence_provider(None);
        assert!(svc.certify_phone(wid, me, &mallory.public_key()).is_err(), "this desktop's id, with presence");
        assert!(svc.certify_phone(wid, first.device_id, &mallory.public_key()).is_err(), "a phone's id, with presence");
        let after = roster(&svc);
        assert_eq!(after.get(&me).map(|d| (d.phone, d.public_key.clone())), before.get(&me).map(|d| (d.phone, d.public_key.clone())));
        assert_eq!(after.get(&first.device_id).map(|d| d.public_key.clone()), Some(first.public_key()));
        // Re-publishing the phone's own certificate still needs nothing.
        svc.set_presence_provider(Some(std::sync::Arc::new(Cancel)));
        svc.certify_phone(wid, first.device_id, &first.public_key()).unwrap();
    }

    #[test]
    fn a_box_never_certifies_a_phone() {
        let store = crate::EventStore::open_in_memory().unwrap();
        let account = Uuid::new_v4();
        let mut author = ActorIdentity::new(account.to_string(), "box", ActorKind::Service);
        author.account_id = Some(account);
        let mut svc = ChatService::new(store, SigningKeypair::generate().unwrap(), SigningKeypair::generate().unwrap(), author);
        let wid = Uuid::new_v4();
        let phone = ligus_core::testkit::Phone::new();
        assert!(svc.certify_phone_code(wid, &PhoneCode::new(phone.device_id, &phone, "p")).is_err());
    }
}
