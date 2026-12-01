//! Every shared golden corpus, through the functions the phone bindings
//! export. The corpora are the core's (and the box's) own: a phone built on
//! this crate reads each line exactly as the box does. The Android app runs
//! the same files through the generated Kotlin bindings; this suite is the
//! baseline its boundary test compares against.

use ligus_mobile::*;
use serde_json::Value;

const GOLDEN: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../ligus-core/tests/golden");

fn read(name: &str) -> String {
    std::fs::read_to_string(format!("{GOLDEN}/{name}")).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn lines(name: &str) -> Vec<Value> {
    read(name)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn unb64(s: &str) -> Vec<u8> {
    ligus_core::presence::unb64url(s).unwrap()
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or_else(|| panic!("{k} in {v}"))
}

fn refusal(e: CoreError) -> String {
    match e {
        CoreError::Refused { reason } => reason,
        CoreError::Invalid { what } => format!("invalid {what}"),
    }
}

#[test]
fn device_ids_derive_from_the_key_and_its_algorithm() {
    let mut p256 = 0;
    for v in lines("device_id_v1.jsonl") {
        let key = unhex(s(&v, "publicKey"));
        let got = match s(&v, "alg") {
            "p256" => {
                p256 += 1;
                // The other algorithm's name gives another id.
                if key.len() == 32 {
                    assert_ne!(
                        device_id_for_ed25519(key.clone()).unwrap(),
                        s(&v, "deviceId")
                    );
                }
                device_id_for_p256(key).unwrap()
            }
            _ => device_id_for_ed25519(key).unwrap(),
        };
        assert_eq!(got, s(&v, "deviceId"), "{}", s(&v, "label"));
    }
    assert!(p256 >= 2);
    let key: Vec<u8> = std::iter::once(4u8).chain(1..=64u8).collect();
    assert_eq!(fingerprint(key), "0ED3-A6AB-957F-F6F5-9A96");
}

#[test]
fn phone_actions_check_as_the_box_does() {
    let mut n = 0;
    for v in lines("phone_actions_v1.jsonl") {
        let label = s(&v, "label");
        let confirmed = v["challenge"].as_str().map(|c| PresenceConfirmation {
            challenge: unb64(c),
            assertion_json: v
                .get("assertion")
                .filter(|a| !a.is_null())
                .map(|a| a.to_string()),
        });
        let got = check_phone_action(
            unb64(s(&v, "preimage")),
            confirmed,
            s(&v, "workspaceId").into(),
            s(&v, "phoneDeviceId").into(),
            s(&v, "accountId").into(),
            v["action"].to_string(),
        );
        match got {
            Ok(_) => {
                assert_eq!(s(&v, "expect"), "ok", "{label}");
                assert!(
                    verify_p256(
                        unhex(s(&v, "publicKey")),
                        unb64(s(&v, "preimage")),
                        unb64(s(&v, "signature"))
                    ),
                    "{label}"
                );
            }
            Err(e) => assert_eq!(refusal(e), s(&v, "expect"), "{label}"),
        }
        n += 1;
    }
    assert!(n >= 29);
}

/// DER `ECDSA-Sig-Value` of `(r, s)`, minimal.
fn der(r: &[u8], s: &[u8]) -> Vec<u8> {
    fn int(v: &[u8]) -> Vec<u8> {
        let mut v: Vec<u8> = v.iter().copied().skip_while(|b| *b == 0).collect();
        if v.is_empty() || v[0] & 0x80 != 0 {
            v.insert(0, 0);
        }
        let mut out = vec![0x02, v.len() as u8];
        out.extend(v);
        out
    }
    let body: Vec<u8> = [int(r), int(s)].concat();
    let mut out = vec![0x30, body.len() as u8];
    out.extend(body);
    out
}

/// `n - s` for P-256.
fn negate_s(s: &[u8]) -> Vec<u8> {
    const N: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63,
        0x25, 0x51,
    ];
    let mut out = vec![0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let d = N[i] as i16 - s[i] as i16 - borrow;
        out[i] = d.rem_euclid(256) as u8;
        borrow = (d < 0) as i16;
    }
    out
}

#[test]
fn platform_signatures_convert_to_the_wire_form() {
    let mut n = 0;
    for v in lines("p256_cryptokit.jsonl") {
        let pk = unhex(s(&v, "pk"));
        let pre = unhex(s(&v, "preimage"));
        let sig = unhex(s(&v, "sig"));
        assert!(
            verify_p256(pk.clone(), pre.clone(), sig.clone()),
            "{}",
            s(&v, "label")
        );
        // Keystore-style DER, low and high S, both come out as the one low-S form.
        let (r, sv) = sig.split_at(32);
        assert_eq!(
            der_to_raw_low_s(der(r, sv), pk.clone(), pre.clone()).unwrap(),
            sig
        );
        assert_eq!(
            der_to_raw_low_s(der(r, &negate_s(sv)), pk.clone(), pre.clone()).unwrap(),
            sig
        );
        // The high-S twin itself never verifies on the wire.
        let high = [r, &negate_s(sv)].concat();
        assert!(!verify_p256(pk.clone(), pre.clone(), high));
        // Another message: the conversion refuses rather than return a signature that doesn't verify.
        assert!(der_to_raw_low_s(der(r, sv), pk, b"other".to_vec()).is_err());
        n += 1;
    }
    assert!(n >= 3);
}

#[test]
fn malformed_der_is_refused() {
    let line = &lines("p256_cryptokit.jsonl")[0];
    let pk = unhex(s(line, "pk"));
    let pre = unhex(s(line, "preimage"));
    let sig = unhex(s(line, "sig"));
    let good = der(&sig[..32], &sig[32..]);
    assert!(der_to_raw_low_s(good.clone(), pk.clone(), pre.clone()).is_ok());
    let mut cases: Vec<(&str, Vec<u8>)> = vec![];
    let mut trailing = good.clone();
    trailing.push(0);
    cases.push(("trailing byte", trailing));
    let mut long_len = good.clone();
    long_len[1] += 1;
    cases.push(("length past the end", long_len));
    // A non-minimal INTEGER (an extra leading zero before a positive byte).
    let r: Vec<u8> = sig[..32].iter().copied().skip_while(|b| *b == 0).collect();
    let mut nonmin = vec![0x02, (r.len() + 1 + usize::from(r[0] & 0x80 != 0)) as u8, 0];
    if r[0] & 0x80 != 0 {
        nonmin.push(0);
    }
    nonmin.extend(&r);
    let s_int = &good[2 + good[3] as usize + 2..];
    let body = [nonmin, s_int.to_vec()].concat();
    let mut bad = vec![0x30, body.len() as u8];
    bad.extend(body);
    cases.push(("non-minimal r", bad));
    // A negative INTEGER.
    let mut neg = vec![0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x01];
    cases.push(("negative r", neg.clone()));
    neg[4] = 0x00;
    cases.push(("zero r", neg));
    cases.push(("not a sequence", [&[0x31u8][..], &good[1..]].concat()));
    cases.push(("empty", vec![]));
    cases.push(("raw r||s", sig.clone()));
    for (why, d) in cases {
        assert!(
            der_to_raw_low_s(d, pk.clone(), pre.clone()).is_err(),
            "{why}"
        );
    }
}

#[test]
fn proposal_digests_bind_what_the_phone_shows() {
    let mut offers = 0;
    for v in lines("proposal_digest_v1.jsonl") {
        let label = s(&v, "label");
        let attachment = v.get("attachment").map(|a| a.to_string());
        if let Some(a) = &attachment {
            assert_eq!(
                attachment_canonical_json(a.clone()).unwrap(),
                s(&v, "attachmentJson"),
                "{label}"
            );
            offers += 1;
        }
        let parts = ProposalParts {
            id: s(&v, "id").into(),
            kind: s(&v, "kind").into(),
            diff: v["diff"].as_str().map(Into::into),
            changed_files: serde_json::from_value(v["changedFiles"].clone()).unwrap(),
            repo_id: v["repoId"].as_str().map(Into::into),
            base_commit: v["baseCommit"].as_str().map(Into::into),
            attachment_json: attachment,
        };
        assert_eq!(
            proposal_digest(parts).unwrap(),
            s(&v, "diffDigest"),
            "{label}"
        );
    }
    assert!(offers >= 1);
}

#[test]
fn ask_digests_are_canonical() {
    let v: Value = serde_json::from_str(&read("ask_digest_v1.json")).unwrap();
    for c in v["cases"].as_array().unwrap() {
        assert_eq!(
            ask_digest(s(c, "askId").into(), s(c, "payload").as_bytes().to_vec()).unwrap(),
            s(c, "digest"),
            "{}",
            s(c, "name")
        );
    }
}

#[test]
fn real_authenticator_assertions_verify_locally() {
    use ligus_core::presence::{b64url, verify_create, Policy, PresenceAssertion};
    for (name, alg) in [
        ("none-es256", -7),
        ("packed-es256", -7),
        ("apple-es256", -7),
        ("packed-eddsa", -8),
    ] {
        let v: Value = serde_json::from_str(&read(&format!("presence/{name}.json"))).unwrap();
        let r = |k: &str| unhex(v["registration"][k].as_str().unwrap());
        let a = |k: &str| unhex(v["authentication"][k].as_str().unwrap());
        let create = PresenceAssertion {
            credential_id: b64url(&r("credential_id")),
            authenticator_data: b64url(&r("attestationObject")),
            client_data_json: b64url(&r("clientDataJSON")),
            signature: String::new(),
        };
        let policy = Policy {
            rp_id: "example.org",
            origins: &["https://example.org"],
            require_uv: false,
        };
        let (_, got_alg, pk) = verify_create(&create, &r("challenge"), &policy).unwrap();
        assert_eq!(got_alg, alg);
        let get = serde_json::json!({
            "credentialId": b64url(&r("credential_id")),
            "authenticatorData": b64url(&a("authenticatorData")),
            "clientDataJson": b64url(&a("clientDataJSON")),
            "signature": b64url(&a("signature")),
        })
        .to_string();
        let key = PasskeyPublicKey {
            alg,
            public_key: pk,
        };
        let origins = vec!["https://example.org".to_string()];
        check_assertion_locally(
            get.clone(),
            key.clone(),
            a("challenge"),
            "example.org".into(),
            origins.clone(),
            false,
        )
        .unwrap_or_else(|e| panic!("{name}: {e}"));
        let mut other = a("challenge");
        other[0] ^= 1;
        assert!(
            check_assertion_locally(
                get.clone(),
                key.clone(),
                other,
                "example.org".into(),
                origins.clone(),
                false
            )
            .is_err(),
            "{name}"
        );
        assert!(
            check_assertion_locally(get, key, a("challenge"), "ligus.ai".into(), origins, false)
                .is_err(),
            "{name}"
        );
    }
}

#[test]
fn display_names_clean_as_every_client_does() {
    let doc: Value = serde_json::from_str(
        &std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../ligus-proto/tests/vectors/display-names.json"
        ))
        .unwrap(),
    )
    .unwrap();
    for c in doc["cases"].as_array().unwrap() {
        assert_eq!(
            clean_display_name(s(c, "input").into()),
            s(c, "clean"),
            "{}",
            c["note"]
        );
        assert_eq!(
            name_skeleton(s(c, "input").into()),
            s(c, "skeleton"),
            "{}",
            c["note"]
        );
    }
}

#[test]
fn phone_labels_clamp_as_the_desktop_decodes() {
    let rows = lines("phone_label_clamp_v1.jsonl");
    assert!(rows.len() >= 500);
    for v in rows {
        let input = String::from_utf8(unhex(s(&v, "in"))).unwrap();
        let want = String::from_utf8(unhex(s(&v, "rust"))).unwrap();
        assert_eq!(clamp_label(input.clone()), want, "{input:?}");
        assert_eq!(
            clamp_label(want.clone()),
            want,
            "a clamped label is a fixed point"
        );
    }
}

fn offer_verdict(text: &str, now_ms: i64) -> String {
    match PhoneOffer::scan(text.into(), now_ms) {
        Ok(o) => {
            let f = o.fields();
            format!(
                "ok {} {} {} {}",
                f.workspace_id, f.desktop_device_id, f.exp, f.rid
            )
        }
        Err(e) => format!("refuse {}", refusal(e)),
    }
}

fn answer_verdict(offer: &str, text: &str, me: &str) -> String {
    // The answer is checked against an offer scanned on its own clock.
    let o = PhoneOffer::scan(offer.into(), 1_800_000_000_000).expect("the corpus offer scans");
    match o.check_answer(text.into(), me.into()) {
        Ok(EnrollVerdict::Mine { outcome }) => {
            format!("ok mine {}", format!("{outcome:?}").to_lowercase())
        }
        Ok(EnrollVerdict::AnotherPhone { outcome }) => {
            format!("ok another {}", format!("{outcome:?}").to_lowercase())
        }
        Err(e) => format!("refuse {}", refusal(e)),
    }
}

#[test]
fn enroll_offers_and_answers_read_as_the_core_does() {
    let mut modes = std::collections::BTreeMap::<String, usize>::new();
    for v in lines("differential/rust_parity_enroll_v1.jsonl") {
        let mode = s(&v, "mode").to_string();
        let got = match mode.as_str() {
            "offer" => offer_verdict(s(&v, "text"), v["nowMs"].as_i64().unwrap()),
            "answer" => answer_verdict(s(&v, "offer"), s(&v, "text"), s(&v, "phoneDeviceId")),
            _ => continue, // requests are the desktop's and the box's to check
        };
        assert_eq!(got, s(&v, "rust"), "case {}", v["id"]);
        *modes.entry(mode).or_default() += 1;
    }
    assert!(modes["offer"] >= 80 && modes["answer"] >= 80, "{modes:?}");
    for v in lines("phone_enroll_qr_v1.jsonl") {
        let label = s(&v, "label");
        match s(&v, "check") {
            "offer" => {
                let got =
                    match PhoneOffer::scan(s(&v, "offer").into(), v["nowMs"].as_i64().unwrap()) {
                        Ok(_) => "ok".to_string(),
                        Err(e) => refusal(e),
                    };
                assert_eq!(got, s(&v, "expect"), "{label}");
            }
            "answer" => {
                let got = answer_verdict(s(&v, "offer"), s(&v, "answer"), s(&v, "phoneDeviceId"));
                assert_eq!(
                    got.strip_prefix("refuse ").unwrap_or(&got),
                    s(&v, "expect"),
                    "{label}"
                );
            }
            _ => {}
        }
    }
}

/// The phone builds a request the desktop accepts: the bytes it signs are
/// the corpus's `signed`, and the request it encodes is the corpus's.
#[test]
fn enroll_requests_the_phone_builds_are_the_corpus_requests() {
    let mut n = 0;
    for file in ["phone_enroll_qr_v1.jsonl", "phone_enroll_req_v2.jsonl"] {
        for v in lines(file) {
            if !matches!(s(&v, "check"), "request" | "request2")
                || v.get("signed").is_none()
                || v.get("phoneSig").is_none()
                || s(&v, "expectDesktop") != "ok"
            {
                continue;
            }
            let label = s(&v, "label");
            let now = v["nowMs"].as_i64().unwrap();
            let offer = PhoneOffer::scan(s(&v, "offer").into(), now).unwrap();
            let previous = v
                .get("previousDeviceId")
                .and_then(Value::as_str)
                .map(String::from);
            let to_sign = offer
                .request_to_sign(s(&v, "phoneCode").into(), previous.clone())
                .unwrap();
            let signed = v["signed"].as_str().unwrap();
            let want_signed =
                if signed.len() % 2 == 0 && signed.bytes().all(|b| b.is_ascii_hexdigit()) {
                    unhex(signed)
                } else {
                    unb64(signed)
                };
            assert_eq!(to_sign, want_signed, "{label}");
            let sig_text = s(&v, "phoneSig");
            let sig = if sig_text.len() == 128 {
                unhex(sig_text)
            } else {
                unb64(sig_text)
            };
            assert_eq!(
                offer
                    .encode_request(s(&v, "phoneCode").into(), previous.clone(), sig.clone())
                    .unwrap(),
                s(&v, "request"),
                "{label}"
            );
            let mut bad = sig;
            bad[5] ^= 1;
            assert!(
                offer
                    .encode_request(s(&v, "phoneCode").into(), previous, bad)
                    .is_err(),
                "{label}: a signature that doesn't verify"
            );
            n += 1;
        }
    }
    assert!(n >= 4, "{n} requests");
}

/// The 240-case parity corpus the iPhone's port was pinned to (mutated
/// golden preimages and raw JSON, each with the core's answer): through the
/// shared core, every action and admission case gives that answer.
#[test]
fn parity_corpus_actions_and_admissions() {
    let mut n = 0;
    for v in lines("rust_parity_v1.jsonl") {
        let got = match s(&v, "mode") {
            "action" => {
                let confirmed = v["challenge"].as_str().map(|c| PresenceConfirmation {
                    challenge: unb64(c),
                    assertion_json: v
                        .get("assertion")
                        .filter(|a| !a.is_null())
                        .map(|a| a.to_string()),
                });
                match check_phone_action(
                    unb64(s(&v, "preimage")),
                    confirmed,
                    s(&v, "workspaceId").into(),
                    s(&v, "phoneDeviceId").into(),
                    s(&v, "accountId").into(),
                    v["action"].to_string(),
                ) {
                    Ok(c) => format!("ok {} {}", c.event_id, c.actor_id),
                    Err(CoreError::Invalid { what }) if what == "phone action" => {
                        "badaction".into()
                    }
                    Err(e) => format!("refuse {}", refusal(e)),
                }
            }
            "admission" => match check_admission(
                unb64(s(&v, "preimage")),
                unb64(s(&v, "challenge")),
                s(&v, "workspaceId").into(),
                s(&v, "phoneDeviceId").into(),
                v.get("deviceKey").and_then(Value::as_str).map(unb64),
            ) {
                Ok(t) => format!("ok {}", t.invite_id),
                Err(e) => format!("refuse {}", refusal(e)),
            },
            _ => continue,
        };
        assert_eq!(got, s(&v, "rust"), "case {}", v["id"]);
        n += 1;
    }
    assert!(n >= 100, "{n}");
}

#[test]
fn the_pairing_link_vector_parses_and_derives() {
    let t: Value = serde_json::from_str(
        &std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/relay-tunnel/vectors.json"
        ))
        .unwrap(),
    )
    .unwrap();
    let p = &t["pairing"];
    let offer = parse_pairing_link(s(p, "link").into(), false).unwrap();
    let direct = offer.direct.unwrap();
    assert_eq!(
        (direct.base_url.as_str(), direct.plain_http_allowed),
        ("http://100.101.102.104:8787", true)
    );
    let inv = offer.tunnel.unwrap();
    assert_eq!(inv.host_id, s(&t, "hostId"));
    assert_eq!(inv.relay_url, "https://relay.example.com");
    assert_eq!(inv.host_static, unb64(s(&t["keys"], "hostStaticPub")));
    let k = pairing_derive(inv.pairing_secret).unwrap();
    assert_eq!(
        (k.eid.as_str(), k.tag.as_str(), k.tag_hash.as_str()),
        (s(p, "eid"), s(p, "tag"), s(p, "tagHash"))
    );
    assert_eq!(k.psk, unhex(s(p, "pskHex")));
    assert!(matches!(
        parse_deep_link(s(p, "link").into(), false),
        Some(DeepLink::Pair { .. })
    ));
    // Each required v2 field, removed, is named.
    for field in ["hid", "hs", "relay", "ps", "exp"] {
        let link: String = s(p, "link")
            .split('&')
            .filter(|kv| !kv.starts_with(&format!("{field}=")))
            .collect::<Vec<_>>()
            .join("&");
        assert_eq!(
            parse_pairing_link(link, false),
            Err(PairingLinkError::Missing {
                param: field.into()
            }),
            "{field}"
        );
    }
    assert_eq!(
        parse_pairing_link(s(p, "link").replace("v=2", "v=3"), false),
        Err(PairingLinkError::UnsupportedVersion {
            version: "3".into()
        })
    );
}

#[test]
fn the_credential_vector_reads_for_its_phone_only() {
    let t: Value = serde_json::from_str(
        &std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/relay-tunnel/vectors.json"
        ))
        .unwrap(),
    )
    .unwrap();
    let token = s(&t["credential"], "token");
    let pk = unb64(s(&t["keys"], "phoneAuthPub"));
    let c = read_credential(
        token.into(),
        s(&t, "hostId").into(),
        pk.clone(),
        Some(s(&t, "pid").into()),
    )
    .unwrap();
    assert_eq!(
        (c.pid.as_str(), c.iat, c.exp),
        (s(&t, "pid"), 1_793_000_000, 1_800_776_000)
    );
    assert!(
        read_credential(token.into(), s(&t, "hostId").into(), vec![9u8; 32], None).is_err(),
        "another phone's key"
    );
    assert!(
        read_credential(
            token.into(),
            "AAAAAAAAAAAAAAAAAAAAAA".into(),
            pk.clone(),
            None
        )
        .is_err(),
        "another host"
    );
    assert!(
        read_credential(
            token.into(),
            s(&t, "hostId").into(),
            pk.clone(),
            Some("AAAAAAAAAAAAAAAAAAAAAA".into())
        )
        .is_err(),
        "another pid"
    );
    assert!(
        read_credential(format!("{token}="), s(&t, "hostId").into(), pk, None).is_err(),
        "padding"
    );
    assert!(credential_needs_renewal(c.iat, c.iat + 86_401));
    assert!(!credential_needs_renewal(c.iat, c.iat + 86_400));
}

#[test]
fn the_push_vector_opens_once_and_only_fresh() {
    let t: Value = serde_json::from_str(
        &std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/relay-tunnel/vectors.json"
        ))
        .unwrap(),
    )
    .unwrap();
    let key = unhex(s(&t["enrollment"], "pushKeyHex"));
    let (hid, pid) = (s(&t, "hostId").to_string(), s(&t, "pid").to_string());
    let ct = s(&t["push"], "ct").to_string();
    let ts = 1_793_000_100;
    let m = push_open(key.clone(), hid.clone(), pid.clone(), ct.clone(), ts, None).unwrap();
    assert_eq!(
        (m.seq, m.kind.as_str(), m.title.as_str(), m.body.as_str()),
        (1, "message.done", "coder", "Done: all tests pass")
    );
    assert_eq!(
        m.chat_id.as_deref(),
        Some("5b0e8c1e-2f39-4d55-9a57-0b7f6f3f1c11")
    );
    assert!(!m.preview);
    assert_eq!(
        push_open(
            key.clone(),
            hid.clone(),
            pid.clone(),
            ct.clone(),
            ts,
            Some(1)
        ),
        Err(PushOpenError::Replayed)
    );
    assert_eq!(
        push_open(
            key.clone(),
            hid.clone(),
            pid.clone(),
            ct.clone(),
            ts + 3601,
            None
        ),
        Err(PushOpenError::Stale)
    );
    assert!(push_open(
        key.clone(),
        hid.clone(),
        pid.clone(),
        ct.clone(),
        ts + 3600,
        None
    )
    .is_ok());
    assert_eq!(
        push_open(
            key.clone(),
            hid.clone(),
            "lg7S2X1oS18S3AUMgTzRgA".into(),
            ct.clone(),
            ts,
            None
        ),
        Err(PushOpenError::Authentication),
        "another pid's AD"
    );
    let mut raw = unb64(&ct);
    raw[20] ^= 1;
    assert_eq!(
        push_open(
            key.clone(),
            hid.clone(),
            pid.clone(),
            ligus_core::tunnel::b64u(&raw),
            ts,
            None
        ),
        Err(PushOpenError::Authentication)
    );
    assert_eq!(
        push_open(
            key[..31].to_vec(),
            hid.clone(),
            pid.clone(),
            ct.clone(),
            ts,
            None
        ),
        Err(PushOpenError::Malformed)
    );
    assert_eq!(
        push_open(key, hid, pid, format!("{ct}="), ts, None),
        Err(PushOpenError::Malformed)
    );
}

/// A checked action names its lamport (the phone's ledger), read from the
/// same bytes the box's parser read.
#[test]
fn checked_actions_carry_their_lamport() {
    for v in lines("phone_actions_v1.jsonl") {
        if s(&v, "expect") != "ok" {
            continue;
        }
        let pre = unb64(s(&v, "preimage"));
        let confirmed = v["challenge"].as_str().map(|c| PresenceConfirmation {
            challenge: unb64(c),
            assertion_json: v
                .get("assertion")
                .filter(|a| !a.is_null())
                .map(|a| a.to_string()),
        });
        let c = check_phone_action(
            pre.clone(),
            confirmed,
            s(&v, "workspaceId").into(),
            s(&v, "phoneDeviceId").into(),
            s(&v, "accountId").into(),
            v["action"].to_string(),
        )
        .unwrap();
        let p = ligus_core::phone_action::parse_phone_preimage(
            &pre,
            uuid::Uuid::parse_str(s(&v, "workspaceId")).unwrap(),
            uuid::Uuid::parse_str(s(&v, "phoneDeviceId")).unwrap(),
            None,
            c_presence(&v)
                .as_ref()
                .map(|(ch, a)| ligus_core::phone_action::Confirmed {
                    challenge: ch,
                    assertion: a.as_ref(),
                }),
        )
        .unwrap();
        assert_eq!(c.lamport, p.lamport, "{}", s(&v, "label"));
    }
}

fn c_presence(v: &Value) -> Option<([u8; 32], Option<ligus_core::presence::PresenceAssertion>)> {
    let ch: [u8; 32] = unb64(v["challenge"].as_str()?).try_into().ok()?;
    let a = v
        .get("assertion")
        .filter(|a| !a.is_null())
        .map(|a| serde_json::from_value(a.clone()).unwrap());
    Some((ch, a))
}
