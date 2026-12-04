# Quantum-safe key delivery: the hybrid seal and tunnel PSK (design note)

Status: design, implementation in progress. Target: the next minor release.
Ligus is short for *ligustica*, the Italian honeybee.

## Why

Everything Ligus syncs is encrypted with ChaCha20-Poly1305 under a 256-bit
workspace key. Symmetric encryption at that size is not threatened by a
quantum computer. **How the key reaches each device is:** it is sealed to the
device's X25519 key, and those sealed copies are stored on the relay. Anyone
who keeps a copy (the relay's operator, a backup, a breach) can open them
once X25519 falls to a large quantum computer, and with them every message
written under that key. This is "harvest now, decrypt later": the damage is
done when the copy is taken, not when it is opened.

The phone tunnel has the same shape: `Noise_IK_25519` sessions forwarded by
the relay can be recorded today and decrypted later.

The fix is a **hybrid**: X25519 *and* ML-KEM-768 (FIPS 203) together, so a
seal stays closed while either holds. Hybrid rather than ML-KEM alone because
lattice schemes are young: if a weakness is found in ML-KEM, X25519 still
protects the seal against everyone without a quantum computer.

Signatures (Ed25519 device and account keys, passkeys, SSH signatures on
identity links) are out of scope: a recorded signature can't be forged later,
so they don't share the harvest problem. They are revisited when the
platforms (WebAuthn, CryptoKit, OpenSSH) offer post-quantum signatures.

## 1. What exists today (code-verified, `origin/main` at `8815b2030`)

**The seal (v1)**, `ligus_core::e2ee::{seal, open}` (`crates/ligus-core/src/e2ee.rs`):
ephemeral X25519, ECDH with the recipient's static X25519 key,
`HKDF-SHA256(salt = eph_pub ‖ recipient_pub, info = "hive-workspace-key-seal-v1")`
→ ChaCha20-Poly1305 key and nonce. Wire: `SealedBlob { ephemeralPublic, ciphertext }`.

**Each device's X25519 key** comes from a 32-byte seed in the device's secret
store (`identity_store.rs:356`) and is published on the workspace config log
as `DeviceKeyAgreementPublished { device_id, ka_public }` (32 bytes, checked
by `authz::ka_publication_ok`).

**What is sealed with it, and where the recipient key comes from:**

| Site | Sealed | Recipient key from | Stored |
|---|---|---|---|
| Key rotation (`WorkspaceKeyRotation::seal_for_devices`, `relay_client.rs`) | the new workspace key | the config log's `ka_keys` | relay, for as long as the log is kept |
| Box admission (`box_admission.rs:120`) | a workspace invite (carries the key) | the box's signed join request | relay mailbox |
| Computer link (`computer_link.rs:349`) | a grant (carries the key) | the new computer's signed request | relay mailbox |
| DM invites, held copy (`dm_delivery.rs:368`) | a workspace invite | this device's own key | this device's secret store (never the relay) |
| Contacts drop box (`contacts.rs:513`, used by DM delivery) | a DM invite | the shared config logs' keys (`co_members`), never the record's | relay |
| Approval mailbox (`approval_mailbox/envelope.rs:248`) | code-match messages and the grant | the request (`Box`/`Computer`) or an exchange's ephemeral key | relay mailbox |

**The phones never hold the workspace key.** The iPhone app uses X25519 for
the tunnel (Noise) and for approval-mailbox messages only. So the hybrid seal
is Rust-only (desktop, `ligus serve`, workers, CLI all use `ligus-core`); the
phones change only for the tunnel (section 4).

**The tunnel** (`docs/relay-tunnel.md` §7): sessions are
`Noise_IK_25519_ChaChaPoly_SHA256`; enrollment is `Noise_IKpsk1_…` with
`psk = HKDF(ps, "noise-psk")` from the pairing secret `ps`, which travels only
in the QR code. Both sides keep `push_key = HKDF(h_enroll, "push-key", 32)`
(§14), where `h_enroll` is the enrollment handshake hash.

## 2. The hybrid seal (v2)

### 2.1 The recipient's hybrid key

Each device keeps a second secret, an **independent random 32-byte ML-KEM
seed**, in the identity vault: `kapq:<device>` for the CLI and `ligus serve`,
`kapq:desktop` for the desktop (keyed by the install, like its X25519 seed). Not a desktop settings secret: an
older build prunes a settings secret it doesn't know when it saves, so a
rollback would silently replace the seed. A device set up before this change
gets one the first time it starts with it, created only if absent (the file
vault uses create-new), so two processes starting together agree on one.

```text
(d ‖ z)  = HKDF-SHA256(ikm = mlkem_seed, salt = "", info = "ligus-mlkem768-seed-v1", L = 64)
(ek, dk) = ML-KEM-768.KeyGen_internal(d, z)          FIPS 203 §6.1; ek is 1184 bytes
```

**Never derive the ML-KEM key from the X25519 seed.** A first draft did, to
avoid storing a new secret, and review showed it worthless: solving the
X25519 key's discrete log (what a quantum computer does) gives the clamped
scalar, which is the seed up to its 5 clamped bits, so 32 guesses rederive
the ML-KEM key and open every recorded v2 seal. The two halves of a hybrid
must not share a secret. `hybrid_tests::an_x25519_break_gives_nothing_on_mlkem`
keeps that from coming back. (Nothing derived that way was ever published.)

A stolen device still loses both halves; the hybrid defends recorded data
against an attacker who can break X25519 or ML-KEM, not against theft.

### 2.2 Publication

A new config-log event, additive (an older build decodes it as `Unknown` and
keeps sealing v1):

```text
DeviceHybridKeyPublished { device_id, ka_public (32), mlkem_public (1184, base64url) }
```

The fold accepts it on the workspace config log, signed by the device it
names, from a certified signer, with exact lengths, and **only if `ka_public`
equals that device's current `DeviceKeyAgreementPublished` key**, so one
publication binds both halves. The fold keeps `pq_keys: device → mlkem_public`.
A device publishes it once, the first time it runs a build with this change.

### 2.3 Seal and open

```text
seal(recipient = (pk_x, ek), plaintext):
  e ← random X25519;     eph_pub = X25519(e, 9)
  ss_x = X25519(e, pk_x)                     reject all-zero (low-order point)
  (ct_m, ss_m) = ML-KEM-768.Encaps(ek)       ct_m is 1088 bytes
  okm = HKDF-SHA256(ikm  = ss_m ‖ ss_x,
                    salt = eph_pub ‖ pk_x ‖ SHA-256(ek) ‖ SHA-256(ct_m),
                    info = "ligus-hybrid-seal-v2", L = 44)
  key = okm[0..32], nonce = okm[32..44]
  ct  = ChaCha20-Poly1305(key, nonce, plaintext, ad = "")
  → SealedBlob { ephemeralPublic: eph_pub, mlkemCiphertext: b64u(ct_m), ciphertext: ct }
```

A blob with `mlkemCiphertext` is v2; a v1 blob has no such field and
serializes exactly as before, so v1 blobs inside signed rotations keep their
bytes. `open` with `(x25519 seed, dk)` recomputes the same. The combiner follows
X-Wing's shape (both shared secrets plus the X25519 transcript), and binds
the ML-KEM key and ciphertext too: they cost nothing to hash. A fresh key per
seal makes the derived nonce safe, as in v1.

**No fallback inside a blob.** A v2 blob is opened only as v2; a damaged or
forged v2 blob is "not for me", never retried as v1. A v1 build that receives
a v2 blob fails the AEAD and reports "not for me", which is why senders seal
v2 only to recipients that published a hybrid key (2.4).

**Compact form** (the approval mailbox's `b64u(…)` strings): v1 is
`b64u(eph_pub(32) ‖ ct)`; v2 is `"2." + b64u(eph_pub(32) ‖ ct_m(1088) ‖ ct)`.
A `.` never occurs in base64url, so the two can't be confused.

### 2.4 Who gets which seal

- A recipient with a hybrid key in the fold (or in the signed request it sent,
  for one-shot channels) gets **v2**.
- Otherwise **v1**, unless the workspace requires post-quantum seals (2.5).

One-shot requests (box join request, computer link request) gain two
optional fields, `mlkem_public` and `mlkem_signature`: Ed25519 by the
requesting device's key over `"ligus-mlkem-binding-v1\0" ‖ device_id ‖
len‖ka_public ‖ len‖mlkem_public` (`hybrid_binding.rs`). The fingerprint,
the request's own signature and its digest are unchanged, so older desktops
read and verify new requests and both sides show the same fingerprint across
versions. A key without its binding, or a binding without its key, is
refused; swapping in another ML-KEM key needs an Ed25519 forgery **today**,
which a harvest-now attacker doesn't have.

Removing both fields is still possible on the paste path (a request carried
by a person or a chat): the request then looks like an older build's and is
sealed v1. Through the approval mailbox it isn't, since the mailbox request
signs the whole code with the device key. A requester that offered an ML-KEM
key and gets a v1 seal back logs a warning (an older approver, or an altered
request); phase 4 refuses such requests in a workspace that requires
quantum-safe delivery, and the approver's dialog should show whether a
request carries a quantum-safe key.

DM invites are sealed per device to the keys on the **shared config logs**
(`directory_trust::co_members`), which carry each device's
`DeviceHybridKeyPublished`; a device's hybrid key on any shared log counts,
since it publishes on each log separately. Contact records stay X25519-only:
drops never seal to a record's keys, and `directory_trust::plan` drops any
ML-KEM key it can't vouch for. The held copy of a DM invite stays sealed
X25519-only to the device itself: it lives in the local secret store next to
both seeds and never reaches a relay, and a hybrid seal there would only make
it unreadable when the ML-KEM seed can't be loaded.

**DM invites, decided in phase 4:** a DM is a fresh workspace with no
"require" setting of its own, so its invite is sealed hybrid to every
recipient device with a hybrid key and X25519-only to one on an older Ligus,
as rotations are without the setting. A relay can't make this device forget a
hybrid key it has seen: the local event store keeps every publication it
ingested, and `co_members` reads that store, so a stale view only matters for
a publication this device never received at all, which no local memory could
fix either.

### 2.5 Requiring it, and the rotation that makes it count

A classical seal of the **current** key undoes the hybrid for everything
under that key. So protection only starts with a key no classical seal ever
carried. A workspace setting, **Require quantum-safe key delivery**
(`PostQuantumSealsRequired { on }`, config log, Admin with a passkey like
other key settings):

1. Turning it on is refused while any device in the roster lacks a hybrid
   key; the dialog names them ("update or remove: Ana's old laptop").
2. Turning it on **rotates the workspace key in the same step**; the new
   epoch is sealed v2 only.
3. From then on every seal site refuses a recipient without a hybrid key:
   rotations leave such a device out (it gets the key again once it
   publishes a hybrid key and the next rotation runs), and box admissions
   (desktop, CLI and phone-approved alike, `check_pq_admission`) and
   computer links (`computer_link_checks`) refuse a request without
   `mlkem_public` with "update it, then ask again". A bearer admission (no
   request, for Kubernetes) is still allowed: that code goes to a person, not
   through the relay.

The fold enforces step 1 (`PostQuantumSealsRequired { on: true }` is denied
while `RosterState::pq_gaps` is non-empty, so every device agrees); steps 2
and 3 are what the issuing device does (`ChatService::set_pq_required`). An
older build ignores the event; it can't be in the roster when the setting is
turned on, and if a device is rolled back afterwards, new rotations leave it
out.

Without the setting, seals are hybrid wherever the recipient allows, and the
desktop's Devices & keys page shows which devices still receive classical
seals. History before the rotation stays readable to anyone who already
harvested a classical seal of its key; nothing can change that after the
fact.

## 3. Ordering and compatibility

- Additive everywhere: older builds ignore the new event and fields and keep
  working, sealing v1. Nothing renames a wire id.
- A mixed workspace (some devices on an older build) works; only the setting
  in 2.5 waits for every device.
- **No downgrade after a device publishes its hybrid key.** From then on
  rotations seal to it hybrid, and an older build on that device can't open
  them; it stays locked out of new epochs until it runs a current build
  again. Release notes and the Kubernetes upgrade notes say so (pods can be
  rolled back to an older image). If a device does lose its ML-KEM seed, it
  logs a warning when it publishes the new key, and an Admin's next rotation
  reaches it again.
- A device whose published X25519 key nothing can seal to (a low-order point)
  is left out of a rotation, with a warning, rather than blocking it.
- The phones are unaffected by section 2.
- **Kubernetes.** Serve and worker pods keep their seeds through the
  `K8sSecretFile` backend (owner-only files on the pod's PVC), so the ML-KEM
  seed needs no chart, RBAC or Secret change. Two things for the deploy docs:
  the `ligus` image isn't published, so whoever runs the cluster rebuilds it
  and rolls the pods **before** turning on the setting in 2.5 (it refuses
  while a pod lacks a hybrid key, and names it); and a pod that loses its
  PVC comes back with new keys and can't read anything sealed after the last
  rotation until another rotation includes it. The workspace Secret's `key`
  (the epoch-0 passphrase) reaches the cluster from a person, not through the
  relay, so it isn't harvestable there; after the rotation in 2.5 it opens
  only what came before.

## 4. The tunnel: a session PSK from enrollment

Sessions become `Noise_IKpsk2_25519_ChaChaPoly_SHA256` with

```text
session_psk = HKDF-SHA256(ikm = push_key, salt = "hive-tunnel/1", info = "ligus-tunnel-session-psk-v1", L = 32)
```

(the tunnel's own HKDF, whose salt is the protocol label on both ends:
`relay-tunnel.md` §2). `push_key` comes from the enrollment handshake, which
mixed in the pairing secret that never crossed the network, so a recording of
the enrollment and every later session gives a quantum attacker nothing:
each session key depends on the PSK. Already-paired phones derive it from the
push key they already store, **with no re-pairing**. (This is the same idea as
WireGuard's optional pre-shared key.) Noise's X25519 still authenticates both
ends. The PSK is mixed in at the end of msg2 (`psk2`), so the host reads msg1,
learns which phone it is from its static key, and only then sets that
phone's PSK.

**Choosing the pattern without a downgrade (as built).** No relay change and
no flag in the connect request: the protocol name is hashed first, so an `IK`
msg1 never reads as `IKpsk2`, and the host trial-reads msg1 as `IKpsk2`, then
as `IK`.

- In an `IK` session the host's msg2 payload is `{"v":1,"psk2":true}`.
  It is inside the handshake, so nobody in the path can strip it. A phone
  that reads it closes that session unused, opens one with the PSK at once,
  and keeps the fact in its stored pairing. From then on it opens only
  `IKpsk2` with that host. Phones that parse msg2 strictly don't exist: the
  iOS and Android session paths read only the handshake, and the extra key
  is ignored.
- The host records per phone (`PhoneRecord.session_psk`, written before
  msg2 goes out) that the phone completed an `IKpsk2` handshake. From then
  on an `IK` session from it is a downgrade: the host still sends msg2,
  `{"v":1,"psk2":true,"required":true}`, then closes before any transport
  message, on the relay path and the direct path alike. Nothing crosses
  `IK`, and a phone that lost the fact (msg2 lost after the mark, a check
  transport that kept nothing) learns it again instead of being locked out.
  The phone keeps the fact per pairing (host and pid) the moment it reads
  the announcement, before its second handshake, in storage every transport
  shares, and in the stored pairing.
- The PSK is as safe as the pairing secret: shown as a QR code and scanned
  on the spot, it never crosses a network. A pairing link sent over a
  classical channel (a remote terminal, chat) could be recorded with it.
- A phone record without a push key can't use the PSK; such a phone
  re-pairs.
- Every request on the tunnel carries `TunnelPeer.quantum_safe`: true for
  `IKpsk2` sessions and for enrollment (`IKpsk1`). Where the workspace
  requires quantum-safe delivery (2.5), `ligus serve` refuses every secret
  (invites and admission codes carrying the workspace key, tokens) to a
  session that isn't quantum-safe, and asks for an app update.

Golden vector: `docs/relay-tunnel/vectors.json` `sessionPsk2`, generated by
the Go `flynn/noise` generator (`docs/relay-tunnel/gen`) and checked by the
Rust host and the iOS app.

Enrollment (`IKpsk1` from the pairing secret) is already safe against a
recording and doesn't change. The E3b provisional enrollment
(`relay-tunnel.md` §7.2.1) uses the same `IKpsk1` with the pairing secret.

## 5. Not in this change

- **TLS to the relay.** The Rust clients use rustls with the `ring` provider,
  which can't negotiate `X25519MLKEM768`. TLS here carries end-to-end
  encrypted content, relay access tokens and metadata; moving to a provider
  with hybrid key exchange (`aws-lc-rs`, or `rustls-post-quantum`) is a
  separate change with its own build-size and platform trade-offs.
- **Signatures**, see "Why".

- **The epoch-0 key.** Every workspace's first key is
  `Argon2id(passphrase)` (`keyring.rs`, `derive_workspace_key`) with one fixed
  salt for all workspaces and light parameters (19 MiB, 2 passes). Fine for
  the random passphrases invites and the chart's examples generate, and not a
  quantum concern; weak only if a person can choose a short passphrase. A
  separate item.

## 5.1 Library

ML-KEM-768 from `libcrux-ml-kem` (Cryspen): formally verified for
correctness, panic freedom and secret independence, and the implementation
behind OpenSSH's `mlkem768x25519-sha256`. RustCrypto's `x-wing` crate
implements an older X-Wing draft, so this design uses its own combiner over
final FIPS 203 rather than depend on a draft.

## 5.2 Checked during phase 2

- **Signed rotations read by older builds: fine.** Envelopes are verified over
  the bytes received (`envelope_wire.rs`), so a rotation with v2 entries
  verifies on an older build, which opens its own v1 entry and ignores the
  rest.
- **Size.** The ML-KEM fields are base64url strings on the wire (a 1088-byte
  ciphertext is about 1.45 KB instead of about 4 KB as a number array), so a
  rotation grows by about 1.5 KB per hybrid recipient.
- `approval_mailbox::more::expand` caps a grant at `MAX_CODE_LEN`; a v2 grant
  is about 1.1 KB longer (phase 3).

## 6. Tests

- Golden vectors `crates/ligus-core/tests/golden/hybrid_seal_v2.jsonl`:
  seeds → keys; fixed randomness → `eph_pub`, `ct_m`, `ct` and plaintext, so
  any other implementation can check itself byte for byte. The combiner is
  recomputed from those bytes with independent code (RustCrypto's ML-KEM, a
  hand-written HKDF), and libcrux is checked against RustCrypto for key
  generation and decapsulation.
- Round trip; wrong recipient; each of `eph_pub`, `ct_m`, `ct` tampered;
  low-order X25519 point; v2 blob to a v1-only opener; truncated compact form.
- Fold: publication by another device, wrong lengths, `ka_public` not the
  current key, off the config log; all refused.
- Required setting: refused with a classical device in the roster; turning it
  on rotates; a v1 recipient is then refused at every seal site.
- Tunnel: psk2 interop vectors for the iPhone app; IK refused after a psk2
  session from the same phone.

## 7. Phases

1. **Primitive**: hybrid keygen, seal/open, compact form, golden vectors.
2. **Publication and rotation**: the event, the fold, sealing rotations v2.
3. **One-shot channels**: admission, computer link, DM invite drops,
   approval-mailbox grants (done; see 2.4 for what stays open).
4. **The setting** and its rotation; the device marker (done: Settings →
   Passkeys & keys, and "update for quantum-safe keys" under My devices).
5. **Tunnel PSK**: host (`ligus serve`) and the iPhone app (done, see 4);
   Android when its work resumes (until then it keeps plain `IK`, and is
   refused secrets where the setting is on).

Phases 1–4 ship together; a release with only some of them is still better
than today but must not claim protection before phase 4.
