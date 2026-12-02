# `ligus serve` HTTP API

`ligus serve` exposes a small JSON + Server-Sent Events API under `/v1/`.
The phone app is its main client, but any client can use it. This page lists
every route in 0.2.0, checked against the router in
`crates/ligus-cli/src/serve/api.rs`. The contract the phone implements is in
[`docs/ios-app.md`](https://github.com/langstroth-ai/ligus/blob/main/docs/ios-app.md).

## Reaching the API

There are two ways in, and both reach the same router:

| Path | Transport | Authentication |
|---|---|---|
| **Direct** | plain HTTP to `LIGUS_SERVE_LISTEN` (default `127.0.0.1:8787`) | `Authorization: Bearer <token>`: the phones' token in `<data dir>/serve.token` (or `LIGUS_SERVE_TOKEN_FILE`), one for every direct-path phone, or the **operator token** in `<data dir>/serve.operator.token`. Both are 64 hex characters, created 0600 at first start, compared in constant time |
| **Relay tunnel** | the phone's Noise session through the relay (`hive-tunnel/1`) | the phone's own paired key and `hpc1` credential. Any `Authorization` header is stripped. Each request re-checks that the phone isn't revoked |
| **Provisional tunnel** (0.1.1) | a Noise session through the relay for a phone that isn't certified yet (`relay-tunnel.md` §7.2.1) | the box's pairing secret and the phone's own device key, proved at enrollment. Reaches only the three [Add a phone](#phone-enroll) routes, for at most 5 minutes; everything else is 404 |

- Only `GET /v1/health` answers without a token.
- **Two bearer tokens.** `serve.token` goes to phones (in the pairing link,
  and over the tunnel from `GET /v1/tunnel/direct`). `serve.operator.token`
  is for the person at the box (curl, scripts) and is never in a pairing
  link or a tunnel answer. Both reach every route a phone uses. Only the
  operator token, and only on a **loopback** listener, counts as the box
  owner ([Owner](#workspace-repositories) routes) and as a secure channel
  (invite codes, admission codes, code-host tokens, `GET /v1/me` on
  loopback). A reverse proxy on the same host (TLS for the phones) puts
  every phone on loopback too, which is why the phones' token never counts.
  Off loopback neither token does; use the tunnel. Where this page says
  *tunnel or loopback only*, loopback means the operator token on a
  loopback listener; anything else gets the route's 403. Replace the operator
  token by writing a new one (`openssl rand -hex 32`) into the file; the
  server re-reads it within 2 s.
- A missing or wrong token is `401 {"error":"missing or invalid bearer token"}`;
  a revoked phone gets `401` "this phone's pairing was revoked".
- There are no per-route roles at the HTTP layer. Writes run as the **box's
  identity** and are checked against its roster role, like any other device:
  a forbidden write is `403 {"error":"unauthorized: …"}`. Repo-changing routes
  need Contributor or above. A box that is revoked, or waiting for owner
  approval, can't write.
- All errors are JSON: `{"error": "…"}`.
- A 500 answers `{"error": "internal error: see the box's log"}`; what went
  wrong is in the log, never in the answer.
- No TLS on the listener, no CORS headers, no general rate limit. Keep the
  listener on loopback, LAN or tailnet (the bind guard enforces this; see
  [Bind address](#bind-address)), or use the relay tunnel.

## Routes

### Health

| Method + path | Notes |
|---|---|
| `GET /v1/health` | `{"ok":true,"version":"0.2.0"}`. With a valid token it adds `workspace`, `deviceLabel` and `identity` (`mode`: `owner`, `member`, `pending` or `revoked`; `actorId`, `displayName`, `deviceFingerprint`) |

```console
$ curl -s http://127.0.0.1:8787/v1/health
{"ok":true,"version":"0.2.0"}
$ curl -s http://127.0.0.1:8787/v1/health -H "Authorization: Bearer $(cat ~/.ligus/serve.operator.token)"
{"deviceLabel":"home-box","identity":{"actorId":"db65…","deviceFingerprint":"DFD0-62BD-5D2F-9A41-07CE","displayName":"home-box","mode":"member"},"ok":true,"version":"0.2.0","workspace":"acme"}
```

### Who am I {#me}

The phone's setup in one call: after [Add your phone](../../ligus/features/phone-app.md#add-this-phone)
and pairing, the app asks the box who it is and needs nothing typed in.
Through the relay tunnel, or with the operator token on a loopback listener
(anything else, the phones' token on loopback included, answers
`403 {"error":"secure_channel_required"}`).

| Method + path | Request | Notes |
|---|---|---|
| `GET /v1/me` | through the tunnel: nothing (the phone is the workspace device its pairing proved; a `deviceId` in the query is ignored). On loopback, with the operator token: `?deviceId=<uuid>` | `{workspaceId, room, workspaceName, configLogId, device: {id, fingerprint, tier: "phone", label}, account: {id, memberId, displayName, role, consented}, capabilities, rpId, origins}`. `device.label` is the phone's synced name; `capabilities.phoneConsent: 1` means the box takes the phone's enrollment statement (`POST /v1/phone-consent`), and `capabilities.phoneLabel: 1` (only on workspaces whose rules let a phone name itself, rules 4) that the phone can rename itself (`POST /v1/phone-label/*`, below). `configLogId` is the workspace config log's session id; `role` is the person's (`owner`, `admin`, `contributor`, `viewer`), which caps the phone; `rpId` and `origins` are the passkey relying party every presence ceremony uses. `403 {"error":"device_not_certified","message"}` when the box doesn't know the device as a certified phone of a member yet (certify it on the desktop, let the box sync); `400 {"error":"device_id_required"}` on loopback without `deviceId` |

```console
$ curl -s "http://127.0.0.1:8787/v1/me?deviceId=6f1c…" -H "Authorization: Bearer $(cat ~/.ligus/serve.operator.token)"
{"account":{"displayName":"Ana","id":"0b6e…","memberId":"0b6e…","role":"owner"},"configLogId":"9d2a…","device":{"fingerprint":"3F1A-9C0B-77D2-E804-5B6A","id":"6f1c…","tier":"phone"},"origins":["https://ligus.ai"],"room":"acme","rpId":"ligus.ai","workspaceId":"c41e…","workspaceName":""}
```

A pairing refused because the phone isn't certified yet closes with the
WebSocket code `4040` and reason `device_not_certified` (see
[`docs/relay-tunnel.md`](https://github.com/langstroth-ai/ligus/blob/main/docs/relay-tunnel.md)
§12, "Host enrollment refusals"; the others are `4041 device_revoked`,
`4042 device_claim_invalid` and, for a provisional connection (0.1.1),
`4043 provisional_busy`).

### Set up {#setup}

The phone's **Health** checklist: the same
[Set up Ligus](../../ligus/features/set-up-ligus.md) rows as the desktop, `ligus
setup` and lt, for the person behind the calling phone (never the box's own).
"This device" is the phone; push comes from this box's pairing of it.

| Method + path | Request | Notes |
|---|---|---|
| `GET /v1/setup` | nothing | `{schema: "ligus.setup.v1", rows: [{id, title, state, detail, action?: {id, label}}], cleanup: [{key, kind, id, label, detail, action: {id, label, passkey, confirm}}]}`. `state` is `done`, `notSetUp` or `attention`. The box reports its own build in the Box row. `403 {"error":"unresolved"}` for a phone this box can't place as a person (the shared direct-path token among them); the operator gets `400 {"error":"not_a_phone"}` (its checklist is `ligus setup`) |

### Chats and people

| Method + path | Request | Notes |
|---|---|---|
| `GET /v1/chats` | | newest first, with unread counts |
| `POST /v1/chats` | `{title?}` | filed under the first non-archived channel |
| `GET /v1/chats/:id/messages` | `?after=<msgId>&limit=` (default 100, 1 to 1000) | also advances this box's read mark |
| `POST /v1/chats/:id/messages` | `{body}` | with `LIGUS_SERVE_DEFAULT_AGENT`, a message that mentions nobody gets `@agent` prepended |
| `POST /v1/chats/:id/typing` | `{typing}` | the phone is (or stopped) typing in this chat; see [Typing](#typing). Answers `{ok, published}` |
| `GET /v1/chats/:id/typing` | | `{chatId, typing: [{actorId, name}]}`: who else is typing there now |
| `GET /v1/chats/:id/details` | | the desktop's right-hand panel, read-only |
| `GET /v1/people` | | human roster with roles and avatars; each person's `accountId`, `safetyCode`, `keyConflict`, `lookAlike`, `devices`, `links` and `dmChatId` (see [Identity](#identity-safety-codes-invites-and-dms)) |
| `GET /v1/channels` | | channel tree in sidebar order |
| `GET /v1/agents` | | agents with runtime and host labels, and `ownerActorId` when the agent has an owner (who, besides the box's person, may grant its permission requests) |
| `PUT /v1/agents/:id/host` | `{hostId}` (`""` = the owner's device) | moves an agent to another host: an Admin's act, so a box (a service member, at most Contributor) is refused; rebind from the desktop |
| `GET /v1/hosts` | | hosts, with `isThis` and `online` |
| `GET /v1/guards` | | Guarded mode (`dearth`), pending members, locked chats (`lockedChats: [{chatId, chatTitle, signals: [{signal, detail, raisedAt, messageId?, raiseEventId}]}]`; a lockdown clear names each signal by its `raiseEventId`), coordinator lease. Read-only |

A message object carries `id`, `chatId`, `author`, `role`, `body`,
`createdAt` and `streaming`; `agentId` on a named agent's reply; `actorId`
on a person's message; and on a primary `@ligus` reply, `responderName` (whose
ligus answered) and, when it was this box or another device of the account the
box writes as, `responderDevice`: `this` or `mine` (absent otherwise; the
phone then says "<name>'s device"). Both are left out when unset.

A finished reply carries `outcome`: `{status, harness, model, host}`, where
`status` is `ok`, `failed` or `canceled` and `host` the label of the host that
ran it (`this box` for this one); absent while it streams and on replies from
older builds. On the requesting person's own message whose turn doesn't run
yet, `GET /v1/chats/:id/messages` adds `route`: `{state, reason, text, host,
since, runHere, useClaudeCode}`. `state` is `queued`, `hostGone` or
`unrunnable`; `reason` is `waiting`, `offline`, `removed`, `revoked`, `left`,
`sourceNotOffered`, `modelNotOffered`, `notAllowedOnHost`, `ownerGone` or
`noKeyHere`; `text` is the one line to show. A phone runs nothing, so
`runHere` and `useClaudeCode` are always false there. A request the box can't
place on a person gets no `route`.

#### Typing {#typing}

The phone sends `POST /v1/chats/:id/typing {"typing": true}` about every
2.5 s while you edit a non-empty draft, and `{"typing": false}` when you send,
clear the draft, leave the chat or background the app. The box publishes a
presence beat for that chat to the chat's own relay room (the workspace's, or
only that DM's room for a DM), sealed under the workspace key, under the box's own identity (its
[service member](../ops/serve-box.md)), as its messages are. The beat says only
who is typing in which chat, never what.

- Same bearer or tunnel auth as every route; a chat the box can't see is 404.
- Throttled: a `true` within 3 s of the last publish only refreshes the
  expiry (`published: false`); a `false` publishes at once. More than 30
  requests in 10 s answer 429.
- Expiry: with no ping for 6 s the box publishes "stopped" itself, and
  readers drop a beat older than 8 s.
- A DM still waiting for its founder answers `409 waiting_for_founder`, like
  posting a message.

### Identity: safety codes, invites and DMs

What the box knows about people comes from the config logs it holds with a
founder pin; names are cleaned (bidi, zero-width and control characters
removed) and never an identifier: the safety code is.

Invite codes carry the workspace passphrase and epoch keys (a DM's room key),
so they move **through the tunnel, or to the operator token on a loopback
bind, only**, like code-host tokens. Anything else answers 403 with a message
to show: `POST /v1/invites`, `presence/prepare {action: "invite"}` (and its
`commit` when prepared elsewhere), `inspect`, `join`, and a `POST /v1/dms`
that founds a DM. Listing, opening a kept DM and the pending routes (codes
stay on the box) work on any path. The phone app sends these calls through
the tunnel when the host is paired with remote access.

| Method + path | Request | Notes |
|---|---|---|
| `GET /v1/profile` | | the box's account, its `safetyCode`, `holdsAccountKey`, `canFoundDm` and its contacts status |
| `GET /v1/people/:account/links` | | a co-member's (or the box's own) linked-identity chips with the status this box cached; never asks a forge; 404 for anyone else |
| `POST /v1/invites` | `{}` | a single-use invite link to the workspace, founder-signed when the box is the founder's. Admin; needs presence (`presence/prepare {action: "invite"}`) |
| `POST /v1/invites/inspect` | `{code}` | who it is from: `trust` `known`, `claimed`, `mismatch`, `unknown` or `none`, the founder's safety code, and whether this box can take it |
| `POST /v1/invites/join` | `{code, confirmSafetyCode}` | DM invites only (a box serves one workspace); an unsigned DM invite is refused; a stranger's needs `confirmSafetyCode`; the relay must be the box's own or public https, and behind a proxy its name must resolve to public addresses on the box (checked again before each use) |
| `GET /v1/invites/pending` | | invites in the box's contact drop box (relay v0.3); the codes stay on the box |
| `POST /v1/invites/pending/accept` | `{relay, seq, confirmSafetyCode}` | |
| `POST /v1/invites/pending/dismiss` | `{relay, seq}` | |
| `GET /v1/dms` | | the box's direct messages (one kept per person; simultaneous opens archived); a row whose invite is held carries `inviteDelivery` |
| `POST /v1/dms` | `{accountId}` | opens or founds a DM with a co-member; the signed invite is dropped into their contact box (`delivered`), or, when their contact id isn't known yet, held and delivered once it is (`delivered: false, pending: true, inviteDelivery`); `invite` is returned to share either way. Not on a box acting for its owner |
| `GET /v1/dms/:workspaceId/invite` | | `{invite, inviteDelivery}`: a held invite's link, to share by hand while it waits. Tunnel or loopback only; 410 once it is no longer held |
| `POST /v1/dms/:workspaceId/invite/confirm` | `{safetyCode}` | after the unverified-recipient warning (`inviteDelivery.state: "warning"`), deliver to their current verified devices. `safetyCode` is the code you showed and compared; 409 unless it is still theirs (their key changed again since) |
| `DELETE /v1/dms/:workspaceId/invite` | | stop waiting; the held copy is forgotten |
| `GET /v1/chats/:id/founder` | | `{waiting, founderName?}`: sends wait for the founder's signed founding (a send answers 409 `waiting_for_founder`) |

`inviteDelivery` is `{state, pending, delivered, deliveredAt, expiresAt,
warning}`. `state` is `waiting` (no contact id yet, or retrying after a
failed drop), `warning` (their keys changed since the DM was opened: held
until confirmed), `sending`, `delivered`, `joined` (they joined from a link
you shared), `expired` (7 days), `dismissed` or `failed`. A change is also
sent on the event stream as `dm.invite` `{workspaceId, inviteDelivery}`,
followed by `dms.changed`.

A DM's chat is listed by `GET /v1/chats` with a `dm` object and takes
messages through `/v1/chats/:id/messages`; agents never run there and its
messages never push.

### Add a phone {#phone-enroll}

New in 0.1.1. The box's side of [Add your phone](../../ligus/features/phone-app.md#add-this-phone):
the desktop shows a QR code (`ligusenroll1:`), the phone scans it and sends
its request here, and the box passes it to the desktop on the relay's
presence channel, sealed under the workspace key and signed by the box's
device key. The box writes nothing to any log and can't certify a phone: the
desktop certifies it with its person's passkey, exactly as the paste flow
does. The QR's secret never reaches the box, so the box can check the
phone's signature but not the request's MAC; the desktop checks both.

Who may call: a phone on a [provisional tunnel](#reaching-the-api) (only for
the device it proved), a paired tunnel phone (only for its pairing's
device), the phones' token and the operator token (for the request's own
device). Nothing these routes return is secret.

| Method + path | Request | Notes |
|---|---|---|
| `POST /v1/phone-enroll/check` | `{workspaceId, desktopDeviceId, rid, exp, deviceId?}` (`deviceId` only off the tunnel; through it, the device the connection proved) | Writes nothing. `200 {workspaceId, workspaceName, person: {accountId, memberId, displayName, role, nameCollision}, desktopLabel, phone: {standing}}`. `phone` is `null` when no device is known (off the tunnel without `deviceId`). `person` is the member whose device showed the code; `nameCollision` is true when another current member has the same cleaned display name; `standing` is `new` or `alreadyMine` (already this person's: the app still sends its request so the desktop can update the phone's remembered name, and finishes on the desktop's answer, not on the status route's `certified`, which is already true) |
| `POST /v1/phone-enroll/requests` | `{request: "ligusenrollreq1:…"}` | Checks the encoding, the phone's `ligusphone1:` code inside, the phone's signature, that the caller's device is the code's, and every `check` rule; then publishes the request slot. `202 {rid, state: "relayed"}`. Sending the same bytes again is idempotent. Pending requests live in memory until the code's expiry and are dropped on restart (the phone sends again after a 404 from the status route) |
| `GET /v1/phone-enroll/requests/{rid}` | `?wait=N` (N ≤ 25 seconds; default 0, answer at once); off the tunnel also `&deviceId=<uuid>` when one caller has several requests | Long poll. `{state: "waiting" \| "answered" \| "expired", answer?: "ligusenrollres1:…", certified}`. `answer` is the desktop's answer, relayed as is (only one signed by the device that showed the code); `certified` is whether this box's roster now has the phone's certificate, which is what the phone treats as success. The box keeps polling for answers until the code expires, even after `certified` |

`rid` (base64url, 16 bytes) is derived from the QR's secret and reveals
nothing about it; `exp` is Unix seconds. The wire formats are in
[`docs/ios-app.md`](https://github.com/langstroth-ai/ligus/blob/main/docs/ios-app.md)
("Add a phone by scanning the desktop's QR") and the codec is
`ligus_runtime::phone_enroll_qr`.

Refusals are `{error, message}`:

| Status | `error` | When |
|---|---|---|
| 400 | `bad_request` | the body isn't valid JSON, the request doesn't decode, its `ligusphone1:` code isn't valid, or the phone's signature doesn't verify |
| 401 | `unauthorized` | no valid credential, as on every route but `/v1/health` |
| 403 | `device_mismatch` | the caller's channel proved another device than the phone in the request |
| 403 | `device_revoked` | the phone's device is revoked here |
| 409 | `wrong_workspace` | `workspaceId` isn't this box's workspace |
| 409 | `desktop_unknown` | `desktopDeviceId` isn't a certified, unrevoked desktop (not a phone, not delegated) of exactly one current person here |
| 409 | `offer_expired` | `exp` is more than 120 s past or more than 420 s ahead of the box's clock (the desktop issues codes for 300 s) |
| 409 | `someone_elses` | the phone is certified here for another account |
| 404 | `not_found` | status route: no pending request with that `rid` for this caller (the box restarted, or the request expired more than 120 s ago): submit it again |
| 429 | `rate_limited` | the box accepted 30 requests in the last minute ("try again in a minute"), or a provisional connection already sent its 8 ("enroll again") |
| 503 | `relay_unavailable` | the box has no relay to publish on (it syncs only peer to peer), or it isn't a certified service member of the workspace yet, so desktops wouldn't take a request it relays |

Limits, so no caller can crowd out the others: one pending request per phone
device (a new one replaces it); one per provisional connection or paired
tunnel phone, two per bearer token; 16 pending in all (when full, the oldest
request of the caller holding the most is dropped); at most 30 accepted per
minute. A provisional connection may send at most 8 requests, all for its
own device; at most 4 are open at once per box, and a fifth enrollment is
closed with `4043 provisional_busy` (retry in a minute; the attempt counts
against the pairing link). The provisional tunnel is specified in
[`docs/relay-tunnel.md`](https://github.com/langstroth-ai/ligus/blob/main/docs/relay-tunnel.md)
§7.2.1.

### Admissions {#admissions}

The box is its own service member and admits no one itself. The phone admits
another box with **its own P-256 device key** and its person's passkey; the
box drafts the event, checks the phone's signature against its certificate
and judges it as every fold will before appending it. Tunnel or loopback
only (the answer carries the admission code). See
[Admitting a box](../ops/admitting-a-box.md).

| Method + path | Request | Notes |
|---|---|---|
| `POST /v1/admissions/prepare` | `{deviceId, request?, ttlMinutes?}` | `deviceId` is the phone's workspace device id; `request` the box's join request (`ligusjoin1:…`; absent: a bearer code). Drafts the box admission as the phone's person, signed by that phone, and writes nothing: `{prepareId, challenge, preview: {kind, summary, digestShort, rpId, origins, allowCredentials, boxFingerprint?, boxLabel?, sealed}}`. 403 when `deviceId` isn't an enrolled phone of a member, or, through the tunnel, isn't the device the pairing proved it holds. `prepareId` is single use and lasts 5 minutes |
| `POST /v1/admissions/presence` | `{prepareId, assertion: {credentialId, authenticatorData, clientDataJSON, signature}}` | puts the passkey assertion over `challenge` into the stamp: `{preimage}` (base64url), the bytes the phone signs with its P-256 key (ECDSA, SHA-256). **The phone checks them before signing** (`ligus_core::admission::check_phone_admission_preimage`): a `hive-envelope-v3` preimage of a `joinApproved` box admission on this workspace's config log, stamped for this phone (P-256) with presence, whose presence digest is the `challenge` the passkey just signed. The box drafted it, so anything else (a vote or a post as the person, another admission) is refused, and the phone shows the terms it read from the bytes, not the `preview` |
| `POST /v1/admissions/commit` | `{prepareId, signature}` | `signature`: 64 bytes, base64url. Appends and syncs the admission: `{committed, eventId, code, sealed, expiresInMinutes}`. 403 when the signature doesn't verify against the phone's certificate, the person isn't an Admin or the presence doesn't verify; 409 before `presence` |

### Phone actions {#phone-actions}

The box never posts, votes, answers, clears a lockdown or asks for an apply
as the person: it is its own service member. The phone does, with **its own
P-256 device key**, through a typed, allow-listed set of actions
(`ligus_core::phone_action::PhoneAction`). The box drafts the exact event as
the phone's person, stamped for that phone; the phone reads the preimage,
confirms with the person's passkey when the rules need it, and signs; the box
checks the signature against the phone's certificate, judges the event as
every fold will, stores and syncs it.

| Method + path | Request | Notes |
|---|---|---|
| `POST /v1/phone-actions/prepare` | `{deviceId, action}` | `deviceId`: the phone's workspace device id (its P-256 certificate's, derived from its Secure Enclave key: see the iOS spec). Through the tunnel it must be the device the pairing proved it holds (403 otherwise). Drafts the event, writes nothing, and judges the unsigned draft as the fold will: a refusal is a 403 here, before the phone signs anything. Answers `{prepareId, kind, eventKind, presenceRequired, preview}` plus **either** `challenge` (base64url; `presenceRequired: true`, the passkey signs it) **or** `preimage` (base64url; no passkey needed). With presence, `preview` adds `digestShort`, `rpId`, `origins`, `allowCredentials`. 409 for `clearLockdown` on a chat that isn't locked down; for `clearLockdown`, `preview.lockdowns` lists the lockdowns it names (`{raiseEventId, signal, detail, raisedAt}`), and a raise that isn't in force on the box (a stale view: refresh and prepare again) is a 403; 403 when the box can't write, the device isn't an enrolled, unrevoked phone of a human member, or the fold would refuse the action |
| `POST /v1/phone-actions/presence` | `{prepareId, assertion: {credentialId, authenticatorData, clientDataJSON, signature}}` | only when `presenceRequired`: puts the assertion into the stamp and answers `{preimage}`. 409 when the action needs no passkey or was already confirmed; 404 unknown or expired `prepareId` |
| `POST /v1/phone-actions/commit` | `{prepareId, signature}` | `signature`: the phone's ECDSA P-256 / SHA-256 signature over the preimage, 64 bytes (r‖s, low-S), base64url. Answers `{committed, eventId, kind}`, plus `messageId` (post), `requestId` (requestApply) or `proposalId` (proposeMemory). 403 when the signature doesn't verify against the phone's certificate or the fold refuses the event; 409 before `presence` when it is required; 409 when the phone signed something else on that log since the draft (its chain link went stale: prepare again); 404 unknown, expired or used `prepareId` |
| `POST /v1/phone-label/prepare` | `{deviceId, label}` | The phone renames itself. Through the tunnel `deviceId` must be the pairing's device. `label` must already be a clean name (1 to 48 characters, no hidden characters, single spaces): the box drafts exactly `deviceLabelSet` for that phone under its person, on the config log, judges it as the fold will, and answers `{prepareId, preimage}` (no passkey). `409 {"error":"rename_on_desktop","message"}` when the workspace's rules don't let a phone name itself (before rules 4: rename it on the desktop); 403 for a malformed name or a device that isn't an enrolled phone of a member |
| `POST /v1/phone-label/commit` | `{prepareId, signature}` | The phone's P-256 signature over the preimage (base64url, 64 bytes); the box checks it against the phone's certificate, judges and stores the event, and answers `{committed, eventId, label}`. 404 for an unknown or expired `prepareId` (drafts last 5 minutes, single use) |

Drafts are single use, kept in memory for 5 minutes, at most 32 at once (the
oldest goes first). A request whose `action` has an unknown `kind` or a field
the box doesn't know is refused before anything is drafted (400 or 422).

**Actions.** JSON is `{"kind": "<kind>", …camelCase fields}`:

| `kind` | Fields | Event signed | Log | Presence |
|---|---|---|---|---|
| `post` | `chatId`, `text` (not blank, at most 16 000 characters) | `messageAppended`, a user message | the chat | never |
| `vote` | `chatId`, `proposalId`, `diffDigest` (64 lowercase hex), `approved` | `proposalVoteCast`, bound to `diffDigest` | the chat | when the proposal is a workflow proposal or human-gated (a lockdown, Guarded mode's protected paths) |
| `answer` | `chatId`, `askId`, `answer` (not blank, unless `text` or `decline`), `optionIndex?`, and for a 0.4 decision card `askDigest` (64 lowercase hex, computed by the phone from `signed`, below), `text?` (free text, at most 1000 characters, where the card allows it), `decline?` (Not now), and for an [access card](../../ligus/concepts/security.md#access-requests) (`card.kind: access`) `grantV: 1` once the phone drew it from `signed` (without it the answer counts for nothing) | `flowRecorded` / `humanAnswered` | the chat | when the card is a grant whose effect needs the person's passkey (`card.effect.presenceRequired`) |
| `clearLockdown` | `chatId`, `raises` (the `raiseEventId` of each lockdown to lift, as `GET /v1/guards` lists them; at least one, at most 16, each once) | `chatLockdownCleared`, naming those raises | the workspace config log | always |
| `requestApply` | `chatId`, `proposalId`, `diffDigest`, `hostDeviceId`, `expectedBaseCommit?` (40/64 hex), `repoId?` | `proposalApplyRequested` ("Apply on ‹host›") | the chat | when the proposal is human-gated |
| `withdrawApply` | `chatId`, `proposalId`, `requestId` | `proposalApplyWithdrawn` | the chat | never |
| `archive` | `chatId`, `proposalId`, `archived` (`false` restores) | `proposalDismissed` (`dismissed` = `archived`; the box refuses a proposal that still waits on a decision) | the chat | never |
| `proposeMemory` | `chatId` (the chat the phone is in; recorded as the source), `op` (`{op: "create", entryId, title, body, tags?}` (the new note is named by the proposal: send any `entryId`, a nil UUID is fine), `{op: "edit", entryId, base, title, body, tags?}` or `{op: "remove", entryId, base}`), `rationale?` (at most 500 characters) | `flowRecorded` / `memoryProposed`, as the person (no agent proposer) | the workspace config log | never |

The box decides `presenceRequired` by judging the draft; the fold decides in
the end. Rebinding an agent, issuing a person's invite and DMs are not phone
actions (desktop only); admitting a box has its own flow
([Admissions](#admissions)).

**What a client MUST verify before signing** (the reference implementation is
`ligus_core::phone_action::check_phone_action_preimage`, sharing its parser
`parse_phone_preimage` with the admission check). The preimage is the box's
word until the phone has read it; refuse to sign unless all of these hold:

1. It starts with `hive-envelope-v3\0`, followed by `workspaceId` (16),
   `sessionId` (16), `sequence` (i64 LE), `lamport` (u64 LE), `eventId` (16),
   then exactly four fields each prefixed with a u32 LE length (scope,
   timestamp, stamp, payload), and **no trailing bytes**.
2. `workspaceId` is this workspace. `sessionId` is the action's `chatId`, or
   for `clearLockdown` and `proposeMemory` the workspace config log id (UUIDv5 of the workspace,
   `workspace_config_session_id`).
3. Each of scope, timestamp, stamp and payload decodes and re-encodes to the
   same JSON value: no field the phone doesn't read. The scope is the
   event's own (`workspace` for `chatLockdownCleared`, `session` otherwise).
4. The stamp: `actor.deviceId` is this phone, `sigAlg` is `p256`,
   `actor.kind` is `human`, `runtimeEffect` is absent (false), and `actor.accountId`
   is the account the phone's certificate names. The `lamport` is exactly one
   past the stamp's `logHead.l` (the newest event of the log the box held
   when it drafted), or `1` when there is no `logHead`; every fold refuses
   any other lamport, so the event sorts where it was drafted however long
   the box keeps it (what the box held includes its own events: a chain of
   them it publishes moves the draft's lamport with it).
5. Presence: if the phone ran the passkey, the stamp carries presence, it is
   **exactly the assertion the phone produced**, and the presence digest
   (`presence::challenge`, over workspace, session, event id, lamport, the
   payload bytes, the stamp's frontier and account) equals the `challenge`
   the passkey signed. If the box said no passkey is needed, the stamp
   carries **no** presence.
6. The payload is exactly the action:
    - `post`: a user message whose `body` is `text`, `author` the stamped
      person's display name, `actorIdentity` the stamp's actor, `kind`
      `message`, and every other field its default;
    - `vote`: `proposalId` as asked, `approval.actorId` the stamped person,
      `approved` as asked, `diffDigest` as asked;
    - `answer`: `askId`, `answer`, `optionIndex`, `askDigest`, `text` and
      `decline` as asked, `by` the stamped person's display name. For a
      0.4 card the box drafts nothing unless `askDigest` is the digest of
      the signed ask it holds (403 otherwise: refresh and answer again);
    - `clearLockdown`: `chatId` as asked, and `raises` exactly the list
      the phone asked to clear (same ids, same order);
    - `requestApply`: `proposalId`, `diffDigest`, `hostDeviceId`,
      `expectedBaseCommit` and `repoId` as asked;
    - `withdrawApply`: `requestId` and `proposalId` as asked;
    - `archive`: `proposalId` as asked, and `dismissed` equal to `archived`;
    - `proposeMemory`: a memory proposal whose `op` and `rationale` are
      exactly as asked (except a create's `entryId`, which must equal the
      `proposalId`), `proposer` empty (the person's own), and `source`
      naming exactly `chatId` (no message or turn; the box may add the
      chat's `egress`, which only narrows which agent turns read the note);
      its `proposalId` is the event id (the box picks it, and every fold
      requires the two to match).

The box may choose only what grants nothing: the event id, sequence, the log
head it counts from (and so the lamport, one past it), timestamps, its config
frontier and chain link (`prev`), a new
message's `id` and `createdAt`, a vote's `createdAt` and `role` (the fold
counts the signer's real role), an answer's `atMs`, and a new request's `id`.
Show the person what you parsed from the preimage, not the box's `preview`.

### Passkey presence

These endpoints are for a box enrolled as its owner's device, which Ligus
doesn't support: a box is its own service member. It
carries no presence, and a vote counts only from a device certified for the
voter's account, so they never act as the person (see
[Passkey presence](../security/index.md#presence)). The phone uses
[Phone actions](#phone-actions) instead.

| Method + path | Request | Notes |
|---|---|---|
| `POST /v1/presence/prepare` | `{action: "agent_host"\|"invite", target, hostId?}` | for a box enrolled as its owner's device: drafts the event as the plain endpoint would and writes nothing: `{prepareId, challenge, preview: {kind, summary, digestShort, rpId, allowCredentials, chatTitle?, proposalTitle?, diffDigest?}}`. `challenge` is the base64url event digest the passkey signs (RP `ligus.ai`, user verification required). `digestShort` is the first 16 hex characters (64 bits) of that digest; show it so the person can compare it with the one the passkey page computes from the challenge it signs. `prepareId` is single use and lasts 5 minutes. 409 when there is nothing to confirm. `approve`, `reject` and `lockdown_clear` answer **410**: the phone signs a vote or a clear itself ([phone actions](#phone-actions)) |
| `POST /v1/presence/commit` | `{prepareId, assertion: {credentialId, authenticatorData, clientDataJSON, signature}}` (base64url) | appends the event with the assertion inside its signed stamp: `{committed, kind, eventId, invite?}` (`invite`, for `action: "invite"`: the code to share). 403 when the assertion doesn't verify or the passkey isn't the owner's; 404 for an unknown, expired or used `prepareId`; **409** `{error: "stale_draft", message, hint}` when another write by the same signer landed while the person confirmed: nothing was stored, so prepare again and ask for the passkey again (once; show a second 409) |

### Proposals

| Method + path | Request | Notes |
|---|---|---|
| `GET /v1/proposals` | `?status=open\|all\|archived` (default `open`) | newest first. `open`: waiting for review; `all`: every proposal still in the inbox (archived ones left out); `archived`: archived only, newest archived first. Every proposal carries `archived` (`person` or `auto`, absent while in the inbox), `archivedAt?`, `settledAt?` (that event's own time) and `canArchive` (settled or stale and not archived: the `archive` [phone action](#phone-actions) may archive it) |
| `GET /v1/proposals/:id` | | adds `myRole`, `myVote`, `canVote`, `isMine` (for the person asking: through the tunnel, the member the calling phone is certified for, not the box; a phone the box can't place gets no role and no vote; the operator and the direct-path bearer get the box's own identity), `diffDigest` (what a vote or an apply request binds), `baseCommit?`, `repoId?`, `applyRequests` (`[{id, hostDeviceId, state, expectedBaseCommit?, reason?, commit?}]`, `state` one of `open`, `applied`, `failed`, `withdrawn`; at most one `open`) and `canRequestApply` (approved, and no request open). Every proposal also carries the review badges `authorKind`, `authorName`, `configImpact`, `humanGate`, `presenceRequired`, `argv` (a structured command) and `implementPlan`. A proposal that offers a file (an agent's offer) carries `attachment`: `{id, sha256, size, contentType, name}`, the reference `diffDigest` binds as its ninth part, so a phone can show the file and recompute the digest |
| `POST /v1/proposals/:id/approve`, `/reject` | | **410 Gone** `{error: "gone", message, use: "POST /v1/phone-actions/prepare"}`: a person votes from the phone with the `vote` [phone action](#phone-actions), signed by the phone's own key. The box never votes from the API, as itself or for anyone; approving never applies anything (a box applies only when a person asks it to, [Apply on a host](../ops/serve-box.md#apply-on-a-host)) |
| `GET /v1/proposals/:id/comments` | | refinement thread |
| `POST /v1/proposals/:id/comments` | `{text, requestChanges?}` | a Viewer gets 403 |
| `POST /v1/proposals/:id/request-changes` | `{note?}` | sends the proposal back to its agent (or the default agent). 409 if already revised or applied |
| `GET /v1/proposals/:id/implement-plan` | | exactly what Implement does: `{plan: {kind, argv?, cwd?, instruction?, targetAgentId?, targetName, legacyCommand}}` |
| `GET /v1/chats/:id/asks` | | agents' questions in the chat, newest first: `{asks: [{id, agentName, kind, question, options, open, answer?, answeredBy?, postedBy?, expiresAtMs, card, signed}]}`. `kind` is `question` (an agent's question) or `permission` (an ACP permission escalation, which only the host's person or the agent's owner can grant, posted by the host that runs the turn). `postedBy` names whoever posted an ask that isn't the agent's or its host's; such an ask is always a `question`. 0.4 adds `card` (the [decision card](../../ligus/addons/ligus-mcp.md#asks) every surface draws: `v`, `kind`, the cleaned plain-text `question` and `options` (a grant's are Ligus's labels by index), `allowText`, `audience` `{kind: people\|room, memberIds?, names?, minRole?}`, `quorum`, `eligible` (whether the caller's person may answer), `effect?` `{kind, tool, title, detail, cwd, hostDeviceId, hostLabel, presenceRequired, standing, tooLarge, access?}` (0.6: `kind: access` with `access` `{items: [{kind, line, host?, site?, agentFound, risks?}], chatScope, chatDays, workspaceLink}`, Ligus's words; `title` is then the agent's reason, to quote), `granted?` (`turn`\|`chat`, an allowed access card), `revokedBy?`, `origin?`, `tally`, `live`, `declined`, `answer?`, `answerText?`, `answeredBy` `[{memberId, name, deviceId, atMs}]`, `olderAnswerUncounted`) and `signed` `{preimage, signature, signerDeviceId, askDigest}`: the hive-envelope-v3 preimage (base64url) exactly as the asking envelope signs it. A phone draws the card from the preimage's payload (its fourth length-prefixed field), never from the other fields, and computes `askDigest = hex(SHA-256("ligus-ask-digest-v1\0" ‖ askId (16 bytes) ‖ canonical JSON of the payload))` itself (keys sorted by UTF-16 code units, no whitespace, RFC 8785 string escapes, integers in decimal); `signed` is always the envelope the fold credits with the ask (golden vectors: `crates/ligus-core/tests/golden/ask_digest_v1.json`). Opening this list also lifts the box's question push cap |
| `GET /v1/access-grants` | | Settings → Guards → Access you've given agents on the phone: `{grants: [{workspaceId, chatId, chatTitle, grantId, agentName, scope: turn\|chat, items, grantorId, grantorName, hostDeviceId, givenAtMs, expiresAtMs, inForce, ended?, heldHere, mine}]}`, newest first: the [access-card](../../ligus/concepts/security.md#access-requests) grants the caller's person gave (`mine`) and the ones this box applies (`heldHere`). `items` are Ligus's words ("Reach docs.rs"); `ended` says why one no longer applies (revoked, dropped on its host, expired, a lockdown or Guarded mode, …) |
| `DELETE /v1/access-grants/:id` | | stops applying a grant this box holds, on this box (writes nothing; it never applies here again): `{dropped: true}`. 404 for a grant this box doesn't hold. Revoking a grant everywhere is the grantor's own signed answer, from the desktop or `ligus access revoke` |
| `POST /v1/asks/:id/answer` | | **410 Gone**: only a person answers an agent's question; the phone answers with the `answer` [phone action](#phone-actions), or answer from the desktop |
| `GET /v1/proposals/:id/file` | `?path=<relative>&side=old\|new` | one whole file before or after the diff, rebuilt in a scratch dir. 400 bad path, 404, 409 base moved, 413 over 512 KiB, 415 not UTF-8 |

### Repos on the host

| Method + path | Request | Notes |
|---|---|---|
| `GET /v1/repos` | `?q=&owner=&page=&perPage=&forge=` | local checkouts and running clone jobs, plus: without `forge`, `github` (the GitHub connection's repos, as before) and `forges` (every connection); with `forge=<id>`, that connection's repos under `forge` |
| `GET /v1/repos/fork` | `?repo=owner/name&forge=` | the signed-in account's fork, if any. 412 if the connection isn't signed in |
| `POST /v1/repos/clone` | `{repo, viaFork?, forge?}` or `{repoId}` | Contributor, and the box **owner** (below). Starts a clone (or fetch) job. A URL's host picks the connection; `owner/name` uses `forge` (default `github.com`). With `repoId`, a workspace repository: the URL is rebuilt from its canonical for a connected host, the address is re-checked and pinned, and the clone is mapped and reported as this box's checkout (404 for an unknown or removed repository). 400 for a host with no connection; 429 with 2 jobs running; 409 if the target dir holds another repo |
| `GET /v1/repos/clone/:job` | | job status (last 20 finished kept) |
| `GET /v1/repos/scratch` | | the box **owner**. This box's scratch repositories (live, kept, removed) and its cleanup settings; names and dates, never paths |
| `POST /v1/repos/scratch` | `{chatId?, name?}` | Contributor and the box **owner**. Creates an empty repository (one empty commit on `main`) under the box's scratch root; with `chatId` binds that chat to it here and posts a note. 429 past the limits (16 per host, 8 per member by account id) |
| `POST /v1/repos/scratch/:id/keep` | `{name?}` | Contributor and the box **owner**. Moves a live one into `LIGUS_REPOS_DIR`; its chats' bindings follow. 404 if not live |
| `POST /v1/repos/scratch/:id/publish` | `{owner, name, confirm, forge?}` | Contributor and the box **owner**. A kept one only: creates a **private** repository `owner/name` with the box's connection (default github.com) and pushes its branches. `confirm` must equal `owner/name` (409 otherwise; nothing is created) |
| `DELETE /v1/repos/scratch/:id` | | Contributor and the box **owner**. Removes a live one now (strict path checks; 409 when one refuses); its chats get no repository and a note |
| `PUT /v1/repos/scratch/settings` | `{cleanupDays}` | the box **owner**. 1 to 365 days, `0` off, `null` the default (14) |
| `GET /v1/chats/:id/repo` | | the chat's checkout, branch, ahead/behind, PR branch |
| `PUT /v1/chats/:id/repo` | `{repo?}` | Contributor, owner. Binds a checkout under the repos dir; `null`/`""` = workspace default |
| `POST /v1/chats/:id/repo/pull` | | Contributor. Fast-forward-only pull; 409 if dirty or diverged |
| `GET /v1/chats/:id/repo/sync-fork` | | `{fork: {upstream, fork, branch} \| null, schedule: {everyHours, lastRun, lastResult}}`: whether the chat's checkout is a fork, and its Sync my fork schedule. No network |
| `POST /v1/chats/:id/repo/sync-fork` | `{dryRun?}` | Contributor and the box **owner**. Sync my fork: fast-forwards the fork's default branch on the code host (`origin/<default>`) to `upstream/<default>`; never forced, never pushed to upstream. `{state, upstream, fork, branch, before, after, behind, dryRun, schedule}`, `state` one of `upToDate`, `updated`, `wouldUpdate`, `forkAhead`. 409 if not a fork, a branch is missing, the fork diverged, or origin pushes to the parent; 502 if fetching failed |
| `PUT /v1/chats/:id/repo/sync-fork/schedule` | `{everyHours}` | Contributor and the box **owner**. Runs Sync my fork every so many hours from this box (`fork-sync.toml`, device-local); `0` off, at most 720 (400 above); 409 if not a fork |
| `POST /v1/chats/:id/pr` | `{title, body?, draft?}` | Contributor. Pushes `ligus/chat/<id>` (never forced, never to upstream) and opens a pull or merge request on the checkout's code host. The answer adds `kind` (`pr` or `mr`) and `forge` |

### Workspace repositories

| Method + path | Request | Notes |
|---|---|---|
| `GET /v1/workspace-repos` | | `{repos, hostAliases, hostId, label}`. Each repo: `id`, `name`, `canonical`, `forgeKind`, `defaultBranch`, `removed`, `lookalikeOf`, `here` (`state`: `present`, `cloning`, `missing`, `error`; `code`; `viaFork`; `checkout`: the folder name; `found`: folder names a scan found), `hosts` (every other host's `state`, `unknown` when it reports nothing, or when its report isn't signed by that host's own certified device) and `aliases` (the workspace's synced names for it). `hostAliases`: `[{alias, host}]`. No paths |
| `POST /v1/workspace-repos` | `{input, name?, kind?, branch?}` | Admin with presence: a box (Contributor) answers 403 |
| `PATCH /v1/workspace-repos/{id}` | `{name, branch?}` | Admin, owner |
| `DELETE /v1/workspace-repos/{id}` | | Admin with presence |
| `POST /v1/workspace-repos/{id}/confirm` | `{checkout}` | Contributor, owner. Use a found checkout (by folder name) |
| `POST /v1/workspace-repos/rescan` | | Owner. Scan the repos dir and scan roots again |
| `PUT /v1/chats/{id}/workspace-repo` | `{repoId \| null, baseBranch?}` | Contributor, owner. The chat's repository (a removed one is refused). The answer is the chat's `workspaceRepo` |

**Owner**: the request comes from a phone certified to
the account of the Admin who admitted this box, over its own pairing, or
with the operator token (`serve.operator.token`) on a box whose listener is
loopback. The phones' `serve.token` never counts, on any listener. Anything
else answers `403` with `owner_required`: these spend the box's own
code-host access or steer its checkouts.

`GET /v1/chats/{id}/details` adds `workspaceRepo`: `{id, name, canonical,
removed, baseBranch, basePinned, here: {state, reason}}`, where `state` is
`present`, `cloning` or why a turn wouldn't run here (`no_checkout`,
`remote_mismatch`, `managed_elsewhere`, `repo_removed`, …).

### Code hosts

The box's code-host connections ([Code hosts](../../ligus/features/code-hosts.md)).
No answer ever carries a token.

| Method + path | Request | Notes |
|---|---|---|
| `GET /v1/forges` | | `{forges: [{id, kind, flavor, displayName, baseUrl, authSource, user, available, reason, hasRead, hasWrite, deviceFlow, openLabel, changeRequestKind, holder}], tokenEntry}`. `tokenEntry` says whether this channel may carry a token |
| `POST /v1/forges` | `{kind, baseUrl, auth?, clientId?, internal?}` | Contributor and presence. `kind` is `github`, `gitlab`, `forgejo`, `gitea` or `codeberg`; `baseUrl` must be `https`. A non-public address needs `internal: true` (kept on this box only). 409 if already connected |
| `DELETE /v1/forges/:id` | | Contributor and presence. Removes the connection and its tokens |
| `POST /v1/forges/:id/test` | | Contributor and presence. Signs in; `{ok, user?, userId?}` or `{ok: false, error}` with a fixed message, never the host's reply |
| `PUT /v1/forges/:id/token` | `{purpose: read\|write, token}` | Contributor and presence, **through the tunnel or on a loopback bind only** (403 otherwise). Stored in the box's secret store |
| `DELETE /v1/forges/:id/token` | `?purpose=read\|write` | Contributor and presence |
| `POST /v1/forges/:id/auth/device` | | Contributor and presence, tunnel or loopback only. `{userCode, verificationUri, expiresIn}`; the box polls |
| `GET /v1/forges/:id/auth/device` | | Tunnel or loopback only. `{state: pending\|done\|denied\|expired\|error, userCode, verificationUri, expiresIn}` |

Connection ids are `<kind>:<host>`, for example `github:github.com`,
`gitlab:gitlab.example.com` or `gitea:codeberg.org`; `github.com` alone also
names the GitHub connection.

What the phone may touch on disk is limited; see
[Host path policy](../../ligus/features/phone-app.md#host-path-policy).

### Host extras

| Method + path | Notes |
|---|---|
| `GET /v1/dashboard` | the host dashboard; see [Host dashboard](../../ligus/features/dashboard.md) |
| `GET /v1/lab/status` | **deprecated**; answers with `Deprecation: true` and a `Link` to `/v1/dashboard` |
| `GET /v1/appearance` | `{palette, mode, source}` for *Match host* |

### Memory and task state {#memory}

Read-only: [workspace memory](../../ligus/features/memory.md) and the chats'
live task state. A phone proposes a memory change with the `proposeMemory`
[phone action](#phone-actions); writing, editing, removing and deciding stay
on a person's desktop (a box is a service member, and the fold refuses a
service's memory writes).

| Method + path | Notes |
|---|---|
| `GET /v1/memory?q=&tag=&limit=` | live notes matching every word of `q` (and every comma-separated `tag`), best first; `limit` 1 to 100 (default 50). `{total, openProposals, entries: [{entry, score}]}`; an `entry` is `{id, current: {rev, base?, title, body, tags?, author: {id, name, kind}, atMs, source?: {chatId?, messageId?, turnId?}, viaProposal?, proposer?}, createdBy, createdAtMs, revisionCount, conflicts?}` |
| `GET /v1/memory/{id}` | one live note: `{entry, proposerName}`; 404 for an unknown or removed one |
| `GET /v1/memory/proposals` | `{proposals: [{proposal: {proposal: {proposalId, op, proposer?, source?, rationale?}, by, atMs, decision?}, proposerName}]}`, open first, at most 100 |
| `GET /v1/chats/{id}/task-state` | the chat's current cards, newest first: `{slots: [{slot: {update: {taskId, agentKey, turnId, status, summary, progress?, openQuestions?, partialResults?, ttlMs?}, writer, by, atMs, rev, updates}, agentName, active, expiresAtMs}]}` (stale cards are left out) |

### Live events

`GET /v1/events` is an SSE stream. It opens with a `: connected` comment,
replays the backlog after the `Last-Event-ID` header (a ring of 1024
events), then streams live, with a keep-alive every 15 s. Event names:
`message.created`, `message.delta`, `message.done`, `proposal.created`,
`proposal.updated`, `chat.updated`, `turn.status`, `ask.pending` (an
agent's question or permission request, the same `Ask` as `GET
/v1/chats/:id/asks` with `card.eligible` for the stream's person; pushed
only to the people it asks and never for an ask a member posted under an agent's name, as "Builder asks you · ‹chat›", "asks Admins"
or "asks the room" (an access card as "Builder needs access · ‹chat›", never with the agent's reason), cut to 80 characters, never with its options or
actions, one per ask, collapsed per chat, at most 10 an hour and then one
"Several agents are asking" until the questions are opened), and `typing` (`{chatId, typing: [{actorId, name}]}`, the full
list of other people typing in that chat, an empty list when they stop; you
and the person the box writes as are never in it; names are cleaned of
control and bidi characters). `typing` is live only: it isn't kept for
`Last-Event-ID` replay and never becomes a push. While a stream is open the
box reads its rooms' presence every 2 s. Through the tunnel, an
open stream marks the app as in the foreground, so the box doesn't push to
that phone.

### Tunnel-only

These answer 404 to a bearer token on the plain direct path. They work
through the relay tunnel and through the encrypted direct session.

| Method + path | Request | Notes |
|---|---|---|
| `POST /v1/tunnel/credential` | | renews this phone's `hpc1` credential (90 days) → `{credential, exp}` |
| `PUT /v1/tunnel/push` | `{enabled, previews?, kinds?}` | this phone's push preferences |
| `DELETE /v1/tunnel/pairing` | | the phone forgets this box (Forget host): pushes stop, the pairing and its push registration are cut, and the phone's person is asked on their desktop whether to remove the device → `{unpaired: true}` |

### Encrypted direct session

`GET /v1/tunnel/local` (0.6) upgrades to a WebSocket (subprotocol
`hive-tunnel.1`, no bearer) and runs the relay tunnel's Noise session
straight to the box: every route above then works inside it as through the
relay. It answers 404 on a box with remote access off, 426 without the
subprotocol and 503 beyond 16 sessions. The wire format is in
[relay-tunnel.md](https://github.com/langstroth-ai/ligus/blob/main/docs/relay-tunnel.md)
§9.1. A phone's own token on plain HTTP still works and is answered with
`ligus-direct-deprecated: noise`.

## Bind address

`--listen` or `LIGUS_SERVE_LISTEN`, default `127.0.0.1:8787`. `ligus serve`
refuses to start on any address that isn't loopback, private (RFC 1918),
link-local, CGNAT `100.64.0.0/10` (Tailscale) or IPv6 ULA `fc00::/7`, and
always refuses `0.0.0.0`/`::`, because the API is plain HTTP behind one
bearer token. `LIGUS_SERVE_ALLOW_ANY_BIND=1` lifts the guard; use it only
where something else decides who reaches the port (a Kubernetes pod with a
Service and NetworkPolicies).

## Limits and timings

| What | Value |
|---|---|
| Relay sync | every 3 s while the relay's push stream is down, every 20 s as a safety poll while it's up |
| Turn on shutdown | up to 12 s to finish; then stopped (the asker is told to ask again), or marked interrupted on the next start if it won't stop |
| Clone jobs | 2 at once; `LIGUS_REPOS_MAX_CLONE_MB` (2048) and `LIGUS_REPOS_CLONE_TIMEOUT_SECS` (900) |
| Tunnel | 8 sessions (or the relay's `maxSessions`), 32 streams per session, 16 KiB frames; handshake 10 s, idle 90 s, session 24 h |
| Push | see [Push notifications](../../ligus/features/phone-app.md#push-notifications) |
| Token rotation | the server re-reads `serve.token` and `serve.operator.token` every 2 s |
| Connections | 30 s to send a request's headers (also the longest an idle keep-alive connection waits); closed after 300 s with no byte either way |
| Event streams | 8 open per credential (each tunnel pairing, the phones' token, the operator token), 64 per box; one more answers `429 {"error":"too_many_streams"}` with `Retry-After: 5` |
| Drafts | `presence`, `admissions` and `phone-actions` drafts are kept per credential (8, 4 and 8 each; 32, 16 and 32 per box) for 5 minutes. A caller sees and spends only its own; a full box answers 503 |
| Add a phone | codes last 300 s; status long polls up to 25 s; the box republishes a pending request every 10 s; 16 pending, 30 accepted per minute; provisional connections 5 minutes, 8 requests, 4 at once ([Add a phone](#phone-enroll)) |
| Typing | republish at most every 3 s, expire after 6 s quiet, 30 requests per 10 s, others polled every 2 s while a stream is open |

There is no separate readiness endpoint; use `/v1/health`. Relay sync state
shows in the dashboard's built-in section and in `ligus remote status`.
