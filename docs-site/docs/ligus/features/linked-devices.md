# Add a computer to your devices

You are one person in a workspace, on every computer you use. If you already
use Ligus on your desktop and want a second computer (another desktop app,
the `lt` terminal app, or the `ligus` command line), **link it as one of your
devices**. Don't invite
yourself: an invite always makes a **new member**, and you'd show up as two
people with the same name.

Ligus is short for *ligustica*, the Italian honeybee.

## How it works {#how-it-works}

Type a short code on the new computer: that is the usual way. Pasting the
approval address, or a request code, is there for older relays and older
builds. Every way ends the same: you confirm on your desktop with your
passkey (once per workspace), and the computer acts as you.

### With a short code {#short-code}

From 0.5 nothing needs to be copied: your desktop shows a short code and the
new computer types it.

![Add a computer: Link a device with the code K7Q-4MX, how long it works, the same command for a terminal, and Other ways to link (demo data)](../images/desktop-link-device-light.png#only-light){ width="520" loading=lazy }
![Add a computer: Link a device with the code K7Q-4MX, how long it works, the same command for a terminal, and Other ways to link (demo data)](../images/desktop-link-device-dark.png#only-dark){ width="520" loading=lazy }

1. **On your desktop**, open **Settings → Profile → My devices → Add a
    computer**. It shows **Link a device** with a 6-character code such as
    `K7Q-4MX`. (`ligus devices link` shows one in a terminal too.)
2. **On the new computer**, type it: in a second desktop's first run (**I
    already use Ligus on another device**), in `lt` (**Add to my devices**),
    or in a terminal:

    ```sh
    ligus devices request --code K7Q-4MX --label work-laptop
    ```

    Case and the dash don't matter. The code finds your workspace's approval
    address on the relay, and from there it is the code match below: both
    screens show the same 8-symbol code, you compare it, and you confirm on
    your desktop with your passkey. **Add a computer** opens that request
    for you when it arrives.

A short code works once, for 10 minutes. It isn't a secret: it only finds the
approval address, which grants nothing, and the relay sees neither the code
nor the address (it keeps a lookup derived from the code and the address
sealed with it). Someone who guessed a code would still have to show the same
8-symbol code on your desktop. A mistyped, expired or used code says "No
device is showing that code": get a new one on your desktop.

The code is for your workspace's relay. On the community relay you type the
code alone; with your own relay, Add a computer names it ("type this code with
the relay relay.example.org"), and the new computer names it too (**Another
relay** on the desktop, `--relay` for `ligus`).

If the relay restarts while you link, nothing is lost: the desktop posts the
same code again ("The relay restarted; the code works again."), and a
computer waiting for approval asks again ("The relay restarted; asking
again."). A relay older than 0.5 has no short codes: Add a computer then shows
the approval address instead, and the steps below work as before. Under **Can't
type a code? Other ways to link** the address and the request code are always
there.

### With the approval address (code match) {#code-match}

This is what a short code does underneath, and the way to link when the
relay has no short codes (a relay before 0.5). The computer's request
reaches your desktop by itself, and both screens show the same 8-symbol
code to compare.

1. **Copy the approval address.** On your desktop, **Settings → Profile → My
    devices → Add a computer** shows it with **Copy** (it is the same address
    as workspace menu → **Admit a box…**; `ligus admit address` prints it
    too). It looks like `ligusaddr1:…`, isn't a secret and grants nothing.

2. **On the new computer**, in a terminal:

    ```sh
    ligus devices request --to 'ligusaddr1:…' --label work-laptop
    ```

    It prints the link request and its fingerprint straight away (an older
    desktop can still [paste it](#paste)), then waits for your desktop.

3. **On your desktop**, the Inbox shows "A computer asks to be your
    device: “work-laptop”". Open it: the sheet **Add a computer to your
    devices?**, with “work-laptop” beneath, shows a code, and the computer
    prints the same one:

    ```text
    Code: K7Q4 M9X2  (the approver's screen must show the same)
    ```

    Check the computer you are holding shows the same code, and choose
    **Codes match** (or **Don't match**).

4. **On the computer**, answer `Does your desktop show this code? [y/N]`.
    Once both sides have said the codes match, the computer confirms it to
    your desktop.

5. **On your desktop**, confirm with your passkey. The desktop asks for it
    only after the computer has confirmed, and the prompt names the computer
    and the code (`Add computer “work-laptop” to your devices, code K7Q4
    M9X2`).

6. **On the computer**, the grant arrives. The computer checks it came from
    the device that showed the code, for this workspace, then syncs and finds
    your desktop's certificate for it on the workspace log. Last, it asks
    `Link this computer as Ana (verified on the workspace log)? [y/N]`: check
    it is your name. A yes links it; a no links nothing.

The code isn't a secret: it may be on screen while you share it, and it is in
the computer's output. It is good for one attempt, for 5 minutes. If the codes
don't match, the request ends and nothing is added: check the computer and
start again on a trusted network. The desktop's Inbox keeps "Request from
work-laptop didn't match. Nothing was granted." for a day.

A person confirms on the computer, so `ligus devices request --to` needs a
terminal: without one it exits 4. If the computer doesn't confirm within 2
minutes of your match, nothing is signed or added, and the desktop's Inbox
shows "Linking work-laptop didn't finish. Nothing was added." Start again from
the computer. With no approval mailbox on the relay it exits 3: use the paste
path below.

### From a second desktop {#desktop}

A second desktop app links itself in its first run. Answer **Is this your
first device with Ligus?** with **I already use Ligus on another device**. It
asks no name and makes no workspace.

1. **On your first desktop**, open **Settings → Profile → My devices → Add a
    computer**. It shows a short code (`K7Q-4MX`); the approval address is
    under **Can't type a code? Other ways to link**.
2. **On the new desktop**, type the code (or paste the address) and choose
    **Continue**. With your own relay, choose **Another relay** under the
    code and enter it first. It says "Waiting for your other device. Open the
    request in its Inbox."
3. **On your first desktop**, open the request in the Inbox. Both screens
    show the same 8-symbol code. Check they match and choose **Codes match**
    on both (on the new desktop, **They don't match** ends it and nothing is
    granted).
4. **On your first desktop**, confirm with your passkey.
5. **On the new desktop**, the approval is checked on the workspace log, then
    it asks **Link this computer as Ana?**. Choose **Link**.

The new desktop is now one more of your devices in that workspace: the same
member, with your name and your role. It's called by the name you typed on
the link screen, or by what it is ("Mac") when you left that empty, never by
the computer's own name (rename it in My devices; see
[Device names](#device-names)). If your account has no passkey yet, the first run
says to add one on your first desktop.

Problems are said on the screen, with **Try again** when trying again can
help: the relay can't be reached, the address is out of date (copy it again),
the code expired (after 5 minutes) or no device opened the request in 15
minutes. A short code that finds nothing says so, and so does a relay without
short codes (paste the approval address instead).

**When the relay can't carry the request** (no approval mailbox), the screen
says so and offers **Use a request code**. It is also behind **Use a request
code instead** on the first screen:

1. The new desktop shows its link request (`liguslink1:…`) with **Copy**, and
    its fingerprint.
2. On your first desktop, paste it into **Add a computer**, compare the
    fingerprint, and confirm with your passkey. Choose **Copy for lt**.
3. On the new desktop, paste that code and choose **Continue**. It shows
    *Approved by Ana's device for Acme* and the approving device's
    fingerprint: compare it with **This desktop** on your first desktop and
    choose **Yes, link**.

With a short code or the approval address, one link brings all your
workspaces: see
[All your workspaces at once](#all-workspaces). With a request code, a desktop
links into the one workspace the code was approved in. To add a workspace that
didn't come along, copy that workspace's approval address on your first
desktop and, on the linked one, choose **＋ → Join → Link this computer**. A
linked desktop doesn't create workspaces or join with invites: do that on your
first desktop, then link this one to the workspace. A desktop that already
has workspaces of its own can't be linked (it would be a second you in them):
use a fresh install, or reset it under **Settings → Advanced** first.

### All your workspaces at once {#all-workspaces}

The approval address belongs to one workspace, but you link a computer once.
When your desktop approves a link, it also adds the computer to your other
workspaces on that desktop, so a new desktop or `lt` ends up in all of them as
you.

- **On your desktop**, after **Codes match**, the sheet lists your other
    workspaces under "Your other workspaces, one passkey each". The passkey
    is asked once for each workspace, and the prompt counts them:
    `Add computer “work-laptop” to your devices, code K7Q4 M9X2, in “Beta”
    (2 of 3)`. Cancel one and that workspace is skipped; the others still go
    through. One passkey for all of them comes in a later release.
- **On the new desktop** (or `lt`), the screen says "Linking 3
    workspaces…" and checks each one on its own workspace log. It asks
    **Link this computer as Ana in 3 workspaces?** once. Afterwards it lists
    each workspace with **Linked**, **Didn't link** or **Not included**.
- A workspace whose approval hasn't reached the new computer yet shows
    **Didn't link** with **Try again** (the approval stays good for 30
    minutes). One your desktop didn't add the computer to (its passkey was
    cancelled) shows **Not included**: link it later with **＋ → Join → Link
    this computer** and that workspace's approval address.

Your desktop adds the computer only where it can:

- you are a member there, and this desktop is confirmed for you there;
- your account has a passkey in that workspace;
- the workspace isn't in lockdown, and the computer isn't already one of your
    devices there.

Anything else is listed on the desktop's sheet with the reason, and nothing is
written there. If you have many workspaces, as many as fit in one message
come along (usually four or five besides the first); the sheet says to link
the rest afterwards.

The `ligus` command line keeps one workspace per data dir, so `ligus devices
request --to` takes only the workspace whose address it was sent to. When your
desktop offers more, it prints which, and nothing is added there. To link
another one, use another data dir (`LIGUS_DATA_DIR=DIR ligus devices request
--to …` with that workspace's address).

Mixed versions still link. A desktop from before this release adds the
computer to the one workspace whose address it used. A computer from before
this release takes only that workspace, and your desktop adds it nowhere else.

### By paste {#paste}

1. **On the new computer**, ask to be added:
    - `lt`: on first run choose **Add to my devices** (or, in an install you
      already use, the palette's **Link this computer to my devices**).
    - CLI: `ligus devices request --copy` (or `ligus devices request | pbcopy`:
      only the request goes to stdout).

    It shows a **link request** (a code that holds no secret) and a
    **fingerprint**, five groups of four characters. Press **c** in `lt` to
    copy the request. Until you finish, `lt` (Settings) and `ligus status`
    say **Linking waiting for your desktop's code** with when it started and
    when it expires; an expired request is cleaned up on its own.

2. **On your desktop**: **Settings → Profile → My devices → Add a computer**.
    Paste the request. Compare **all five groups** of the fingerprint with the
    computer's screen. Only add a computer you are using right now. Tick
    **The computer shows the same fingerprint** and choose **Add with
    passkey**: one passkey confirmation.

    ![Settings, Profile, My devices: this MacBook and a paired phone, with Add a computer (demo data)](../images/desktop-settings-profile-light.png#only-light){ width="720" loading=lazy }
    ![Settings, Profile, My devices: this MacBook and a paired phone, with Add a computer (demo data)](../images/desktop-settings-profile-dark.png#only-dark){ width="720" loading=lazy }

3. The desktop shows the **grant** for the computer, sealed so only that
    computer can open it. Choose **Copy for lt**: it copies the grant alone.
    The desktop also shows its own fingerprint, **This desktop**, large, with
    a copy button.

4. **On the computer**, within 30 minutes:
    - `lt`: paste with ⌘V (Ctrl+Shift+V on Linux) into **Desktop's code** in
      **Add to my devices**. It moves on to the confirmation by itself.
    - A shell: run `lt --plain link-redeem` or `ligus devices redeem` and
      press Enter: it reads the grant from the clipboard (or paste it at the
      hidden prompt). Pasting the whole old command, or a code with line
      breaks around it, works too.

    It shows who approved it, *Approved by Alex's desktop · fingerprint … ·
    for acme. Is that your desktop?*: compare the fingerprint with **This
    desktop** and answer **y**.

    **Copy command** on the desktop copies
    `lt --plain link-redeem --approver-fingerprint <this desktop>`, which
    skips that question: run it, then choose **Copy for lt** and press Enter.
    The command never holds the grant, so the grant stays out of your shell's
    history. In a script: `pbpaste | ligus devices redeem - --approver-fingerprint FP`.

### On your phone

Approving a computer or a phone from the phone isn't possible yet: adding a
device needs the desktop that holds your account key. The phone lists device requests
read-only, "Approve on your desktop". It can't show their code: the code comes
from messages sealed to the computer and the approving device only, so neither
the phone nor the box it goes through can work it out.

From then on the computer acts as you in that workspace: your name, your
role, your chats.

## Its name, and your earlier member

When it redeems the code, the computer **accepts** your desktop's approval
(it publishes its own copy of the certificate; on a workspace on rules 3,
every workspace 0.4 creates, the approval counts only then), names itself
after its link request ("lt on Mac", "ligus on Linux box" unless you gave it a
name; rename it in My devices, or with `ligus devices rename this NAME` or
`lt --plain device-rename NAME` on it), and, if it was
already a separate member here, **retires** that member into you: the member
leaves, and its history stays its own. It does that only when it's safe (the
earlier member ranks no higher than you, isn't the founder or the last
Owner, and has no passkey); otherwise it says so and an Admin removes it in
People.

## What a linked computer can and can't do

It **can** read and post, start chats and workflow runs, answer, run the
agents bound to it, and apply a proposal that someone asked it to apply as a
host.

Some things stay on the desktop that holds your **account key** (the key that
proves who you are, which never leaves that desktop):

- A **vote** from the computer asks for your passkey (`lt` opens it in your
  browser, as for any governance step).
- Adding devices or phones, passkeys and recovery keys, rotating keys,
  linked accounts, creating workspaces and inviting people as their founder.
- Applying a proposal yourself and sharing a file from the computer's disk:
  do those on the desktop.

It can't change your name or picture (a stolen one would rename you
everywhere): do that on the desktop. In a workspace it wasn't linked into, it
is read-only and says how to link it there.

A linked computer is one person's: it doesn't accept invites, can't be linked
to someone else as well, and isn't a box (a `ligus serve` or `ligus worker`
box joins as its own member, see [Admitting a box](../../operate/ops/serve-box.md)).

## Steps that need your passkey {#passkey-hand-off}

A linked computer has no passkey. When something you do there needs it
(adding an agent with `ligus setup agent`, and a workspace runtime for it,
in a workspace with stricter device rules), the computer sends the change to your
desktop or phone instead:

1. The computer drafts the change exactly as it will be written, signs it
   with its device key, and posts it to the workspace's approval mailbox.
   It prints **Confirm on your desktop or phone: …** with what the change
   does and an 8-symbol code, and waits.
2. Your desktop checks the request comes from one of **your** devices that
   isn't revoked, and shows it in the Inbox (with a notification):
   **Your passkey, asked by your device: “laptop”**, what the change does,
   and the same code. The words come from the drafted change itself, never
   from the computer's own text. Your phone shows the same, with a
   notification, when its box acts for you (see
   [Who the box acts for](phone-app.md#who-the-box-acts-for)): the box
   checks the asking device is yours on its own log and shows the request
   to your phones only, never to anyone else's.
3. **Confirm with passkey** (on the phone, **Confirm with Face ID**) signs
   exactly that change; the computer writes it. **Not me** writes nothing,
   and leaves a row for a day pointing at **My devices**, where you can
   revoke that computer if you didn't ask for this.

The request expires after 15 minutes. Only your own devices can ask, and only
your own devices can answer; a device asks at most a few times an hour. Your
other desktops see that one of them is checking it. Nothing about the
hand-off goes on the workspace log, only the change with your passkey's
confirmation, which every member checks as for any other.

From the command line: `--timeout` (default 10 minutes) and Ctrl-C cancel;
`--no-wait` exits 4 at once and `ligus handoff wait` finishes it
([Steps that need your passkey](../reference/cli.md#handoff)). A relay
without the approval mailbox can't carry it: do the step on the desktop, or
pass `--recovery-words-file`. `ligus admit issue`, `ligus devices approve`
and `ligus phones certify` use it too, waiting in the terminal, and so does
lt for its setup steps.

## Removing it

**Settings → Profile → My devices → Revoke everywhere…** on the computer's
row (it is listed as soon as you add it, linked yet or not). See
[Revoke everywhere](#revoke-everywhere). Every member stops accepting what it
writes after that. Revoking doesn't take back what it has already read; to
cut that too, an Admin rotates the workspace key (Settings → Team sync). To
link it again, make a new request on it: it uses a new device key.

## Revoke everywhere {#revoke-everywhere}

A device of yours is certified separately in each workspace, so revoking it
means revoking it in each. **Revoke everywhere…** in a device's row menu (or
**Remove…** for a Pending or Idle one) opens one sheet for all of them:

1. It lists every workspace on this computer where the device is one of
   yours: **to revoke**, or **already revoked**. Workspaces where it isn't
   yours aren't listed, and neither are workspaces this computer isn't in.
2. **Revoke in 3 workspaces** revokes it in each, in turn, with one passkey
   per workspace; the passkey sheet names the workspace and the count ("in
   “Beta” (2 of 3)").
3. Each workspace then shows what happened:
    - **revoked**: written, and on that workspace's relay;
    - **waiting for the relay**: written on this computer, but the relay
      didn't answer. Ligus keeps sending it while it's open, and it goes
      when you open that workspace; **Retry** sends it now. Members
      refuse the device once they have it;
    - **not revoked**: nothing was written (you cancelled the passkey, or the
      workspace's rules refused it). **Retry** asks again.

In every workspace that gets it, every member stops accepting the device,
and every `ligus serve` box there cuts its pairings, push and sessions. A
revoked device keeps what it already read: to cut that too, rotate the
workspace key.

A device revoked in some of your workspaces and still active in others (you
revoked it from the CLI or an older desktop, or closed the sheet half way)
stays at the top of My devices with **revoked here · still active in Beta**,
or **Revoked in Acme, still active here**, and **Finish revoking**, which opens
the same sheet. Any of your desktops can finish it. A box's **Remove** for a
phone it unpaired, in the Inbox, opens it too.

Without a desktop: `ligus devices revoke <device-id>` revokes it in that data
dir's workspace (a data dir holds one), with your passkey on your desktop or
phone, or your recovery key; your desktop then shows where it's still active.
The phone app can't revoke another device: a phone's key may only revoke
itself.

## Already invited yourself?

If you joined a workspace from `lt` (or the `ligus` CLI) with an invite, that
computer is a **separate member**: People lists it next to you (for example
"Alex" from the desktop and "Alex (lt)" from `lt`), with its host ("lt on
studio-mini") nested under it. To make it one of your devices and leave one
"you":

1. **On the desktop**, find it: in **People**, a member that looks like you on
   another computer (the same name, or a shorter name with an `lt` host of its
   own) shows a muted **you on another computer?**. Its row menu (right-click,
   or **⋯**) starts with **Is this you on another computer? Link it to your
   devices…**, which opens **Add a computer** for that member. Ligus only
   suggests it: nothing changes until you add the computer. You can also press
   ⌘K and type **link**, **computer** or **lt** for **Add a computer to my
   devices…**, or ⌘K **My devices**.

    ![People: a member that is you on another computer, with its row menu (demo data)](../images/desktop-people-link-hint-light.png#only-light){ width="560" loading=lazy }
    ![People: a member that is you on another computer, with its row menu (demo data)](../images/desktop-people-link-hint-dark.png#only-dark){ width="560" loading=lazy }

2. **In `lt`**, Settings and People say **This terminal is its own member**.
   Press **D** there (or choose **Link to my devices** in the row menu, `.`,
   or type **link** in the palette, `:`). Because this install was already in
   the workspace as its own member, it asks with a new device key and proves
   it was that member. Press **c** to copy the request.

    <!-- screenshot: lt Settings with "This terminal is its own member · D link to my devices" (lt docs/screens/settings.png) -->

3. **On the desktop**, paste the request in **Add a computer**: the sheet says
   **This computer was the member "Alex (lt)"**. Compare the fingerprint, add
   it with your passkey and paste the grant in `lt`.
4. When `lt` redeems the grant, it **retires** "Alex (lt)" into you by
   itself when that's safe (see
   [Its name, and your earlier member](#its-name-and-your-earlier-member)):
   the member leaves People, and every message they wrote keeps their name
   (Ligus never changes who wrote something). When it can't (that member is
   the founder or the last Owner, ranks above you, has a passkey, or the
   workspace is on older rules), `lt` says so. Then the desktop's
   **Remove…** beside the grant removes it, with an Owner's or Admin's
   passkey. If you opened Add a computer from People and the computer didn't
   prove it was that member, the confirmation says so: remove it only if it
   was you.

## Device states

Each device in My devices is in one of four states, read from what is
already on the workspace log and from presence (nothing new is written):

- **Pending**: approved, but it hasn't written anything yet (a computer that
  never finished linking). Shown grey; **Remove** in its row menu.
- **Active**: it signed something, or beat, in the last 30 days.
- **Idle**: nothing signed and no beat for 30 days (a phone counts as seen
  when a box saw it). Shown grey; **Remove** in its row menu. Idle is only
  a view: the device still counts until you remove it.
- **Revoked**: see below.

**Remove** on a Pending or Idle device is a revocation, confirmed with your
passkey: every member stops accepting what it writes. **People** shows a
device or box idle for 30 days with a hollow dot, and a box as **idle**.

A phone gets its name when it is added: the one you typed on the phone
("iPhone" unless you changed it), or **Phone · added 24 Nov** when it has
none. Rename it here. Who sees the name is under
[Device names](#device-names).

## Device names {#device-names}

A device's name is for you. Other members need its key, to check what it
signs, and whether it's revoked; never what you call it.

- **New devices are named for what they are**: "Mac", "Windows PC", "Linux
  box", "lt on Mac", "ligus on Linux box", "iPhone"; never the computer's
  host name or Sharing name (those are often a real name: "Michael's MacBook
  Air"). A `ligus serve` box without `--label` is named the same way. Type a
  name on the link screen when you link a computer, or rename any device
  later.
- **The name is kept on the device where you set it.**
- **Settings → Profile → Privacy → Show my device names here**, per
  workspace: on, your device names go on that workspace's log, so your other
  devices there show them too (and so does everyone else in it). Off, the log
  gets no name and other members see "one of Mike's devices". Your desktop's
  host name follows it too ("Mac" when off).
- **The default** is on while you're the workspace's only person, and off
  once anyone else is in it: when someone joins a workspace you were alone
  in, your desktop clears your device names there.
- **Names used before stay in older history.** Turning it off hides them from
  the current view, not from the log.
- Passkey names ("MacBook Touch ID") never go on a workspace's log.
- The rules-4 readiness list (Settings → Workspace rules) counts other
  people's devices without names ("2 of Ben's devices are on 0.4.1"); your
  own devices and boxes keep theirs.

An older Ligus shows "Device 1a2b3c4d" for a device without a name. What
members can verify doesn't change: device keys, revocations and signatures
stay on each workspace's log. A phone that renames itself (in the phone app)
writes the name it chose to that workspace.

## Revoked devices

Revoked devices fold into **Revoked (N)** at the bottom of My devices,
collapsed (Ligus remembers whether you opened it, on this device). Each is one
line, its name and when it was revoked; **Details** in its row menu shows what
each box did (tunnel, push, session). **Remove from view** hides it on this
device only: it stays revoked, and every member keeps refusing it. **Show
hidden** in the group's **⋯** brings hidden ones back. A revoked device whose cleanup isn't
finished on some box (a tunnel not cut yet) stays in view above the group with
a one-line warning and **Retry now**.

![My devices: two devices, one revocation still cleaning up, and the Revoked group open (demo data)](../images/desktop-settings-devices-light.png#only-light){ width="720" loading=lazy }
![My devices: two devices, one revocation still cleaning up, and the Revoked group open (demo data)](../images/desktop-settings-devices-dark.png#only-dark){ width="720" loading=lazy }

## Troubleshooting {#troubleshooting}

| What you see | Why | What to do |
|---|---|---|
| "this request is too old" | requests last 15 minutes | make a new one on the computer |
| "the clipboard doesn't hold a desktop code" | something else was copied last | on the desktop choose **Copy for lt** again, then press Enter |
| "the clipboard holds this computer's request" | the computer's own request is still on the clipboard | add it on the desktop first, then **Copy for lt** |
| "your desktop's approval hasn't reached this computer yet" | the desktop hasn't synced since you added it | keep the desktop online a moment, then try again (the grant lasts 30 minutes) |
| "already in the workspace as someone else" | this computer already acted as another member here (it signed as them) | make a new request on it (`ligus devices request --new-device`) |
| "Ben also certified this computer's key. That gives them nothing over it." | another member certified the computer's public key for their own account | nothing: the link goes through, and the computer acts only as you. If you didn't expect it, tell an Admin |
| "Guarded mode is on: no device can be added" | Guarded mode is on | an Admin turns it off first |
| "add a passkey first" | your account has no passkey here | Settings → Passkeys & keys |
| the relay refuses the computer | a gated relay | sign in as yourself on the computer (`ligus auth login`) |
| "a computer is linked by a person at it" (exit 4) | `--to` ran without a terminal | run it in a terminal, or use the paste path |
| "this relay has no approval mailbox" (exit 3) | the relay doesn't offer it | paste the link request `--to` printed ([By paste](#paste)) |
| "the approval wasn't found on the workspace log: nothing was linked" | your desktop hasn't published the certificate yet | keep the desktop online and synced, then start again |
| "Linking … didn't finish. Nothing was added." (desktop Inbox) | the computer didn't confirm within 2 minutes | start again from the computer |
| a workspace shows **Not included** on the new computer | your desktop didn't add it there (its passkey was cancelled, or it can't add devices there) | link it later: **＋ → Join → Link this computer** with that workspace's approval address |
| a workspace shows **Didn't link** with **Try again** | its approval hasn't reached the new computer yet | keep your desktop online, then **Try again** (within 30 minutes) |
| "Your desktop also offers 2 more workspaces" (`ligus devices request --to`) | a CLI data dir syncs one workspace | link each from its own data dir |

For how this works underneath (the codes, what is sealed, what each side
checks), see the design note `docs/design/link-a-computer.md` in the
repository.
