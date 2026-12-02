import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { PendingInviteRows } from "@/components/PendingInvitesBanner";
import { SandboxGrantsNotice } from "@/components/SandboxGrantsBanner";
import { WorkspaceTrustSheet } from "@/components/WorkspaceTrustBanner";
import { RepoSuggestionNotice, REPOS_KEY } from "@/components/settings/RepositoriesSection";
import { InboxItem } from "@/components/kit";
import { Button, InfoTip, SectionCap } from "@/components/ui";
import { ackSandboxReminder, approvalDecline, approvalDismissFact, keepUnpairedPhone, listWorkspaceRepos, revokeMyDevice, setSandboxSwitch } from "@/lib/ipc";
import { SANDBOX_SWITCH_KEY } from "@/components/settings/UnsandboxedSwitch";
import { UNPAIRED_KEY } from "@/state/useNeedsYou";
import { approvalTitle, needsYouCount, needsYouLabel, type ApprovalRef, type NeedsYouItem } from "@/lib/needsYou";
import { COPY as APPROVAL_COPY } from "@/components/ApprovalSheet";
import { APPROVALS_KEY, approvalSheet } from "@/state/approvals";
import { errMsg, toast } from "@/components/Toast";
import { liveTurns } from "@/state/liveTurns";
import { phoneAlerts } from "@/state/phoneAlerts";

export interface InboxActions {
  openChat: (sessionId: string) => void;
  /// Open a chat on its Review pane (a vote or an apply). Nothing is approved
  /// from the Inbox: the change has to be on screen first.
  openProposal: (sessionId: string, proposalId: string) => void;
  openSettingsTab: (tab: string) => void;
}

/// Everything that needs you, in one place: agents' questions (one row each,
/// answered in their chat), proposals waiting on your vote or ready to apply, runs that failed,
/// a phone code another phone answered, changed sandbox grants, repository
/// commands to enable, boxes asking to be your device, and invites. Below,
/// quieter, suggestions that don't need you. Opening a row takes you to it.
/// "now", "5m", "3h", "2d".
export function shortAgo(ms: number, now: number = Date.now()): string {
  const s = Math.max(0, Math.floor((now - ms) / 1000));
  if (s < 60) return "now";
  if (s < 3600) return `${Math.floor(s / 60)}m`;
  if (s < 86_400) return `${Math.floor(s / 3600)}h`;
  return `${Math.floor(s / 86_400)}d`;
}

export function Inbox({ items, actions }: { items: readonly NeedsYouItem[]; actions: InboxActions }) {
  const [trustOpen, setTrustOpen] = useState(false);
  const [severalOpen, setSeveralOpen] = useState(false);
  const qc = useQueryClient();
  // One request: one line, opening the sheet. Nothing is approved here.
  const approvalRow = (a: ApprovalRef) =>
    a.kind === "phone" ? (
      // Phones are added from My devices until they send code-match
      // requests themselves: read-only here.
      <InboxItem
        key={`approval:${a.rid}`}
        state="idle"
        title={approvalTitle(a)}
        detail="Add phones from My devices > Add a phone."
        when={shortAgo(a.createdAt)}
        whenInline
        onOpen={() => actions.openSettingsTab("account")}
      />
    ) : (
    <InboxItem
      key={`approval:${a.rid}`}
      state="idle"
      title={approvalTitle(a)}
      detail={a.kind === "presence" && a.summary ? a.summary : undefined}
      when={shortAgo(a.createdAt)}
      whenInline
      onOpen={() => approvalSheet.open(a.workspaceId, a.rid)}
      menu={[
        {
          label: "Decline",
          onSelect: () =>
            void approvalDecline(a.workspaceId, a.rid)
              .then(() => qc.invalidateQueries({ queryKey: APPROVALS_KEY }))
              .catch((e) => toast.error(errMsg(e))),
        },
      ]}
    />
  );
  const repos = useQuery({ queryKey: REPOS_KEY, queryFn: listWorkspaceRepos, retry: false });
  const n = needsYouCount(items);
  // Rows that render a whole kind at once (they own its data and actions)
  // go where the first item of that kind falls in the order.
  const placed = new Set<string>();
  const once = (kind: string) => {
    if (placed.has(kind)) return false;
    placed.add(kind);
    return true;
  };

  function row(item: NeedsYouItem) {
    const where = item.chatTitle;
    switch (item.kind) {
      case "ask":
      case "waiting":
        // No answer buttons here: the card is answered in its chat, where
        // its consequences are on screen.
        return (
          <InboxItem
            key={item.key}
            state="idle"
            title={item.title}
            context={where}
            onOpen={() => actions.openChat(item.chatId!)}
          />
        );
      case "vote":
      case "apply":
        return (
          <InboxItem
            key={item.key}
            state="idle"
            title={item.title}
            context={where}
            onOpen={() => actions.openProposal(item.chatId!, item.proposalId!)}
            actions={
              <Button size="sm" onClick={() => actions.openProposal(item.chatId!, item.proposalId!)}>
                Review
              </Button>
            }
          />
        );
      case "failed":
        return (
          <InboxItem
            key={item.key}
            state="failed"
            title={item.title}
            context={where}
            detail={liveTurns.failureOf(item.chatId!) ?? undefined}
            onOpen={() => actions.openChat(item.chatId!)}
            menu={[
              { label: "Open chat", onSelect: () => actions.openChat(item.chatId!) },
              { label: "Dismiss", onSelect: () => liveTurns.clearFailure(item.chatId!) },
            ]}
          />
        );
      case "phone":
        return (
          <InboxItem
            key={item.key}
            state="needsYou"
            title={item.title}
            detail="If the phone you added isn't the one in your hand, revoke it."
            onOpen={() => phoneAlerts.show()}
            actions={
              <Button size="sm" onClick={() => phoneAlerts.show()}>
                Review
              </Button>
            }
          />
        );
      case "unpaired": {
        const u = item.unpaired!;
        const refresh = () => qc.invalidateQueries({ queryKey: UNPAIRED_KEY });
        return (
          <InboxItem
            key={item.key}
            state="idle"
            title={item.title}
            detail="Remove the device too, if you no longer use it with Ligus."
            when={item.at ? shortAgo(item.at) : undefined}
            whenInline
            actions={
              <Button
                size="sm"
                onClick={() =>
                  void revokeMyDevice(u.deviceId)
                    .then(() => {
                      toast.success(`Removed ${u.name}.`);
                      void refresh();
                      void qc.invalidateQueries({ queryKey: ["my-devices"] });
                    })
                    .catch((e) => toast.error(errMsg(e)))
                }
              >
                Remove
              </Button>
            }
            menu={[
              {
                label: "Keep the device",
                onSelect: () =>
                  void keepUnpairedPhone(u.hostId, u.deviceId, u.at)
                    .then(refresh)
                    .catch((e) => toast.error(errMsg(e))),
              },
              { label: "My devices", onSelect: () => actions.openSettingsTab("account") },
            ]}
          />
        );
      }
      case "trust":
        return (
          <InboxItem
            key={item.key}
            state="idle"
            title={item.title}
            detail="MCP servers and runtimes stay inert until you enable them on this device."
            onOpen={() => setTrustOpen(true)}
            actions={
              <Button size="sm" onClick={() => setTrustOpen(true)}>
                Review
              </Button>
            }
          />
        );
      case "device":
        return (
          <InboxItem
            key={item.key}
            state="idle"
            title={item.title}
            detail="Boxes join as their own member: run ligus admit request on it, then Admit a box."
            onOpen={() => actions.openSettingsTab("account")}
            actions={
              <Button size="sm" onClick={() => actions.openSettingsTab("account")}>
                Review
              </Button>
            }
          />
        );
      case "approval": {
        const list = item.approvals ?? [];
        if (list.length === 1) return approvalRow(list[0]);
        return [
          <InboxItem
            key={item.key}
            state="idle"
            title={item.title}
            when={item.at ? shortAgo(item.at) : undefined}
            whenInline
            onOpen={() => setSeveralOpen((v) => !v)}
          />,
          ...(severalOpen ? [<div key={`${item.key}:list`} role="group" aria-label="Requests to approve" className="pl-4">{list.map(approvalRow)}</div>] : []),
        ];
      }
      case "approvalFact":
        return (
          <InboxItem
            key={item.key}
            state="idle"
            title={item.title}
            when={item.at ? shortAgo(item.at) : undefined}
            whenInline
            actions={
              item.fact?.kind === "notMe" ? (
                <>
                  {item.fact.help && <InfoTip label="what Not me does" help="devices.passkey-handoff" text={item.fact.help} />}
                  <Button size="sm" onClick={() => actions.openSettingsTab("account")}>
                    My devices
                  </Button>
                </>
              ) : item.fact?.help || item.fact?.kind === "mismatch" ? (
                <InfoTip
                  label={item.fact.kind === "mismatch" ? "a request that didn't match" : "a link that didn't finish"}
                  help="devices.code-mismatch" text={item.fact.help ?? APPROVAL_COPY.aboutMismatch}
                />
              ) : undefined
            }
            menu={[
              {
                label: "Dismiss",
                onSelect: () =>
                  void approvalDismissFact(item.fact!.key)
                    .then(() => qc.invalidateQueries({ queryKey: APPROVALS_KEY }))
                    .catch(() => {}),
              },
            ]}
          />
        );
      case "sandbox":
        return once("sandbox") ? <SandboxGrantsNotice key="sandbox" /> : null;
      case "unsandboxed": {
        const refresh = () => qc.invalidateQueries({ queryKey: SANDBOX_SWITCH_KEY });
        return (
          <InboxItem
            key={item.key}
            state="idle"
            title={item.title}
            detail="You chose Keep it off. Turn the sandbox back on unless you still need it."
            onOpen={() => actions.openSettingsTab("sandbox")}
            actions={
              <Button
                size="sm"
                onClick={() =>
                  void setSandboxSwitch({ unsandboxed: false })
                    .then(refresh)
                    .catch((e) => toast.error(errMsg(e)))
                }
              >
                Turn the sandbox on
              </Button>
            }
            menu={[{ label: "Keep it off", onSelect: () => void ackSandboxReminder().then(refresh).catch((e) => toast.error(errMsg(e))) }]}
          />
        );
      }
      case "invite":
        return once("invite") ? <PendingInviteRows key="invites" /> : null;
    }
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col overflow-y-auto" data-testid="inbox">
      <div className="mx-auto w-full max-w-[760px] px-6 py-6">
        <h1 className="ligus-title" style={{ color: "var(--ligus-ink)" }}>
          Inbox
        </h1>
        <p className="mt-0.5 text-[12.5px] text-ink-soft">{n > 0 ? needsYouLabel(n) : "Nothing needs you."}</p>
        {items.length > 0 && (
          <div role="list" aria-label="Needs you" className="mt-4 flex flex-col divide-y divide-[color:var(--ligus-line)]">
            {items.flatMap((i) => row(i) ?? [])}
          </div>
        )}
        {repos.data?.suggestion && (
          <section aria-label="Suggestions" className="mt-6">
            <SectionCap>Suggestions</SectionCap>
            <div className="mt-1 px-1">
              <RepoSuggestionNotice />
            </div>
          </section>
        )}
      </div>
      {trustOpen && <WorkspaceTrustSheet onClose={() => setTrustOpen(false)} />}
    </div>
  );
}
