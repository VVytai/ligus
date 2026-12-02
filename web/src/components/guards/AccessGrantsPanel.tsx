import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  dropAccessGrant,
  getAcceptAccessGrants,
  listAccessGrants,
  revokeAccessGrant,
  setAcceptAccessGrants,
  type AccessGrantDto,
} from "@/lib/ipc";
import { toast, errMsg } from "@/components/Toast";
import { Button, ErrorState, Hint, LoadingState, Section, Switch } from "@/components/ui";
import { docsUrl } from "@/lib/docs";
import { ACCESS_DOCS } from "@/components/DecisionCard";

function when(ms: number): string {
  if (!ms) return "";
  return new Date(ms).toLocaleString([], { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });
}

/// Settings → Guards → Access you've given agents: the access cards you
/// allowed (with Revoke, everywhere), the grants this device applies for
/// other people (with Stop on this device), and whether this device takes
/// grants from people other than you at all.
export function AccessGrantsPanel() {
  const qc = useQueryClient();
  const grants = useQuery({ queryKey: ["access-grants"], queryFn: () => listAccessGrants(null), refetchInterval: 15000 });
  const accept = useQuery({ queryKey: ["accept-access-grants"], queryFn: getAcceptAccessGrants });
  const refresh = () => void qc.invalidateQueries({ queryKey: ["access-grants"] });
  const setAccept = useMutation({
    mutationFn: (on: boolean) => setAcceptAccessGrants(on),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["accept-access-grants"] }),
    onError: (e) => toast.error(errMsg(e)),
  });
  const revoke = useMutation({
    mutationFn: (g: AccessGrantDto) => revokeAccessGrant(g.chatId, g.grantId),
    onSuccess: refresh,
    onError: (e) => toast.error(`Couldn't revoke it: ${errMsg(e)}`),
  });
  const drop = useMutation({
    mutationFn: (g: AccessGrantDto) => dropAccessGrant(g.workspaceId, g.grantId),
    onSuccess: refresh,
    onError: (e) => toast.error(`Couldn't stop it: ${errMsg(e)}`),
  });
  const rows = grants.data ?? [];
  const mine = rows.filter((g) => g.mine);
  const others = rows.filter((g) => !g.mine && g.heldHere);
  const row = (g: AccessGrantDto) => (
    <li key={g.grantId} className="flex items-start gap-2 py-1 text-[13px]" data-testid="access-grant">
      <div className="min-w-0 flex-1">
        <div>{`${g.agentName} · ${g.items.join("; ")}`}</div>
        <div className="text-[11.5px] text-ink-soft">
          {`${g.chatTitle || "a chat"} · this ${g.scope}${g.mine ? "" : ` · allowed by ${g.grantorName}`} · `}
          {g.inForce ? (g.expiresAtMs ? `until ${when(g.expiresAtMs)}` : "in force") : `ended: ${g.ended ?? ""}`}
        </div>
      </div>
      {g.inForce && g.mine && (
        <Button size="sm" disabled={revoke.isPending} onClick={() => revoke.mutate(g)}>
          Revoke
        </Button>
      )}
      {g.inForce && !g.mine && g.heldHere && (
        <Button size="sm" disabled={drop.isPending} onClick={() => drop.mutate(g)}>
          Stop on this device
        </Button>
      )}
    </li>
  );
  return (
    <Section
      title="Access you've given agents"
      help="guards.access-grants"
      info="When a sandbox blocks something an agent needs, it can ask the person who started its turn for one narrow grant on an access card: an exact public site, a network preset, web search or read-only GitHub. Allowed for this turn, or for this chat (only that agent's turns you start there, on the machine that runs it, for 7 days at most). Revoke takes it back everywhere at once."
    >
      <Hint>
        <a className="underline" href={docsUrl(ACCESS_DOCS)} target="_blank" rel="noreferrer">
          About agents asking for access
        </a>
      </Hint>
      {grants.isError && <ErrorState text="Couldn't load the access you've given." onRetry={() => void grants.refetch()} />}
      {grants.isPending && <LoadingState rows={1} label="Loading" />}
      {grants.data && mine.length === 0 && others.length === 0 && <Hint>No agent has been given access yet.</Hint>}
      {mine.length > 0 && <ul data-testid="access-grants-mine">{mine.map(row)}</ul>}
      {others.length > 0 && (
        <>
          <Hint>Applied on this device for other people:</Hint>
          <ul data-testid="access-grants-held">{others.map(row)}</ul>
        </>
      )}
      {accept.data !== undefined && (
        <label className="mt-1 flex items-center justify-between gap-3 text-[13px]" data-testid="accept-access-grants">
          <span>Accept access grants from people using my agents on this device</span>
          <Switch on={accept.data} onChange={(on) => setAccept.mutate(on)} disabled={setAccept.isPending} label="Accept access grants from people using my agents on this device" />
        </label>
      )}
    </Section>
  );
}
