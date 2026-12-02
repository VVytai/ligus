// The People pane's one members list, grouped by who a thing belongs to:
//
//   You           your name · role, with your devices nested under it
//   Boxes         each box (ligus serve or a worker) once: its host record
//                 and its service member are one row
//   Other people  each person · role, with their devices nested under it
//
// Pure: it only joins data the desktop already lists (members, hosts, your
// devices, agents). How the pieces link today:
//
//   - your devices: list_my_devices' deviceId is the host id of a device
//     that hosts (a host's id is its device id);
//   - a box's member: a box registers its host under its own member, so the
//     host's ownerName is that service member's display name (the host DTO
//     carries the owner's name, not its id). A box enrolled as one of your
//     devices has no member of its own and shows as yours (`mine`);
//   - another person's device: the host's ownerName is their display name;
//   - agents: an agent's hostId names the host it runs on; an empty hostId
//     is its owner's own computer (for your agents: this device).

import type { WorkspaceHostDto } from "@/bindings/WorkspaceHostDto";
import type { WorkspaceMemberDto } from "@/bindings/WorkspaceMemberDto";
import type { MyDeviceDto } from "@/lib/ipc";

export type GroupMember = WorkspaceMemberDto & { index: number };

export type GroupAgent = { name: string; hostId: string; ownerActorId: string };

/// One device nested under a person.
export type DeviceItem = {
  id: string;
  label: string;
  online: boolean;
  /// Its host record, when it hosts (or offers to host) agents.
  host?: WorkspaceHostDto;
  /// Your own device's entry from My devices.
  device?: MyDeviceDto;
  /// Agents that run here, by name.
  runs: string[];
};

/// One box: a host record, its service member, or both.
export type BoxItem = {
  key: string;
  label: string;
  host?: WorkspaceHostDto;
  member?: GroupMember;
  runs: string[];
};

export type PersonItem<M extends GroupMember = GroupMember> = {
  /// Absent for a host whose owner matches no listed member.
  member?: M;
  name: string;
  devices: DeviceItem[];
};

export type PeopleGroups<M extends GroupMember = GroupMember> = {
  you: DeviceItem[];
  boxes: BoxItem[];
  people: PersonItem<M>[];
};

/// A device counts as online when its host says so, or (for one that hosts
/// nothing, like a phone) when it was seen within the hosts' online window.
const ONLINE_WINDOW_MS = 90_000;
function seenRecently(iso: string | null | undefined, now: number): boolean {
  if (!iso) return false;
  const t = Date.parse(iso);
  return !Number.isNaN(t) && now - t <= ONLINE_WINDOW_MS;
}

export function groupPeople<M extends GroupMember>(args: {
  /// Everyone on the roster except you (collaborators, boxes included).
  members: M[];
  hosts: WorkspaceHostDto[];
  myDevices: MyDeviceDto[];
  agents: GroupAgent[];
  /// Your member's actor id: your agents without a host run on this device.
  selfActorId?: string;
  now?: number;
}): PeopleGroups<M> {
  const { members, hosts, myDevices, agents, selfActorId, now = Date.now() } = args;
  const runsOn = (hostId: string) => agents.filter((a) => a.hostId === hostId).map((a) => a.name);
  const mineHere = (selfActorId ? agents.filter((a) => !a.hostId && a.ownerActorId === selfActorId) : []).map((a) => a.name);

  // You: your devices (My devices), each joined to its host record.
  const hostById = new Map(hosts.map((h) => [h.id, h]));
  const you: DeviceItem[] = [];
  const claimed = new Set<string>();
  for (const d of myDevices) {
    if (d.revoked) continue;
    const host = hostById.get(d.deviceId);
    if (host?.kind === "worker") continue; // a box enrolled as your device: listed under Boxes
    if (host) claimed.add(host.id);
    you.push({
      id: d.deviceId,
      label: host?.label || d.label,
      online: host ? host.online : d.thisDevice || seenRecently(d.lastSeen, now),
      host,
      device: d,
      runs: [...(host ? runsOn(host.id) : []), ...(d.thisDevice ? mineHere : [])],
    });
  }
  // A device of yours that hosts but isn't in My devices (a local
  // workspace, or one My devices doesn't know yet).
  for (const h of hosts) {
    if (h.kind !== "device" || !h.mine || claimed.has(h.id)) continue;
    claimed.add(h.id);
    you.push({ id: h.id, label: h.label, online: h.online, host: h, runs: runsOn(h.id) });
  }

  // Boxes: every worker host once, joined to its service member by name
  // (only when exactly one service member has that name).
  const services = members.filter((m) => m.kind === "service");
  const byServiceName = new Map<string, M[]>();
  for (const m of services) byServiceName.set(m.displayName, [...(byServiceName.get(m.displayName) ?? []), m]);
  const boxes: BoxItem[] = [];
  const boxMembers = new Set<string>();
  for (const h of hosts) {
    if (h.kind !== "worker") continue;
    const named = h.mine ? [] : (byServiceName.get(h.ownerName) ?? []).filter((m) => !boxMembers.has(m.id));
    const member = named.length === 1 ? named[0] : undefined;
    if (member) boxMembers.add(member.id);
    claimed.add(h.id);
    boxes.push({ key: `host:${h.id}`, label: h.label || member?.displayName || "Unnamed box", host: h, member, runs: runsOn(h.id) });
  }
  // A box member with no host record yet (it joined but never registered).
  for (const m of services) {
    if (boxMembers.has(m.id)) continue;
    boxes.push({ key: `member:${m.id}`, label: m.displayName, member: m, runs: [] });
  }

  // Other people, each with their devices (hosts they registered).
  const people: PersonItem<M>[] = members
    .filter((m) => m.kind !== "service")
    .map((m) => ({ member: m, name: m.displayName, devices: [] }));
  const byName = new Map<string, PersonItem<M>[]>();
  for (const p of people) byName.set(p.name, [...(byName.get(p.name) ?? []), p]);
  for (const h of hosts) {
    if (claimed.has(h.id) || h.kind !== "device") continue;
    const owners = byName.get(h.ownerName) ?? [];
    const device: DeviceItem = { id: h.id, label: h.label, online: h.online, host: h, runs: runsOn(h.id) };
    if (owners.length === 1) {
      owners[0].devices.push(device);
    } else {
      // No member (or more than one) by that name: its own entry.
      people.push({ name: h.ownerName || "Someone", devices: [device] });
    }
  }
  return { you, boxes, people };
}

/// "runs @a", "runs @a, @b", "runs @a, @b +2": whole names only.
export function runsHint(names: string[], max = 2): string {
  if (names.length === 0) return "";
  const shown = names.slice(0, max).map((n) => `@${n}`).join(", ");
  const more = names.length - max;
  return more > 0 ? `runs ${shown} +${more}` : `runs ${shown}`;
}

/// "offers rdna", "offers rdna, claude-code +1": whole names only.
export function offersHint(host: WorkspaceHostDto, max = 2): string {
  const names = host.offers?.length ? host.offers.map((o) => o.name) : (host.modelGateways ?? []).map((g) => g.name);
  const unique = [...new Set(names)];
  if (unique.length === 0) return "";
  const shown = unique.slice(0, max).join(", ");
  const more = unique.length - max;
  return more > 0 ? `offers ${shown} +${more}` : `offers ${shown}`;
}

/// "Owner", "Contributor": a role as a row shows it.
export function roleLabel(role: string): string {
  return role ? role[0].toUpperCase() + role.slice(1) : role;
}
