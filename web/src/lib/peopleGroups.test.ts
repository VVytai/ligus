import { describe, it, expect } from "vitest";
import { groupPeople, offersHint, runsHint, roleLabel, type GroupMember } from "./peopleGroups";
import type { WorkspaceHostDto } from "@/bindings/WorkspaceHostDto";

const m = (id: string, displayName: string, kind = "human"): GroupMember => ({
  id,
  actorId: id,
  displayName,
  role: "contributor",
  title: "",
  index: 1,
  isSelf: false,
  avatarUrl: null,
  kind,
  isFounder: false,
  removeRefusal: null,
  roleOptions: [],
  regrantRefusal: null,
  leftAt: null,
});
const h = (id: string, kind: string, ownerName: string, mine = false, label = id): WorkspaceHostDto => ({
  id,
  kind,
  label,
  online: true,
  lastSeen: "",
  modelGateways: [],
  ownerName,
  mine,
  offers: [],
  readiness: "",
  build: "",
  upgradeTo: "",
});

describe("groupPeople", () => {
  it("lists a box once, joined to its service member", () => {
    const g = groupPeople({ members: [m("s1", "home-server", "service")], hosts: [h("b1", "worker", "home-server")], myDevices: [], agents: [] });
    expect(g.boxes).toHaveLength(1);
    expect(g.boxes[0].member?.id).toBe("s1");
    expect(g.boxes[0].host?.id).toBe("b1");
    expect(g.people).toHaveLength(0);
  });

  it("keeps a box member that never registered a host, and a box enrolled as your device", () => {
    const g = groupPeople({
      members: [m("s1", "old-box", "service")],
      hosts: [h("b2", "worker", "Mike", true, "serve")],
      myDevices: [{ deviceId: "b2", label: "serve", fingerprint: "", thisDevice: false, revoked: false, lastSeen: null, phone: false, named: true }],
      agents: [],
    });
    expect(g.boxes.map((b) => b.label).sort()).toEqual(["old-box", "serve"]);
    expect(g.boxes.find((b) => b.label === "serve")?.member).toBeUndefined();
    expect(g.you).toHaveLength(0);
  });

  it("doesn't guess when two box members share a name", () => {
    const g = groupPeople({
      members: [m("s1", "box", "service"), m("s2", "box", "service")],
      hosts: [h("b1", "worker", "box")],
      myDevices: [],
      agents: [],
    });
    expect(g.boxes).toHaveLength(3);
    expect(g.boxes.find((b) => b.host)?.member).toBeUndefined();
  });

  it("nests devices under their owner and counts your hostless agents on this device", () => {
    const g = groupPeople({
      members: [m("p1", "Maya")],
      hosts: [h("d-maya", "device", "Maya"), h("d-lt", "device", "Mike", true)],
      myDevices: [{ deviceId: "d-mac", label: "Mac", fingerprint: "", thisDevice: true, revoked: false, lastSeen: null, phone: false, named: true }],
      agents: [
        { name: "ligus", hostId: "", ownerActorId: "me" },
        { name: "theirs", hostId: "", ownerActorId: "p1" },
        { name: "agy", hostId: "d-lt", ownerActorId: "me" },
      ],
      selfActorId: "me",
    });
    expect(g.you.map((d) => [d.label, d.runs])).toEqual([
      ["Mac", ["ligus"]],
      ["d-lt", ["agy"]],
    ]);
    expect(g.people[0].devices.map((d) => d.id)).toEqual(["d-maya"]);
  });
});

describe("hints", () => {
  it("never cut a name", () => {
    expect(runsHint([])).toBe("");
    expect(runsHint(["ligus"])).toBe("runs @ligus");
    expect(runsHint(["a", "b"])).toBe("runs @a, @b");
    expect(runsHint(["a", "b", "c", "d"])).toBe("runs @a, @b +2");
    const box = h("b", "worker", "");
    expect(offersHint(box)).toBe("");
    expect(offersHint({ ...box, modelGateways: [{ name: "rdna", api: "openai" }] })).toBe("offers rdna");
    expect(roleLabel("contributor")).toBe("Contributor");
  });
});
