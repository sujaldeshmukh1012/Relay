import { describe, expect, it } from "vitest";
import { enrollPayload, messagePayload, mint, newDevice, revokePayload } from "../../../shared/verify/factory";
import { Roles, WorkspaceTrust } from "../../../shared/verify/trust";
import { project } from "./project";

const WS = "5".repeat(64);
const HELP = "RL1|H|1700000000|need=medical;people=2;lat=37.77490;lon=-122.41940;acc=10;bat=55;note=Trapped";

async function world() {
  const authority = await newDevice(), admin = await newDevice(), member = await newDevice(), outsider = await newDevice();
  const trust = await WorkspaceTrust.pin(WS, [authority.coseKey]);
  let seq = 0;
  const enroll = async (d: typeof admin, roles: number) =>
    trust.addUpdate((await mint(authority, { workspace: WS, type: 770, sequence: ++seq, payload: enrollPayload(d, roles) })).record);
  await enroll(admin, Roles.transport | Roles.verify | Roles.contractApprover);
  await enroll(member, Roles.transport | Roles.verify);
  const msg = (d: typeof admin, body: string, ws = WS) => mint(d, { workspace: ws, type: 768, sequence: ++seq, payload: messagePayload(body) });
  return { authority, admin, member, outsider, trust, msg, seq: () => ++seq };
}
const doc = (m: { objectId: string; record: Uint8Array }) => ({ objectId: m.objectId, record: m.record });

describe("project: verification gates operational state", () => {
  it("projects a member help request as a verified incident with location", async () => {
    const w = await world();
    const p = await project(w.trust, [doc(await w.msg(w.member, HELP))]);
    expect(p.rejected).toEqual([]);
    expect(p.incidents).toHaveLength(1);
    expect(p.incidents[0]).toMatchObject({ kind: "help_request", severity: "critical", verification: "verified", delivery: "queued", peopleAffected: 2 });
    expect(p.incidents[0].location).toMatchObject({ latitude: 37.7749, longitude: -122.4194, accuracyMeters: 10 });
  });
  it("marks only approver/authority broadcasts official", async () => {
    const w = await world();
    const p = await project(w.trust, [doc(await w.msg(w.admin, "RL1|A|1700000001|Evacuate zone 3")), doc(await w.msg(w.member, "RL1|B|1700000002|Free food at park"))]);
    const byText = Object.fromEntries(p.broadcasts.map((b) => [b.text, b]));
    expect(byText["Evacuate zone 3"]).toMatchObject({ official: true, important: true });
    expect(byText["Free food at park"]).toMatchObject({ official: false, important: false });
  });
  it("rejects records from non-members and never projects them", async () => {
    const w = await world();
    const p = await project(w.trust, [doc(await w.msg(w.outsider, HELP))]);
    expect(p.incidents).toEqual([]);
    expect(p.rejected).toHaveLength(1);
  });
  it("rejects a forged Firestore document id", async () => {
    const w = await world();
    const m = await w.msg(w.member, HELP);
    const p = await project(w.trust, [{ objectId: "00".repeat(32), record: m.record }]);
    expect(p.incidents).toEqual([]); expect(p.rejected[0].reason).toMatch(/object id/);
  });
  it("rejects a tampered record", async () => {
    const w = await world();
    const m = await w.msg(w.member, HELP);
    const bad = m.record.slice(); bad[bad.length - 5] ^= 1;
    const p = await project(w.trust, [{ objectId: m.objectId, record: bad }]);
    expect(p.incidents).toEqual([]); expect(p.rejected).toHaveLength(1);
  });
  it("rejects a record for a foreign workspace", async () => {
    const w = await world();
    const p = await project(w.trust, [doc(await w.msg(w.member, HELP, "6".repeat(64)))]);
    expect(p.incidents).toEqual([]); expect(p.rejected).toHaveLength(1);
  });
  it("stops accepting a revoked member", async () => {
    const w = await world();
    await w.trust.addUpdate((await mint(w.authority, { workspace: WS, type: 770, sequence: w.seq(), payload: revokePayload(w.member, 2) })).record);
    const p = await project(w.trust, [doc(await w.msg(w.member, HELP))]);
    expect(p.incidents).toEqual([]); expect(p.rejected).toHaveLength(1);
  });
  it("cloud presence is not delivery: only signed receipts advance state", async () => {
    const w = await world();
    const m = await w.msg(w.member, HELP);
    expect((await project(w.trust, [doc(m)])).incidents[0].delivery).toBe("queued");
    const withReceipt = await project(w.trust, [doc(m)], new Map([[m.objectId, "relay_stored" as const]]), new Map([[m.objectId, "Medic 4"]]));
    expect(withReceipt.incidents[0]).toMatchObject({ delivery: "relay_stored", assignedResponder: "Medic 4" });
  });
  it("de-duplicates repeated documents and sorts critical first", async () => {
    const w = await world();
    const low = await w.msg(w.member, "RL1|H|1700000100|need=shelter;people=1;note=Tent");
    const crit = await w.msg(w.member, HELP);
    const p = await project(w.trust, [doc(low), doc(low), doc(crit)]);
    expect(p.incidents.map((i) => i.severity)).toEqual(["critical", "urgent"]);
  });
});
