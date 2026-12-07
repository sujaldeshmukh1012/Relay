import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { fromHex, RelayVerifyError } from "./index";
import { Roles, WorkspaceTrust } from "./trust";
import { sha256Sync } from "./sha256";
import { toHex } from "./hex";

const p = JSON.parse(readFileSync(new URL("../../core/conformance/vectors/prosp-bytes.json", import.meta.url), "utf8"));
const rec = (n: string) => fromHex(p.objects[n].cose_sign1_hex);
const id = (n: string) => p.objects[n].object_id_hex as string;
const pin = () => WorkspaceTrust.pin(p.workspace_id_hex, [fromHex(p.keys.authority.cose_key_hex)]);

describe("sha256Sync", () => {
  it("matches known answers", () => {
    expect(toHex(sha256Sync(new Uint8Array()))).toBe("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    expect(toHex(sha256Sync(new TextEncoder().encode("abc")))).toBe("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  });
  it("matches WebCrypto across block boundaries", async () => {
    for (const n of [55, 56, 63, 64, 65, 119, 120, 1000]) {
      const b = new Uint8Array(n).map((_, i) => (i * 7) & 255);
      expect(toHex(sha256Sync(b))).toBe(toHex(new Uint8Array(await crypto.subtle.digest("SHA-256", b))));
    }
  });
});

describe("WorkspaceTrust over the frozen golden vectors", () => {
  it("authority-signed ENROLLs make members active with roles", async () => {
    const t = await pin();
    for (const n of ["enroll_ios", "enroll_esp32", "enroll_android"]) await t.addUpdate(rec(n), id(n));
    for (const k of ["ios", "esp32", "android"]) expect(t.isActive(p.keys[k].device_id_hex)).toBe(true);
    expect(t.hasRole(p.keys.ios.device_id_hex, Roles.transport | Roles.verify)).toBe(true);
    expect(t.hasRole(p.keys.ios.device_id_hex, Roles.workspaceAuthority)).toBe(false);
    expect(t.isAuthority(p.keys.authority.device_id_hex)).toBe(true);
  });
  it("accepts a member-signed record only after the member is enrolled", async () => {
    const t = await pin();
    await expect(t.accept(rec("evidence_a"), id("evidence_a"))).rejects.toMatchObject({ code: 1202 });
    await t.addUpdate(rec("enroll_ios"), id("enroll_ios"));
    const v = await t.accept(rec("evidence_a"), id("evidence_a"));
    expect(v.envelope.messageType).toBe(p.objects.evidence_a.message_type);
  });
  it("rejects an update that is not signed by a pinned authority", async () => {
    const t = await WorkspaceTrust.pin(p.workspace_id_hex, [fromHex(p.keys.esp32.cose_key_hex)]);
    await expect(t.addUpdate(rec("enroll_ios"))).rejects.toBeInstanceOf(RelayVerifyError);
  });
  it("rejects a foreign workspace", async () => {
    const t = await WorkspaceTrust.pin("22".repeat(32), [fromHex(p.keys.authority.cose_key_hex)]);
    await expect(t.addUpdate(rec("enroll_ios"))).rejects.toMatchObject({ code: 1103 });
  });
  it("replay is idempotent", async () => {
    const t = await pin();
    await t.addUpdate(rec("enroll_ios")); await t.addUpdate(rec("enroll_ios"));
    expect(t.members.size).toBe(1);
  });
});
