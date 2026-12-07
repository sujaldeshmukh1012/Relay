import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { decodeCanonical, ErrorCode, fromHex, RelayVerifyError, toHex, verifySignedRecord } from "./index";
import { sigStructure } from "./cose";

const vec = (name: string) => JSON.parse(readFileSync(new URL(`../../core/conformance/vectors/${name}`, import.meta.url), "utf8"));
const codeOf = async (f: () => unknown | Promise<unknown>): Promise<number | undefined> => {
  try { await f(); } catch (e) { return e instanceof RelayVerifyError ? e.code : -1; }
  return undefined;
};

describe("canonical CBOR: frozen negative vectors", () => {
  for (const c of vec("negative.json").cases.filter((x: { cbor_hex?: string }) => x.cbor_hex)) {
    it(`${c.mutation} -> ${c.expected_error}`, async () => {
      expect(await codeOf(() => decodeCanonical(fromHex(c.cbor_hex)))).toBe(c.expected_error);
    });
  }
});

describe("golden object: canonical-cose.json", () => {
  const c = vec("canonical-cose.json");
  const record = fromHex(c.cose_sign1_untagged_hex);
  const key = fromHex(c.cose_key_hex);

  it("Sig_structure matches the frozen bytes", () => {
    expect(toHex(sigStructure(fromHex(c.protected_hex), fromHex(c.immutable_object_hex)))).toBe(c.sig_structure_hex);
  });
  it("verifies and recomputes the object id", async () => {
    const v = await verifySignedRecord(record, key, c.object_id_hex);
    expect(v.envelope.objectId).toBe(c.object_id_hex);
    expect(v.envelope.messageType).toBe(768);
    expect(v.signerDeviceId).toBe(c.device_id_hex);
  });
  it("accepts the transfer-record form and rejects a mismatched inner id", async () => {
    const tr = fromHex(c.transfer_record_hex);
    const v = await verifySignedRecord(tr, key, c.object_id_hex);
    expect(v.envelope.objectId).toBe(c.object_id_hex);
    const bad = tr.slice(); bad[3] ^= 1; // declared object id inside the transfer record
    expect(await codeOf(() => verifySignedRecord(bad, key))).toBe(ErrorCode.invalidObject);
  });
  it("accepts optional tag 18", async () => {
    const tagged = new Uint8Array([0xd2, ...record]);
    await expect(verifySignedRecord(tagged, key)).resolves.toBeTruthy();
  });
  it("rejects wrong expected object id", async () => {
    expect(await codeOf(() => verifySignedRecord(record, key, "00".repeat(32)))).toBe(ErrorCode.invalidObject);
  });
  it("rejects an altered payload byte (1101 or structural)", async () => {
    const bad = record.slice();
    bad[bad.length - 70] ^= 1; // inside the signed object
    expect(await codeOf(() => verifySignedRecord(bad, key))).toBeDefined();
  });
  it("rejects every single-byte flip of the signature", async () => {
    for (let i = record.length - 64; i < record.length; i++) {
      const bad = record.slice(); bad[i] ^= 1;
      expect(await codeOf(() => verifySignedRecord(bad, key)), `byte ${i}`).toBeDefined();
    }
  });
  it("rejects a different key", async () => {
    const other = fromHex(vec("prosp-bytes.json").keys.esp32.cose_key_hex);
    expect(await codeOf(() => verifySignedRecord(record, other))).toBe(ErrorCode.invalidSignature);
  });
  it("rejects the frozen high-S signature", async () => {
    const hi = vec("negative.json").cases.find((x: { mutation: string }) => x.mutation === "high_s_signature");
    const bad = record.slice();
    bad.set(fromHex(hi.raw_signature_hex), record.length - 64);
    expect(await codeOf(() => verifySignedRecord(bad, key))).toBe(ErrorCode.invalidSignature);
  });
});

describe("golden objects: prosp-bytes.json (every signed object, all four device keys)", () => {
  const p = vec("prosp-bytes.json");
  const keys: Record<string, string> = {};
  for (const k of Object.values(p.keys) as { device_id_hex: string; cose_key_hex: string }[]) keys[k.device_id_hex] = k.cose_key_hex;
  for (const [name, o] of Object.entries(p.objects) as [string, { origin: string; object_id_hex: string; cose_sign1_hex: string; message_type: number; sequence: number }][]) {
    it(`${name} verifies with its origin key`, async () => {
      const v = await verifySignedRecord(fromHex(o.cose_sign1_hex), fromHex(keys[o.origin]), o.object_id_hex);
      expect(v.envelope.messageType).toBe(o.message_type);
      expect(Number(v.envelope.sequence)).toBe(o.sequence);
      expect(v.envelope.workspaceId).toBe(p.workspace_id_hex);
    });
  }
});
