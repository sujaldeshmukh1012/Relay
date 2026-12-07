import { decodeCanonical, type CborValue } from "./cbor";
import { ErrorCode, RelayVerifyError } from "./errors";
import { buf, toHex } from "./hex";

export interface Envelope {
  messageType: number;
  workspaceId: string;       // hex
  originDeviceId: string;    // hex
  sequence: number | bigint;
  payload: Map<number | string, CborValue>;
  audience?: string[];       // hex
  objectId: string;          // hex SHA-256 of the canonical object bytes
}

const bad = (code: number, why: string): never => { throw new RelayVerifyError(code, `envelope: ${why}`); };
const bytes32 = (v: CborValue | undefined, what: string): string =>
  v instanceof Uint8Array && v.length === 32 ? toHex(v) : bad(ErrorCode.invalidObject, what);

/** Parse the immutable object (PROTOCOL_CONSTANTS s5). Rejects unknown keys 0..127 and unsupported schema. */
export async function parseEnvelope(objectBytes: Uint8Array): Promise<Envelope> {
  const m = decodeCanonical(objectBytes);
  if (!(m instanceof Map)) return bad(ErrorCode.invalidObject, "not a map");
  for (const k of m.keys()) {
    if (typeof k !== "number") bad(ErrorCode.invalidObject, "key type");
    if ((k as number) > 10 && (k as number) < 128) bad(ErrorCode.unsupportedSchema, `unknown key ${k}`);
    if ((k as number) >= 256 || (k as number) < 0) bad(ErrorCode.invalidObject, "key out of registry");
  }
  const proto = m.get(0);
  if (!Array.isArray(proto) || proto.length !== 2 || proto[0] !== 1 || proto[1] !== 0) bad(ErrorCode.unsupportedSchema, "protocol must be [1,0]");
  const mt = m.get(1);
  if (typeof mt !== "number" || mt < 0 || mt > 0xffff) bad(ErrorCode.invalidObject, "message_type");
  const seq = m.get(4);
  if (typeof seq !== "number" && typeof seq !== "bigint") bad(ErrorCode.invalidObject, "sequence");
  if (m.get(5) !== 1) bad(ErrorCode.unsupportedSchema, "schema_version");
  const payload = m.get(6);
  if (!(payload instanceof Map)) bad(ErrorCode.invalidObject, "payload");
  if (m.get(10) !== 0) bad(ErrorCode.unsupportedSchema, "extension_flags");
  let audience: string[] | undefined;
  const a = m.get(7);
  if (a !== undefined) {
    if (a instanceof Uint8Array) audience = [bytes32(a, "audience")];
    else if (Array.isArray(a) && a.length >= 1 && a.length <= 16) audience = a.map((x) => bytes32(x, "audience"));
    else bad(ErrorCode.invalidObject, "audience");
  }
  const id = new Uint8Array(await crypto.subtle.digest("SHA-256", buf(objectBytes)));
  return {
    messageType: mt as number,
    workspaceId: bytes32(m.get(2), "workspace_id"),
    originDeviceId: bytes32(m.get(3), "origin_device_id"),
    sequence: seq as number | bigint,
    payload: payload as Map<number | string, CborValue>,
    audience,
    objectId: toHex(id),
  };
}
