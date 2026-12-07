import { decodeCanonical, type CborValue } from "./cbor";
import { ErrorCode, RelayVerifyError } from "./errors";
import { buf, concat, toHex } from "./hex";

const enc = new TextEncoder();

/** Minimal canonical encoders for the fixed COSE structures we must rebuild byte-exactly. */
function head(major: number, n: number): Uint8Array {
  if (n < 24) return Uint8Array.of((major << 5) | n);
  if (n < 256) return Uint8Array.of((major << 5) | 24, n);
  if (n < 65536) return Uint8Array.of((major << 5) | 25, n >> 8, n & 255);
  return Uint8Array.of((major << 5) | 26, (n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255);
}
const bstr = (b: Uint8Array) => concat(head(2, b.length), b);
const tstr = (s: string) => { const b = enc.encode(s); return concat(head(3, b.length), b); };

/** Canonical `['Signature1', protected, h'', payload]`. */
export function sigStructure(protectedBytes: Uint8Array, payload: Uint8Array): Uint8Array {
  return concat(head(4, 4), tstr("Signature1"), bstr(protectedBytes), bstr(new Uint8Array(0)), bstr(payload));
}

export interface CoseSign1 {
  protectedBytes: Uint8Array;
  payload: Uint8Array;
  signature: Uint8Array;
  kid: Uint8Array;
}

const CONTENT_TYPE = "application/relay+cbor";

/**
 * Transfer record `{0: object_id, 1: bstr(COSE_Sign1)}` (the form exchanged over BLE and stored in the cloud) -> COSE_Sign1 bytes.
 * Returns the declared object id too; the caller must compare it with the recomputed id.
 */
export function unwrapTransferRecord(bytes: Uint8Array): { objectId: string; cose: Uint8Array } {
  const v = decodeCanonical(bytes);
  const bad = (why: string): never => { throw new RelayVerifyError(ErrorCode.invalidObject, `transfer record: ${why}`); };
  if (!(v instanceof Map) || v.size !== 2) return bad("shape");
  const oid = v.get(0), cose = v.get(1);
  if (!(oid instanceof Uint8Array) || oid.length !== 32 || !(cose instanceof Uint8Array)) return bad("fields");
  return { objectId: toHex(oid), cose };
}

/** Parse and structurally validate (no signature check). Accepts optional tag 18. */
export function parseCoseSign1(input: Uint8Array): CoseSign1 {
  const bytes = input[0] === 0xd2 ? input.subarray(1) : input;
  const v = decodeCanonical(bytes);
  const bad = (why: string): never => { throw new RelayVerifyError(ErrorCode.invalidObject, `COSE_Sign1: ${why}`); };
  if (!Array.isArray(v) || v.length !== 4) return bad("shape");
  const [prot, unprot, payload, sig] = v as CborValue[];
  if (!(prot instanceof Uint8Array) || !(payload instanceof Uint8Array) || !(sig instanceof Uint8Array)) return bad("types");
  if (!(unprot instanceof Map) || unprot.size !== 0) return bad("unprotected header must be empty");
  if (sig.length !== 64) return bad("signature length");
  const ph = decodeCanonical(prot);
  if (!(ph instanceof Map) || ph.size !== 3 || ph.get(1) !== -7 || ph.get(3) !== CONTENT_TYPE) return bad("protected header");
  const kid = ph.get(4);
  if (!(kid instanceof Uint8Array) || kid.length !== 32) return bad("kid");
  return { protectedBytes: prot, payload, signature: sig, kid };
}

/** P-256 group order; ES256 low-S is a RELAY policy (s <= n/2), not a crypto requirement. */
const N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;

export function isLowS(sig: Uint8Array): boolean {
  let s = 0n;
  for (let i = 32; i < 64; i++) s = (s << 8n) | BigInt(sig[i]);
  return s > 0n && s <= N / 2n;
}

export interface CosePublicKey { x: Uint8Array; y: Uint8Array }

/** Device ID = SHA-256 of the canonical COSE_Key bytes. */
export async function deviceIdOf(coseKeyBytes: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", buf(coseKeyBytes)));
}

export async function parseCoseKey(coseKeyBytes: Uint8Array): Promise<{ key: CosePublicKey; deviceId: Uint8Array }> {
  const k = decodeCanonical(coseKeyBytes);
  const x = k instanceof Map ? k.get(-2) : undefined, y = k instanceof Map ? k.get(-3) : undefined;
  if (!(k instanceof Map) || k.size !== 4 || k.get(1) !== 2 || k.get(-1) !== 1
      || !(x instanceof Uint8Array) || x.length !== 32 || !(y instanceof Uint8Array) || y.length !== 32) {
    throw new RelayVerifyError(ErrorCode.invalidObject, "COSE_Key shape");
  }
  return { key: { x, y }, deviceId: await deviceIdOf(coseKeyBytes) };
}

/** Verify ES256 over the Sig_structure with a key that must bind to the kid. Throws 1101 on any failure. */
export async function verifyCoseSign1(s: CoseSign1, coseKeyBytes: Uint8Array): Promise<void> {
  const fail = (why: string): never => { throw new RelayVerifyError(ErrorCode.invalidSignature, why); };
  const { key, deviceId } = await parseCoseKey(coseKeyBytes);
  if (toHex(deviceId) !== toHex(s.kid)) fail("key does not bind to kid");
  if (!isLowS(s.signature)) fail("high-S signature");
  let pub: CryptoKey;
  try {
    pub = await crypto.subtle.importKey("jwk", {
      kty: "EC", crv: "P-256", x: b64u(key.x), y: b64u(key.y), ext: true,
    }, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  } catch { return fail("public key not on curve"); }
  const ok = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, pub, buf(s.signature), buf(sigStructure(s.protectedBytes, s.payload)));
  if (!ok) fail("signature mismatch");
}

/** Detached ES256 (raw r||s, low-S) over `message` with a RELAY device key. Used for proof-of-possession outside MIP-1 objects. */
export async function verifyEs256(coseKeyBytes: Uint8Array, message: Uint8Array, signature: Uint8Array): Promise<boolean> {
  if (signature.length !== 64 || !isLowS(signature)) return false;
  const { key } = await parseCoseKey(coseKeyBytes);
  let pub: CryptoKey;
  try {
    pub = await crypto.subtle.importKey("jwk", { kty: "EC", crv: "P-256", x: b64u(key.x), y: b64u(key.y), ext: true },
      { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  } catch { return false; }
  return crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, pub, buf(signature), buf(message));
}

function b64u(b: Uint8Array): string {
  let s = "";
  for (const c of b) s += String.fromCharCode(c);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
