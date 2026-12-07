/** Test-only: mint canonical RELAY objects signed with fresh P-256 keys. Mirrors the Swift/C encoders byte for byte. */
import { buf, concat, toHex } from "./hex";

export type C = number | bigint | boolean | null | string | Uint8Array | C[] | Map<number | string, C>;

function head(major: number, n: number): Uint8Array {
  if (n < 24) return Uint8Array.of((major << 5) | n);
  if (n < 256) return Uint8Array.of((major << 5) | 24, n);
  if (n < 65536) return Uint8Array.of((major << 5) | 25, n >> 8, n & 255);
  return Uint8Array.of((major << 5) | 26, (n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255);
}
const cmp = (a: Uint8Array, b: Uint8Array) => { for (let i = 0; i < Math.min(a.length, b.length); i++) if (a[i] !== b[i]) return a[i] - b[i]; return a.length - b.length; };

export function enc(v: C): Uint8Array {
  if (v === null) return Uint8Array.of(0xf6);
  if (v === true) return Uint8Array.of(0xf5);
  if (v === false) return Uint8Array.of(0xf4);
  if (typeof v === "number") return v >= 0 ? head(0, v) : head(1, -1 - v);
  if (typeof v === "string") { const b = new TextEncoder().encode(v); return concat(head(3, b.length), b); }
  if (v instanceof Uint8Array) return concat(head(2, v.length), v);
  if (Array.isArray(v)) return concat(head(4, v.length), ...v.map(enc));
  if (v instanceof Map) {
    const items = [...v.entries()].map(([k, x]) => [enc(k), enc(x)] as const).sort((a, b) => cmp(a[0], b[0]));
    return concat(head(5, items.length), ...items.flatMap(([k, x]) => [k, x]));
  }
  throw new Error("unsupported");
}

const N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;

export interface Dev { priv: CryptoKey; coseKey: Uint8Array; id: string }

export async function newDevice(): Promise<Dev> {
  const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const jwk = await crypto.subtle.exportKey("jwk", kp.publicKey);
  const b64 = (s: string) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
  const coseKey = enc(new Map<number, C>([[1, 2], [-1, 1], [-2, b64(jwk.x!)], [-3, b64(jwk.y!)]]));
  return { priv: kp.privateKey, coseKey, id: toHex(new Uint8Array(await crypto.subtle.digest("SHA-256", buf(coseKey)))) };
}

function lowS(sig: Uint8Array): Uint8Array {
  let s = 0n; for (let i = 32; i < 64; i++) s = (s << 8n) | BigInt(sig[i]);
  if (s <= N / 2n) return sig;
  s = N - s; const out = sig.slice();
  for (let i = 63; i >= 32; i--) { out[i] = Number(s & 255n); s >>= 8n; }
  return out;
}

/** Detached ES256 signature (raw r||s, low-S) over `message`. */
export async function signDetached(signer: Dev, message: Uint8Array): Promise<Uint8Array> {
  return lowS(new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, signer.priv, buf(message))));
}

export interface Minted { record: Uint8Array; objectId: string; cose: Uint8Array }

export async function mint(signer: Dev, o: {
  workspace: string; type: number; sequence: number; payload: Map<number, C>; audience?: string[];
}): Promise<Minted> {
  const hex = (h: string) => Uint8Array.from(h.match(/../g)!.map((x) => parseInt(x, 16)));
  const m = new Map<number, C>([[0, [1, 0]], [1, o.type], [2, hex(o.workspace)], [3, hex(signer.id)], [4, o.sequence], [5, 1], [6, o.payload], [10, 0]]);
  if (o.audience) m.set(7, o.audience.length === 1 ? hex(o.audience[0]) : o.audience.map(hex));
  const obj = enc(m);
  const prot = enc(new Map<number, C>([[1, -7], [3, "application/relay+cbor"], [4, hex(signer.id)]]));
  const sigStruct = enc(["Signature1", prot, new Uint8Array(0), obj]);
  const raw = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, signer.priv, buf(sigStruct)));
  const cose = enc([prot, new Map(), obj, lowS(raw)]);
  const objectId = toHex(new Uint8Array(await crypto.subtle.digest("SHA-256", buf(obj))));
  return { record: enc(new Map<number, C>([[0, hex(objectId)], [1, cose]])), objectId, cose };
}

const epoch = (v: number) => new Map<number, C>([[0, 2], [1, v], [2, 0]]);

export const enrollPayload = (subject: Dev, roles: number, policyEpoch = 1, validFrom = 0) =>
  new Map<number, C>([[0, 0], [1, policyEpoch], [2, Uint8Array.from(subject.id.match(/../g)!.map((x) => parseInt(x, 16)))], [3, roles],
    [4, epoch(validFrom)], [5, null], [6, new Map<number, C>(dec(subject.coseKey))], [7, 0]]);

export const revokePayload = (subject: Dev, policyEpoch: number) =>
  new Map<number, C>([[0, 2], [1, policyEpoch], [2, Uint8Array.from(subject.id.match(/../g)!.map((x) => parseInt(x, 16)))], [3, 0], [4, epoch(0)], [5, null], [6, null], [7, 0]]);

export const messagePayload = (body: string) => new Map<number, C>([[0, 0], [1, body], [2, null]]);

/** Tiny COSE_Key decode for the fixed 4-field shape. */
function dec(k: Uint8Array): [number, C][] {
  return [[1, 2], [-1, 1], [-2, k.slice(8, 40)], [-3, k.slice(43, 75)]];
}
