import { ErrorCode, RelayVerifyError } from "./errors";

export type CborValue =
  | number | bigint | boolean | null | string | Uint8Array | CborValue[] | Map<number | string, CborValue>;

const MAX_DEPTH = 16;

const bad = (code: number, why: string): never => { throw new RelayVerifyError(code, why); };

function cmpBytes(a: Uint8Array, b: Uint8Array): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) if (a[i] !== b[i]) return a[i] - b[i];
  return a.length - b.length;
}

/**
 * Strict canonical CBOR decoder (RELAY profile): shortest-form heads, no indefinite lengths, no floats/tags,
 * NFC text, no duplicate map keys, map keys in bytewise-sorted order, bounded depth, no trailing bytes.
 * Maps are returned as Map keyed by integer or string.
 */
export function decodeCanonical(bytes: Uint8Array): CborValue {
  let pos = 0;
  const utf8 = new TextDecoder("utf-8", { fatal: true });

  const readHead = (): { major: number; n: number | bigint; indefinite: boolean } => {
    if (pos >= bytes.length) bad(ErrorCode.invalidObject, "truncated");
    const ib = bytes[pos++];
    const major = ib >> 5, ai = ib & 31;
    if (ai < 24) return { major, n: ai, indefinite: false };
    if (ai > 27) return bad(ErrorCode.nonCanonical, "indefinite or reserved additional info");
    const size = 1 << (ai - 24);
    if (pos + size > bytes.length) bad(ErrorCode.invalidObject, "truncated head");
    let v = 0n;
    for (let i = 0; i < size; i++) v = (v << 8n) | BigInt(bytes[pos++]);
    const floor = [24n, 256n, 65536n, 4294967296n][ai - 24];
    if (v < floor) bad(ErrorCode.nonCanonical, "non-shortest integer");
    return { major, n: v <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(v) : v, indefinite: false };
  };

  const read = (depth: number): CborValue => {
    if (depth > MAX_DEPTH) bad(ErrorCode.invalidObject, "nesting too deep");
    const { major, n } = readHead();
    switch (major) {
      case 0: return n;
      case 1: return typeof n === "bigint" ? -1n - n : -1 - n;
      case 2: case 3: {
        if (typeof n !== "number" || pos + n > bytes.length) bad(ErrorCode.invalidObject, "bad length");
        const len = n as number;
        const slice = bytes.slice(pos, pos + len);
        pos += len;
        if (major === 2) return slice;
        let s: string;
        try { s = utf8.decode(slice); } catch { return bad(ErrorCode.invalidObject, "invalid utf-8"); }
        if (s.normalize("NFC") !== s) bad(ErrorCode.invalidObject, "text not NFC");
        return s;
      }
      case 4: {
        if (typeof n !== "number" || n > bytes.length) bad(ErrorCode.invalidObject, "bad array length");
        const out: CborValue[] = [];
        for (let i = 0; i < (n as number); i++) out.push(read(depth + 1));
        return out;
      }
      case 5: {
        if (typeof n !== "number" || n > bytes.length) bad(ErrorCode.invalidObject, "bad map length");
        const out = new Map<number | string, CborValue>();
        let prev: Uint8Array | null = null;
        for (let i = 0; i < (n as number); i++) {
          const start = pos;
          const k = read(depth + 1);
          if (typeof k !== "number" && typeof k !== "string") bad(ErrorCode.invalidObject, "map key type");
          const kb = bytes.slice(start, pos);
          if (out.has(k as number | string)) bad(ErrorCode.invalidObject, "duplicate map key");
          if (prev && cmpBytes(prev, kb) >= 0) bad(ErrorCode.nonCanonical, "map keys not sorted");
          prev = kb;
          out.set(k as number | string, read(depth + 1));
        }
        return out;
      }
      case 7:
        if (n === 20) return false;
        if (n === 21) return true;
        if (n === 22) return null;
        return bad(ErrorCode.nonCanonical, "unsupported simple value or float");
      default: return bad(ErrorCode.nonCanonical, "tags unsupported");
    }
  };

  const v = read(0);
  if (pos !== bytes.length) bad(ErrorCode.invalidObject, "trailing bytes");
  return v;
}
