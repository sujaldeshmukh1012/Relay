import { parseCoseSign1, unwrapTransferRecord, verifyCoseSign1 } from "./cose";
import { ErrorCode, RelayVerifyError } from "./errors";
import { parseEnvelope, type Envelope } from "./envelope";

export { RelayVerifyError, ErrorCode } from "./errors";
export { decodeCanonical } from "./cbor";
export { fromHex, toHex } from "./hex";
export { parseCoseKey, deviceIdOf, verifyEs256 } from "./cose";
export { WorkspaceTrust, Roles } from "./trust";
export type { Envelope } from "./envelope";

export interface VerifiedRecord { envelope: Envelope; signerDeviceId: string }

/**
 * Verify one signed record: structure, canonical object bytes, signature by `signerCoseKey`, and that the signer is the
 * object's origin. Does NOT evaluate workspace membership, roles, sequence or expiry: callers must apply trust policy
 * (see TODO R2.3) before the record may affect operational state.
 * `record` is a bare COSE_Sign1 or a transfer record. `expectedObjectId` (e.g. a storage key) must equal the recomputed object ID.
 */
export async function verifySignedRecord(
  record: Uint8Array, signerCoseKey: Uint8Array, expectedObjectId?: string,
): Promise<VerifiedRecord> {
  // Accept either a bare COSE_Sign1 or the transfer record {0: object_id, 1: COSE_Sign1}.
  const isTransfer = record[0] === 0xa2;
  const unwrapped = isTransfer ? unwrapTransferRecord(record) : undefined;
  const sign1 = parseCoseSign1(unwrapped ? unwrapped.cose : record);
  const envelope = await parseEnvelope(sign1.payload);
  if (unwrapped && unwrapped.objectId !== envelope.objectId) throw new RelayVerifyError(ErrorCode.invalidObject, "transfer record object id mismatch");
  if (expectedObjectId !== undefined && expectedObjectId !== envelope.objectId) {
    throw new RelayVerifyError(ErrorCode.invalidObject, "object id mismatch");
  }
  await verifyCoseSign1(sign1, signerCoseKey);
  const signer = Array.from(sign1.kid, (b) => b.toString(16).padStart(2, "0")).join("");
  if (signer !== envelope.originDeviceId) throw new RelayVerifyError(ErrorCode.invalidSignature, "signer is not origin");
  return { envelope, signerDeviceId: signer };
}

/** Same as `verifySignedRecord`, looking the signer key up by device id. Unknown signer => MISSING key (1202), never "valid". */
export async function verifySignedRecordResolved(
  record: Uint8Array, resolveKey: (deviceIdHex: string) => Uint8Array | undefined, expectedObjectId?: string,
): Promise<VerifiedRecord> {
  const kid = parseCoseSign1(record[0] === 0xa2 ? unwrapTransferRecord(record).cose : record).kid;
  const hex = Array.from(kid, (b) => b.toString(16).padStart(2, "0")).join("");
  const key = resolveKey(hex);
  if (!key) throw new RelayVerifyError(1202, `no known key for signer ${hex.slice(0, 8)}`);
  return verifySignedRecord(record, key, expectedObjectId);
}
