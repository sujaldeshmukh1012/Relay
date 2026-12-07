import type { CborValue } from "./cbor";
import { parseCoseKey } from "./cose";
import { ErrorCode, RelayVerifyError } from "./errors";
import { toHex } from "./hex";
import { verifySignedRecordResolved, type VerifiedRecord } from "./index";
import { sha256Sync } from "./sha256";

export const Roles = {
  transport: 0x01, verify: 0x02, workspaceAuthority: 0x04, contractApprover: 0x08,
  evidenceAuthority: 0x10, aiProvider: 0x20, timeAuthority: 0x40, gateway: 0x80,
} as const;

const MSG_WORKSPACE_UPDATE = 770;
const enum UpdateType { Enroll = 0, ChangeRoles = 1, Revoke = 2, RotateKey = 3, PolicyEpoch = 4 }
const WORKSPACE_EPOCH = 2;

interface Update {
  objectId: string; type: UpdateType; policyEpoch: number; subject: string; roles: number;
  validFrom: number; validUntil?: number; key?: Uint8Array;
}
export interface Membership { deviceId: string; roles: number; validFrom: number; validUntil?: number; key?: Uint8Array }

const num = (v: CborValue | undefined, what: string): number => {
  if (typeof v !== "number") throw new RelayVerifyError(ErrorCode.invalidObject, `update.${what}`);
  return v;
};
const epochOf = (v: CborValue | undefined, what: string): number => {
  if (!(v instanceof Map) || v.get(0) !== WORKSPACE_EPOCH) throw new RelayVerifyError(ErrorCode.invalidObject, `${what}: only WORKSPACE_EPOCH credentials are valid in MIP-1`);
  return num(v.get(1), `${what}.value`);
};

/**
 * Workspace trust derived only from authority-signed WORKSPACE_UPDATE records (mirrors the Swift/C cores):
 * authorities are pinned out of band; membership is rebuilt by replaying updates ordered by (policy_epoch, REVOKE last, object id);
 * a competing update for the same (epoch, subject, class) with a larger object id is ignored and marks the policy conflicted.
 */
export class WorkspaceTrust {
  private readonly authorities = new Map<string, Uint8Array>();
  private updates: Update[] = [];
  members = new Map<string, Membership>();
  revoked = new Set<string>();
  policyEpoch = 0;
  policyConflicted = false;

  private constructor(readonly workspaceId: string) {}

  static async pin(workspaceId: string, authorityCoseKeys: Uint8Array[]): Promise<WorkspaceTrust> {
    const t = new WorkspaceTrust(workspaceId);
    for (const k of authorityCoseKeys) t.authorities.set(toHex((await parseCoseKey(k)).deviceId), k);
    return t;
  }

  isAuthority(id: string): boolean { return this.authorities.has(id); }

  /** Key for a signer we may trust: pinned authority or a member introduced by an authority-signed ENROLL/ROTATE_KEY. */
  keyOf(id: string): Uint8Array | undefined { return this.authorities.get(id) ?? this.members.get(id)?.key; }

  /** Verify and apply an authority-signed update. Returns its object ID (also when it was already held). */
  async addUpdate(record: Uint8Array, expectedObjectId?: string): Promise<string> {
    const v = await verifySignedRecordResolved(record, (id) => this.authorities.get(id), expectedObjectId);
    const e = v.envelope;
    if (e.messageType !== MSG_WORKSPACE_UPDATE) throw new RelayVerifyError(ErrorCode.invalidObject, "not a WORKSPACE_UPDATE");
    if (e.workspaceId !== this.workspaceId) throw new RelayVerifyError(1103, "workspace mismatch");
    const p = e.payload;
    const type = num(p.get(0), "type") as UpdateType;
    const keyField = p.get(6);
    let key: Uint8Array | undefined;
    if (keyField instanceof Map) {
      // Rebuild the canonical COSE_Key bytes from its fixed fields {1:2,-1:1,-2:x,-3:y}.
      const x = keyField.get(-2), y = keyField.get(-3);
      if (!(x instanceof Uint8Array) || !(y instanceof Uint8Array)) throw new RelayVerifyError(ErrorCode.invalidObject, "replacement_key");
      key = new Uint8Array([0xa4, 0x01, 0x02, 0x20, 0x01, 0x21, 0x58, 0x20, ...x, 0x22, 0x58, 0x20, ...y]);
    }
    const u: Update = {
      objectId: v.envelope.objectId, type, policyEpoch: num(p.get(1), "policy_epoch"),
      subject: p.get(2) instanceof Uint8Array ? toHex(p.get(2) as Uint8Array) : "", roles: num(p.get(3), "roles"),
      validFrom: epochOf(p.get(4), "valid_from"), validUntil: p.get(5) instanceof Map ? epochOf(p.get(5), "valid_until") : undefined, key,
    };
    if (u.subject.length !== 64) throw new RelayVerifyError(ErrorCode.invalidObject, "subject_id");
    if (type === UpdateType.Enroll || type === UpdateType.RotateKey) {
      if (!key) throw new RelayVerifyError(ErrorCode.invalidObject, "ENROLL/ROTATE_KEY must carry the subject COSE_Key");
      const id = toHex((await parseCoseKey(key)).deviceId);
      if (type === UpdateType.Enroll && id !== u.subject) throw new RelayVerifyError(ErrorCode.invalidObject, "ENROLL key not bound to subject_id");
    }
    if (this.updates.some((x) => x.objectId === u.objectId)) return u.objectId;
    this.updates.push(u);
    this.rebuild();
    return u.objectId;
  }

  private rebuild(): void {
    this.members = new Map(); this.revoked = new Set(); this.policyEpoch = 0; this.policyConflicted = false;
    const cls = (u: Update) => (u.type === UpdateType.Revoke ? 1 : 0);
    const ordered = [...this.updates].sort((a, b) =>
      a.policyEpoch - b.policyEpoch || cls(a) - cls(b) || (a.objectId < b.objectId ? -1 : a.objectId > b.objectId ? 1 : 0));
    const seen = new Map<string, Update>();
    const winners: Update[] = [];
    for (const u of ordered) {
      const k = `${u.policyEpoch}/${u.subject}/${u.type === UpdateType.Enroll ? 0 : 1}`;
      const prior = seen.get(k);
      if (prior) { if (prior.objectId !== u.objectId) this.policyConflicted = true; continue; }
      seen.set(k, u); winners.push(u);
    }
    for (const u of winners) {
      this.policyEpoch = Math.max(this.policyEpoch, u.policyEpoch);
      switch (u.type) {
        case UpdateType.Enroll:
          this.revoked.delete(u.subject);
          this.members.set(u.subject, { deviceId: u.subject, roles: u.roles, validFrom: u.validFrom, validUntil: u.validUntil, key: u.key });
          break;
        case UpdateType.ChangeRoles: {
          const m = this.members.get(u.subject); if (m) m.roles = u.roles; break;
        }
        case UpdateType.Revoke: this.members.delete(u.subject); this.revoked.add(u.subject); break;
        case UpdateType.RotateKey: {
          const old = this.members.get(u.subject);
          if (old && u.key) {
            this.members.delete(u.subject); this.revoked.add(u.subject);
            const newId = toHexSync(u.key);
            this.members.set(newId, { ...old, deviceId: newId, key: u.key });
          }
          break;
        }
        default: break;
      }
    }
  }

  /** Active = enrolled, not revoked, and valid_from <= current workspace epoch <= valid_until. Authorities are always active. */
  isActive(id: string): boolean {
    if (this.authorities.has(id)) return true;
    const m = this.members.get(id);
    if (!m || this.revoked.has(id)) return false;
    if (this.policyEpoch < m.validFrom) return false;
    return m.validUntil === undefined || this.policyEpoch <= m.validUntil;
  }

  hasRole(id: string, role: number): boolean {
    const own = this.authorities.has(id) ? Roles.workspaceAuthority : 0;
    const member = this.isActive(id) ? (this.members.get(id)?.roles ?? 0) : 0;
    return ((own | member) & role) === role;
  }

  /**
   * Full acceptance for cloud-sourced records: signature by a key this workspace trusts, workspace match, and signer currently active.
   * Sequence/replay/expiry/role-per-type policy is applied by the caller (TODO R2.3).
   */
  async accept(record: Uint8Array, expectedObjectId?: string): Promise<VerifiedRecord> {
    const v = await verifySignedRecordResolved(record, (id) => (this.isActive(id) ? this.keyOf(id) : undefined), expectedObjectId);
    if (v.envelope.workspaceId !== this.workspaceId) throw new RelayVerifyError(1103, "workspace mismatch");
    return v;
  }
}

/** Device ID of a canonical COSE_Key, computed synchronously for the membership replay. */
function toHexSync(coseKey: Uint8Array): string { return toHex(sha256Sync(coseKey)); }
