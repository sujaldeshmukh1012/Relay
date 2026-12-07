import { Roles, type WorkspaceTrust } from "../../../shared/verify/trust";
import { RelayVerifyError, type Envelope } from "../../../shared/verify";
import { deliveryStates, type ActivityEvent, type DeliveryState, type Incident } from "./operations";
import { parseHelp, parseRl1 } from "./rl1";

const MESSAGE_TYPE = 768;

export interface Broadcast {
  id: string; origin: string; text: string; important: boolean; official: boolean; epoch: number;
}

export interface Projection {
  incidents: Incident[];
  broadcasts: Broadcast[];
  rejected: { id: string; reason: string }[];
  activity: ActivityEvent[];
}

const empty = (): Projection => ({ incidents: [], broadcasts: [], rejected: [], activity: [] });

const NEED_SEVERITY: Record<string, Incident["severity"]> = { medical: "critical", rescue: "critical", water: "urgent", food: "urgent", shelter: "urgent" };
const severityOf = (needs: string[]): Incident["severity"] =>
  needs.map((n) => NEED_SEVERITY[n] ?? "routine").sort((a, b) => ["critical", "urgent", "routine"].indexOf(a) - ["critical", "urgent", "routine"].indexOf(b))[0] ?? "routine";

const rank = (d: DeliveryState) => deliveryStates.indexOf(d);

/**
 * Project cloud-sourced signed records into operational state. Nothing is projected unless `trust.accept` succeeds:
 * the record must verify, be in this workspace, and be signed by a currently active member.
 *
 * Rules enforced here (TODO R2.3):
 *  - broadcast/alert only count as OFFICIAL when the sender holds the contract-approver or authority role; otherwise they are
 *    kept but flagged unofficial (never shown as official).
 *  - help requests are ordinary member messages; they become incidents regardless of role.
 *  - direct replies are not incidents.
 * `receipts` map objectId -> highest signed lifecycle state seen. Absent means "queued": cloud presence is NOT relay_stored.
 */
export async function project(
  trust: WorkspaceTrust,
  docs: { objectId: string; record: Uint8Array }[],
  receipts: ReadonlyMap<string, DeliveryState> = new Map(),
  assignments: ReadonlyMap<string, string> = new Map(),
): Promise<Projection> {
  const out = empty();
  const seen = new Set<string>();
  for (const d of docs) {
    if (seen.has(d.objectId)) continue;
    seen.add(d.objectId);
    let env: Envelope;
    try { env = (await trust.accept(d.record, d.objectId)).envelope; }
    catch (e) { out.rejected.push({ id: d.objectId, reason: e instanceof RelayVerifyError ? e.message : "unverifiable" }); continue; }
    if (env.messageType !== MESSAGE_TYPE) continue;
    const body = env.payload.get(1);
    const msg = typeof body === "string" ? parseRl1(body) : undefined;
    if (!msg) continue;
    const official = trust.hasRole(env.originDeviceId, Roles.contractApprover) || trust.hasRole(env.originDeviceId, Roles.workspaceAuthority);
    const at = new Date(msg.epoch * 1000).toISOString();
    if (msg.kind === "broadcast" || msg.kind === "alert") {
      out.broadcasts.push({ id: env.objectId, origin: env.originDeviceId, text: msg.text, important: msg.kind === "alert", official, epoch: msg.epoch });
      out.activity.push({ id: env.objectId, title: msg.kind === "alert" ? "Alert" : "Broadcast", detail: msg.text, tone: msg.kind === "alert" ? "warning" : "info", at });
    } else if (msg.kind === "help") {
      const h = parseHelp(msg.text);
      const state = receipts.get(env.objectId) ?? "queued";
      out.incidents.push({
        id: env.objectId, kind: "help_request",
        title: h.needs.length ? `Help: ${h.needs.join(", ")}` : "Help request",
        summary: h.note || "No note provided", severity: severityOf(h.needs), verification: "verified",
        delivery: rank(state) >= 0 ? state : "queued", peopleAffected: h.people,
        location: h.location ? { ...h.location, accuracyMeters: h.location.accuracyMeters ?? 0, observedAt: at } : undefined,
        assignedResponder: assignments.get(env.objectId), updatedAt: at,
      });
      out.activity.push({ id: env.objectId, title: "Help request verified", detail: h.note || h.needs.join(", "), tone: "danger", at });
    }
  }
  const sev = ["critical", "urgent", "routine"];
  out.incidents.sort((a, b) => sev.indexOf(a.severity) - sev.indexOf(b.severity) || b.updatedAt.localeCompare(a.updatedAt));
  return out;
}
