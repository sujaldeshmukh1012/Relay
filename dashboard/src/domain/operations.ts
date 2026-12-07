export const deliveryStates = [
  "queued",
  "relay_stored",
  "destination_delivered",
  "responder_acknowledged",
] as const;

export type DeliveryState = (typeof deliveryStates)[number];
export type TerminalDeliveryState = "rejected" | "expired";

const rank = new Map<DeliveryState, number>(deliveryStates.map((state, index) => [state, index]));

/**
 * Delivery evidence is monotonic. A relay receipt proves durable handoff only;
 * it never implies destination delivery or a human acknowledgement.
 */
export function canAdvanceDelivery(from: DeliveryState, to: DeliveryState): boolean {
  return (rank.get(to) ?? -1) === (rank.get(from) ?? -1) + 1;
}

export function advanceDelivery(from: DeliveryState, to: DeliveryState): DeliveryState {
  if (!canAdvanceDelivery(from, to)) {
    throw new Error(`invalid delivery transition: ${from} -> ${to}`);
  }
  return to;
}

export const deliveryLabels: Record<DeliveryState, string> = {
  queued: "Queued on originating device",
  relay_stored: "Stored by a relay",
  destination_delivered: "Delivered to destination",
  responder_acknowledged: "Acknowledged by responder",
};

export type IncidentSeverity = "critical" | "urgent" | "routine";
export type Verification = "verified" | "unverified" | "rejected";

export interface OperationalLocation {
  latitude: number;
  longitude: number;
  accuracyMeters: number;
  observedAt: string;
}

export interface Incident {
  id: string;
  kind: "sos" | "help_request" | "site_hazard";
  title: string;
  summary: string;
  severity: IncidentSeverity;
  verification: Verification;
  delivery: DeliveryState;
  peopleAffected?: number;
  location?: OperationalLocation;
  assignedResponder?: string;
  updatedAt: string;
}

export interface ActivityEvent {
  id: string;
  title: string;
  detail: string;
  tone: "danger" | "warning" | "success" | "info";
  at: string;
}
