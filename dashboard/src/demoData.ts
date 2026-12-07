import type { ActivityEvent, Incident } from "./domain/operations";

// Exercise-only fixtures. The UI labels them and never presents them as live telemetry.
export const incidents: Incident[] = [
  {
    id: "SOS-104",
    kind: "sos",
    title: "Medical assistance requested",
    summary: "Three people reported at the east transit shelter.",
    severity: "critical",
    verification: "verified",
    delivery: "destination_delivered",
    peopleAffected: 3,
    location: {
      latitude: 40.7146,
      longitude: -74.0061,
      accuracyMeters: 18,
      observedAt: "2026-12-04T23:53:00-05:00",
    },
    updatedAt: "2026-12-04T23:53:00-05:00",
  },
  {
    id: "HELP-219",
    kind: "help_request",
    title: "Water requested",
    summary: "Civilian group reports twelve people and low battery.",
    severity: "urgent",
    verification: "verified",
    delivery: "relay_stored",
    peopleAffected: 12,
    updatedAt: "2026-12-04T23:49:00-05:00",
  },
];

export const activity: ActivityEvent[] = [
  { id: "a1", title: "Medical SOS delivered", detail: "SOS-104 · destination receipt verified", tone: "danger", at: "23:53" },
  { id: "a2", title: "Help request stored by beacon", detail: "HELP-219 · not yet delivered to an admin", tone: "warning", at: "23:50" },
  { id: "a3", title: "Shelter report verified", detail: "North shelter · capacity report signed", tone: "success", at: "23:46" },
  { id: "a4", title: "Responder observed", detail: "Android field unit · last report 11 min ago", tone: "info", at: "23:42" },
];
