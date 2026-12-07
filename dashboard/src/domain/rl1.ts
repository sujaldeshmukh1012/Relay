/** RL1 text codec carried inside signed MESSAGE bodies (see ios/RelayApp/RelayLite/LiteMessages.swift). ASCII, <= 1024 bytes. */
export type Rl1Kind = "broadcast" | "alert" | "direct" | "help";
const KIND: Record<string, Rl1Kind> = { B: "broadcast", A: "alert", D: "direct", H: "help" };

export interface Rl1Message { kind: Rl1Kind; epoch: number; text: string }

export function parseRl1(body: string): Rl1Message | undefined {
  const p = body.split("|");
  if (p.length < 4 || p[0] !== "RL1" || !(p[1] in KIND) || !/^\d+$/.test(p[2])) return undefined;
  return { kind: KIND[p[1]], epoch: Number(p[2]), text: p.slice(3).join("|") };
}

export interface HelpRequest {
  needs: string[]; people: number; note: string;
  location?: { latitude: number; longitude: number; accuracyMeters?: number };
  batteryPercent?: number;
}

export function parseHelp(text: string): HelpRequest {
  const noteAt = text.indexOf("note=");
  const note = noteAt >= 0 ? text.slice(noteAt + 5) : "";
  const head = noteAt >= 0 ? text.slice(0, noteAt) : text;
  const f = new Map<string, string>();
  for (const part of head.split(";")) {
    const i = part.indexOf("=");
    if (i > 0) f.set(part.slice(0, i), part.slice(i + 1));
  }
  const n = (k: string) => (f.has(k) && f.get(k) !== "" && Number.isFinite(Number(f.get(k))) ? Number(f.get(k)) : undefined);
  const lat = n("lat"), lon = n("lon");
  const valid = lat !== undefined && lon !== undefined && Math.abs(lat) <= 90 && Math.abs(lon) <= 180;
  return {
    needs: (f.get("need") ?? "").split(",").filter(Boolean),
    people: Math.max(1, Math.floor(n("people") ?? 1)),
    note,
    location: valid ? { latitude: lat!, longitude: lon!, accuracyMeters: n("acc") } : undefined,
    batteryPercent: n("bat"),
  };
}
