import { describe, expect, it } from "vitest";
import { parseHelp, parseRl1 } from "./rl1";

describe("RL1 codec", () => {
  it("parses kinds and keeps pipes in the text", () => {
    expect(parseRl1("RL1|A|1700000000|Bridge | closed")).toEqual({ kind: "alert", epoch: 1700000000, text: "Bridge | closed" });
    expect(parseRl1("RL1|B|0|hi")?.kind).toBe("broadcast");
  });
  it("rejects malformed or unknown input", () => {
    for (const b of ["hello", "RL1|X|1|t", "RL1|B|abc|t", "RL1|B|1"]) expect(parseRl1(b)).toBeUndefined();
  });
  it("parses help requests with and without location", () => {
    const h = parseHelp("need=medical,water;people=3;lat=37.77490;lon=-122.41940;acc=12;bat=40;note=Roof; second floor");
    expect(h).toMatchObject({ needs: ["medical", "water"], people: 3, batteryPercent: 40, note: "Roof; second floor" });
    expect(h.location).toEqual({ latitude: 37.7749, longitude: -122.4194, accuracyMeters: 12 });
    expect(parseHelp("need=food;people=0;note=").location).toBeUndefined();
    expect(parseHelp("need=food;people=0;note=").people).toBe(1);
  });
  it("drops out-of-range coordinates instead of plotting them", () => {
    expect(parseHelp("lat=200;lon=0;note=x").location).toBeUndefined();
  });
});
