import { describe, expect, it } from "vitest";
import { advanceDelivery, canAdvanceDelivery, deliveryStates } from "./operations";

describe("delivery lifecycle", () => {
  it("allows each evidence-backed transition in order", () => {
    for (let index = 0; index < deliveryStates.length - 1; index += 1) {
      expect(canAdvanceDelivery(deliveryStates[index], deliveryStates[index + 1])).toBe(true);
    }
  });

  it("does not turn a relay receipt into destination delivery", () => {
    expect(canAdvanceDelivery("queued", "destination_delivered")).toBe(false);
    expect(() => advanceDelivery("queued", "destination_delivered")).toThrow(
      "invalid delivery transition",
    );
  });

  it("rejects regressions and duplicate transitions", () => {
    expect(canAdvanceDelivery("relay_stored", "queued")).toBe(false);
    expect(canAdvanceDelivery("relay_stored", "relay_stored")).toBe(false);
  });
});
