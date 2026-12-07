/** Numeric codes follow PROTOCOL_CONSTANTS (same values as the Swift/C/Python cores). */
export const ErrorCode = {
  unsupportedSchema: 1002,
  invalidSignature: 1101,
  invalidObject: 1201,
  nonCanonical: 1207,
} as const;

export class RelayVerifyError extends Error {
  constructor(public readonly code: number, detail: string) {
    super(`${code}: ${detail}`);
    this.name = "RelayVerifyError";
  }
}
