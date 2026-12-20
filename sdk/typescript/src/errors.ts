import type { BapErrorObject } from "./types.ts";

/** A BAP error object returned by the business (schemas/error.schema.json). */
export class BapError extends Error {
  readonly status: number;
  readonly body: BapErrorObject | Record<string, unknown>;
  readonly code: string;
  readonly category: string;
  readonly retryable: boolean;

  constructor(status: number, body: Record<string, unknown>) {
    const message = typeof body.message === "string" ? body.message : `BAP request failed with HTTP ${status}`;
    super(message);
    this.name = "BapError";
    this.status = status;
    this.body = body;
    this.code = typeof body.code === "string" ? body.code : "bap.transient.unknown";
    this.category = typeof body.category === "string" ? body.category : "transient";
    this.retryable = body.retryable === true;
  }
}

/**
 * A business document failed local verification: bad signature, mismatched
 * commitment hash, revoked/unknown signing key, or expired quote.
 * Never present such a document for approval or act on it.
 */
export class BapVerificationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "BapVerificationError";
  }
}
