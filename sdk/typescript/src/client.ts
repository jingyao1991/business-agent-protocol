// BapClient: personal-agent side of the Business Agent Protocol.
// discover -> capabilities -> quote -> approve -> execute -> receipt,
// verifying every business signature and the commitment hash locally.
// Zero dependencies: Node builtins + global fetch.
import { randomUUID } from "node:crypto";
import { commitmentHash, generateKeyPair, hashesEqual, sign, signingKey, verify } from "./crypto.ts";
import type { KeyPair } from "./crypto.ts";
import { BapError, BapVerificationError } from "./errors.ts";
import type {
  Approval,
  Approver,
  Capability,
  Discovery,
  Hash,
  Money,
  PaymentAuthorization,
  Quote,
  Receipt,
  Status,
} from "./types.ts";

export interface BapClientOptions {
  /** Business base URL, e.g. "https://bistro.example.com". */
  baseUrl: string;
  /**
   * Agent platform signing key used to sign approvals. If omitted, an
   * ephemeral key is generated per client (fine for tests; production
   * platforms should supply a stable, published key).
   */
  agentKey?: KeyPair;
  /** Optional bearer token pass-through (e.g. a PAP/OAuth session token). Never logged. */
  bearerToken?: string;
  /** Extra headers sent on every request. */
  headers?: Record<string, string>;
  /** Custom fetch implementation (defaults to global fetch). */
  fetch?: typeof fetch;
  /** Per-request timeout in milliseconds (default 15000). */
  timeoutMs?: number;
}

export interface ApproveOptions {
  /** The verified quote being approved. */
  quote: Quote;
  /**
   * The exact commitment hash the user approved, as shown on the approval
   * surface. Required, and must equal the quote's commitment_hash — the SDK
   * refuses to approve anything else. There is no auto-approve path.
   */
  commitmentHash: Hash;
  approver: Approver;
  /** Spending cap consented to; defaults to the quote price. */
  maxAmount?: Money;
  /** Data fields consented to; defaults to ["user.pseudonymous_id"]. */
  dataFieldsConsented?: string[];
  purpose?: string;
  approvalMethod?: Approval["approval_method"];
  /**
   * Payment authorization bound to the same commitment hash (token
   * reference only). Required by businesses whose quote payment.required
   * is true, unless the business accepts approval without it.
   */
  paymentAuthorization?: Omit<PaymentAuthorization, "commitment_hash">;
  /** Approval expiry; defaults to the quote expiry. */
  expiresAt?: string;
}

export interface ExecuteOptions {
  quoteId: string;
  approvalId: string;
  /** Defaults to a generated key. Reuse the same key to retry safely. */
  idempotencyKey?: string;
  /** If given, the receipt's commitment_hash must equal this hash. */
  expectedCommitmentHash?: Hash;
}

const LOCAL_HOSTS = new Set(["localhost", "127.0.0.1", "::1", "[::1]"]);

export class BapClient {
  readonly baseUrl: string;
  readonly agentKey: KeyPair;
  private readonly bearerToken?: string;
  private readonly headers: Record<string, string>;
  private readonly fetchFn: typeof fetch;
  private readonly timeoutMs: number;
  private discoveryDoc: Discovery | null = null;

  constructor(options: BapClientOptions) {
    this.baseUrl = options.baseUrl.replace(/\/$/, "");
    this.agentKey = options.agentKey ?? generateKeyPair("bap-sdk-agent-1");
    this.bearerToken = options.bearerToken;
    this.headers = options.headers ?? {};
    this.fetchFn = options.fetch ?? fetch;
    this.timeoutMs = options.timeoutMs ?? 15000;
  }

  /** Fetch and verify the signed discovery document. Cached after first call. */
  async discover(force = false): Promise<Discovery> {
    if (this.discoveryDoc && !force) return this.discoveryDoc;
    const doc = (await this.request("GET", `${this.baseUrl}/.well-known/business-agent.json`)) as Discovery;
    const key = this.keyFor(doc, doc);
    if (!verify(doc as unknown as Record<string, unknown>, key)) {
      throw new BapVerificationError("discovery document signature does not verify");
    }
    this.discoveryDoc = doc;
    return doc;
  }

  /** List the business's typed capabilities. */
  async capabilities(): Promise<Capability[]> {
    const discovery = await this.discover();
    const url = this.resolveEndpoint(discovery.endpoints.capabilities);
    const body = (await this.request("GET", url)) as { capabilities: Capability[] };
    return body.capabilities ?? [];
  }

  /**
   * Request a binding quote. The returned quote's signature and
   * commitment_hash are verified locally before it is handed back;
   * an expired or unverifiable quote throws BapVerificationError.
   */
  async quote(capabilityId: string, parameters: Record<string, unknown>): Promise<Quote> {
    const actions = await this.actionsBase();
    const quote = (await this.request("POST", `${actions}/quote`, {
      capability_id: capabilityId,
      parameters,
    })) as Quote;
    await this.verifyQuote(quote);
    return quote;
  }

  /**
   * Record the user's approval of one exact commitment hash. The caller
   * must pass the hash the user actually approved (see ApproveOptions);
   * the SDK re-verifies the quote and refuses on any mismatch.
   */
  async approve(options: ApproveOptions): Promise<Approval> {
    const { quote } = options;
    await this.verifyQuote(quote);
    if (!options.commitmentHash || !hashesEqual(options.commitmentHash, quote.commitment_hash)) {
      throw new BapVerificationError(
        "approve() requires the exact commitment_hash the user approved; it does not match the quote",
      );
    }
    if (
      options.paymentAuthorization &&
      options.paymentAuthorization.amount_cap.currency !== quote.price.currency
    ) {
      throw new BapVerificationError("payment authorization currency does not match the quote price");
    }
    const approval = sign(
      {
        approval_id: randomUUID(),
        quote_id: quote.quote_id,
        capability_id: quote.capability_id,
        commitment_hash: quote.commitment_hash,
        approver: options.approver,
        approved_at: new Date().toISOString(),
        expires_at: options.expiresAt ?? quote.expires_at,
        single_use: true as const,
        nonce: `nonce-${randomUUID()}`,
        scope: {
          max_amount: options.maxAmount ?? quote.price,
          data_fields_consented: options.dataFieldsConsented ?? ["user.pseudonymous_id"],
          ...(options.purpose ? { purpose: options.purpose } : {}),
        },
        approval_method: options.approvalMethod ?? "explicit_confirmation",
        ...(options.paymentAuthorization
          ? {
              payment_authorization: {
                ...options.paymentAuthorization,
                commitment_hash: quote.commitment_hash,
              },
            }
          : {}),
        extensions: {
          // Reference-profile extension: carries the agent platform key so
          // the business can verify the approval signature. Production
          // deployments resolve platform keys from platform discovery.
          "org.businessagentprotocol.reference": { agent_signing_key: signingKey(this.agentKey) },
        },
      },
      this.agentKey,
    ) as Approval;
    const actions = await this.actionsBase();
    const recorded = (await this.request("POST", `${actions}/approve`, approval)) as Approval;
    if (
      recorded.approval_id !== approval.approval_id ||
      !hashesEqual(recorded.commitment_hash, quote.commitment_hash) ||
      !verify(recorded as unknown as Record<string, unknown>, this.agentKey.public_key)
    ) {
      throw new BapVerificationError("recorded approval does not match the approval that was sent");
    }
    return recorded;
  }

  /**
   * Execute an approved quote. Idempotent: retrying with the same
   * idempotency key returns the original receipt. The receipt signature
   * (and commitment hash, if expectedCommitmentHash is given) is verified.
   */
  async execute(options: ExecuteOptions): Promise<Receipt> {
    const actions = await this.actionsBase();
    const receipt = (await this.request("POST", `${actions}/execute`, {
      quote_id: options.quoteId,
      approval_id: options.approvalId,
      idempotency_key: options.idempotencyKey ?? `exec_${randomUUID()}`,
    })) as Receipt;
    await this.verifyReceipt(receipt, options.expectedCommitmentHash);
    return receipt;
  }

  /** Fetch a signed receipt by ID, verifying its signature. */
  async receipt(receiptId: string): Promise<Receipt> {
    const actions = await this.actionsBase();
    const receipt = (await this.request(
      "GET",
      `${actions}/receipts/${encodeURIComponent(receiptId)}`,
    )) as Receipt;
    await this.verifyReceipt(receipt);
    return receipt;
  }

  /** Follow-up status and lifecycle events for a receipt. */
  async status(receiptId: string): Promise<Status> {
    const actions = await this.actionsBase();
    return (await this.request("GET", `${actions}/status/${encodeURIComponent(receiptId)}`)) as Status;
  }

  /** Cancel by receipt ID. Idempotent; returns the signed cancellation receipt. */
  async cancel(receiptId: string, idempotencyKey?: string): Promise<Receipt> {
    const actions = await this.actionsBase();
    const receipt = (await this.request("POST", `${actions}/cancel`, {
      receipt_id: receiptId,
      idempotency_key: idempotencyKey ?? `cancel_${receiptId}`,
    })) as Receipt;
    await this.verifyReceipt(receipt);
    return receipt;
  }

  // -- verification helpers -------------------------------------------------

  /** Verify a quote's signature, commitment hash, and expiry. Throws on failure. */
  async verifyQuote(quote: Quote): Promise<void> {
    const discovery = await this.discover();
    const key = this.keyFor(discovery, quote as unknown as Record<string, unknown>);
    if (!verify(quote as unknown as Record<string, unknown>, key)) {
      throw new BapVerificationError("quote signature does not verify");
    }
    if (!hashesEqual(quote.commitment_hash, commitmentHash(quote as unknown as Record<string, unknown>))) {
      throw new BapVerificationError("quote commitment_hash does not match the quote contents");
    }
    if (Date.parse(quote.expires_at) < Date.now()) {
      throw new BapVerificationError(`quote ${quote.quote_id} expired at ${quote.expires_at}`);
    }
  }

  private async verifyReceipt(receipt: Receipt, expectedCommitmentHash?: Hash): Promise<void> {
    const discovery = await this.discover();
    const key = this.keyFor(discovery, receipt as unknown as Record<string, unknown>);
    if (!verify(receipt as unknown as Record<string, unknown>, key)) {
      throw new BapVerificationError("receipt signature does not verify");
    }
    if (expectedCommitmentHash && !hashesEqual(receipt.commitment_hash, expectedCommitmentHash)) {
      throw new BapVerificationError("receipt commitment_hash does not match the approved quote");
    }
  }

  /** Published, non-revoked business key matching a document's signature key_id. */
  private keyFor(discovery: Discovery, doc: Record<string, unknown>): string {
    const keyId = (doc.signature as { key_id?: string } | undefined)?.key_id;
    const key = discovery.signing_keys.find((k) => k.key_id === keyId);
    if (!key) throw new BapVerificationError(`signing key ${String(keyId)} is not published in discovery`);
    if (key.status === "revoked") throw new BapVerificationError(`signing key ${key.key_id} is revoked`);
    if (key.algorithm !== "Ed25519") {
      throw new BapVerificationError(`unsupported signing algorithm ${key.algorithm} (SDK verifies Ed25519)`);
    }
    return key.public_key;
  }

  // -- transport ------------------------------------------------------------

  private async actionsBase(): Promise<string> {
    const discovery = await this.discover();
    return this.resolveEndpoint(discovery.endpoints.actions).replace(/\/$/, "");
  }

  /**
   * Discovery endpoint URLs are canonical https URLs. Against a local base
   * (development / reference server) their pathnames are mapped onto the
   * base origin; otherwise endpoint URLs are used verbatim.
   */
  private resolveEndpoint(endpoint: string): string {
    const base = new URL(this.baseUrl);
    const url = new URL(endpoint);
    if (url.origin === base.origin) return endpoint;
    if (LOCAL_HOSTS.has(base.hostname)) return `${this.baseUrl}${url.pathname}`;
    return endpoint;
  }

  private async request(method: string, url: string, body?: unknown): Promise<Record<string, unknown>> {
    const res = await this.fetchFn(url, {
      method,
      headers: {
        "content-type": "application/json",
        ...(this.bearerToken ? { authorization: `Bearer ${this.bearerToken}` } : {}),
        ...this.headers,
      },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    const text = await res.text();
    let json: Record<string, unknown>;
    try {
      json = JSON.parse(text) as Record<string, unknown>;
    } catch {
      throw new BapError(res.status, { message: `non-JSON response from ${url}: ${text.slice(0, 200)}` });
    }
    if (!res.ok) throw new BapError(res.status, json);
    return json;
  }
}
