// MerchantAgentProtocolClient: personal-agent side of the Merchant Agent Protocol.
// discover -> capabilities -> quote -> approve -> execute -> receipt,
// verifying every business signature and the commitment hash locally.
// Zero dependencies: Node builtins + global fetch.
import { randomUUID } from "node:crypto";
import { canonicalize, capabilityHash, commitmentHash, generateKeyPair, hashesEqual, sha256Hash, sign, signingKey, verify, verifyWithSigningKey } from "./crypto.js";
import { MerchantAgentProtocolError, MerchantAgentProtocolVerificationError, MerchantAgentProtocolVersionError, } from "./errors.js";
import { DuplicateJsonKeyError, parseJsonStrict } from "./strict-json.js";
/** Protocol versions this SDK speaks, highest first. Draft 0.1 only. */
export const SUPPORTED_PROTOCOL_VERSIONS = ["0.1"];
/** Version-negotiation header (spec/TRANSPORT-BINDING.md §3). */
export const PROTOCOL_VERSION_HEADER = "Merchant-Agent-Protocol-Protocol-Version";
const VERSION_PATTERN = /^[0-9]+\.[0-9]+$/;
function validateVersionList(versions, label, supported) {
    if (!Array.isArray(versions) || versions.length === 0 ||
        versions.some((v) => typeof v !== "string" || !VERSION_PATTERN.test(v))) {
        throw new MerchantAgentProtocolVersionError(`${label} must be a non-empty list of "major.minor" protocol versions, got ${JSON.stringify(versions)}; ` +
            "refusing to guess which semantics the business speaks " +
            "(merchant-agent-protocol.validation.unsupported_version)", Array.isArray(versions) ? versions.map(String) : [], [...supported]);
    }
    if (new Set(versions).size !== versions.length) {
        throw new MerchantAgentProtocolVersionError(`${label} lists a protocol version more than once (${versions.join(", ")}); ` +
            "the declaration is malformed and negotiation refuses rather than guessing", [...versions], [...supported]);
    }
    return [...versions];
}
function compareVersions(a, b) {
    const [aMajor, aMinor] = a.split(".").map(Number);
    const [bMajor, bMinor] = b.split(".").map(Number);
    return aMajor - bMajor || aMinor - bMinor;
}
/**
 * Select the highest mutually supported protocol version
 * (spec/MUST-IGNORE-AND-VERSIONING.md §4, cycle 21).
 *
 * `business` is the signed discovery document (its `protocol_versions`
 * list is read, and `merchant_agent_protocol_version`, when present,
 * must be a member of it) or a bare version list. `supported` defaults
 * to {@link SUPPORTED_PROTOCOL_VERSIONS}. There is no silent downgrade:
 * no mutual version, or a malformed declaration, throws
 * {@link MerchantAgentProtocolVersionError} naming both lists — the
 * caller offers the business's human fallback or upgrades, it never
 * transacts under guessed semantics.
 */
export function negotiateProtocolVersion(business, supported = SUPPORTED_PROTOCOL_VERSIONS) {
    const supportedList = validateVersionList(supported, "supported protocol versions", supported);
    const isDoc = !Array.isArray(business);
    const businessList = validateVersionList(isDoc ? business.protocol_versions : business, "discovery protocol_versions", supportedList);
    const preferred = isDoc
        ? business.merchant_agent_protocol_version
        : undefined;
    if (preferred !== undefined && !businessList.includes(preferred)) {
        throw new MerchantAgentProtocolVersionError(`discovery merchant_agent_protocol_version ${JSON.stringify(preferred)} is not a member of ` +
            `protocol_versions [${businessList.join(", ")}]; the signed declaration is inconsistent, refusing to negotiate`, businessList, supportedList);
    }
    const mutual = businessList
        .filter((v) => supportedList.includes(v))
        .sort(compareVersions);
    if (mutual.length === 0) {
        throw new MerchantAgentProtocolVersionError(`no mutually supported Merchant Agent Protocol version: the business speaks ` +
            `[${businessList.join(", ")}], this client supports [${supportedList.join(", ")}] ` +
            "(merchant-agent-protocol.validation.unsupported_version); refusing rather than silently " +
            "downgrading — use the business's human fallback or upgrade the client", businessList, supportedList);
    }
    return mutual[mutual.length - 1];
}
const LIVE_KINDS = new Set(["discovery", "quote"]);
/**
 * Signing-key status policy (docs/KEY-CUSTODY.md, schemas/discovery):
 *
 * - pending: never verifies anything. The key is published ahead of
 *   activation so agents can cache it; it must not sign yet.
 * - active: verifies live and archival documents.
 * - retiring / retired: archival only, and only when the document was
 *   signed at or before the key's valid_until (when one is published).
 *   A retiring/retired key signing a fresh discovery or quote is a
 *   rotation bug or an attacker with an old key — reject either way.
 * - revoked: archival only, and only when signed strictly before
 *   revoked_at. A revoked key with no (or an unparseable) revoked_at
 *   verifies nothing: without the timestamp there is no way to show the
 *   signature predates the revocation.
 * - unknown status: verifies nothing (fail closed).
 *
 * Returns a human-readable violation reason, or null when usable.
 * `signedAt` is the document's SIGNED body timestamp (updated_at/
 * issued_at/executed_at/occurred_at/approved_at), never the
 * unauthenticated signature.signed_at (KNOWN-ISSUES #5, cycle 19).
 */
export function keyPolicyViolation(key, signedAt, kind) {
    const signedMs = signedAt ? Date.parse(signedAt) : Number.NaN;
    if (key.valid_from !== undefined) {
        const fromMs = Date.parse(key.valid_from);
        if (Number.isNaN(fromMs) || Number.isNaN(signedMs) || signedMs < fromMs) {
            return `signing key ${key.key_id} was not yet valid at the ${kind} body timestamp`;
        }
    }
    switch (key.status) {
        case "active":
            return null;
        case "pending":
            return `signing key ${key.key_id} is pending (published but not yet active)`;
        case "retiring":
        case "retired": {
            if (LIVE_KINDS.has(kind)) {
                return `signing key ${key.key_id} is ${key.status} and must not sign live ${kind} documents`;
            }
            if (key.valid_until !== undefined) {
                const untilMs = Date.parse(key.valid_until);
                if (Number.isNaN(untilMs)) {
                    return `signing key ${key.key_id} has an unparseable valid_until`;
                }
                if (Number.isNaN(signedMs) || signedMs > untilMs) {
                    return `signing key ${key.key_id} is ${key.status} and the ${kind} was signed after its valid_until`;
                }
            }
            return null;
        }
        case "revoked": {
            if (LIVE_KINDS.has(kind)) {
                return `signing key ${key.key_id} is revoked and must not sign live ${kind} documents`;
            }
            if (!key.revoked_at) {
                return `signing key ${key.key_id} is revoked with no revoked_at; cannot show the ${kind} predates revocation`;
            }
            const revokedMs = Date.parse(key.revoked_at);
            if (Number.isNaN(revokedMs)) {
                return `signing key ${key.key_id} has an unparseable revoked_at`;
            }
            if (Number.isNaN(signedMs) || signedMs >= revokedMs) {
                return `signing key ${key.key_id} was revoked at ${key.revoked_at}, at or before the ${kind} was signed`;
            }
            return null;
        }
        default:
            return `signing key ${key.key_id} has unknown status ${String(key.status)}`;
    }
}
/** Boolean form of {@link keyPolicyViolation}. */
export function isKeyUsableForDocument(key, signedAt, kind) {
    return keyPolicyViolation(key, signedAt, kind) === null;
}
/** Exact money equality: same minor units and same currency. */
export function moneyEqual(a, b) {
    return Boolean(a && b && a.amount_minor === b.amount_minor && a.currency === b.currency);
}
function isMoney(value) {
    const m = value;
    return Boolean(m && typeof m === "object" && Number.isSafeInteger(m.amount_minor) &&
        m.amount_minor >= 0 && typeof m.currency === "string" && /^[A-Z]{3}$/.test(m.currency));
}
/**
 * Payment purpose for a quote: "deposit" for a deposit plan
 * (parameters.payment_plan "deposit" or payment.timing
 * "deposit_then_balance"), otherwise "full_payment".
 */
export function paymentPurposeForQuote(quote) {
    const plan = quote.parameters?.payment_plan;
    return plan === "deposit" || quote.payment?.timing === "deposit_then_balance"
        ? "deposit"
        : "full_payment";
}
// Fields the SDK understands on the quote / payment / money objects.
// Anything else is an unknown critical field: the business may be
// committing the user to terms this SDK cannot see (must-ignore does
// not extend to the money/consent core), so verification fails closed.
// `extensions` remains the sanctioned place for extra data.
const QUOTE_FIELDS = new Set([
    "quote_id", "capability_id", "business", "status", "issued_at", "expires_at",
    "parameters", "price", "line_items", "taxes_included", "commitment_hash",
    "terms", "hold", "data_required", "payment", "approval_requirement",
    "signature", "extensions", "protocol_version", "capability_version", "capability_hash",
]);
const PAYMENT_FIELDS = new Set(["required", "methods", "amount_cap", "timing",
    "amount_due_on_execute", "balance_due_on_fulfillment"]);
const MONEY_FIELDS = new Set(["amount_minor", "currency"]);
function unknownFields(obj, known) {
    if (!obj || typeof obj !== "object" || Array.isArray(obj))
        return [];
    return Object.keys(obj).filter((k) => !known.has(k));
}
/**
 * Cycle-2 quote-terms policy, checked on every quote before it is
 * presented or approved. Returns a violation reason, or null.
 *
 * - Unknown critical fields on the quote, payment, or price/cap money
 *   objects are refused (fail closed).
 * - approval_requirement "none" combined with a positive price, a
 *   positive cap, or payment.required is a silent commitment — the
 *   business claims no approval is needed while money would move —
 *   and is refused. ("none" is only for genuinely free/no-payment
 *   quotes.)
 * - The canonical cap quote.payment.amount_cap must be present, in the
 *   price currency, and at least the price; a cap below the price can
 *   never authorize the quoted deal.
 */
export function quoteTermsViolation(quote) {
    if (!quote || typeof quote !== "object")
        return "quote is not an object";
    const unknownQuote = unknownFields(quote, QUOTE_FIELDS);
    if (unknownQuote.length) {
        return `quote carries unknown critical field(s): ${unknownQuote.join(", ")}`;
    }
    const payment = quote.payment;
    if (!payment || typeof payment !== "object")
        return "quote.payment is missing";
    const unknownPayment = unknownFields(payment, PAYMENT_FIELDS);
    if (unknownPayment.length) {
        return `quote.payment carries unknown critical field(s): ${unknownPayment.join(", ")}`;
    }
    for (const [label, money] of [["price", quote.price], ["payment.amount_cap", payment.amount_cap]]) {
        const unknownMoney = unknownFields(money, MONEY_FIELDS);
        if (unknownMoney.length) {
            return `quote.${label} carries unknown critical field(s): ${unknownMoney.join(", ")}`;
        }
        if (!isMoney(money))
            return `quote.${label} is not valid money (integer minor units + ISO currency)`;
    }
    const price = quote.price;
    const cap = payment.amount_cap;
    if (cap.currency !== price.currency) {
        return `quote payment amount_cap currency ${cap.currency} does not match price currency ${price.currency}`;
    }
    if (cap.amount_minor < price.amount_minor) {
        return `quote payment amount_cap ${cap.amount_minor} is below the price ${price.amount_minor} ${price.currency}`;
    }
    // Core charge split (cycle 18): when present, both legs are closed
    // money in the cap currency and together never exceed the cap.
    let dueTotal = 0;
    for (const field of ["amount_due_on_execute", "balance_due_on_fulfillment"]) {
        const leg = payment[field];
        if (leg === undefined)
            continue;
        if (unknownFields(leg, MONEY_FIELDS).length || !isMoney(leg)) {
            return `quote.payment.${field} is not valid closed money`;
        }
        if (leg.currency !== cap.currency) {
            return `quote.payment.${field} currency does not match the cap currency`;
        }
        dueTotal += leg.amount_minor;
    }
    if (dueTotal > cap.amount_minor) {
        return "quote payment charge split exceeds the amount_cap";
    }
    if (!["none", "user_approval", "strong_approval"].includes(quote.approval_requirement)) {
        return `quote approval_requirement ${String(quote.approval_requirement)} is not recognized`;
    }
    if (quote.approval_requirement === "none" &&
        (price.amount_minor > 0 || cap.amount_minor > 0 || payment.required === true)) {
        return "quote claims approval_requirement \"none\" but carries a price/cap or requires payment (silent commitment); refusing";
    }
    return null;
}
export function buildSubscriptionRequest(input, agentKey) {
    const { grant_id, ...rest } = input;
    return sign({
        scopes: ["events.read"], ...rest,
        ...(grant_id ? { grant_id } : {}),
        nonce: `subnonce-${randomUUID()}`,
        requested_at: new Date().toISOString(),
        protocol_version: "0.1",
        extensions: {
            "io.github.jingyao1991.merchant-agent-protocol.reference": { agent_signing_key: signingKey(agentKey) },
        },
    }, agentKey);
}
export function buildGrantRequest(input, agentKey) {
    const terms = {
        business: input.business, grantor: input.grantor, scopes: input.scopes,
        capability_ids: input.capability_ids ?? [], data_fields: input.data_fields ?? [],
        spending_cap: input.spending_cap ?? null, purpose: input.purpose,
        expires_at: input.expires_at,
    };
    const now = new Date().toISOString();
    return sign({
        business: terms.business, grantor: terms.grantor, scopes: terms.scopes,
        ...(terms.capability_ids.length ? { capability_ids: terms.capability_ids } : {}),
        data_fields: terms.data_fields, spending_cap: terms.spending_cap,
        purpose: terms.purpose, expires_at: terms.expires_at,
        consent: { method: input.consentMethod ?? "explicit_confirmation",
            consented_at: now, terms_hash: sha256Hash(terms) },
        nonce: `grantnonce-${randomUUID()}`,
        requested_at: now,
        protocol_version: "0.1",
        extensions: {
            "io.github.jingyao1991.merchant-agent-protocol.reference": { agent_signing_key: signingKey(agentKey) },
        },
    }, agentKey);
}
/**
 * Human-readable money from integer minor units, e.g. {4500,"USD"} ->
 * "USD 45.00". Assumes a 2-decimal currency (true for USD/EUR/GBP…);
 * zero/three-decimal currencies (JPY, KWD) are rendered with the raw
 * minor amount so the SDK never silently misstates a price.
 */
export function formatMoney(money) {
    if (!isMoney(money)) {
        const raw = money;
        return `${String(raw?.amount_minor)} ${String(raw?.currency)} (invalid money)`;
    }
    const zeroDecimal = new Set(["JPY", "KRW", "VND", "CLP", "ISK"]);
    if (zeroDecimal.has(money.currency))
        return `${money.currency} ${money.amount_minor}`;
    const major = Math.floor(money.amount_minor / 100);
    const minor = String(money.amount_minor % 100).padStart(2, "0");
    return `${money.currency} ${major}.${minor}`;
}
/**
 * Build the approval preview for a (verified) quote: the MCP-inspector
 * lesson applied to consent — one canonical rendering of price, cap,
 * terms, expiry, and data, so every approval surface shows the same
 * deal the signature binds. Pure function; approves nothing.
 */
export function approvalPreview(quote) {
    const business = quote.business?.legal_name ?? quote.business?.domain ?? "unknown business";
    const dataRequired = (quote.data_required ?? []).map((d) => d.field);
    const lines = [
        `${business} — ${quote.capability_id}`,
        `Price: ${formatMoney(quote.price)} (max charge ${formatMoney(quote.payment.amount_cap)})`,
        ...(quote.payment.amount_due_on_execute
            ? [`Due on execute: ${formatMoney(quote.payment.amount_due_on_execute)}` +
                    (quote.payment.balance_due_on_fulfillment
                        ? `; balance on fulfillment: ${formatMoney(quote.payment.balance_due_on_fulfillment)}` : "")]
            : []),
        `Terms: ${quote.terms.summary}`,
        `Cancellation: ${quote.terms.cancellation_policy}`,
        `Expires: ${quote.expires_at}`,
        `Approval required: ${quote.approval_requirement}`,
        `Data shared: ${dataRequired.length ? dataRequired.join(", ") : "none"}`,
        `Commitment hash: ${quote.commitment_hash.value}`,
    ];
    return {
        business,
        capabilityId: quote.capability_id,
        price: formatMoney(quote.price),
        maxCharge: formatMoney(quote.payment.amount_cap),
        termsSummary: quote.terms.summary,
        cancellationPolicy: quote.terms.cancellation_policy,
        expiresAt: quote.expires_at,
        approvalRequirement: quote.approval_requirement,
        dataRequired,
        commitmentHash: quote.commitment_hash,
        text: lines.join("\n"),
    };
}
/**
 * Simulated payment authorization for demos/tests ONLY (Draft 0.1 has
 * no live rails). Fills the token-reference fields approve() needs so
 * a quickstart is not blocked on inventing wallet plumbing; the
 * binding fields are still filled/verified by approve() from the
 * quote. Never use with a real business expecting real payment.
 */
export function simulatedPaymentAuthorization() {
    return {
        authorization_id: `auth_sim_${randomUUID()}`,
        method: "card_wallet",
        provider: "merchant-agent-protocol-simulated-wallet",
        token_reference: "tok_test_simulated_only",
        status: "authorized",
    };
}
/** Loopback hostnames: localhost (+ subdomains), 127.0.0.0/8, ::1. */
function isLoopbackHost(hostname) {
    const host = hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
    return host === "localhost" || host.endsWith(".localhost") || host === "::1" || /^127(?:\.\d{1,3}){3}$/.test(host);
}
/**
 * Validate the configured business base URL: http(s) only, no embedded
 * credentials, no query/fragment, and https unless the host is loopback
 * (local development). Throws MerchantAgentProtocolVerificationError — a base the SDK
 * cannot safely talk to is a trust failure, not a transport error.
 */
function validateBaseUrl(baseUrl) {
    let base;
    try {
        base = new URL(baseUrl);
    }
    catch {
        throw new MerchantAgentProtocolVerificationError(`baseUrl is not a valid URL: ${baseUrl}`);
    }
    if (base.protocol !== "http:" && base.protocol !== "https:") {
        throw new MerchantAgentProtocolVerificationError(`baseUrl must use http or https, not ${base.protocol}`);
    }
    if (base.username || base.password) {
        throw new MerchantAgentProtocolVerificationError("baseUrl must not contain credentials; use bearerToken/headers instead");
    }
    if (base.search || base.hash) {
        throw new MerchantAgentProtocolVerificationError("baseUrl must not contain a query string or fragment");
    }
    if (!isLoopbackHost(base.hostname) && base.protocol !== "https:") {
        throw new MerchantAgentProtocolVerificationError(`baseUrl must use https for a non-loopback business (got ${base.origin}); http is only accepted for loopback development bases`);
    }
    return base;
}
export class MerchantAgentProtocolClient {
    baseUrl;
    agentKey;
    base;
    bearerToken;
    headers;
    fetchFn;
    timeoutMs;
    /** Versions this client may negotiate (see options). */
    supportedProtocolVersions;
    negotiated = null;
    discoveryDoc = null;
    // Approver remembered from approve() so cancel()/dispute() can sign
    // the ownership proof for the same approver: by approval, then by
    // receipt once execute() maps it, plus the most recent approver.
    approverByApproval = new Map();
    approverByReceipt = new Map();
    lastApprover = null;
    // Signed cancel/dispute bodies by action:receipt:key, resent
    // byte-identically on idempotent replay (same nonce/signature).
    receiptActionBodies = new Map();
    constructor(options) {
        this.base = validateBaseUrl(options.baseUrl);
        this.baseUrl = options.baseUrl.replace(/\/$/, "");
        this.agentKey = options.agentKey ?? generateKeyPair("merchant-agent-protocol-sdk-agent-1");
        this.bearerToken = options.bearerToken;
        this.headers = options.headers ?? {};
        this.fetchFn = options.fetch ?? fetch;
        this.timeoutMs = options.timeoutMs ?? 15000;
        this.supportedProtocolVersions = validateVersionList(options.supportedProtocolVersions ?? SUPPORTED_PROTOCOL_VERSIONS, "supportedProtocolVersions option", SUPPORTED_PROTOCOL_VERSIONS);
    }
    /**
     * The protocol version negotiated with this business from its signed
     * discovery `protocol_versions`, or null before discover(). Sent as
     * the Merchant-Agent-Protocol-Protocol-Version header on every
     * post-discovery request and as `protocol_version` in signed bodies.
     */
    get negotiatedProtocolVersion() {
        return this.negotiated;
    }
    /** Version stamped into signed bodies; discovery has run by then. */
    bodyVersion() {
        return this.negotiated ?? this.supportedProtocolVersions[0];
    }
    /**
     * A signed instance must carry the negotiated version (absent means
     * 0.1, tolerated only when 0.1 is what was negotiated). Anything
     * else is a silent version switch and is refused.
     */
    checkDocumentVersion(doc, label) {
        const negotiated = this.negotiated ?? "0.1";
        const present = doc.protocol_version;
        if (present === undefined) {
            if (negotiated !== "0.1") {
                throw new MerchantAgentProtocolVersionError(`${label} carries no protocol_version (which means 0.1) but ${negotiated} was negotiated; ` +
                    "refusing a silent downgrade", ["0.1"], [...this.supportedProtocolVersions]);
            }
            return;
        }
        if (present !== negotiated) {
            throw new MerchantAgentProtocolVersionError(`${label} protocol_version ${JSON.stringify(present)} does not match the negotiated ` +
                `version ${negotiated}; refusing rather than guessing its semantics ` +
                "(merchant-agent-protocol.validation.unsupported_version)", [String(present)], [...this.supportedProtocolVersions]);
        }
    }
    /** Fetch and verify the signed discovery document. Cached after first call. */
    async discover(force = false) {
        if (this.discoveryDoc && !force)
            return this.discoveryDoc;
        const doc = (await this.request("GET", `${this.baseUrl}/.well-known/merchant-agent-protocol.json`));
        const key = this.keyFor(doc, doc, "discovery");
        if (!verifyWithSigningKey(doc, key)) {
            throw new MerchantAgentProtocolVerificationError("discovery document signature does not verify");
        }
        // Version negotiation (cycle 21): read protocol_versions from the
        // signature-verified document and select the highest mutual
        // version before any further request. No mutual version throws
        // MerchantAgentProtocolVersionError here — the client never
        // silently downgrades to a version the business did not declare,
        // and a re-discovery that would change the negotiated version
        // mid-session is refused the same way (start a new client).
        const negotiated = negotiateProtocolVersion(doc, this.supportedProtocolVersions);
        if (this.negotiated !== null && negotiated !== this.negotiated) {
            throw new MerchantAgentProtocolVersionError(`discovery now negotiates protocol version ${negotiated}, but this client already ` +
                `negotiated ${this.negotiated} with this business; refusing a mid-session version ` +
                "switch — create a new client to renegotiate", [...doc.protocol_versions], [...this.supportedProtocolVersions]);
        }
        this.negotiated = negotiated;
        if (!doc.endpoints?.capabilities || !doc.endpoints?.actions) {
            throw new MerchantAgentProtocolVerificationError("discovery document does not declare endpoints.capabilities and endpoints.actions");
        }
        // Endpoint-origin containment, checked at discovery time: even a
        // validly signed discovery must not steer this client (or its bearer
        // token) to a cross-origin or http-downgrade endpoint.
        this.resolveEndpoint(doc.endpoints.capabilities);
        this.resolveEndpoint(doc.endpoints.actions);
        this.discoveryDoc = doc;
        return doc;
    }
    /** List the business's typed capabilities. */
    async capabilities() {
        const discovery = await this.discover();
        const url = this.resolveEndpoint(discovery.endpoints.capabilities);
        const body = (await this.request("GET", url));
        const caps = body.capabilities ?? [];
        // Cycle 4: the capabilities endpoint is unsigned; signed discovery
        // binds each capability's semantics hash. A served capability whose
        // hash differs (or whose stated hash does not recompute) has different
        // approval/pricing/data semantics than the business signed for.
        for (const listed of discovery.capabilities ?? []) {
            const served = caps.find((c) => c.capability_id === listed.capability_id);
            if (!served)
                throw new MerchantAgentProtocolVerificationError(`discovery lists capability ${listed.capability_id} but the capabilities endpoint does not serve it`);
            if (served.version !== listed.version || !hashesEqual(served.capability_hash, listed.capability_hash) ||
                !hashesEqual(capabilityHash(served), listed.capability_hash))
                throw new MerchantAgentProtocolVerificationError(`capability ${listed.capability_id} semantics hash does not match signed discovery; refusing to transact`);
        }
        return caps;
    }
    /**
     * Request a binding quote. The returned quote's signature and
     * commitment_hash are verified locally before it is handed back;
     * an expired or unverifiable quote throws MerchantAgentProtocolVerificationError.
     */
    async quote(capabilityId, parameters) {
        const actions = await this.actionsBase();
        // Signed quote request (cycle-18 abuse tiers, TRUST-AND-IDENTITY §6):
        // proof of agent-key possession over {capability_id, parameters,
        // nonce, requested_at, audience}. Businesses may give unsigned
        // requests a smaller hold budget; the SDK always signs when the
        // verified discovery names the business domain (audience).
        const audience = this.discoveryDoc?.business?.domain;
        const signedRequest = audience ? (() => {
            const nonce = `qr-${randomUUID()}`;
            const requested_at = new Date().toISOString();
            const signed = sign({ capability_id: capabilityId, parameters, nonce, requested_at, audience }, this.agentKey);
            return {
                agent_signing_key: signingKey(this.agentKey),
                quote_request: { nonce, requested_at, audience, signature: signed.signature },
            };
        })() : {};
        const quote = (await this.request("POST", `${actions}/quote`, {
            capability_id: capabilityId,
            parameters,
            protocol_version: this.bodyVersion(),
            ...signedRequest,
        }));
        await this.verifyQuote(quote);
        return quote;
    }
    /**
     * Record the user's approval of one exact commitment hash. The caller
     * must pass the hash the user actually approved (see ApproveOptions);
     * the SDK re-verifies the quote and refuses on any mismatch.
     */
    async approve(options) {
        const { quote } = options;
        await this.verifyQuote(quote);
        if (!options.commitmentHash || !hashesEqual(options.commitmentHash, quote.commitment_hash)) {
            throw new MerchantAgentProtocolVerificationError("approve() requires the exact commitment_hash the user approved; it does not match the quote");
        }
        // Canonical cap: scope.max_amount and the payment amount_cap must
        // each exactly equal quote.payment.amount_cap (verifyQuote has
        // already refused a missing/below-price/currency-mismatched cap).
        const cap = quote.payment.amount_cap;
        if (options.expiresAt && options.expiresAt !== quote.expires_at) {
            throw new MerchantAgentProtocolVerificationError("expiresAt must equal the quote expires_at (payment valid_until is bound to it)");
        }
        if (options.maxAmount && !moneyEqual(options.maxAmount, cap)) {
            throw new MerchantAgentProtocolVerificationError(`maxAmount ${options.maxAmount.amount_minor} ${options.maxAmount.currency} must exactly equal ` +
                `the quote payment amount_cap ${cap.amount_minor} ${cap.currency}`);
        }
        let paymentAuthorization;
        if (options.paymentAuthorization) {
            const supplied = options.paymentAuthorization;
            const purpose = paymentPurposeForQuote(quote);
            const payer = {
                pseudonymous_id: options.approver.pseudonymous_id,
                platform: options.approver.platform,
            };
            const bindingChecks = [
                ["amount_cap", supplied.amount_cap, cap],
                ["quote_id", supplied.quote_id, quote.quote_id],
                ["business", supplied.business, quote.business],
                ["payer", supplied.payer, payer],
                ["purpose", supplied.purpose, purpose],
                ["valid_until", supplied.valid_until, quote.expires_at],
            ];
            for (const [field, given, expected] of bindingChecks) {
                if (given !== undefined && canonicalize(given) !== canonicalize(expected)) {
                    throw new MerchantAgentProtocolVerificationError(`payment authorization ${field} does not match the quote/approver binding; refusing to approve`);
                }
            }
            paymentAuthorization = {
                ...supplied,
                quote_id: quote.quote_id,
                business: quote.business,
                payer,
                purpose,
                valid_until: quote.expires_at,
                amount_cap: cap,
                commitment_hash: quote.commitment_hash,
            };
        }
        const requiredDataFields = [...new Set((quote.data_required ?? [])
                .filter((d) => d.required && typeof d.field === "string" && d.field)
                .map((d) => d.field))];
        const approval = sign({
            protocol_version: this.bodyVersion(),
            approval_id: randomUUID(),
            quote_id: quote.quote_id,
            capability_id: quote.capability_id,
            business: quote.business,
            commitment_hash: quote.commitment_hash,
            approver: options.approver,
            approved_at: new Date().toISOString(),
            expires_at: options.expiresAt ?? quote.expires_at,
            single_use: true,
            nonce: `nonce-${randomUUID()}`,
            scope: {
                max_amount: cap,
                data_fields_consented: options.dataFieldsConsented ??
                    (requiredDataFields.length ? requiredDataFields : ["user.pseudonymous_id"]),
                ...(options.purpose ? { purpose: options.purpose } : {}),
            },
            approval_method: options.approvalMethod ?? "explicit_confirmation",
            ...(options.signer ? { signer: options.signer } : {}),
            ...(options.mandate ? { mandate: options.mandate } : {}),
            ...(paymentAuthorization ? { payment_authorization: paymentAuthorization } : {}),
            extensions: {
                // Reference-profile extension: carries the agent platform key so
                // the business can verify the approval signature. Production
                // deployments resolve platform keys from platform discovery.
                "io.github.jingyao1991.merchant-agent-protocol.reference": { agent_signing_key: signingKey(this.agentKey) },
            },
        }, this.agentKey);
        const actions = await this.actionsBase();
        const recorded = (await this.request("POST", `${actions}/approve`, approval));
        if (recorded.approval_id !== approval.approval_id ||
            !hashesEqual(recorded.commitment_hash, quote.commitment_hash) ||
            !verify(recorded, this.agentKey.public_key)) {
            throw new MerchantAgentProtocolVerificationError("recorded approval does not match the approval that was sent");
        }
        this.approverByApproval.set(approval.approval_id, options.approver);
        this.lastApprover = options.approver;
        return recorded;
    }
    /**
     * Execute an approved quote. Idempotent: retrying with the same
     * idempotency key returns the original receipt. The receipt signature
     * (and commitment hash, if expectedCommitmentHash is given) is verified.
     */
    async execute(options) {
        const actions = await this.actionsBase();
        const idempotencyKey = options.idempotencyKey ?? `exec_${randomUUID()}`;
        // Cycle 21: sign the execute owner proof when the approver is known
        // (required under authenticated reads; ignored otherwise). A fresh
        // nonce per call keeps idempotent replay working.
        const receipt = (await this.request("POST", `${actions}/execute`, {
            quote_id: options.quoteId,
            approval_id: options.approvalId,
            idempotency_key: idempotencyKey,
        }, this.executeHeaders(options.quoteId, options.approvalId, idempotencyKey)));
        await this.verifyReceipt(receipt, options.expectedCommitmentHash);
        const approver = this.approverByApproval.get(options.approvalId);
        if (approver)
            this.approverByReceipt.set(receipt.receipt_id, approver);
        return receipt;
    }
    /** Fetch a signed receipt by ID, verifying its signature. */
    async receipt(receiptId) {
        const actions = await this.actionsBase();
        const receipt = (await this.request("GET", `${actions}/receipts/${encodeURIComponent(receiptId)}`, undefined, this.readHeaders("receipt.read", receiptId)));
        await this.verifyReceipt(receipt);
        return receipt;
    }
    /**
     * Follow-up status and lifecycle events for a receipt. Every event
     * signature is REQUIRED (EVENTS-AND-LIFECYCLE.md §2) and verified
     * under the archival key policy (retiring/retired/revoked keys may
     * verify events signed before their valid_until/revoked_at); an
     * unsigned event is rejected, never passed through unverified.
     */
    async status(receiptId) {
        const actions = await this.actionsBase();
        const status = (await this.request("GET", `${actions}/status/${encodeURIComponent(receiptId)}`, undefined, this.readHeaders("status.read", receiptId)));
        const discovery = await this.discover();
        for (const event of status.lifecycle_events ?? []) {
            if (!event.signature) {
                throw new MerchantAgentProtocolVerificationError(`lifecycle event ${event.event_type} is unsigned; event signature is required`);
            }
            const doc = event;
            this.checkDocumentVersion(doc, `lifecycle event ${event.event_type}`);
            const key = this.keyFor(discovery, doc, "lifecycle");
            if (!verifyWithSigningKey(doc, key)) {
                throw new MerchantAgentProtocolVerificationError(`lifecycle event ${event.event_type} signature does not verify`);
            }
        }
        return status;
    }
    /**
     * Cancel by receipt ID with a signed ownership proof (same agent key
     * and approver as the approval). The approver is taken from
     * approve()/execute() when this client recorded it; otherwise pass
     * `approver` explicitly. Idempotent; returns the signed
     * cancellation receipt.
     */
    async cancel(receiptId, idempotencyKey, approver, reason) {
        const actions = await this.actionsBase();
        const body = this.receiptActionBody("cancel", receiptId, idempotencyKey, approver, reason);
        const receipt = (await this.request("POST", `${actions}/cancel`, body));
        await this.verifyReceipt(receipt);
        return receipt;
    }
    /**
     * Open a dispute by receipt ID with a signed ownership proof (same
     * agent key and approver as the approval; see cancel()). Returns
     * the business's dispute response (evidence bundle) unverified
     * beyond transport — verify its signed contents before relying on
     * them.
     */
    async dispute(receiptId, idempotencyKey, approver, reason, description) {
        const actions = await this.actionsBase();
        const body = this.receiptActionBody("dispute", receiptId, idempotencyKey, approver, reason, description);
        return this.request("POST", `${actions}/dispute`, body);
    }
    /**
     * Build (and cache for byte-identical idempotent replay) the signed
     * cancel/dispute ownership body. Approver resolution: explicit
     * argument, then the approver stored for this receipt/approval,
     * then the most recent approver from approve(); with none of those
     * there is no ownership proof to sign, so this throws.
     */
    receiptActionBody(action, receiptId, idempotencyKey, approver, reason, description) {
        const key = idempotencyKey ?? `${action}_${receiptId}`;
        const cacheKey = `${action}:${receiptId}:${key}`;
        const cached = this.receiptActionBodies.get(cacheKey);
        if (cached)
            return cached;
        const resolved = approver ?? this.approverByReceipt.get(receiptId) ?? this.lastApprover;
        if (!resolved?.pseudonymous_id || !resolved?.platform) {
            throw new MerchantAgentProtocolVerificationError(`${action} requires the approver who approved this receipt to sign the ownership proof; ` +
                "this client has none stored from approve(), so pass approver explicitly");
        }
        const body = sign({
            protocol_version: this.bodyVersion(),
            receipt_id: receiptId,
            idempotency_key: key,
            action,
            requester: {
                type: "user",
                pseudonymous_id: resolved.pseudonymous_id,
                platform: resolved.platform,
            },
            nonce: `nonce-${randomUUID()}`,
            requested_at: new Date().toISOString(),
            ...(reason ? { reason } : {}),
            ...(description ? { description } : {}),
            extensions: {
                "io.github.jingyao1991.merchant-agent-protocol.reference": { agent_signing_key: signingKey(this.agentKey) },
            },
        }, this.agentKey);
        this.receiptActionBodies.set(cacheKey, body);
        return body;
    }
    // -- verification helpers -------------------------------------------------
    /** Verify a quote's signature, commitment hash, and expiry. Throws on failure. */
    async verifyQuote(quote) {
        const discovery = await this.discover();
        const key = this.keyFor(discovery, quote, "quote");
        if (!verifyWithSigningKey(quote, key)) {
            throw new MerchantAgentProtocolVerificationError("quote signature does not verify");
        }
        if (!hashesEqual(quote.commitment_hash, commitmentHash(quote))) {
            throw new MerchantAgentProtocolVerificationError("quote commitment_hash does not match the quote contents");
        }
        if (Date.parse(quote.expires_at) < Date.now()) {
            throw new MerchantAgentProtocolVerificationError(`quote ${quote.quote_id} expired at ${quote.expires_at}`);
        }
        const violation = quoteTermsViolation(quote);
        if (violation)
            throw new MerchantAgentProtocolVerificationError(violation);
        this.checkDocumentVersion(quote, "quote");
        const listed = (discovery.capabilities ?? []).find((c) => c.capability_id === quote.capability_id);
        if (listed && (!hashesEqual(quote.capability_hash, listed.capability_hash) ||
            quote.capability_version !== listed.version))
            throw new MerchantAgentProtocolVerificationError("quote capability_hash/version does not match signed discovery; capability semantics changed since discovery");
    }
    executeHeaders(quoteId, approvalId, idempotencyKey) {
        const approver = this.approverByApproval.get(approvalId) ?? this.lastApprover;
        if (!approver)
            return {};
        const nonce = `nonce-${randomUUID()}`;
        const requested_at = new Date().toISOString();
        const signed = sign({ action: "execute", quote_id: quoteId, approval_id: approvalId,
            idempotency_key: idempotencyKey,
            requester: { type: approver.type ?? "user", pseudonymous_id: approver.pseudonymous_id, platform: approver.platform },
            nonce, requested_at }, this.agentKey);
        return {
            "merchant-agent-protocol-read-requester": approver.pseudonymous_id,
            "merchant-agent-protocol-read-platform": approver.platform,
            "merchant-agent-protocol-read-nonce": nonce,
            "merchant-agent-protocol-read-requested-at": requested_at,
            "merchant-agent-protocol-read-key-id": this.agentKey.key_id,
            "merchant-agent-protocol-read-signature": signed.signature.value,
        };
    }
    readHeaders(action, receiptId) {
        const approver = this.approverByReceipt.get(receiptId) ?? this.lastApprover;
        if (!approver)
            return {};
        const nonce = `nonce-${randomUUID()}`;
        const requested_at = new Date().toISOString();
        const signed = sign({ action, receipt_id: receiptId,
            requester: { type: "user", pseudonymous_id: approver.pseudonymous_id, platform: approver.platform },
            nonce, requested_at }, this.agentKey);
        return {
            "merchant-agent-protocol-read-requester": approver.pseudonymous_id,
            "merchant-agent-protocol-read-platform": approver.platform,
            "merchant-agent-protocol-read-nonce": nonce,
            "merchant-agent-protocol-read-requested-at": requested_at,
            "merchant-agent-protocol-read-key-id": this.agentKey.key_id,
            "merchant-agent-protocol-read-signature": signed.signature.value,
        };
    }
    async verifyReceipt(receipt, expectedCommitmentHash) {
        const discovery = await this.discover();
        this.checkDocumentVersion(receipt, "receipt");
        const key = this.keyFor(discovery, receipt, "receipt");
        if (!verifyWithSigningKey(receipt, key)) {
            throw new MerchantAgentProtocolVerificationError("receipt signature does not verify");
        }
        if (expectedCommitmentHash && !hashesEqual(receipt.commitment_hash, expectedCommitmentHash)) {
            throw new MerchantAgentProtocolVerificationError("receipt commitment_hash does not match the approved quote");
        }
    }
    /**
     * Published business key matching a document's signature key_id,
     * checked against the key-status policy for the document kind
     * (live kinds require an active key; see keyPolicyViolation).
     * Duplicate key_id entries are rejected: which entry's status
     * applies would otherwise be ambiguous.
     */
    keyFor(discovery, doc, kind) {
        const signature = doc.signature;
        const matches = (discovery.signing_keys ?? []).filter((k) => k.key_id === signature?.key_id);
        if (matches.length === 0) {
            throw new MerchantAgentProtocolVerificationError(`signing key ${String(signature?.key_id)} is not published in discovery`);
        }
        if (matches.length > 1) {
            throw new MerchantAgentProtocolVerificationError(`signing key ${String(signature?.key_id)} is published more than once in discovery`);
        }
        const key = matches[0];
        const bodyTs = ["updated_at", "issued_at", "executed_at", "occurred_at", "approved_at"]
            .map((f) => doc[f]).find((v) => typeof v === "string");
        const violation = keyPolicyViolation(key, bodyTs, kind);
        if (violation)
            throw new MerchantAgentProtocolVerificationError(violation);
        if (key.algorithm !== "Ed25519" && key.algorithm !== "ES256" && key.algorithm !== "RS256") {
            throw new MerchantAgentProtocolVerificationError(`unsupported signing algorithm ${String(key.algorithm)}`);
        }
        const sigAlgorithm = doc.signature?.algorithm;
        if (sigAlgorithm !== key.algorithm) {
            throw new MerchantAgentProtocolVerificationError(`signature algorithm ${String(sigAlgorithm)} does not match published key algorithm ${key.algorithm}`);
        }
        return key;
    }
    // -- transport ------------------------------------------------------------
    async actionsBase() {
        const discovery = await this.discover();
        return this.resolveEndpoint(discovery.endpoints.actions).replace(/\/$/, "");
    }
    /**
     * Resolve a discovery endpoint with endpoint-origin containment: a
     * (signed) discovery document must not redirect this client — or its
     * bearer token — to another origin.
     *
     * - Non-loopback base: the endpoint must be https and same-origin with
     *   the base (scheme + host + port). Cross-origin, subdomain,
     *   other-port, http-downgrade, credentialed, and non-http(s)
     *   endpoints throw MerchantAgentProtocolVerificationError. Relative endpoints resolve
     *   against the base and are same-origin.
     * - Loopback dev exception: discovery documents carry canonical https
     *   endpoint URLs naming the public host even for a local business, so
     *   only the pathname+query is taken and the request is rewritten onto
     *   the configured base (same host/port/scheme). The named host is
     *   never contacted.
     */
    resolveEndpoint(endpoint) {
        const base = this.base;
        if (typeof endpoint !== "string" || endpoint.length === 0) {
            throw new MerchantAgentProtocolVerificationError("discovery endpoint is missing or not a string");
        }
        let url;
        try {
            url = new URL(endpoint, `${this.baseUrl}/`);
        }
        catch {
            throw new MerchantAgentProtocolVerificationError(`discovery endpoint is not a valid URL: ${endpoint}`);
        }
        if (url.protocol !== "http:" && url.protocol !== "https:") {
            throw new MerchantAgentProtocolVerificationError(`refusing discovery endpoint with non-http(s) scheme: ${endpoint}`);
        }
        if (url.username || url.password) {
            throw new MerchantAgentProtocolVerificationError(`refusing credentialed discovery endpoint: ${url.origin}`);
        }
        url.hash = "";
        if (url.origin === base.origin)
            return url.toString().replace(/\/$/, "");
        if (isLoopbackHost(base.hostname)) {
            return `${this.baseUrl}${url.pathname.replace(/\/$/, "")}${url.search}`;
        }
        if (url.protocol !== "https:") {
            throw new MerchantAgentProtocolVerificationError(`refusing non-https discovery endpoint for a non-loopback business: ${endpoint}`);
        }
        throw new MerchantAgentProtocolVerificationError(`refusing cross-origin discovery endpoint ${url.origin}: endpoints must be same-origin with baseUrl (${base.origin})`);
    }
    async request(method, url, body, extraHeaders = {}) {
        // Defense in depth: requests (and therefore the bearer token / custom
        // auth headers) go to the configured base origin only, and redirects
        // are refused rather than followed to another origin.
        const target = new URL(url);
        if (target.origin !== this.base.origin) {
            throw new MerchantAgentProtocolVerificationError(`refusing cross-origin Merchant Agent Protocol request to ${target.origin}; only ${this.base.origin} is allowed and auth is never sent cross-origin`);
        }
        // The negotiated version header is authoritative: a caller-supplied
        // header of the same name (any casing) must not override it, or the
        // wire version could silently differ from the negotiated one. The
        // discovery fetch itself carries no version header — negotiation
        // reads the signed discovery document first (TRANSPORT-BINDING §3).
        const callerHeaders = Object.fromEntries(Object.entries({ ...this.headers, ...extraHeaders })
            .filter(([name]) => name.toLowerCase() !== PROTOCOL_VERSION_HEADER.toLowerCase()));
        const res = await this.fetchFn(url, {
            method,
            redirect: "error",
            headers: {
                "content-type": "application/json",
                ...(this.bearerToken ? { authorization: `Bearer ${this.bearerToken}` } : {}),
                ...callerHeaders,
                ...(this.negotiated ? { [PROTOCOL_VERSION_HEADER]: this.negotiated } : {}),
            },
            body: body === undefined ? undefined : JSON.stringify(body),
            signal: AbortSignal.timeout(this.timeoutMs),
        });
        // A present response version header that differs from the
        // negotiated version is a silent downgrade/switch: refuse the
        // document. An absent header is tolerated in Draft 0.1 (servers
        // MUST send it; TRANSPORT-BINDING §3) so pre-cycle-21 peers that
        // omit it still work at the negotiated 0.1.
        const echoedVersion = res.headers.get(PROTOCOL_VERSION_HEADER);
        if (this.negotiated && echoedVersion !== null && echoedVersion !== this.negotiated) {
            throw new MerchantAgentProtocolVersionError(`business answered ${method} ${url} with ${PROTOCOL_VERSION_HEADER}: ${echoedVersion}, ` +
                `but ${this.negotiated} was negotiated; refusing a silent version switch`, [echoedVersion], [...this.supportedProtocolVersions]);
        }
        const text = await res.text();
        let json;
        try {
            // Strict: duplicate keys at any depth reject before any
            // signature/hash check reads the document (KNOWN-ISSUES #9).
            json = parseJsonStrict(text);
        }
        catch (err) {
            if (err instanceof DuplicateJsonKeyError) {
                throw new MerchantAgentProtocolVerificationError(`business response from ${url} contains duplicate JSON keys ` +
                    `(merchant-agent-protocol.validation.duplicate_keys, key ${JSON.stringify(err.key)}); refusing the document`);
            }
            throw new MerchantAgentProtocolError(res.status, { message: `non-JSON response from ${url}: ${text.slice(0, 200)}` });
        }
        if (!res.ok)
            throw new MerchantAgentProtocolError(res.status, json);
        return json;
    }
}
