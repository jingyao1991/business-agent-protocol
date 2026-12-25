// SDK end-to-end test against the reference business server.
//   node test/sdk.test.ts        (or: npm test)
// Spawns reference/typescript/src/server.ts on a random local port, drives
// the full lifecycle through MerchantAgentProtocolClient, and checks negative cases
// (tampered quote, wrong-hash approval). Zero dependencies.
import { spawn } from "node:child_process";
import type { ChildProcess } from "node:child_process";
import { fileURLToPath } from "node:url";
import {
  MerchantAgentProtocolClient,
  MerchantAgentProtocolVersionError,
  negotiateProtocolVersion,
  approvalPreview,
  buildGrantRequest,
  buildSubscriptionRequest,
  formatMoney,
  simulatedPaymentAuthorization,
  MerchantAgentProtocolVerificationError,
  DuplicateJsonKeyError,
  parseJsonStrict,
  canonicalize,
  commitmentHash,
  generateKeyPair,
  isKeyUsableForDocument,
  keyPolicyViolation,
  paymentPurposeForQuote,
  quoteTermsViolation,
  sign,
  signingKey,
  verify,
  verifyWithSigningKey,
} from "../src/index.ts";
import type { Quote, SigningKey } from "../src/index.ts";

let passed = 0;
function assert(cond: boolean, message: string): void {
  if (!cond) throw new Error(`assertion failed: ${message}`);
  passed++;
  console.log(`  PASS  ${message}`);
}

async function waitForHealth(base: string): Promise<void> {
  for (let i = 0; i < 100; i++) {
    try {
      const res = await fetch(`${base}/health`);
      if (res.ok) return;
    } catch {
      // not up yet
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error("reference server did not start");
}

function unitChecks(): void {
  console.log("Unit: canonicalization, hashing, signing");
  // Cycle-6 ergonomics helpers.
  assert(formatMoney({ amount_minor: 4500, currency: "USD" }) === "USD 45.00", "formatMoney USD");
  assert(formatMoney({ amount_minor: 5, currency: "EUR" }) === "EUR 0.05", "formatMoney minor padding");
  assert(formatMoney({ amount_minor: 4500, currency: "JPY" }) === "JPY 4500", "formatMoney zero-decimal");
  const previewQuote = {
    capability_id: "appointment.reserve",
    business: { domain: "northwind.example", legal_name: "Northwind Studio" },
    price: { amount_minor: 4500, currency: "USD" },
    payment: { required: true, methods: ["card_wallet"], amount_cap: { amount_minor: 4500, currency: "USD" }, timing: "on_execute" },
    terms: { summary: "Haircut", cancellation_policy: "Free until 2h before" },
    expires_at: "2030-01-01T10:05:00.000Z",
    approval_requirement: "user_approval",
    data_required: [{ field: "user.pseudonymous_id", purpose: "id", required: true }],
    commitment_hash: { algorithm: "sha-256", value: "a".repeat(64) },
  } as unknown as Quote;
  const preview = approvalPreview(previewQuote);
  assert(preview.price === "USD 45.00" && preview.maxCharge === "USD 45.00", "approvalPreview price/cap");
  assert(preview.text.includes("Commitment hash: " + "a".repeat(64)), "approvalPreview text carries hash");
  assert(simulatedPaymentAuthorization().token_reference === "tok_test_simulated_only", "simulatedPaymentAuthorization is clearly simulated");
  // Normative test vector (spec/CANONICALIZATION.md §1/§3).
  const fragment = {
    quote_id: "11111111-1111-4111-8111-111111111111",
    capability_id: "appointment.reserve",
    status: "quoted",
    price: { amount_minor: 4500, currency: "USD" },
    parameters: { party_size: 1, service_id: "haircut", starts_at: "2030-01-01T10:00:00.000Z" },
    expires_at: "2030-01-01T10:05:00.000Z",
  };
  assert(
    canonicalize(fragment) ===
      '{"capability_id":"appointment.reserve","expires_at":"2030-01-01T10:05:00.000Z","parameters":{"party_size":1,"service_id":"haircut","starts_at":"2030-01-01T10:00:00.000Z"},"price":{"amount_minor":4500,"currency":"USD"},"quote_id":"11111111-1111-4111-8111-111111111111","status":"quoted"}',
    "canonicalize matches the spec example byte-for-byte",
  );
  assert(
    commitmentHash(fragment).value === "0e1e89e485cab9c2e2312054c4b6a3c20e9ae8f48a512c754cdeb3f6249047d8",
    "commitmentHash matches the normative test vector",
  );
  const key = generateKeyPair("sdk-test-1");
  const doc = sign({ hello: "world", n: 42 }, key);
  assert(verify(doc, key.public_key), "sign/verify round-trip (Ed25519)");
  assert(!verify({ ...doc, n: 43 }, key.public_key), "tampered document fails verification");
  // ES256/RS256 (spec/CANONICALIZATION.md §2.1): SPKI public keys,
  // JOSE raw R||S for ES256, PKCS1-v1_5 for RS256, strict base64url.
  for (const algorithm of ["ES256", "RS256"] as const) {
    const k = generateKeyPair(`sdk-test-${algorithm}`, algorithm);
    const signed = sign({ hello: "world", n: 42 }, k);
    assert(signed.signature.algorithm === algorithm, `${algorithm} signature names its algorithm`);
    assert(signingKey(k).algorithm === algorithm, `${algorithm} signing_keys entry names its algorithm`);
    assert(verify(signed, k.public_key), `sign/verify round-trip (${algorithm})`);
    assert(verifyWithSigningKey(signed, signingKey(k)), `verifyWithSigningKey (${algorithm})`);
    assert(!verify({ ...signed, n: 43 }, k.public_key), `tampered document fails verification (${algorithm})`);
    const padded = { ...signed, signature: { ...signed.signature, value: signed.signature.value + "==" } };
    assert(!verify(padded, k.public_key), `padded base64url signature rejected (${algorithm})`);
    const mislabelled = { ...signed, signature: { ...signed.signature, algorithm: "Ed25519" as const } };
    assert(!verifyWithSigningKey(mislabelled, signingKey(k)), `algorithm mismatch rejected (${algorithm})`);
    assert(!verify(signed, key.public_key), `${algorithm} signature does not verify under an Ed25519 key`);
  }
  // Cycle 21: sub/grant builders stamp signed requested_at + nonce.
  const subReq = buildSubscriptionRequest({
    endpoint: "https://agent.example/events", event_types: ["receipt.*"],
    subscriber: { pseudonymous_id: "u1", platform: "test" },
  }, key);
  assert(typeof subReq.requested_at === "string" &&
    Math.abs(Date.now() - Date.parse(subReq.requested_at as string)) < 60_000 &&
    verify(subReq, key.public_key),
    "buildSubscriptionRequest stamps fresh signed requested_at, signature verifies");
  assert(!verify({ ...subReq, requested_at: new Date(0).toISOString() }, key.public_key),
    "rewriting requested_at breaks the subscription signature");
  const grantReq = buildGrantRequest({
    grantor: { pseudonymous_id: "u1", platform: "test" },
    business: { domain: "shop.example" }, scopes: ["events.read"],
    purpose: "test", expires_at: new Date(Date.now() + 86400_000).toISOString(),
  }, key);
  assert(typeof grantReq.requested_at === "string" &&
    Math.abs(Date.now() - Date.parse(grantReq.requested_at as string)) < 60_000 &&
    verify(grantReq, key.public_key),
    "buildGrantRequest stamps fresh signed requested_at + consent, signature verifies");
  const noneDoc = { hello: "world", signature: { algorithm: "none", key_id: "k", value: "", signed_at: "" } };
  assert(!verify(noneDoc as never, key.public_key), "algorithm none rejected");
  // Strict JSON parsing (KNOWN-ISSUES #9): duplicates reject at any
  // depth, decoded-key comparison, malformed stays a plain SyntaxError.
  assert(
    JSON.stringify(parseJsonStrict('{"a":[{"b":1},{"b":2}],"c":"{\\"a\\":1}"}')) ===
      '{"a":[{"b":1},{"b":2}],"c":"{\\"a\\":1}"}',
    "parseJsonStrict parses duplicate-free JSON (sibling keys, key-like strings)",
  );
  for (const text of ['{"a":1,"a":2}', '{"a":{"b":1,"b":2}}', '[{"x":1,"x":2}]', '{"a":1,"\\u0061":2}']) {
    let caught: unknown = null;
    try { parseJsonStrict(text); } catch (err) { caught = err; }
    assert(
      caught instanceof DuplicateJsonKeyError && caught.code === "merchant-agent-protocol.validation.duplicate_keys",
      `parseJsonStrict rejects duplicates: ${text}`,
    );
  }
  let malformed: unknown = null;
  try { parseJsonStrict('{"a":1,"a":}'); } catch (err) { malformed = err; }
  assert(
    malformed instanceof SyntaxError && !(malformed instanceof DuplicateJsonKeyError),
    "parseJsonStrict keeps malformed JSON a plain SyntaxError (malformed wins)",
  );

  // Cycle-2 quote terms: canonical cap, silent commitment, unknown fields.
  const quoteLike = (over: Record<string, unknown>): Quote =>
    ({
      quote_id: "11111111-1111-4111-8111-111111111111",
      capability_id: "product.order",
      business: { domain: "shop.example", legal_name: "Shop LLC" },
      status: "quoted",
      issued_at: "2026-06-01T00:00:00.000Z",
      expires_at: "2026-06-01T00:15:00.000Z",
      parameters: { payment_plan: "full" },
      price: { amount_minor: 4500, currency: "USD" },
      line_items: [{ description: "Item", quantity: 1, amount: { amount_minor: 4500, currency: "USD" } }],
      commitment_hash: { algorithm: "sha-256", value: "0".repeat(64) },
      terms: { summary: "s", cancellation_policy: "c" },
      data_required: [],
      payment: {
        required: true, methods: ["card_wallet"],
        amount_cap: { amount_minor: 4500, currency: "USD" }, timing: "on_execute",
      },
      approval_requirement: "user_approval",
      signature: { algorithm: "Ed25519", key_id: "k", value: "v", signed_at: "2026-06-01T00:00:00.000Z" },
      ...over,
    }) as Quote;
  assert(quoteTermsViolation(quoteLike({})) === null, "quote terms: well-formed quote passes");
  assert(quoteTermsViolation(quoteLike({ approval_requirement: "none" })) !== null,
    "quote terms: approval_requirement none with price/cap/payment is a silent commitment, refused");
  assert(quoteTermsViolation(quoteLike({
    approval_requirement: "none",
    price: { amount_minor: 0, currency: "USD" },
    line_items: [{ description: "Free", quantity: 1, amount: { amount_minor: 0, currency: "USD" } }],
    payment: { required: false, methods: ["none"], amount_cap: { amount_minor: 0, currency: "USD" }, timing: "on_execute" },
  })) === null, "quote terms: approval_requirement none on a genuinely free quote passes");
  assert(quoteTermsViolation(quoteLike({
    payment: { required: true, methods: ["card"], amount_cap: { amount_minor: 4499, currency: "USD" }, timing: "on_execute" },
  })) !== null, "quote terms: cap below price refused");
  assert(quoteTermsViolation(quoteLike({
    payment: { required: true, methods: ["card"], amount_cap: { amount_minor: 4500, currency: "EUR" }, timing: "on_execute" },
  })) !== null, "quote terms: cap currency mismatch refused");
  assert(quoteTermsViolation(quoteLike({ surprise_fee: { amount_minor: 1, currency: "USD" } })) !== null,
    "quote terms: unknown critical quote field refused");
  assert(quoteTermsViolation(quoteLike({
    payment: { required: true, methods: ["card"], amount_cap: { amount_minor: 4500, currency: "USD" }, timing: "on_execute", auto_renew: true },
  })) !== null, "quote terms: unknown critical payment field refused");
  assert(quoteTermsViolation(quoteLike({ price: { amount_minor: 4500, currency: "USD", plus_tax: true } })) !== null,
    "quote terms: unknown critical price field refused");
  assert(paymentPurposeForQuote(quoteLike({ parameters: { payment_plan: "deposit" } })) === "deposit",
    "payment purpose: payment_plan deposit -> deposit");
  assert(paymentPurposeForQuote(quoteLike({
    payment: { required: true, methods: ["card"], amount_cap: { amount_minor: 4500, currency: "USD" }, timing: "deposit_then_balance" },
  })) === "deposit", "payment purpose: deposit_then_balance timing -> deposit");
  assert(paymentPurposeForQuote(quoteLike({})) === "full_payment",
    "payment purpose: default full_payment");
}

function keyPolicyChecks(): void {
  console.log("Unit: signing-key status policy (no server)");
  const base: SigningKey = {
    key_id: "biz-2026-01",
    algorithm: "Ed25519",
    public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    status: "active",
  };
  const signedAt = "2026-06-01T00:00:00.000Z";
  const usable = (key: SigningKey, kind: "discovery" | "quote" | "receipt" | "lifecycle", at = signedAt) =>
    isKeyUsableForDocument(key, at, kind);

  assert(usable(base, "discovery") && usable(base, "quote") && usable(base, "receipt"),
    "active key verifies live and archival documents");
  const pending = { ...base, status: "pending" as const };
  assert(!usable(pending, "discovery") && !usable(pending, "quote") &&
    !usable(pending, "receipt") && !usable(pending, "lifecycle"),
    "pending key verifies nothing");
  for (const status of ["retiring", "retired"] as const) {
    const key = { ...base, status, valid_until: "2026-06-01T00:00:00.000Z" };
    assert(!usable(key, "discovery") && !usable(key, "quote"),
      `${status} key must not sign live discovery/quote`);
    assert(usable(key, "receipt") && usable(key, "lifecycle"),
      `${status} key verifies archival docs signed at valid_until`);
    assert(!usable(key, "receipt", "2026-06-01T00:00:01.000Z"),
      `${status} key rejects archival docs signed after valid_until`);
    assert(usable({ ...base, status }, "receipt", "2030-01-01T00:00:00.000Z"),
      `${status} key without valid_until verifies archival docs`);
  }
  const revoked = {
    ...base,
    status: "revoked" as const,
    revoked_at: "2026-06-02T00:00:00.000Z",
    revocation_reason: "compromise" as const,
  };
  assert(!usable(revoked, "discovery") && !usable(revoked, "quote"),
    "revoked key must not sign live discovery/quote");
  assert(usable(revoked, "receipt") && usable(revoked, "lifecycle"),
    "revoked key verifies archival docs signed before revoked_at");
  assert(!usable(revoked, "receipt", "2026-06-02T00:00:00.000Z") &&
    !usable(revoked, "receipt", "2026-06-03T00:00:00.000Z"),
    "revoked key rejects archival docs signed at/after revoked_at");
  assert(!usable({ ...base, status: "revoked" as const }, "receipt"),
    "revoked key without revoked_at verifies nothing");
  assert(!isKeyUsableForDocument(revoked, undefined, "receipt"),
    "revoked key rejects archival docs with no signed_at");
  assert(keyPolicyViolation(pending, signedAt, "quote")?.includes("pending") ?? false,
    "keyPolicyViolation explains the rejection");
}

async function endpointContainmentChecks(): Promise<void> {
  console.log("Unit: endpoint-origin containment (fake fetch, no server)");
  const bizKey = generateKeyPair("biz-containment-1");
  const discoveryWith = (capabilities: string, actions: string) =>
    sign(
      {
        merchant_agent_protocol_version: "0.1",
        protocol_versions: ["0.1"],
        business: { legal_name: "Containment Test LLC", domain: "shop.example" },
        signing_keys: [signingKey(bizKey)],
        endpoints: { capabilities, actions },
        supported_action_types: ["order"],
        conformance_level: "L4",
        policies: {},
        human_fallback: { url: "https://shop.example/book" },
        updated_at: "2026-06-01T00:00:00.000Z",
      },
      bizKey,
    );
  type Call = { url: string; authorization?: string; redirect?: string };
  const fakeFetch = (doc: unknown, calls: Call[]): typeof fetch =>
    (async (url: string, init: RequestInit = {}) => {
      calls.push({
        url: String(url),
        authorization: (init.headers as Record<string, string>)?.authorization,
        redirect: init.redirect,
      });
      const body = String(url).includes("/.well-known/")
        ? doc
        : { capabilities: [{ capability_id: "product.order" }] };
      return new Response(JSON.stringify(body), { status: 200, headers: { "content-type": "application/json" } });
    }) as typeof fetch;
  const throwsVerification = (fn: () => unknown): boolean => {
    try {
      fn();
      return false;
    } catch (err) {
      return err instanceof MerchantAgentProtocolVerificationError;
    }
  };
  const rejectsVerification = async (fn: () => Promise<unknown>): Promise<boolean> => {
    try {
      await fn();
      return false;
    } catch (err) {
      return err instanceof MerchantAgentProtocolVerificationError;
    }
  };

  // Base URL policy: https for non-loopback, no embedded credentials.
  assert(throwsVerification(() => new MerchantAgentProtocolClient({ baseUrl: "http://shop.example" })),
    "http non-loopback baseUrl is refused (https required)");
  assert(throwsVerification(() => new MerchantAgentProtocolClient({ baseUrl: "https://user:pass@shop.example" })),
    "credentialed baseUrl is refused");
  assert(!throwsVerification(() => new MerchantAgentProtocolClient({ baseUrl: "http://127.0.0.1:8787" })),
    "http loopback baseUrl is accepted for development");

  // Cross-origin discovery endpoint: refused at discover(), the evil
  // origin is never fetched, and the bearer token only went to the base.
  for (const [label, caps] of [
    ["cross-origin", "https://evil.example/merchant-agent-protocol/capabilities"],
    ["subdomain", "https://api.shop.example/merchant-agent-protocol/capabilities"],
    ["other-port", "https://shop.example:8443/merchant-agent-protocol/capabilities"],
    ["http downgrade", "http://shop.example/merchant-agent-protocol/capabilities"],
    ["credentialed", "https://user:pass@shop.example/merchant-agent-protocol/capabilities"],
  ] as const) {
    const calls: Call[] = [];
    const client = new MerchantAgentProtocolClient({
      baseUrl: "https://shop.example",
      bearerToken: "secret-token",
      fetch: fakeFetch(discoveryWith(caps, "https://shop.example/merchant-agent-protocol/actions"), calls),
    });
    assert(await rejectsVerification(() => client.discover()),
      `${label} discovery endpoint is refused at discover()`);
    assert(calls.length === 1 && calls[0].url.startsWith("https://shop.example/"),
      `${label}: only the base origin was fetched (auth never sent cross-origin)`);
    assert(calls[0].authorization === "Bearer secret-token" && calls[0].redirect === "error",
      `${label}: bearer sent same-origin only, redirects refused`);
  }

  // Same-origin https endpoints (absolute + relative) work.
  {
    const calls: Call[] = [];
    const client = new MerchantAgentProtocolClient({
      baseUrl: "https://shop.example",
      bearerToken: "secret-token",
      fetch: fakeFetch(discoveryWith("/merchant-agent-protocol/capabilities", "https://shop.example/merchant-agent-protocol/actions"), calls),
    });
    const caps = await client.capabilities();
    assert(caps[0]?.capability_id === "product.order", "same-origin/relative endpoints are accepted");
    assert(calls.every((c) => c.url.startsWith("https://shop.example/") && c.authorization === "Bearer secret-token"),
      "same-origin requests carry the bearer token");
  }

  // Loopback dev exception: canonical public-host endpoints are rewritten
  // onto the loopback base (same host/port); the named host is never hit.
  {
    const calls: Call[] = [];
    const client = new MerchantAgentProtocolClient({
      baseUrl: "http://127.0.0.1:9999",
      bearerToken: "secret-token",
      fetch: fakeFetch(
        discoveryWith("https://shop.example/merchant-agent-protocol/capabilities?x=1", "https://evil.example/merchant-agent-protocol/actions"),
        calls,
      ),
    });
    await client.capabilities();
    assert(calls[1]?.url === "http://127.0.0.1:9999/merchant-agent-protocol/capabilities?x=1",
      `loopback base rewrites canonical endpoint onto base origin (${calls[1]?.url})`);
    assert(calls.every((c) => c.url.startsWith("http://127.0.0.1:9999/")),
      "loopback rewrite never contacts the named public/evil host");
  }
}


async function versionNegotiationChecks(): Promise<void> {
  console.log("Unit: version negotiation (cycle 21, fake fetch, no server)");
  // Pure selection: highest mutual version, numeric (0.10 > 0.9).
  assert(negotiateProtocolVersion(["0.2", "0.1"]) === "0.1",
    "negotiate: business [0.2, 0.1] + client [0.1] selects 0.1");
  assert(negotiateProtocolVersion(["0.9", "0.10", "0.2"], ["0.9", "0.10"]) === "0.10",
    "negotiate: highest mutual version wins, compared numerically");
  assert(negotiateProtocolVersion(
    { protocol_versions: ["0.2", "0.1"], merchant_agent_protocol_version: "0.2" }) === "0.1",
    "negotiate: business preference does not force a version the client lacks");
  const versionError = (fn: () => unknown): MerchantAgentProtocolVersionError | null => {
    try { fn(); return null; }
    catch (err) { return err instanceof MerchantAgentProtocolVersionError ? err : null; }
  };
  const noMutual = versionError(() => negotiateProtocolVersion(["0.2"]));
  assert(noMutual !== null && noMutual.code === "merchant-agent-protocol.validation.unsupported_version" &&
    noMutual.businessVersions.join() === "0.2" && noMutual.supportedVersions.join() === "0.1" &&
    noMutual.message.includes("human fallback"),
    "negotiate: no mutual version is a clear unsupported_version error naming both lists");
  assert(versionError(() => negotiateProtocolVersion([])) !== null,
    "negotiate: empty protocol_versions is refused, not guessed");
  assert(versionError(() => negotiateProtocolVersion(["0.1", "0.1"])) !== null,
    "negotiate: duplicated protocol_versions is refused");
  assert(versionError(() => negotiateProtocolVersion(
    { protocol_versions: ["0.1"], merchant_agent_protocol_version: "0.2" })) !== null,
    "negotiate: preferred version outside protocol_versions is refused");
  assert(versionError(() => new MerchantAgentProtocolClient(
    { baseUrl: "https://shop.example", supportedProtocolVersions: [] })) !== null,
    "negotiate: empty supportedProtocolVersions option is refused at construction");

  const bizKey = generateKeyPair("biz-version-1");
  const discoveryWith = (versions: unknown, preferred: unknown) =>
    sign(
      {
        merchant_agent_protocol_version: preferred,
        protocol_versions: versions,
        business: { legal_name: "Version Test LLC", domain: "shop.example" },
        signing_keys: [signingKey(bizKey)],
        endpoints: {
          capabilities: "https://shop.example/merchant-agent-protocol/capabilities",
          actions: "https://shop.example/merchant-agent-protocol/actions",
        },
        supported_action_types: ["order"],
        conformance_level: "L4",
        policies: {},
        human_fallback: { url: "https://shop.example/book" },
        updated_at: "2026-06-01T00:00:00.000Z",
      },
      bizKey,
    );
  type Call = { url: string; versionHeader?: string };
  const fakeFetch = (doc: unknown, calls: Call[], echoVersion?: string): typeof fetch =>
    (async (url: string, init: RequestInit = {}) => {
      const headers = (init.headers ?? {}) as Record<string, string>;
      const versionEntry = Object.entries(headers)
        .find(([name]) => name.toLowerCase() === "merchant-agent-protocol-protocol-version");
      calls.push({ url: String(url), versionHeader: versionEntry?.[1] });
      const body = String(url).includes("/.well-known/")
        ? doc
        : { capabilities: [{ capability_id: "product.order" }] };
      return new Response(JSON.stringify(body), {
        status: 200,
        headers: {
          "content-type": "application/json",
          ...(echoVersion ? { "merchant-agent-protocol-protocol-version": echoVersion } : {}),
        },
      });
    }) as typeof fetch;
  const rejectsVersion = async (fn: () => Promise<unknown>): Promise<boolean> => {
    try { await fn(); return false; }
    catch (err) { return err instanceof MerchantAgentProtocolVersionError; }
  };

  // Mutual version: discovery fetch carries no version header (negotiation
  // reads the signed document first); later requests carry the negotiated
  // one, and a caller-supplied header cannot override it.
  {
    const calls: Call[] = [];
    const client = new MerchantAgentProtocolClient({
      baseUrl: "https://shop.example",
      headers: { "Merchant-Agent-Protocol-Protocol-Version": "0.2" },
      fetch: fakeFetch(discoveryWith(["0.2", "0.1"], "0.2"), calls),
    });
    assert(client.negotiatedProtocolVersion === null, "negotiate: nothing negotiated before discover()");
    await client.capabilities();
    assert(client.negotiatedProtocolVersion === "0.1",
      "negotiate: highest mutual version recorded on the client");
    assert(calls[0].versionHeader === undefined,
      "negotiate: discovery fetch sends no version header");
    assert(calls[1].versionHeader === "0.1",
      "negotiate: post-discovery requests send the negotiated version header (caller header cannot override)");
  }

  // A client that speaks 0.2 negotiates 0.2 with a 0.2-capable business.
  {
    const calls: Call[] = [];
    const client = new MerchantAgentProtocolClient({
      baseUrl: "https://shop.example",
      supportedProtocolVersions: ["0.2", "0.1"],
      fetch: fakeFetch(discoveryWith(["0.2", "0.1"], "0.2"), calls),
    });
    await client.capabilities();
    assert(client.negotiatedProtocolVersion === "0.2" && calls[1].versionHeader === "0.2",
      "negotiate: 0.2-capable client + business negotiate 0.2");
  }

  // No mutual version / malformed declaration: discover() refuses and no
  // further request is sent (never a silent downgrade).
  for (const [label, doc] of [
    ["0.2-only business", discoveryWith(["0.2"], "0.2")],
    ["missing protocol_versions", discoveryWith(undefined, "0.1")],
    ["malformed protocol_versions", discoveryWith(["v1"], "0.1")],
  ] as const) {
    const calls: Call[] = [];
    const client = new MerchantAgentProtocolClient({
      baseUrl: "https://shop.example",
      fetch: fakeFetch(doc, calls),
    });
    assert(await rejectsVersion(() => client.capabilities()),
      `negotiate: ${label} is refused with a version error`);
    assert(calls.length === 1 && client.negotiatedProtocolVersion === null,
      `negotiate: ${label} — only discovery was fetched, nothing negotiated`);
  }

  // Response echo mismatch: the business answers in another version than
  // the one negotiated — refuse the document.
  {
    const calls: Call[] = [];
    const client = new MerchantAgentProtocolClient({
      baseUrl: "https://shop.example",
      fetch: fakeFetch(discoveryWith(["0.1"], "0.1"), calls, "0.2"),
    });
    assert(await rejectsVersion(() => client.capabilities()),
      "negotiate: response version header differing from negotiated is refused");
  }
}

async function lifecycle(base: string): Promise<void> {
  console.log("Lifecycle: MerchantAgentProtocolClient against the reference server");
  const client = new MerchantAgentProtocolClient({ baseUrl: base });

  const discovery = await client.discover();
  assert(discovery.business.domain.length > 0, `discover: verified discovery for ${discovery.business.legal_name}`);
  assert(discovery.conformance_level === "L4", "discover: conformance level L4");

  const capabilities = await client.capabilities();
  const capability = capabilities.find((c) => c.action_type === "reserve") ?? capabilities[0];
  assert(Boolean(capability?.input_schema), `capabilities: typed capability ${capability.capability_id}`);

  const startsAt = new Date(Date.now() + (7 + Math.random() * 30) * 86400_000).toISOString();
  const quote = await client.quote(capability.capability_id, {
    service_id: "haircut",
    starts_at: startsAt,
    party_size: 1,
  });
  assert(quote.price.amount_minor === 4500, "quote: signed, hash-verified, price 4500 USD minor units");

  // Negative: approving a hash other than the quoted commitment must refuse.
  let refused = false;
  try {
    await client.approve({
      quote,
      commitmentHash: { algorithm: "sha-256", value: "0".repeat(64) },
      approver: { type: "user", pseudonymous_id: "user_sdk_test", platform: "sdk-test" },
    });
  } catch (err) {
    refused = err instanceof MerchantAgentProtocolVerificationError;
  }
  assert(refused, "approve: wrong commitment hash is refused locally (no auto-approve)");

  // Negative: a tampered quote must fail verification before approval.
  const tampered = { ...quote, price: { amount_minor: 1, currency: "USD" } };
  let tamperRefused = false;
  try {
    await client.verifyQuote(tampered);
  } catch (err) {
    tamperRefused = err instanceof MerchantAgentProtocolVerificationError;
  }
  assert(tamperRefused, "verifyQuote: tampered price fails signature/hash verification");

  // Negative: caps other than the canonical quote cap are refused locally.
  const approver = { type: "user", pseudonymous_id: "user_sdk_test", platform: "sdk-test" };
  const overCap = {
    amount_minor: quote.payment.amount_cap.amount_minor + 1,
    currency: quote.payment.amount_cap.currency,
  };
  let scopeCapRefused = false;
  try {
    await client.approve({ quote, commitmentHash: quote.commitment_hash, approver, maxAmount: overCap });
  } catch (err) {
    scopeCapRefused = err instanceof MerchantAgentProtocolVerificationError;
  }
  assert(scopeCapRefused, "approve: maxAmount above quote payment amount_cap is refused");
  let paymentCapRefused = false;
  try {
    await client.approve({
      quote, commitmentHash: quote.commitment_hash, approver,
      paymentAuthorization: {
        authorization_id: `auth_${Date.now()}`, method: "card_wallet",
        token_reference: "tok_test_sdk_only", amount_cap: overCap, status: "authorized",
      },
    });
  } catch (err) {
    paymentCapRefused = err instanceof MerchantAgentProtocolVerificationError;
  }
  assert(paymentCapRefused, "approve: payment amount_cap above quote cap is refused");

  const approval = await client.approve({
    quote,
    commitmentHash: quote.commitment_hash,
    approver: { type: "user", pseudonymous_id: "user_sdk_test", platform: "sdk-test" },
    purpose: "Reserve appointment",
    paymentAuthorization: {
      authorization_id: `auth_${Date.now()}`,
      method: "card_wallet",
      provider: "sdk-test-wallet",
      token_reference: "tok_test_sdk_only",
      amount_cap: quote.payment.amount_cap,
      status: "authorized",
    },
  });
  assert(approval.single_use === true, "approve: single-use approval recorded, bound to commitment hash");
  assert(
    JSON.stringify(approval.scope.data_fields_consented) ===
      JSON.stringify((quote.data_required ?? []).filter((d) => d.required).map((d) => d.field)),
    "approve: default consent = quote's required data fields",
  );
  assert(
    approval.business.domain === quote.business.domain &&
    approval.scope.max_amount.amount_minor === quote.payment.amount_cap.amount_minor &&
    approval.payment_authorization?.amount_cap.amount_minor === quote.payment.amount_cap.amount_minor &&
    approval.payment_authorization?.quote_id === quote.quote_id &&
    approval.payment_authorization?.business.domain === quote.business.domain &&
    approval.payment_authorization?.payer.pseudonymous_id === "user_sdk_test" &&
    approval.payment_authorization?.payer.platform === "sdk-test" &&
    approval.payment_authorization?.purpose === "full_payment" &&
    approval.payment_authorization?.valid_until === quote.expires_at,
    "approve: business + payment binding fields filled from quote/approver, caps equal quote cap",
  );

  const idempotencyKey = `exec_sdk_${Date.now()}`;
  const receipt = await client.execute({
    quoteId: quote.quote_id,
    approvalId: approval.approval_id,
    idempotencyKey,
    expectedCommitmentHash: quote.commitment_hash,
  });
  assert(receipt.status === "completed", `execute: signed receipt ${receipt.receipt_id} completed`);

  const replay = await client.execute({
    quoteId: quote.quote_id,
    approvalId: approval.approval_id,
    idempotencyKey,
    expectedCommitmentHash: quote.commitment_hash,
  });
  assert(replay.receipt_id === receipt.receipt_id, "execute: idempotent replay returns the same receipt");

  const fetched = await client.receipt(receipt.receipt_id);
  assert(fetched.receipt_id === receipt.receipt_id, "receipt: fetched by ID, signature verified");

  const status = await client.status(receipt.receipt_id);
  assert(
    status.status === "completed" && (status.lifecycle_events?.length ?? 0) >= 4,
    `status: completed with ${status.lifecycle_events?.length} lifecycle events`,
  );

  const cancellation = await client.cancel(receipt.receipt_id);
  assert(cancellation.status === "cancelled", "cancel: signed cancellation receipt");
  const cancelReplay = await client.cancel(receipt.receipt_id);
  assert(cancelReplay.receipt_id === cancellation.receipt_id, "cancel: idempotent replay");
  const after = await client.status(receipt.receipt_id);
  assert(after.status === "cancelled", "status: reflects cancellation");
}

async function main(): Promise<void> {
  unitChecks();
  keyPolicyChecks();
  await endpointContainmentChecks();
  await versionNegotiationChecks();
  const port = 20000 + Math.floor(Math.random() * 20000);
  const base = `http://127.0.0.1:${port}`;
  const serverPath = fileURLToPath(new URL("../../../reference/typescript/src/server.ts", import.meta.url));
  const server: ChildProcess = spawn(process.execPath, [serverPath], {
    env: { ...process.env, PORT: String(port) },
    stdio: "ignore",
  });
  try {
    await waitForHealth(base);
    await lifecycle(base);
  } finally {
    server.kill();
  }
  console.log(`\nAll ${passed} checks passed — SDK drives the Merchant Agent Protocol lifecycle end-to-end.`);
}

main().catch((err: unknown) => {
  console.error(err instanceof Error ? err.message : err);
  process.exit(1);
});
