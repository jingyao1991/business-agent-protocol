// Merchant Agent Protocol Core Profile 0.1 (Draft 0.1) business server — independent implementation
// written from spec/CORE-PROFILE.md + schemas/ + conformance vectors only.
// Zero dependencies, Node >= 18. In-memory state (sandbox/demo).
import http from 'node:http';
import crypto from 'node:crypto';

const PORT = Number(process.env.PORT || 8791);
const DOMAIN = process.env.MERCHANT_AGENT_PROTOCOL_DOMAIN || 'core-independent.example.com';
const BASE = `https://${DOMAIN}`;
const QUOTE_TTL_MS = Number(process.env.MERCHANT_AGENT_PROTOCOL_QUOTE_TTL_MS || 15 * 60 * 1000);
const KEY_ID = 'core-independent-key-1';

// ---------- canonical JSON (CORE-PROFILE §6: JCS subset, safe integers) ----------
export function canonicalize(v) {
  if (v === null) return 'null';
  if (typeof v === 'boolean') return v ? 'true' : 'false';
  if (typeof v === 'number') {
    if (!Number.isSafeInteger(v)) throw new Error('non-canonical number');
    return String(v === 0 ? 0 : v); // -0 -> 0
  }
  if (typeof v === 'string') { assertNoLoneSurrogate(v); return JSON.stringify(v); }
  if (Array.isArray(v)) return '[' + v.map(canonicalize).join(',') + ']';
  if (typeof v === 'object') {
    const keys = Object.keys(v).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)); // UTF-16 code-unit order
    return '{' + keys.map(k => { assertNoLoneSurrogate(k); return JSON.stringify(k) + ':' + canonicalize(v[k]); }).join(',') + '}';
  }
  throw new Error('non-canonical value');
}
function assertNoLoneSurrogate(s) {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const d = s.charCodeAt(i + 1);
      if (!(d >= 0xdc00 && d <= 0xdfff)) throw new Error('lone surrogate');
      i++;
    } else if (c >= 0xdc00 && c <= 0xdfff) throw new Error('lone surrogate');
  }
}
const sha256hex = s => crypto.createHash('sha256').update(s, 'utf8').digest('hex');

// Strict JSON parse: duplicate object keys at any depth reject before
// canonicalization (parser-divergence hole: last-wins vs first-wins
// receivers would see different signed documents). Malformed JSON
// throws the platform SyntaxError unchanged, so it keeps the
// malformed_json code; duplicates in well-formed JSON throw with
// code merchant-agent-protocol.validation.duplicate_keys. Independent copy of the rule --
// this server imports nothing from the rest of the repo.
export function parseJsonStrict(text) {
  const value = JSON.parse(text);
  const stack = []; // {keys:Set|null, expectingKey} per container
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === '{') stack.push({ keys: new Set(), expectingKey: true });
    else if (ch === '[') stack.push({ keys: null, expectingKey: false });
    else if (ch === '}' || ch === ']') stack.pop();
    else if (ch === ',') { const t = stack[stack.length - 1]; if (t?.keys) t.expectingKey = true; }
    else if (ch === '"') {
      let j = i + 1;
      while (text[j] !== '"') j += text[j] === '\\' ? 2 : 1;
      const t = stack[stack.length - 1];
      if (t?.keys && t.expectingKey) {
        const key = JSON.parse(text.slice(i, j + 1)); // decoded: "a" collides with "\u0061"
        if (t.keys.has(key)) {
          throw Object.assign(
            new SyntaxError(`duplicate JSON object key ${JSON.stringify(key)}`),
            { code: 'merchant-agent-protocol.validation.duplicate_keys', key });
        }
        t.keys.add(key);
        t.expectingKey = false;
      }
      i = j;
    }
  }
  return value;
}
const hashOf = obj => ({ algorithm: 'sha-256', value: sha256hex(canonicalize(obj)) });

// ---------- keys / signing ----------
const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
const pubB64url = publicKey.export({ format: 'jwk' }).x; // raw 32 bytes, base64url
const nowISO = () => new Date().toISOString();
function sign(obj) {
  const { signature, ...rest } = obj;
  const value = crypto.sign(null, Buffer.from(canonicalize(rest), 'utf8'), privateKey).toString('base64url');
  return { ...rest, signature: { algorithm: 'Ed25519', key_id: KEY_ID, value, signed_at: nowISO() } };
}
function verifyEd25519(obj, pubB64) {
  try {
    const { signature, ...rest } = obj;
    if (!signature || signature.algorithm !== 'Ed25519') return false;
    if (!/^[A-Za-z0-9_-]{86}$/.test(signature.value || '')) return false;
    const key = crypto.createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: pubB64 }, format: 'jwk' });
    return crypto.verify(null, Buffer.from(canonicalize(rest), 'utf8'), key, Buffer.from(signature.value, 'base64url'));
  } catch { return false; }
}

// ---------- capability ----------
const BUSINESS = { domain: DOMAIN, legal_name: 'Core Independent Example Ltd' };
const DATA_REQUIRED = [{ field: 'user.pseudonymous_id', purpose: 'Identify the order to the approving user pseudonymously', required: true, retention_days: 400 }];
const SCOPE = { id: 'order.create', change: 'write', reversibility: 'time_limited', personal_data: 'pseudonymous' };
const ERROR_CODES = ['merchant-agent-protocol.validation.unknown_capability','merchant-agent-protocol.validation.invalid_parameters','merchant-agent-protocol.validation.non_canonical_number','merchant-agent-protocol.validation.unknown_critical_field','merchant-agent-protocol.validation.unsupported_version','merchant-agent-protocol.validation.unsupported_extension','merchant-agent-protocol.validation.missing_idempotency_key','merchant-agent-protocol.validation.idempotency_key_reuse','merchant-agent-protocol.validation.unknown_quote','merchant-agent-protocol.validation.unknown_receipt','merchant-agent-protocol.consent.commitment_hash_mismatch','merchant-agent-protocol.consent.quote_expired','merchant-agent-protocol.consent.approval_expired','merchant-agent-protocol.consent.approval_replay','merchant-agent-protocol.consent.approval_already_recorded','merchant-agent-protocol.consent.strong_approval_required','merchant-agent-protocol.consent.required_data_not_consented','merchant-agent-protocol.consent.cap_mismatch','merchant-agent-protocol.consent.signer_authority_unverifiable','merchant-agent-protocol.policy.data_overcollection','merchant-agent-protocol.policy.rate_limited','merchant-agent-protocol.payment.cap_mismatch','merchant-agent-protocol.payment.binding_mismatch','merchant-agent-protocol.payment.payment_authorization_invalid','merchant-agent-protocol.payment.authorization_reused','merchant-agent-protocol.payment.authorization_expired','merchant-agent-protocol.capacity.insufficient_stock'];
const capability = {
  capability_id: 'shop.order_widget', version: '1.0.0', action_type: 'order',
  title: 'Order a widget', description: 'Order one or more fixed-price widgets (sandbox).',
  business: BUSINESS,
  input_schema: { type: 'object', additionalProperties: false, required: ['quantity'],
    properties: { quantity: { type: 'integer', minimum: 1, maximum: 10 } } },
  output_schema: { type: 'object', additionalProperties: false, required: ['confirmation_code'],
    properties: { confirmation_code: { type: 'string' } } },
  pricing: { model: 'fixed', currency: 'USD', fixed_amount: { amount_minor: 1200, currency: 'USD' }, notes: 'Per widget.' },
  commitment: { binding_quote: true, hold_duration_seconds: 900, cancellation_policy: 'Free cancellation via human fallback before fulfilment.' },
  approval_requirement: 'user_approval',
  data_required: DATA_REQUIRED,
  idempotency: { required: true, key_ttl_seconds: 604800 },
  rate_limits: { requests_per_minute: 600, burst: 100 },
  error_codes: ERROR_CODES,
  vertical_profiles: [], deprecated: false,
  scopes: [SCOPE],
  extensions: { 'io.github.jingyao1991.merchant-agent-protocol.reference': { example_input: { quantity: 1 } } },
};
// §4 semantic projection
const PROJECTION = ['capability_id','version','action_type','business','input_schema','output_schema','pricing','commitment','approval_requirement','data_required','idempotency','scopes','vertical_profiles','error_codes','deprecated','deprecation_date'];
const projection = {}; for (const k of PROJECTION) if (k in capability) projection[k] = capability[k];
capability.capability_hash = hashOf(projection);

// ---------- discovery ----------
const t0 = Date.now();
const discovery = sign({
  merchant_agent_protocol_version: '0.1', protocol_versions: ['0.1'],
  business: { legal_name: BUSINESS.legal_name, display_name: 'Core Independent Example', domain: DOMAIN },
  signing_keys: [{ key_id: KEY_ID, algorithm: 'Ed25519', public_key: pubB64url, status: 'active',
    valid_from: new Date(t0 - 86400000).toISOString(), valid_until: new Date(t0 + 365 * 86400000).toISOString() }],
  endpoints: { capabilities: `${BASE}/merchant-agent-protocol/capabilities`, actions: `${BASE}/merchant-agent-protocol/actions` },
  capabilities: [{ capability_id: capability.capability_id, version: capability.version, capability_hash: capability.capability_hash }],
  supported_action_types: ['order'],
  conformance_level: 'L3', // sandbox/target declaration; see README claim rules
  policies: { data_use_url: `${BASE}/privacy`, terms_url: `${BASE}/terms`, retention_days: 400,
    rate_limits: { requests_per_minute: 600, burst: 100 } },
  human_fallback: { url: `${BASE}/support`, support_email: `support@${DOMAIN}` },
  graceful_gaps: { unsupported: [
      { action: 'cancel', reason: 'In-protocol cancel is extension-tier for this Core Profile server', alternative: `${BASE}/support` },
      { action: 'dispute', reason: 'In-protocol dispute is extension-tier; quoted policy honoured via human route', alternative: `${BASE}/support` },
      { action: 'account_access', reason: 'Guest/pseudonymous only', alternative: `${BASE}/support` },
      { action: 'subscriptions', reason: 'Event subscriptions are extension-tier; poll receipt instead', alternative: `${BASE}/support` },
    ], feedback_email: `feedback@${DOMAIN}`, human_hours: 'Mon-Fri 9-5 UTC' },
  scopes_supported: [SCOPE],
  extensions_supported: [],
  conversation_policy: { ai_disclosure_required: true, human_handoff_available: true },
  updated_at: nowISO(),
});

// ---------- state ----------
const quotes = new Map(), approvals = new Map(), receipts = new Map();
const seenNonces = new Set(), usedAuthIds = new Set(), idempotency = new Map();
let stock = 1000;

// ---------- errors ----------
function err(res, status, code, message, opts = {}) {
  const category = code.split('.')[1];
  const body = { code, category, message, retryable: !!opts.retryable, occurred_at: nowISO(), http_status: status,
    ...(opts.field_errors ? { field_errors: opts.field_errors } : {}),
    ...(opts.retry_after_seconds != null ? { retry_after_seconds: opts.retry_after_seconds } : {}) };
  send(res, status, body, opts.headers);
}
function send(res, status, obj, headers = {}) {
  const body = JSON.stringify(obj);
  res.writeHead(status, { 'Content-Type': 'application/json', 'Merchant-Agent-Protocol-Protocol-Version': '0.1', ...headers });
  res.end(body);
}
const isObj = v => v !== null && typeof v === 'object' && !Array.isArray(v);
function findNonCanonical(v, path) {
  if (typeof v === 'number' && !Number.isSafeInteger(v)) return path || '(root)';
  if (typeof v === 'string') { try { assertNoLoneSurrogate(v); } catch { return path || '(root)'; } }
  if (Array.isArray(v)) { for (let i = 0; i < v.length; i++) { const r = findNonCanonical(v[i], `${path}[${i}]`); if (r) return r; } }
  if (isObj(v)) for (const k of Object.keys(v)) { const r = findNonCanonical(v[k], path ? `${path}.${k}` : k); if (r) return r; }
  return null;
}
const moneyEq = (a, b) => isObj(a) && isObj(b) && a.amount_minor === b.amount_minor && a.currency === b.currency;
const APPROVAL_KEYS = new Set(['approval_id','quote_id','capability_id','business','grant_id','commitment_hash','approver','approved_at','expires_at','single_use','nonce','scope','approval_method','payment_authorization','protocol_version','signature','extensions','signer','mandate']);

// rate limit: simple fixed window per IP, as declared (600/min)
const rl = new Map();
function rateLimited(ip) {
  const w = Math.floor(Date.now() / 60000), k = ip + ':' + w;
  const n = (rl.get(k) || 0) + 1; rl.set(k, n);
  if (rl.size > 10000) rl.clear();
  return n > 600;
}

async function readBody(req, res) {
  const chunks = []; let size = 0;
  for await (const c of req) { size += c.length; if (size > 256 * 1024) { err(res, 413, 'merchant-agent-protocol.validation.payload_too_large', 'Request body too large'); return undefined; } chunks.push(c); }
  let parsed;
  try { parsed = parseJsonStrict(Buffer.concat(chunks).toString('utf8')); }
  catch (e) {
    if (e?.code === 'merchant-agent-protocol.validation.duplicate_keys')
      err(res, 400, 'merchant-agent-protocol.validation.duplicate_keys', `Body contains duplicate JSON object key ${JSON.stringify(e.key)}; duplicate keys are rejected`);
    else err(res, 400, 'merchant-agent-protocol.validation.malformed_json', 'Body is not valid JSON');
    return undefined;
  }
  if (!isObj(parsed)) { err(res, 400, 'merchant-agent-protocol.validation.malformed_json', 'Body must be a JSON object'); return undefined; }
  const bad = findNonCanonical(parsed, '');
  if (bad) { err(res, 400, 'merchant-agent-protocol.validation.non_canonical_number', `Non-canonical number at ${bad}`, { field_errors: [{ field: bad, issue: 'must be a safe integer' }] }); return undefined; }
  return parsed;
}

// ---------- handlers ----------
function handleQuote(req, res, body) {
  if (body.capability_id !== capability.capability_id)
    return err(res, 404, 'merchant-agent-protocol.validation.unknown_capability', 'Unknown capability_id');
  const p = body.parameters;
  const fe = [];
  if (!isObj(p)) fe.push({ field: 'parameters', issue: 'must be an object' });
  else {
    for (const k of Object.keys(p)) if (k !== 'quantity') fe.push({ field: `parameters.${k}`, issue: 'unknown field' });
    if (!Number.isSafeInteger(p.quantity) || p.quantity < 1 || p.quantity > 10)
      fe.push({ field: 'parameters.quantity', issue: 'must be an integer 1..10' });
  }
  if (fe.length) return err(res, 400, 'merchant-agent-protocol.validation.invalid_parameters', 'Invalid parameters', { field_errors: fe });
  if (p.quantity > stock) return err(res, 409, 'merchant-agent-protocol.capacity.insufficient_stock', 'Insufficient stock', { retryable: true });
  const issued = new Date(), expires = new Date(issued.getTime() + QUOTE_TTL_MS);
  const total = 1200 * p.quantity;
  const quote = {
    quote_id: crypto.randomUUID(), capability_id: capability.capability_id, business: BUSINESS,
    status: 'quoted', issued_at: issued.toISOString(), expires_at: expires.toISOString(),
    parameters: { quantity: p.quantity },
    price: { amount_minor: total, currency: 'USD' },
    line_items: [{ description: 'Widget', quantity: p.quantity,
      unit_amount: { amount_minor: 1200, currency: 'USD' }, amount: { amount_minor: total, currency: 'USD' } }],
    taxes_included: true,
    terms: { summary: `${p.quantity} widget(s) for USD ${(total / 100).toFixed(2)}`,
      cancellation_policy: capability.commitment.cancellation_policy,
      refund_policy: 'Full refund via human fallback if not fulfilled.', terms_url: `${BASE}/terms` },
    hold: { hold_id: crypto.randomUUID(), expires_at: expires.toISOString() },
    data_required: DATA_REQUIRED,
    payment: { required: true, methods: ['card_wallet', 'card'], amount_cap: { amount_minor: total, currency: 'USD' }, timing: 'on_execute' },
    approval_requirement: 'user_approval',
    capability_version: capability.version, capability_hash: capability.capability_hash,
    protocol_version: '0.1',
  };
  quote.commitment_hash = hashOf(quote); // signature+commitment_hash absent at this point
  const signed = sign(quote);
  quotes.set(signed.quote_id, signed);
  send(res, 200, signed);
}

function handleApprove(req, res, body) {
  const a = body;
  for (const k of Object.keys(a)) if (!APPROVAL_KEYS.has(k))
    return err(res, 400, 'merchant-agent-protocol.validation.unknown_critical_field', `Unknown field ${k} in approval`);
  if (isObj(a.extensions)) for (const k of Object.keys(a.extensions))
    if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(k))
      return err(res, 400, 'merchant-agent-protocol.validation.unknown_critical_field', `Non-namespaced extension key ${k}`);
  if (a.protocol_version !== undefined && a.protocol_version !== '0.1')
    return err(res, 400, 'merchant-agent-protocol.validation.unsupported_version', 'Unsupported protocol_version');
  if (a.grant_id !== undefined || a.mandate !== undefined || a.approval_method === 'delegated_mandate' || a.approver?.type === 'delegate')
    return err(res, 403, 'merchant-agent-protocol.consent.delegated_approval_not_supported', 'Grant/mandate/delegate approval is extension-tier; explicit user approval required');
  const q = quotes.get(a.quote_id);
  if (!q) return err(res, 404, 'merchant-agent-protocol.validation.unknown_quote', 'Unknown quote_id');
  if (Date.parse(q.expires_at) <= Date.now()) return err(res, 410, 'merchant-agent-protocol.consent.quote_expired', 'Quote expired');
  if (!isObj(a.commitment_hash) || a.commitment_hash.algorithm !== 'sha-256' || a.commitment_hash.value !== q.commitment_hash.value)
    return err(res, 403, 'merchant-agent-protocol.consent.commitment_hash_mismatch', 'commitment_hash does not match the quote');
  if (a.capability_id !== q.capability_id || a.business?.domain !== q.business.domain)
    return err(res, 403, 'merchant-agent-protocol.consent.commitment_hash_mismatch', 'capability_id/business do not match the quote');
  if (a.single_use !== true) return err(res, 403, 'merchant-agent-protocol.consent.approval_replay', 'single_use must be true');
  if (typeof a.approval_id !== 'string' || typeof a.nonce !== 'string' || a.nonce.length < 16)
    return err(res, 400, 'merchant-agent-protocol.validation.invalid_approval', 'approval_id and nonce (>=16 chars) required');
  if (approvals.has(a.approval_id)) return err(res, 409, 'merchant-agent-protocol.consent.approval_already_recorded', 'approval_id already recorded');
  if (seenNonces.has(a.nonce)) return err(res, 409, 'merchant-agent-protocol.consent.approval_replay', 'nonce already seen');
  const approvedAt = Date.parse(a.approved_at), expiresAt = Date.parse(a.expires_at);
  if (!approvedAt || Math.abs(Date.now() - approvedAt) > 5 * 60 * 1000)
    return err(res, 403, 'merchant-agent-protocol.consent.approval_expired', 'approved_at outside ±5 minute tolerance');
  if (!expiresAt || expiresAt <= Date.now()) return err(res, 410, 'merchant-agent-protocol.consent.approval_expired', 'Approval expired');
  if (expiresAt > Date.parse(q.expires_at)) return err(res, 403, 'merchant-agent-protocol.consent.approval_expired', 'Approval expires after quote');
  if (!isObj(a.approver) || a.approver.type !== 'user' || !a.approver.pseudonymous_id || !a.approver.platform ||
      Object.keys(a.approver).some(k => !['type','pseudonymous_id','platform'].includes(k)))
    return err(res, 403, 'merchant-agent-protocol.consent.invalid_approver', 'approver must be {type:"user",pseudonymous_id,platform}');
  if (!['explicit_confirmation','biometric','passkey'].includes(a.approval_method))
    return err(res, 403, 'merchant-agent-protocol.consent.strong_approval_required', 'Unsupported approval_method');
  if (q.approval_requirement === 'strong_approval' && !['biometric','passkey'].includes(a.approval_method))
    return err(res, 403, 'merchant-agent-protocol.consent.strong_approval_required', 'Strong approval required');
  if (!moneyEq(a.scope?.max_amount, q.payment.amount_cap))
    return err(res, 403, 'merchant-agent-protocol.consent.cap_mismatch', 'scope.max_amount must exactly equal quote payment.amount_cap');
  const consented = a.scope?.data_fields_consented;
  if (!Array.isArray(consented)) return err(res, 400, 'merchant-agent-protocol.validation.invalid_approval', 'scope.data_fields_consented required');
  const declared = new Set(q.data_required.map(d => d.field));
  for (const d of q.data_required) if (d.required && !consented.includes(d.field))
    return err(res, 403, 'merchant-agent-protocol.consent.required_data_not_consented', `Required field ${d.field} not consented`);
  for (const f of consented) if (!declared.has(f))
    return err(res, 403, 'merchant-agent-protocol.policy.data_overcollection', `Consented field ${f} beyond declared data_required`);
  // one live approval per quote (re-approval allowed once prior approval expired)
  for (const prev of approvals.values())
    if (prev.quote_id === q.quote_id && !prev._consumed && Date.parse(prev.expires_at) > Date.now())
      return err(res, 409, 'merchant-agent-protocol.consent.approval_already_recorded', 'Quote already has a live approval');
  // payment binding floor (§5.4)
  if (q.payment.required) {
    const pa = a.payment_authorization;
    if (!isObj(pa)) return err(res, 403, 'merchant-agent-protocol.payment.payment_authorization_invalid', 'payment_authorization required');
    if (pa.commitment_hash?.value !== q.commitment_hash.value || pa.commitment_hash?.algorithm !== 'sha-256')
      return err(res, 403, 'merchant-agent-protocol.payment.binding_mismatch', 'payment_authorization not bound to commitment_hash');
    if (!moneyEq(pa.amount_cap, q.payment.amount_cap))
      return err(res, 403, 'merchant-agent-protocol.payment.cap_mismatch', 'payment_authorization amount_cap must exactly equal quote cap');
    if (!q.payment.methods.includes(pa.method))
      return err(res, 403, 'merchant-agent-protocol.payment.payment_authorization_invalid', 'method not among quote payment.methods');
    if (!pa.valid_until || Date.parse(pa.valid_until) > expiresAt || Date.parse(pa.valid_until) > Date.parse(q.expires_at))
      return err(res, 403, 'merchant-agent-protocol.payment.authorization_expired', 'valid_until must be <= approval and quote expiry');
    if (Date.parse(pa.valid_until) <= Date.now())
      return err(res, 403, 'merchant-agent-protocol.payment.authorization_expired', 'payment_authorization expired');
    if (pa.quote_id !== undefined && pa.quote_id !== q.quote_id)
      return err(res, 403, 'merchant-agent-protocol.payment.binding_mismatch', 'payment_authorization quote_id mismatch');
    if (pa.business !== undefined && pa.business?.domain !== q.business.domain)
      return err(res, 403, 'merchant-agent-protocol.payment.binding_mismatch', 'payment_authorization payee mismatch');
    if (pa.payer !== undefined && pa.payer?.pseudonymous_id !== a.approver.pseudonymous_id)
      return err(res, 403, 'merchant-agent-protocol.payment.binding_mismatch', 'payment_authorization payer mismatch');
    if (pa.grant_id !== undefined || pa.mandate_ref !== undefined)
      return err(res, 403, 'merchant-agent-protocol.payment.binding_mismatch', 'Grant/mandate-backed authorization is extension-tier');
    if (typeof pa.token_reference !== 'string' || !pa.token_reference || /^[0-9 -]{13,25}$/.test(pa.token_reference))
      return err(res, 403, 'merchant-agent-protocol.payment.payment_authorization_invalid', 'token_reference must be an opaque provider token, never a raw credential');
    // Sandbox gate (CORE-PROFILE): this server is a test build, so only
    // tok_test_*/tok_sandbox_* instruments succeed.
    if (!/^tok_(test|sandbox)_[A-Za-z0-9_-]+$/.test(pa.token_reference))
      return err(res, 403, 'merchant-agent-protocol.payment.payment_authorization_invalid', 'test environment accepts only sandbox payment tokens (tok_test_*/tok_sandbox_*)');
    if (!pa.authorization_id || usedAuthIds.has(pa.authorization_id))
      return err(res, 409, 'merchant-agent-protocol.payment.authorization_reused', 'payment_authorization already used');
  }
  // signer authority floor
  const ext = a.extensions?.['io.github.jingyao1991.merchant-agent-protocol.reference']?.agent_signing_key;
  if (a.signer !== undefined) {
    if (a.signer?.authority !== 'self_asserted')
      return err(res, 403, 'merchant-agent-protocol.consent.signer_authority_unverifiable', 'Platform-bound signer authority is extension-tier and cannot be resolved here');
    if (a.signer.public_key && ext?.public_key && a.signer.public_key !== ext.public_key)
      return err(res, 403, 'merchant-agent-protocol.consent.signer_authority_unverifiable', 'signer public_key does not match presented agent key');
  }
  if (!isObj(ext) || typeof ext.public_key !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(ext.public_key) ||
      (ext.algorithm !== undefined && ext.algorithm !== 'Ed25519') ||
      (ext.key_id !== undefined && a.signature?.key_id !== undefined && ext.key_id !== a.signature.key_id))
    return err(res, 403, 'merchant-agent-protocol.consent.signer_authority_unverifiable', 'Agent signing key extension missing or malformed');
  if (!verifyEd25519(a, ext.public_key))
    return err(res, 403, 'merchant-agent-protocol.consent.invalid_signature', 'Approval signature does not verify');
  const record = { ...a, _consumed: false };
  approvals.set(a.approval_id, record);
  seenNonces.add(a.nonce);
  if (a.payment_authorization?.authorization_id) usedAuthIds.add(a.payment_authorization.authorization_id);
  send(res, 200, a); // recorded with approver signature intact
}

function handleExecute(req, res, body) {
  if (!body.idempotency_key || typeof body.idempotency_key !== 'string')
    return err(res, 400, 'merchant-agent-protocol.validation.missing_idempotency_key', 'idempotency_key is required');
  const payloadKey = canonicalize({ quote_id: body.quote_id ?? null, approval_id: body.approval_id ?? null });
  const prior = idempotency.get(body.idempotency_key);
  if (prior) {
    if (prior.payloadKey !== payloadKey)
      return err(res, 409, 'merchant-agent-protocol.validation.idempotency_key_reuse', 'Idempotency key reused with a different payload');
    return send(res, 200, prior.receipt);
  }
  const q = quotes.get(body.quote_id);
  if (!q) return err(res, 404, 'merchant-agent-protocol.validation.unknown_quote', 'Unknown quote_id');
  const a = approvals.get(body.approval_id);
  if (!a || a.quote_id !== q.quote_id)
    return err(res, 403, 'merchant-agent-protocol.consent.commitment_hash_mismatch', 'Approval does not belong to this quote');
  if (a._consumed) return err(res, 409, 'merchant-agent-protocol.consent.approval_replay', 'Approval already consumed by a different idempotency key');
  if (Date.parse(q.expires_at) <= Date.now()) return err(res, 410, 'merchant-agent-protocol.consent.quote_expired', 'Quote expired');
  if (Date.parse(a.expires_at) <= Date.now()) return err(res, 410, 'merchant-agent-protocol.consent.approval_expired', 'Approval expired');
  if (a.commitment_hash.value !== q.commitment_hash.value || !moneyEq(a.scope.max_amount, q.payment.amount_cap))
    return err(res, 403, 'merchant-agent-protocol.consent.cap_mismatch', 'Approval no longer binds this quote');
  if (q.parameters.quantity > stock) return err(res, 409, 'merchant-agent-protocol.capacity.insufficient_stock', 'Insufficient stock', { retryable: true });
  // write-ahead idempotency record before side effects (synchronous => atomic here)
  a._consumed = true;
  stock -= q.parameters.quantity;
  const receipt = sign({
    receipt_id: crypto.randomUUID(), quote_id: q.quote_id, approval_id: a.approval_id,
    ...(a.payment_authorization ? { payment_authorization_id: a.payment_authorization.authorization_id } : {}),
    capability_id: q.capability_id, business: BUSINESS, commitment_hash: q.commitment_hash,
    status: 'completed', executed_at: nowISO(), idempotency_key: body.idempotency_key,
    outcome: { summary: `Ordered ${q.parameters.quantity} widget(s)`, details: { quantity: q.parameters.quantity } },
    amount_charged: q.price, line_items: q.line_items,
    references: { confirmation_code: 'W-' + crypto.randomBytes(4).toString('hex').toUpperCase(),
      business_reference: q.quote_id, payment_reference: a.payment_authorization?.authorization_id || 'none' },
    terms_snapshot: { cancellation_policy: q.terms.cancellation_policy, refund_policy: q.terms.refund_policy, terms_url: q.terms.terms_url },
    dispute: { window_ends_at: new Date(Date.now() + 30 * 86400000).toISOString(), route_url: `${BASE}/support` },
    support: { url: `${BASE}/support`, email: `support@${DOMAIN}` },
    protocol_version: '0.1',
  });
  receipts.set(receipt.receipt_id, receipt);
  idempotency.set(body.idempotency_key, { payloadKey, receipt });
  send(res, 200, receipt);
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://localhost');
    const path = url.pathname;
    if (rateLimited(req.socket.remoteAddress || '?'))
      return err(res, 429, 'merchant-agent-protocol.policy.rate_limited', 'Rate limited', { retryable: true, retry_after_seconds: 60, headers: { 'Retry-After': '60' } });
    const pv = req.headers['merchant-agent-protocol-protocol-version'];
    if (pv && pv !== '0.1') return err(res, 400, 'merchant-agent-protocol.validation.unsupported_version', `Unsupported Merchant-Agent-Protocol-Protocol-Version ${pv}`);
    const extHdr = req.headers['merchant-agent-protocol-extensions'];
    if (extHdr && /;required/.test(extHdr))
      return err(res, 400, 'merchant-agent-protocol.validation.unsupported_extension', 'Required extension not supported; supported: none');
    if (req.method === 'GET' && path === '/.well-known/merchant-agent-protocol.json')
      return send(res, 200, discovery, { 'Cache-Control': 'public, max-age=3600' });
    if (req.method === 'GET' && path === '/merchant-agent-protocol/capabilities')
      return send(res, 200, { capabilities: [capability] });
    if (req.method === 'GET' && path.startsWith('/merchant-agent-protocol/actions/receipts/')) {
      const r = receipts.get(decodeURIComponent(path.slice('/merchant-agent-protocol/actions/receipts/'.length)));
      if (!r) return err(res, 404, 'merchant-agent-protocol.validation.unknown_receipt', 'Unknown receipt_id');
      return send(res, 200, r, { 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer' });
    }
    if (req.method === 'POST' && ['/merchant-agent-protocol/actions/quote','/merchant-agent-protocol/actions/approve','/merchant-agent-protocol/actions/execute'].includes(path)) {
      if (!(req.headers['content-type'] || '').startsWith('application/json'))
        return err(res, 400, 'merchant-agent-protocol.validation.invalid_content_type', 'Content-Type must be application/json');
      const origin = req.headers.origin;
      if (origin) { try { if (new URL(origin).host !== req.headers.host) return err(res, 403, 'merchant-agent-protocol.policy.origin_rejected', 'Cross-origin request rejected'); } catch { return err(res, 403, 'merchant-agent-protocol.policy.origin_rejected', 'Cross-origin request rejected'); } }
      const body = await readBody(req, res);
      if (body === undefined) return;
      if (path.endsWith('/quote')) return handleQuote(req, res, body);
      if (path.endsWith('/approve')) return handleApprove(req, res, body);
      return handleExecute(req, res, body);
    }
    return err(res, 404, 'merchant-agent-protocol.validation.unknown_route', 'Unknown route');
  } catch (e) {
    return err(res, 503, 'merchant-agent-protocol.transient.internal_error', 'Internal error', { retryable: true });
  }
});
if (import.meta.url === `file://${process.argv[1]}`) {
  const HOST = process.env.HOST?.trim() || '127.0.0.1'; // loopback unless HOST opts in (R10)
  server.listen(PORT, HOST, () => console.log(`core-independent Merchant Agent Protocol server on http://${HOST}:${PORT} domain=${DOMAIN}`));
}
export { server };
