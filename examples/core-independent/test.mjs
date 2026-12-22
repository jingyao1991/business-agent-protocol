// Lifecycle + canonical-vector tests. Spawns server.mjs on an ephemeral port.
import crypto from 'node:crypto';
import fs from 'node:fs';
import { spawn } from 'node:child_process';
import { canonicalize, parseJsonStrict } from './server.mjs';

let pass = 0, fail = 0;
const check = (name, cond, extra = '') => { cond ? pass++ : fail++; console.log(`${cond ? 'ok' : 'FAIL'} - ${name}${extra ? ' ' + extra : ''}`); };

// canonical vectors (allowed conformance artifact)
const vectors = JSON.parse(fs.readFileSync(new URL('../../conformance/vectors/canonical.json', import.meta.url), 'utf8'));
let vOk = 0, vBad = [];
for (const c of vectors.cases) {
  let input; try { input = 'input_json' in c ? parseJsonStrict(c.input_json) : c.input; } // raw wire text: duplicate keys reject at parse, before canonicalize
  catch { if (c.error) { vOk++; continue; } vBad.push(c.name + ' (unparseable)'); continue; }
  try {
    const out = canonicalize(input);
    if (c.error) vBad.push(c.name + ' (should reject)');
    else if (out !== c.canonical) vBad.push(c.name + ' (mismatch)');
    else if (crypto.createHash('sha256').update(out, 'utf8').digest('hex') !== c.sha256) vBad.push(c.name + ' (hash)');
    else vOk++;
  } catch { if (c.error) vOk++; else vBad.push(c.name + ' (threw)'); }
}
check(`canonical vectors ${vOk}/${vectors.cases.length}`, vBad.length === 0, vBad.join(','));

const PORT = 18791;
const srv = spawn(process.execPath, [new URL('./server.mjs', import.meta.url).pathname],
  { env: { ...process.env, PORT: String(PORT) }, stdio: 'ignore' });
const B = `http://127.0.0.1:${PORT}`;
const j = async (method, path, body) => {
  const r = await fetch(B + path, { method, headers: { 'Content-Type': 'application/json', 'Merchant-Agent-Protocol-Protocol-Version': '0.1' },
    body: body === undefined ? undefined : JSON.stringify(body) });
  return { status: r.status, headers: r.headers, body: await r.json() };
};
const verify = (obj, pubB64) => {
  const { signature, ...rest } = obj;
  const key = crypto.createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: pubB64 }, format: 'jwk' });
  return crypto.verify(null, Buffer.from(canonicalize(rest), 'utf8'), key, Buffer.from(signature.value, 'base64url'));
};
try {
  for (let i = 0; i < 50; i++) { try { await fetch(B + '/.well-known/merchant-agent-protocol.json'); break; } catch { await new Promise(r => setTimeout(r, 100)); } }
  const disc = await j('GET', '/.well-known/merchant-agent-protocol.json');
  check('discovery 200 + signed', disc.status === 200 && verify(disc.body, disc.body.signing_keys[0].public_key));
  const caps = await j('GET', '/merchant-agent-protocol/capabilities');
  const cap = caps.body.capabilities[0];
  check('capability hash matches discovery', cap.capability_hash.value === disc.body.capabilities[0].capability_hash.value);
  const quote = await j('POST', '/merchant-agent-protocol/actions/quote', { capability_id: cap.capability_id, parameters: { quantity: 2 } });
  check('quote signed, price 2400', quote.status === 200 && quote.body.price.amount_minor === 2400 && verify(quote.body, disc.body.signing_keys[0].public_key));
  const { signature, commitment_hash, ...qrest } = quote.body;
  check('commitment_hash recomputes', crypto.createHash('sha256').update(canonicalize(qrest), 'utf8').digest('hex') === commitment_hash.value);
  const badParam = await j('POST', '/merchant-agent-protocol/actions/quote', { capability_id: cap.capability_id, parameters: { quantity: 1, evil: 1 } });
  check('unknown parameter rejected w/ field_errors', badParam.status === 400 && !!badParam.body.field_errors);
  const rawPost = async (raw) => {
    const r = await fetch(B + '/merchant-agent-protocol/actions/quote', { method: 'POST',
      headers: { 'Content-Type': 'application/json' }, body: raw });
    return { status: r.status, body: await r.json() };
  };
  const dupKeys = await rawPost('{"capability_id":"x","parameters":{"quantity":1,"quantity":2}}');
  check('duplicate keys (nested) -> 400 duplicate_keys, not retryable',
    dupKeys.status === 400 && dupKeys.body.code === 'merchant-agent-protocol.validation.duplicate_keys' &&
    dupKeys.body.category === 'validation' && dupKeys.body.retryable === false);
  const malformed = await rawPost('{nope');
  check('malformed JSON keeps malformed_json',
    malformed.status === 400 && malformed.body.code === 'merchant-agent-protocol.validation.malformed_json');

  // agent key + approval builder
  const agent = crypto.generateKeyPairSync('ed25519');
  const agentPub = agent.publicKey.export({ format: 'jwk' }).x;
  const mkApproval = (hashValue, extra = {}) => {
    const a = {
      approval_id: crypto.randomUUID(), quote_id: quote.body.quote_id, capability_id: cap.capability_id,
      business: quote.body.business,
      commitment_hash: { algorithm: 'sha-256', value: hashValue },
      approver: { type: 'user', pseudonymous_id: 'user-123', platform: 'test-agent' },
      approved_at: new Date().toISOString(), expires_at: quote.body.expires_at,
      single_use: true, nonce: crypto.randomBytes(16).toString('hex'),
      scope: { max_amount: quote.body.payment.amount_cap, data_fields_consented: ['user.pseudonymous_id'] },
      approval_method: 'explicit_confirmation',
      payment_authorization: { authorization_id: crypto.randomUUID(), method: 'card_wallet',
        token_reference: 'tok_test_123', amount_cap: quote.body.payment.amount_cap,
        commitment_hash: { algorithm: 'sha-256', value: hashValue }, status: 'authorized',
        purpose: 'full_payment', valid_until: quote.body.expires_at },
      protocol_version: '0.1',
      extensions: { 'io.github.jingyao1991.merchant-agent-protocol.reference': { agent_signing_key: { key_id: 'agent-key-1', algorithm: 'Ed25519', public_key: agentPub } } },
      ...extra,
    };
    const value = crypto.sign(null, Buffer.from(canonicalize(a), 'utf8'), agent.privateKey).toString('base64url');
    return { ...a, signature: { algorithm: 'Ed25519', key_id: 'agent-key-1', value, signed_at: new Date().toISOString() } };
  };
  const wrong = await j('POST', '/merchant-agent-protocol/actions/approve', mkApproval('0'.repeat(64)));
  check('wrong-hash approval rejected merchant-agent-protocol.consent.*', wrong.status >= 400 && wrong.body.code.startsWith('merchant-agent-protocol.consent.'));
  const approval = mkApproval(quote.body.commitment_hash.value);
  const appr = await j('POST', '/merchant-agent-protocol/actions/approve', approval);
  check('approval accepted, signature intact', appr.status === 200 && appr.body.signature.value === approval.signature.value);
  const replay = await j('POST', '/merchant-agent-protocol/actions/approve', approval);
  check('approval replay rejected', replay.status === 409 && replay.body.code.startsWith('merchant-agent-protocol.consent.'));
  const noKey = await j('POST', '/merchant-agent-protocol/actions/execute', { quote_id: quote.body.quote_id, approval_id: approval.approval_id });
  check('execute without idempotency key rejected', noKey.status === 400 && noKey.body.code === 'merchant-agent-protocol.validation.missing_idempotency_key');
  const exec = await j('POST', '/merchant-agent-protocol/actions/execute', { quote_id: quote.body.quote_id, approval_id: approval.approval_id, idempotency_key: 'test-key-1' });
  check('execute receipt signed, charged=price', exec.status === 200 && exec.body.amount_charged.amount_minor === 2400 && verify(exec.body, disc.body.signing_keys[0].public_key));
  const exec2 = await j('POST', '/merchant-agent-protocol/actions/execute', { quote_id: quote.body.quote_id, approval_id: approval.approval_id, idempotency_key: 'test-key-1' });
  check('idempotent replay same receipt', exec2.status === 200 && exec2.body.receipt_id === exec.body.receipt_id);
  const reuse = await j('POST', '/merchant-agent-protocol/actions/execute', { quote_id: quote.body.quote_id, approval_id: crypto.randomUUID(), idempotency_key: 'test-key-1' });
  check('key reuse different payload 409', reuse.status === 409 && reuse.body.code === 'merchant-agent-protocol.validation.idempotency_key_reuse');
  const got = await j('GET', `/merchant-agent-protocol/actions/receipts/${exec.body.receipt_id}`);
  check('receipt read no-store', got.status === 200 && (got.headers.get('cache-control') || '').includes('no-store'));
  const crit = mkApproval(quote.body.commitment_hash.value, { surprise_fee: 5 });
  const critRes = await j('POST', '/merchant-agent-protocol/actions/approve', crit);
  check('unknown critical field refused', critRes.status === 400 && critRes.body.code === 'merchant-agent-protocol.validation.unknown_critical_field');
} finally { srv.kill(); }
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
