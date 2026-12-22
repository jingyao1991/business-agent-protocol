// identity/resolver.test.mjs — no-network tests for identity/resolver.mjs.
// Run: node identity/resolver.test.mjs   (exit 0 = all pass)
//
// DNS and transport are faked; the fake transport records every URL it is
// asked for so cache / negative-cache / single-flight behaviour is asserted
// by call count, not by timing.

import { createHash, generateKeyPairSync, sign as cryptoSign } from 'node:crypto';
import { mkdtemp, readFile, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';

import {
  createIdentityResolver,
  resolveCimd,
  resolveWebBotAuthDirectory,
  verifyWebBotAuthRequest,
} from './resolver.mjs';

// ---------------------------------------------------------------- harness
let passed = 0;
let failed = 0;
const failures = [];

async function test(name, fn) {
  try {
    await fn();
    passed++;
    console.log(`ok ${passed + failed} - ${name}`);
  } catch (err) {
    failed++;
    failures.push({ name, err });
    console.log(`not ok ${passed + failed} - ${name}: ${err.message}`);
  }
}

function assert(cond, msg) {
  if (!cond) throw new Error(msg ?? 'assertion failed');
}
function assertEqual(actual, expected, msg) {
  if (actual !== expected) {
    throw new Error(`${msg ?? 'not equal'}: expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
  }
}
async function assertRejectsCode(promise, code, msg) {
  try {
    await promise;
  } catch (err) {
    assertEqual(err.code, code, `${msg ?? 'rejection'} code (${err.message})`);
    return err;
  }
  throw new Error(`${msg ?? 'expected rejection'}: resolved instead of rejecting with ${code}`);
}

// ---------------------------------------------------------------- fixtures
function makeKey(kind) {
  const { publicKey, privateKey } = kind === 'ed'
    ? generateKeyPairSync('ed25519')
    : kind === 'ec'
      ? generateKeyPairSync('ec', { namedCurve: 'P-256' })
      : generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = publicKey.export({ format: 'jwk' });
  return { privateKey, publicKey, jwk: (kid, extra = {}) => ({ ...jwk, kid, use: 'sig', ...extra }) };
}
const edA = makeKey('ed');
const edB = makeKey('ed');
const ecA = makeKey('ec');
const rsaA = makeKey('rsa');

const T0 = Date.parse('2026-12-20T12:00:00.000Z');
const CLIENT_ID = 'https://platform.example/client.json';
const JWKS_URI = 'https://platform.example/jwks.json';
const WBA_DOMAIN = 'bot.example';
const WBA_URL = `https://${WBA_DOMAIN}/.well-known/http-message-signatures-directory`;

// A fake world: mutable clock, DNS answers, and routes.
function makeEnv({ dns = [{ address: '93.184.216.34', family: 4 }], resolverOpts = {} } = {}) {
  const env = {
    t: T0,
    dns,
    routes: new Map(),
    calls: [],
    delayMs: 0,
  };
  env.set = (url, response) => env.routes.set(url, response);
  env.count = (url) => env.calls.filter((u) => u === url).length;
  const transport = async (url, { addresses, timeoutMs, maxBytes }) => {
    env.calls.push(url);
    assert(Array.isArray(addresses) && addresses.length > 0, 'transport receives validated addresses');
    assert(timeoutMs > 0 && maxBytes > 0, 'transport receives timeout/cap');
    if (env.delayMs) await new Promise((r) => setTimeout(r, env.delayMs));
    const route = env.routes.get(url);
    if (!route) return { status: 404, headers: { 'content-type': 'application/json' }, body: '{}' };
    const res = typeof route === 'function' ? route(url) : route;
    if (res instanceof Error) throw res;
    return {
      status: res.status ?? 200,
      headers: { 'content-type': 'application/json', ...(res.headers ?? {}) },
      body: typeof res.body === 'string' || res.body instanceof Uint8Array
        ? res.body
        : JSON.stringify(res.body ?? {}),
    };
  };
  env.resolver = createIdentityResolver({
    dnsLookup: async () => env.dns,
    transport,
    now: () => env.t,
    ...resolverOpts,
  });
  return env;
}

function serveCimd(env, {
  keys = [edA.jwk('ed-a')],
  clientId = CLIENT_ID,
  jwksUri = JWKS_URI,
  cimdHeaders = { 'cache-control': 'max-age=300' },
  jwksHeaders = { 'cache-control': 'max-age=300' },
  cimdStatus = 200,
  jwksStatus = 200,
} = {}) {
  env.set(CLIENT_ID, { status: cimdStatus, headers: cimdHeaders, body: { client_id: clientId, jwks_uri: jwksUri } });
  env.set(jwksUri, { status: jwksStatus, headers: jwksHeaders, body: { keys } });
}

function serveWba(env, keys = [edA.jwk('ed-a')]) {
  env.set(WBA_URL, { headers: { 'cache-control': 'max-age=300' }, body: { keys } });
}

// Sign a Web Bot Auth request the way a bot would (canonical RFC 9421 base).
function signWba({
  key = edA, alg = 'ed25519', keyid = 'ed-a',
  method = 'POST', url = 'https://shop.example/checkout', body = '{"cart":1}',
  created, expires, coverDigest = true, extraParams = '',
}) {
  const headers = { 'signature-agent': `"https://${WBA_DOMAIN}"` };
  const components = ['@method', '@authority', 'signature-agent'];
  const values = {
    '@method': method,
    '@authority': new URL(url).host,
    'signature-agent': headers['signature-agent'],
  };
  if (coverDigest) {
    const digest = createHash('sha256').update(body).digest('base64');
    headers['content-digest'] = `sha-256=:${digest}:`;
    components.push('content-digest');
    values['content-digest'] = headers['content-digest'];
  }
  const params = `;created=${created};expires=${expires};keyid="${keyid}";alg="${alg}";tag="web-bot-auth"${extraParams}`;
  const input = `sig1=(${components.map((c) => `"${c}"`).join(' ')})${params}`;
  const base = [
    ...components.map((c) => `"${c}": ${values[c]}`),
    `"@signature-params": (${components.map((c) => `"${c}"`).join(' ')})${params}`,
  ].join('\n');
  const signature = alg === 'ed25519'
    ? cryptoSign(null, Buffer.from(base), key.privateKey)
    : cryptoSign('sha256', Buffer.from(base), { key: key.privateKey, dsaEncoding: 'ieee-p1363' });
  headers['signature-input'] = input;
  headers.signature = `sig1=:${signature.toString('base64')}:`;
  return { method, url, headers, body };
}
const nowSec = (env) => Math.floor(env.t / 1000);

// ------------------------------------------------------------------- CIMD
await test('module-level exports exist', async () => {
  assertEqual(typeof resolveCimd, 'function');
  assertEqual(typeof resolveWebBotAuthDirectory, 'function');
  assertEqual(typeof verifyWebBotAuthRequest, 'function');
});

await test('CIMD happy path: Ed25519 + ES256 + RS256 keys converted', async () => {
  const env = makeEnv();
  serveCimd(env, {
    keys: [
      edA.jwk('ed-a'),
      ecA.jwk('ec-a', { nbf: T0 / 1000 - 60, exp: T0 / 1000 + 86400 }),
      rsaA.jwk('rsa-a'),
    ],
  });
  const res = await env.resolver.resolveCimd(CLIENT_ID);
  assertEqual(res.platform_domain, 'platform.example');
  assertEqual(res.client_id, CLIENT_ID);
  assertEqual(res.source, 'live');
  assertEqual(res.fetched_at, new Date(T0).toISOString());
  assertEqual(res.keys.length, 3);
  const byId = Object.fromEntries(res.keys.map((k) => [k.key_id, k]));
  assertEqual(byId['ed-a'].algorithm, 'Ed25519');
  assertEqual(byId['ed-a'].public_key, edA.jwk('x').x);
  assertEqual(byId['ed-a'].public_key.length, 43);
  assertEqual(byId['ec-a'].algorithm, 'ES256');
  assertEqual(byId['ec-a'].public_key.length, 122); // 91-byte SPKI
  assertEqual(byId['ec-a'].valid_from, new Date(T0 - 60_000).toISOString());
  assertEqual(byId['ec-a'].valid_until, new Date(T0 + 86_400_000).toISOString());
  assertEqual(byId['rsa-a'].algorithm, 'RS256');
  assert(byId['rsa-a'].public_key.length >= 392, 'RSA SPKI length');
  assert(res.keys.every((k) => k.status === 'active'), 'all active');
});

await test('CIMD client_id mismatch is rejected', async () => {
  const env = makeEnv();
  serveCimd(env, { clientId: 'https://platform.example/other.json' });
  await assertRejectsCode(env.resolver.resolveCimd(CLIENT_ID), 'client_id_mismatch');
});

await test('CIMD jwks_uri on another host is rejected', async () => {
  const env = makeEnv();
  serveCimd(env, { jwksUri: 'https://elsewhere.example/jwks.json' });
  await assertRejectsCode(env.resolver.resolveCimd(CLIENT_ID), 'jwks_uri_host_mismatch');
  assertEqual(env.count('https://elsewhere.example/jwks.json'), 0, 'cross-host JWKS never fetched');
});

await test('private / mixed / mapped-private DNS answers are SSRF-blocked', async () => {
  for (const dns of [
    [{ address: '10.0.0.5', family: 4 }],
    [{ address: '93.184.216.34', family: 4 }, { address: '192.168.1.1', family: 4 }],
    [{ address: '::ffff:10.0.0.1', family: 6 }],
    [{ address: '::1', family: 6 }],
    [{ address: '100.64.0.1', family: 4 }],
    [{ address: 'fe80::1', family: 6 }],
    [{ address: '203.0.113.9', family: 4 }],
  ]) {
    const env = makeEnv({ dns });
    serveCimd(env);
    await assertRejectsCode(env.resolver.resolveCimd(CLIENT_ID), 'ssrf_blocked', JSON.stringify(dns));
    assertEqual(env.calls.length, 0, 'transport never called for blocked DNS');
  }
});

await test('non-https, credentialed, fragment, and private-IP URLs are rejected', async () => {
  const env = makeEnv();
  serveCimd(env);
  await assertRejectsCode(env.resolver.resolveCimd('http://platform.example/client.json'), 'invalid_url');
  await assertRejectsCode(env.resolver.resolveCimd('https://user:pass@platform.example/client.json'), 'invalid_url');
  await assertRejectsCode(env.resolver.resolveCimd('https://platform.example/client.json#frag'), 'invalid_url');
  await assertRejectsCode(env.resolver.resolveCimd('https://127.0.0.1/client.json'), 'ssrf_blocked');
  assertEqual(env.calls.length, 0);
});

await test('redirects are never followed', async () => {
  const env = makeEnv();
  env.set(CLIENT_ID, { status: 302, headers: { location: 'https://platform.example/elsewhere' }, body: '{}' });
  await assertRejectsCode(env.resolver.resolveCimd(CLIENT_ID), 'redirect_rejected');
});

await test('oversize response is rejected', async () => {
  const env = makeEnv();
  env.set(CLIENT_ID, { body: `{"client_id":"${CLIENT_ID}","pad":"${'x'.repeat(70 * 1024)}"}` });
  await assertRejectsCode(env.resolver.resolveCimd(CLIENT_ID), 'response_too_large');
});

await test('non-JSON content-type is rejected', async () => {
  const env = makeEnv();
  env.set(CLIENT_ID, { headers: { 'content-type': 'text/html' }, body: '<html></html>' });
  await assertRejectsCode(env.resolver.resolveCimd(CLIENT_ID), 'invalid_content_type');
});

await test('duplicate JSON keys in identity document are rejected', async () => {
  const env = makeEnv();
  env.set(CLIENT_ID, { body: `{"client_id":"${CLIENT_ID}","client_id":"https://evil.example/client.json"}` });
  await assertRejectsCode(env.resolver.resolveCimd(CLIENT_ID), 'duplicate_keys');
  const env2 = makeEnv();
  env2.set(CLIENT_ID, { body: '{nope' });
  await assertRejectsCode(env2.resolver.resolveCimd(CLIENT_ID), 'invalid_json');
});

await test('duplicate kid and no-usable-keys are rejected', async () => {
  const env = makeEnv();
  serveCimd(env, { keys: [edA.jwk('dup'), edB.jwk('dup')] });
  await assertRejectsCode(env.resolver.resolveCimd(CLIENT_ID), 'duplicate_kid');

  const env2 = makeEnv();
  serveCimd(env2, { keys: [{ kty: 'OKP', crv: 'X25519', kid: 'x', x: edA.jwk('x').x }] });
  await assertRejectsCode(env2.resolver.resolveCimd(CLIENT_ID), 'no_usable_keys');

  const env3 = makeEnv();
  serveCimd(env3, { keys: [{ ...edA.jwk('ed-a'), d: edA.jwk('x').x }] });
  await assertRejectsCode(env3.resolver.resolveCimd(CLIENT_ID), 'private_key_material');
});

await test('cache hit: second resolve within TTL makes no transport calls', async () => {
  const env = makeEnv();
  serveCimd(env, {
    cimdHeaders: { 'cache-control': 'max-age=3600' },
    jwksHeaders: { 'cache-control': 'max-age=3600' },
  });
  const first = await env.resolver.resolveCimd(CLIENT_ID);
  assertEqual(first.source, 'live');
  assertEqual(env.calls.length, 2);
  env.t += 10 * 60 * 1000;
  const second = await env.resolver.resolveCimd(CLIENT_ID);
  assertEqual(second.source, 'cache');
  assertEqual(second.fetched_at, first.fetched_at);
  assertEqual(env.calls.length, 2, 'no new transport calls on cache hit');
});

await test('cache TTL is min(CIMD, JWKS) and clamped to >= 5m', async () => {
  const env = makeEnv();
  serveCimd(env, {
    cimdHeaders: { 'cache-control': 'max-age=3600' },
    jwksHeaders: { 'cache-control': 'max-age=1' }, // clamped up to 5m
  });
  await env.resolver.resolveCimd(CLIENT_ID);
  env.t += 240 * 1000;
  assertEqual((await env.resolver.resolveCimd(CLIENT_ID)).source, 'cache');
  assertEqual(env.calls.length, 2);
  env.t += 61 * 1000; // 301s after fetch: expired despite CIMD max-age=3600
  assertEqual((await env.resolver.resolveCimd(CLIENT_ID)).source, 'live');
  assertEqual(env.calls.length, 4);
});

await test('negative cache: repeat failure within 60s makes no transport calls', async () => {
  const env = makeEnv();
  serveCimd(env, { cimdStatus: 500 });
  await assertRejectsCode(env.resolver.resolveCimd(CLIENT_ID), 'http_error');
  await assertRejectsCode(env.resolver.resolveCimd(CLIENT_ID), 'http_error');
  assertEqual(env.count(CLIENT_ID), 1, 'second failure served from negative cache');
  env.t += 61 * 1000;
  await assertRejectsCode(env.resolver.resolveCimd(CLIENT_ID), 'http_error');
  assertEqual(env.count(CLIENT_ID), 2, 'retried after negative TTL');
});

await test('single-flight: concurrent resolves share one fetch', async () => {
  const env = makeEnv();
  env.delayMs = 25;
  serveCimd(env);
  const results = await Promise.all([
    env.resolver.resolveCimd(CLIENT_ID),
    env.resolver.resolveCimd(CLIENT_ID),
    env.resolver.resolveCimd(CLIENT_ID),
  ]);
  assert(results.every((r) => r.source === 'live'));
  assertEqual(env.count(CLIENT_ID), 1);
  assertEqual(env.count(JWKS_URI), 1);
});

// ---------------------------------------------------------------- pinning
function memoryPinStore() {
  const pins = new Map();
  return {
    pins,
    load: (id) => pins.get(id) ?? null,
    save: (id, pin) => { pins.set(id, pin); },
  };
}

await test('continuity break: wholesale key replacement rejected, pin untouched', async () => {
  const pinStore = memoryPinStore();
  const env = makeEnv({ resolverOpts: { pinStore } });
  serveCimd(env, { keys: [edA.jwk('ed-a')] });
  await env.resolver.resolveCimd(CLIENT_ID);
  const pinnedBefore = JSON.stringify(pinStore.pins.get(CLIENT_ID));

  env.t += 301 * 1000; // expire cache
  serveCimd(env, { keys: [edB.jwk('ed-b')] }); // no overlap with pin
  await assertRejectsCode(env.resolver.resolveCimd(CLIENT_ID), 'continuity_broken');
  assertEqual(JSON.stringify(pinStore.pins.get(CLIENT_ID)), pinnedBefore, 'pin not updated on break');
});

await test('rotation with overlap updates the pin (A -> A+B -> B)', async () => {
  const pinStore = memoryPinStore();
  const env = makeEnv({ resolverOpts: { pinStore } });
  serveCimd(env, { keys: [edA.jwk('ed-a')] });
  await env.resolver.resolveCimd(CLIENT_ID);

  env.t += 301 * 1000;
  serveCimd(env, { keys: [edA.jwk('ed-a'), edB.jwk('ed-b')] });
  const mid = await env.resolver.resolveCimd(CLIENT_ID);
  assertEqual(mid.keys.length, 2);

  env.t += 301 * 1000;
  serveCimd(env, { keys: [edB.jwk('ed-b')] });
  const after = await env.resolver.resolveCimd(CLIENT_ID);
  assertEqual(after.source, 'live');
  assertEqual(after.keys[0].key_id, 'ed-b');
});

await test('stale fallback: pinned keys served on fetch failure within maxStale', async () => {
  const env = makeEnv();
  serveCimd(env, { keys: [edA.jwk('ed-a')] });
  const first = await env.resolver.resolveCimd(CLIENT_ID);

  env.t += 2 * 60 * 60 * 1000; // cache expired, pin 2h old (< 24h)
  serveCimd(env, { cimdStatus: 503 });
  const stale = await env.resolver.resolveCimd(CLIENT_ID);
  assertEqual(stale.source, 'pin-stale');
  assertEqual(stale.fetched_at, first.fetched_at);
  assertEqual(stale.keys[0].key_id, 'ed-a');

  env.t = T0 + 25 * 60 * 60 * 1000; // pin older than maxStaleMs (24h)
  await assertRejectsCode(env.resolver.resolveCimd(CLIENT_ID), 'http_error');
});

await test('continuity_broken never stale-falls-back', async () => {
  const env = makeEnv();
  serveCimd(env, { keys: [edA.jwk('ed-a')] });
  await env.resolver.resolveCimd(CLIENT_ID);
  env.t += 301 * 1000;
  serveCimd(env, { keys: [edB.jwk('ed-b')] });
  const err = await assertRejectsCode(env.resolver.resolveCimd(CLIENT_ID), 'continuity_broken');
  assert(err.message.includes('forceRepin'), 'error tells operator how to re-pin');
});

await test('forceRepin: operator re-pin bypasses overlap check once', async () => {
  const pinStore = memoryPinStore();
  const env = makeEnv({ resolverOpts: { pinStore } });
  serveCimd(env, { keys: [edA.jwk('ed-a')] });
  await env.resolver.resolveCimd(CLIENT_ID);

  env.t += 301 * 1000;
  serveCimd(env, { keys: [edB.jwk('ed-b')] });
  await assertRejectsCode(env.resolver.resolveCimd(CLIENT_ID), 'continuity_broken');

  const repinned = await env.resolver.resolveCimd(CLIENT_ID, { forceRepin: true });
  assertEqual(repinned.source, 'live');
  assertEqual(repinned.keys[0].key_id, 'ed-b');

  env.t += 301 * 1000; // subsequent ordinary resolves follow the new pin
  const after = await env.resolver.resolveCimd(CLIENT_ID);
  assertEqual(after.keys[0].key_id, 'ed-b');
});

await test('pinFile: persisted 0600, enforced by a fresh resolver instance', async () => {
  const dir = await mkdtemp(path.join(tmpdir(), 'merchant-agent-protocol-pins-'));
  const pinFile = path.join(dir, 'pins.json');
  try {
    const env = makeEnv({ resolverOpts: { pinFile } });
    serveCimd(env, { keys: [edA.jwk('ed-a')] });
    await env.resolver.resolveCimd(CLIENT_ID);
    assertEqual((await stat(pinFile)).mode & 0o777, 0o600, 'pin file mode 0600');
    const doc = JSON.parse(await readFile(pinFile, 'utf8'));
    assert(doc.pins[CLIENT_ID].fingerprints.length === 1, 'pin recorded');

    // Fresh instance (empty cache/memory) sharing only the pin file.
    const env2 = makeEnv({ resolverOpts: { pinFile } });
    serveCimd(env2, { keys: [edB.jwk('ed-b')] });
    await assertRejectsCode(env2.resolver.resolveCimd(CLIENT_ID), 'continuity_broken');
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

// ------------------------------------------------------------ Web Bot Auth
await test('WBA directory resolution', async () => {
  const env = makeEnv();
  serveWba(env);
  const res = await env.resolver.resolveWebBotAuthDirectory(WBA_DOMAIN);
  assertEqual(res.platform_domain, WBA_DOMAIN);
  assertEqual(res.client_id, WBA_URL);
  assertEqual(res.directory_url, WBA_URL);
  assertEqual(res.source, 'live');
  assertEqual(res.keys[0].algorithm, 'Ed25519');
  const cached = await env.resolver.resolveWebBotAuthDirectory(WBA_DOMAIN);
  assertEqual(cached.source, 'cache');
  assertEqual(env.count(WBA_URL), 1);
});

await test('WBA verify happy path (Ed25519, body + content-digest covered)', async () => {
  const env = makeEnv();
  serveWba(env);
  const req = signWba({ created: nowSec(env) - 10, expires: nowSec(env) + 240 });
  const res = await env.resolver.verifyWebBotAuthRequest(req);
  assertEqual(res.valid, true);
  assertEqual(res.domain, WBA_DOMAIN);
  assertEqual(res.key_id, 'ed-a');
  assertEqual(res.algorithm, 'Ed25519');
});

await test('WBA verify happy path (ES256, keyid = RFC 7638 thumbprint)', async () => {
  const env = makeEnv();
  serveWba(env, [ecA.jwk('ec-a')]);
  const { crv, kty, x, y } = ecA.jwk('ec-a');
  const thumbprint = createHash('sha256')
    .update(JSON.stringify({ crv, kty, x, y })).digest('base64url');
  const req = signWba({
    key: ecA, alg: 'es256-p256-sha256', keyid: thumbprint,
    created: nowSec(env) - 5, expires: nowSec(env) + 295,
  });
  const res = await env.resolver.verifyWebBotAuthRequest(req);
  assertEqual(res.valid, true);
  assertEqual(res.key_id, 'ec-a');
  assertEqual(res.algorithm, 'ES256');
});

await test('WBA tampered method fails verification', async () => {
  const env = makeEnv();
  serveWba(env);
  const req = signWba({ created: nowSec(env) - 10, expires: nowSec(env) + 240 });
  await assertRejectsCode(
    env.resolver.verifyWebBotAuthRequest({ ...req, method: 'GET' }),
    'signature_invalid');
});

await test('WBA expired signature is rejected', async () => {
  const env = makeEnv();
  serveWba(env);
  const req = signWba({ created: nowSec(env) - 400, expires: nowSec(env) - 100 });
  await assertRejectsCode(env.resolver.verifyWebBotAuthRequest(req), 'expired_signature');
});

await test('WBA lifetime over 5 minutes and future created are rejected', async () => {
  const env = makeEnv();
  serveWba(env);
  const long = signWba({ created: nowSec(env) - 10, expires: nowSec(env) + 600 });
  await assertRejectsCode(env.resolver.verifyWebBotAuthRequest(long), 'invalid_signature_input');
  const future = signWba({ created: nowSec(env) + 3600, expires: nowSec(env) + 3900 });
  await assertRejectsCode(env.resolver.verifyWebBotAuthRequest(future), 'signature_not_yet_valid');
});

await test('WBA wrong keyid is rejected', async () => {
  const env = makeEnv();
  serveWba(env);
  const req = signWba({ keyid: 'no-such-key', created: nowSec(env) - 10, expires: nowSec(env) + 240 });
  await assertRejectsCode(env.resolver.verifyWebBotAuthRequest(req), 'unknown_key');
});

await test('WBA content-digest mismatch is rejected', async () => {
  const env = makeEnv();
  serveWba(env);
  const req = signWba({ created: nowSec(env) - 10, expires: nowSec(env) + 240 });
  await assertRejectsCode(
    env.resolver.verifyWebBotAuthRequest({ ...req, body: '{"cart":999}' }),
    'content_digest_mismatch');
});

await test('WBA body without covered content-digest is rejected', async () => {
  const env = makeEnv();
  serveWba(env);
  const req = signWba({
    coverDigest: false, created: nowSec(env) - 10, expires: nowSec(env) + 240,
  });
  await assertRejectsCode(env.resolver.verifyWebBotAuthRequest(req), 'content_digest_required');
});

await test('WBA unknown parameter / duplicate header / missing @method rejected', async () => {
  const env = makeEnv();
  serveWba(env);
  const withUnknown = signWba({
    created: nowSec(env) - 10, expires: nowSec(env) + 240, extraParams: ';foo="bar"',
  });
  await assertRejectsCode(env.resolver.verifyWebBotAuthRequest(withUnknown), 'invalid_signature_input');

  const req = signWba({ created: nowSec(env) - 10, expires: nowSec(env) + 240 });
  const dupHeaders = [
    ...Object.entries(req.headers),
    ['signature', req.headers.signature],
  ];
  await assertRejectsCode(
    env.resolver.verifyWebBotAuthRequest({ ...req, headers: dupHeaders }),
    'duplicate_header');

  const noMethod = {
    ...req,
    headers: {
      ...req.headers,
      'signature-input': req.headers['signature-input'].replace('"@method" ', ''),
    },
  };
  await assertRejectsCode(env.resolver.verifyWebBotAuthRequest(noMethod), 'invalid_signature_input');
});


await test('stale fallback strips revoked keys; authoritative failure never stale', async () => {
  const env = makeEnv();
  serveCimd(env, { keys: [edA.jwk('ed-a'), edB.jwk('ed-b', { status: 'revoked' })] });
  const live = await env.resolver.resolveCimd(CLIENT_ID);
  assertEqual(live.keys.find((k) => k.key_id === 'ed-b').status, 'revoked');

  env.t += 2 * 60 * 60 * 1000;
  serveCimd(env, { cimdStatus: 503 });
  const stale = await env.resolver.resolveCimd(CLIENT_ID);
  assertEqual(stale.source, 'pin-stale');
  assertEqual(stale.keys.length, 1, 'revoked key stripped from stale pin');
  assertEqual(stale.keys[0].key_id, 'ed-a');

  env.set(CLIENT_ID, { status: 302, headers: { location: 'https://platform.example/x' }, body: '{}' });
  await assertRejectsCode(env.resolver.resolveCimd(CLIENT_ID), 'redirect_rejected');
});

await test('kid-less JWK gets thumbprint key_id', async () => {
  const env = makeEnv();
  const { kid, ...kidless } = edA.jwk('ignored');
  serveCimd(env, { keys: [kidless] });
  const res = await env.resolver.resolveCimd(CLIENT_ID);
  assertEqual(res.keys[0].key_id.length, 43);
  assertEqual(res.keys[0].algorithm, 'Ed25519');
});

await test('repin() operator API recovers from continuity break', async () => {
  const env = makeEnv();
  serveCimd(env, { keys: [edA.jwk('ed-a')] });
  await env.resolver.resolveCimd(CLIENT_ID);
  env.t += 301 * 1000;
  serveCimd(env, { keys: [edB.jwk('ed-b')] });
  await assertRejectsCode(env.resolver.resolveCimd(CLIENT_ID), 'continuity_broken');
  const repinned = await env.resolver.repin(`cimd:${CLIENT_ID}`);
  assertEqual(repinned.keys[0].key_id, 'ed-b');
  env.t += 301 * 1000;
  assertEqual((await env.resolver.resolveCimd(CLIENT_ID)).keys[0].key_id, 'ed-b');
});

await test('verifyWebBotAuthRequest(request, resolver) + nonce replay rejected', async () => {
  const env = makeEnv();
  serveWba(env);
  const req = signWba({
    created: nowSec(env) - 10, expires: nowSec(env) + 240,
    extraParams: ';nonce="nonce-1"',
  });
  const res = await verifyWebBotAuthRequest(req, env.resolver);
  assertEqual(res.valid, true);
  assertEqual(res.nonce, 'nonce-1');
  await assertRejectsCode(verifyWebBotAuthRequest(req, env.resolver), 'signature_replay');
});

// ----------------------------------------------------------------- summary
console.log(`\n${passed} passed, ${failed} failed (${passed + failed} total)`);
if (failed > 0) {
  for (const { name, err } of failures) console.error(`FAIL: ${name}\n${err.stack}`);
  process.exit(1);
}
