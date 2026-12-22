#!/usr/bin/env node
// Refresh a pinned trusted-platforms snapshot (MERCHANT_AGENT_PROTOCOL_TRUSTED_PLATFORMS_FILE)
// from live CIMD / Web Bot Auth resolution (identity/resolver.mjs).
//
//   node tools/refresh_trusted_platforms.mjs --out trusted.json \
//     --cimd https://platform.example/client.json \
//     --wba bot.example [--pin-file pins.json] [--force-repin]
//
// The reference/gateway signer-authority check consumes the pinned
// snapshot synchronously; this tool is the live-fetch bridge: run it on
// a schedule, it resolves each platform with SSRF guard + continuity
// pinning, and atomically writes {platforms:[{platform_domain,
// client_id, keys, resolved_at, source}]}. Any resolution failure
// (including continuity_broken) aborts without touching the old file —
// a stale snapshot plus an alert beats silently trusting new keys.
import { writeFileSync, renameSync } from "node:fs";
import { createIdentityResolver } from "../identity/resolver.mjs";

export async function buildSnapshot({ cimd = [], wba = [], resolver, forceRepin = false }) {
  const platforms = [];
  for (const clientId of cimd) {
    const r = await resolver.resolveCimd(clientId, { forceRepin });
    platforms.push({ platform_domain: r.platform_domain, client_id: r.client_id,
      keys: r.keys, resolved_at: r.fetched_at, source: r.source });
  }
  for (const domain of wba) {
    const r = await resolver.resolveWebBotAuthDirectory(domain, { forceRepin });
    platforms.push({ platform_domain: r.platform_domain, client_id: r.client_id,
      keys: r.keys, resolved_at: r.fetched_at, source: r.source });
  }
  const seen = new Set();
  for (const p of platforms) {
    if (seen.has(p.platform_domain)) throw new Error(`duplicate platform_domain ${p.platform_domain}`);
    seen.add(p.platform_domain);
  }
  return { platforms };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const args = process.argv.slice(2);
  const opt = { cimd: [], wba: [] };
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--cimd") opt.cimd.push(args[++i]);
    else if (args[i] === "--wba") opt.wba.push(args[++i]);
    else if (args[i] === "--out") opt.out = args[++i];
    else if (args[i] === "--pin-file") opt.pinFile = args[++i];
    else if (args[i] === "--force-repin") opt.forceRepin = true;
    else { console.error(`unknown arg ${args[i]}`); process.exit(2); }
  }
  if (!opt.out || (!opt.cimd.length && !opt.wba.length)) {
    console.error("usage: --out FILE (--cimd URL | --wba DOMAIN)+ [--pin-file FILE] [--force-repin]");
    process.exit(2);
  }
  const resolver = createIdentityResolver(opt.pinFile ? { pinFile: opt.pinFile } : {});
  const snapshot = await buildSnapshot({ ...opt, resolver });
  const tmp = `${opt.out}.tmp`;
  writeFileSync(tmp, JSON.stringify(snapshot, null, 2) + "\n", { mode: 0o600 });
  renameSync(tmp, opt.out);
  console.log(`wrote ${snapshot.platforms.length} platform(s) to ${opt.out}`);
}
