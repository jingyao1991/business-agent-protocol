#!/usr/bin/env node
// Fundamentals alignment checks: must-ignore/versioning, scopes,
// graceful gaps, human/AI disclosure + handoff.
// Spawns reference + seller, asserts wire behavior. Zero dependencies.
import { spawn } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
const root = join(dirname(fileURLToPath(import.meta.url)), "..");
let pass = 0, fail = 0;
const check = (name, ok, detail = "") => { ok ? pass++ : fail++; console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? "  (" + detail + ")" : ""}`); };
async function start(cmd, args, env, ready) {
  const proc = spawn(cmd, args, { cwd: root, env: { ...process.env, ...env }, stdio: ["ignore", "pipe", "pipe"] });
  let buf = "";
  const url = await new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error("start timeout: " + buf)), 15000);
    proc.stdout.on("data", (d) => { buf += d; const m = buf.match(ready); if (m) { clearTimeout(t); resolve(m[1]); } });
    proc.stderr.on("data", (d) => { buf += d; });
    proc.on("exit", (c) => reject(new Error(`exit ${c}: ${buf}`)));
  });
  return { proc, url };
}
async function req(url, opts = {}) {
  const res = await fetch(url, { ...opts, headers: { "content-type": "application/json", ...(opts.headers ?? {}) } });
  let json = null; try { json = await res.json(); } catch {}
  return { status: res.status, headers: res.headers, json };
}
async function exercise(label, base) {
  const d = await req(`${base}/.well-known/merchant-agent-protocol.json`);
  check(`${label}: discovery graceful_gaps with alternatives + feedback`,
    Array.isArray(d.json?.graceful_gaps?.unsupported) && d.json.graceful_gaps.unsupported.every((u) => u.action && u.alternative) &&
    typeof d.json.graceful_gaps.feedback_endpoint === "string");
  check(`${label}: discovery scopes_supported with hints`,
    Array.isArray(d.json?.scopes_supported) && d.json.scopes_supported.length > 0 &&
    d.json.scopes_supported.every((s) => s.id && s.change && s.reversibility && s.personal_data));
  check(`${label}: conversation policy discloses AI + handoff`,
    d.json?.conversation_policy?.ai_disclosure_required === true &&
    d.json?.conversation_policy?.human_handoff_available === true &&
    d.json?.conversation_policy?.participant?.kind === "ai_agent");
  check(`${label}: extensions_supported declared`, Array.isArray(d.json?.extensions_supported));
  const caps = await req(`${base}/merchant-agent-protocol/capabilities`);
  check(`${label}: capabilities declare scopes with hints`,
    (caps.json?.capabilities ?? []).length > 0 &&
    caps.json.capabilities.every((c) => Array.isArray(c.scopes) && c.scopes.every((s) => s.change && s.reversibility && s.personal_data)));
  const opt = await req(`${base}/merchant-agent-protocol/capabilities`, { headers: { "merchant-agent-protocol-extensions": "org.example.unknown;v=9" } });
  check(`${label}: unknown optional extension must-ignored`, opt.status === 200);
  const reqd = await req(`${base}/merchant-agent-protocol/capabilities`, { headers: { "merchant-agent-protocol-extensions": "org.example.unknown;v=9;required" } });
  check(`${label}: unknown required extension refused (taxonomy)`,
    reqd.status === 400 && reqd.json?.code === "merchant-agent-protocol.validation.unsupported_extension");
  check(`${label}: protocol version header echoed`, opt.headers.get("merchant-agent-protocol-protocol-version") === "0.1");
  const sup = await req(`${base}/merchant-agent-protocol/actions/support`, { method: "POST", body: JSON.stringify({ message: "Please get a human, I have an allergy question" }) });
  check(`${label}: support discloses AI participant`,
    sup.json?.participant?.kind === "ai_agent" && /AI assistant/.test(sup.json?.participant?.disclosure ?? ""));
  check(`${label}: human handoff requested + pending_human`,
    sup.json?.handoff?.state === "requested" && sup.json?.handoff?.to_kind === "human" && sup.json?.status === "pending_human");
  const sup2 = await req(`${base}/merchant-agent-protocol/actions/support`, { method: "POST", body: JSON.stringify({ message: "What are your hours?" }) });
  check(`${label}: handoff offered when not requested`, sup2.json?.handoff?.state === "offered" && sup2.json?.participant?.kind === "ai_agent");
}
const ref = await start("node", ["reference/typescript/src/server.ts"], { PORT: "0" }, /(http:\/\/127\.0\.0\.1:\d+)/);
const seller = await start("node", ["examples/independent-seller/server.mjs"], { PORT: "0" }, /(http:\/\/127\.0\.0\.1:\d+)/);
try { await exercise("reference", ref.url); await exercise("seller", seller.url); }
finally { ref.proc.kill(); seller.proc.kill(); }
console.log(`\n${pass}/${pass + fail} fundamentals checks passed`);
process.exit(fail ? 1 : 0);
