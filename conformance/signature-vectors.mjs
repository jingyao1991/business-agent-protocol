#!/usr/bin/env node
// Signature verification vector runner (Gate A artifact).
// Checks every case in vectors/signatures.json (Ed25519/ES256/RS256,
// valid + tampered/mislabelled/padded/wrong-curve/weak-key/PSS) against
// the TypeScript SDK and the Python SDK (via subprocess). The
// conformance validator (validate.mjs) implements the same rules
// independently for live businesses; it is not importable, so it is
// exercised end-to-end against servers rather than here.
//
// Usage: node conformance/signature-vectors.mjs [--json]
// Exit: 0 = all pass, 1 = failures, 2 = setup error (e.g. no python3).
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { verifyWithSigningKey } from "../sdk/typescript/src/crypto.ts";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..");
const vectors = JSON.parse(readFileSync(join(here, "vectors", "signatures.json"), "utf8"));
const cases = vectors.cases;

const pyScript = `
import json, sys
sys.path.insert(0, ${JSON.stringify(join(root, "sdk", "python", "src"))})
from business_agent_protocol import verify_with_signing_key
doc = json.load(open(${JSON.stringify(join(here, "vectors", "signatures.json"))}, encoding="utf-8"))
print(json.dumps([{"name": c["name"],
                   "valid": verify_with_signing_key(c["document"], c["signing_key"])}
                  for c in doc["cases"]]))
`;
const py = spawnSync(process.env.PYTHON ?? "python3", ["-c", pyScript], { encoding: "utf8" });
if (py.status !== 0) {
  console.error(`FAIL python SDK batch did not run: ${py.stderr?.slice(0, 500)}`);
  process.exit(2);
}
const pyResults = new Map(JSON.parse(py.stdout).map((r) => [r.name, r.valid]));

let passed = 0;
const failures = [];
for (const c of cases) {
  const ts = verifyWithSigningKey(c.document, c.signing_key);
  const pyValid = pyResults.get(c.name);
  if (ts === c.valid && pyValid === c.valid) passed++;
  else failures.push({ name: c.name, expected: c.valid, ts, python: pyValid });
}

if (process.argv.includes("--json")) {
  console.log(JSON.stringify({ total: cases.length, passed, failures }, null, 2));
} else {
  for (const f of failures) console.log(`  FAIL  ${f.name}: expected valid=${f.expected}, ts=${f.ts}, python=${f.python}`);
  console.log(`signature vectors: ${passed}/${cases.length} passed in TS SDK + Python SDK`);
}
process.exit(failures.length ? 1 : 0);
