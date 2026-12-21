#!/usr/bin/env node
// Canonicalization vector runner (Gate A artifact).
// Checks every case in vectors/canonical.json against four independent
// implementations: the TypeScript SDK, the reference implementation, the
// Python SDK (via subprocess), and the conformance validator's own
// canonicalizer (KNOWN-ISSUES #15). A case passes only if all four agree
// with the vector -- valid cases byte-for-byte (plus SHA-256), invalid
// cases by rejecting. Raw input_json text goes through each
// implementation's own strict parser first, so the duplicate-keys
// case pins parse-time rejection (KNOWN-ISSUES #9), not last-wins.
//
// Usage: node conformance/canonical-vectors.mjs [--json]
// Exit: 0 = all pass, 1 = failures, 2 = setup error (e.g. no python3).
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { canonicalize } from "../sdk/typescript/src/crypto.ts";
import { parseJsonStrict as sdkParseJsonStrict } from "../sdk/typescript/src/strict-json.ts";
import { canonical as referenceCanonical, parseJsonStrict as referenceParseJsonStrict } from "../reference/typescript/src/protocol.ts";
import { validatorCanonical, validatorParseJsonStrict } from "./validate.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..");
const vectors = JSON.parse(readFileSync(join(here, "vectors", "canonical.json"), "utf8"));
const cases = vectors.cases;
if (!Array.isArray(cases) || cases.length < 50) {
  console.error(`FAIL vectors/canonical.json must carry >= 50 cases (found ${cases?.length})`);
  process.exit(1);
}

function runJs(parse, fn, c) {
  try {
    const input = "input_json" in c ? parse(c.input_json) : c.input;
    return { ok: true, canonical: fn(input) };
  } catch {
    return { ok: false };
  }
}

// Python SDK in one batch: it reads the same vectors file, so the input
// values (including lone surrogates materialized from input_json) are
// parsed by Python's own JSON parser, not relayed through Node.
const pyScript = `
import json, sys
sys.path.insert(0, ${JSON.stringify(join(root, "sdk", "python", "src"))})
from business_agent_protocol.canonical import canonical_json, parse_json_strict
doc = json.load(open(${JSON.stringify(join(here, "vectors", "canonical.json"))}, encoding="utf-8"))
out = []
for c in doc["cases"]:
    try:
        value = parse_json_strict(c["input_json"]) if "input_json" in c else c["input"]
        out.append({"name": c["name"], "ok": True, "canonical": canonical_json(value)})
    except Exception:
        out.append({"name": c["name"], "ok": False})
print(json.dumps(out))
`;
const py = spawnSync(process.env.PYTHON ?? "python3", ["-c", pyScript], { encoding: "utf8" });
if (py.status !== 0) {
  console.error(`FAIL python SDK batch did not run: ${py.stderr?.slice(0, 500)}`);
  process.exit(2);
}
const pyResults = new Map(JSON.parse(py.stdout).map((r) => [r.name, r]));

let passed = 0;
const failures = [];
for (const c of cases) {
  const results = {
    "ts-sdk": runJs(sdkParseJsonStrict, canonicalize, c),
    reference: runJs(referenceParseJsonStrict, referenceCanonical, c),
    validator: runJs(validatorParseJsonStrict, validatorCanonical, c),
    "python-sdk": pyResults.get(c.name) ?? { ok: false },
  };
  let pass;
  if (c.error) {
    pass = Object.values(results).every((r) => !r.ok);
  } else {
    pass = Object.values(results).every((r) => r.ok && r.canonical === c.canonical) &&
      createHash("sha256").update(c.canonical, "utf8").digest("hex") === c.sha256;
  }
  if (pass) passed++;
  else failures.push({ name: c.name, expected: c.error ? "reject" : c.canonical, results });
}

if (process.argv.includes("--json")) {
  console.log(JSON.stringify({ total: cases.length, passed, failures }, null, 2));
} else {
  for (const f of failures) console.log(`  FAIL  ${f.name}: expected ${JSON.stringify(f.expected)}, got ${JSON.stringify(f.results)}`);
  console.log(`canonical vectors: ${passed}/${cases.length} passed ` +
    `(${cases.filter((c) => c.error).length} invalid/reject) in TS SDK + reference + Python SDK + validator`);
}
process.exit(failures.length ? 1 : 0);
