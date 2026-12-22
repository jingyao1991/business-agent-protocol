#!/usr/bin/env node
// Tests for tools/check_error_registry.mjs: extraction forms, false
// positives, unregistered / category-mismatch failure, registry
// validation, and a full-repo scan that must stay clean.
// Run: node tools/check_error_registry.test.mjs
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { scanText, validateRegistry, checkOccurrences, runCheck } from "./check_error_registry.mjs";

let passed = 0;
function check(name, cond) {
  if (!cond) { console.error(`FAIL ${name}`); process.exitCode = 1; }
  else { passed++; console.log(`  ✓ ${name}`); }
}
const root = resolve(fileURLToPath(new URL("..", import.meta.url)));
const registry = JSON.parse(readFileSync(resolve(root, "spec/error-registry.json"), "utf8"));
const codesIn = (text, path = "x.mjs") => scanText(text, path).map((o) => `${o.kind}:${o.code}`);

// --- extraction forms ---
check("literal code", codesIn(`err(res, 404, 'merchant-agent-protocol.validation.unknown_quote', 'x')`)
  .includes("literal:merchant-agent-protocol.validation.unknown_quote"));
check("helper fail() concatenation", codesIn(`fail(res, 409, "capacity", "slot_unavailable", "x")`)
  .includes("helper:merchant-agent-protocol.capacity.slot_unavailable"));
check("helper problem() multiline", codesIn(`return problem(403, "consent",\n  "cap_mismatch", "x")`)
  .includes("helper:merchant-agent-protocol.consent.cap_mismatch"));
check("helper RequestError variable status", codesIn(`problem(expiredStatus, "consent", "grant_expired", "x")`)
  .includes("helper:merchant-agent-protocol.consent.grant_expired"));
check("tuple form", codesIn(`return [401, "consent", "event_replay_unauthorized", "x"]`)
  .includes("tuple:merchant-agent-protocol.consent.event_replay_unauthorized"));
check("PaymentError suffix", codesIn(`throw new PaymentError("binding_mismatch", "x")`)
  .includes("payment-error:merchant-agent-protocol.payment.binding_mismatch"));
check("spec shorthand", codesIn("see `payment.hold_expired` table", "spec/X.md")
  .includes("spec-shorthand:merchant-agent-protocol.payment.hold_expired"));
check("shorthand not scanned outside spec/", codesIn("see `payment.hold_expired`", "docs/X.md").length === 0);
check("non-error shorthand ignored", codesIn("`payment.amount_cap` `payment.captured`", "spec/X.md").length === 0);
check("wildcards/placeholders ignored",
  codesIn("`merchant-agent-protocol.validation.*` `merchant-agent-protocol.<category>.<name>` tools/merchant-agent-protocol.mjs data.merchant_agent_protocol.receipt").length === 0);

// --- occurrence checking ---
const occ = (code) => {
  const [, category, name] = code.split(".");
  return [{ code, category, name, kind: "literal", file: "fixture.mjs", line: 1 }];
};
check("registered code passes",
  checkOccurrences(occ("merchant-agent-protocol.validation.unknown_quote"), registry).errors.length === 0);
check("unregistered code fails",
  checkOccurrences(occ("merchant-agent-protocol.validation.totally_made_up"), registry).errors
    .some((e) => e.includes("unregistered")));
check("category mismatch fails distinctly",
  checkOccurrences(occ("merchant-agent-protocol.policy.unknown_quote"), registry).errors
    .some((e) => e.includes("category mismatch")));
check("unknown category fails",
  checkOccurrences(occ("merchant-agent-protocol.frobnicate.made_up"), registry).errors
    .some((e) => e.includes("not in schemas/error.schema.json")));
check("false positive ignored",
  checkOccurrences(occ("merchant-agent-protocol.test.mjs"), registry).errors.length === 0);
const legacy = checkOccurrences(occ("approval.expired"), registry);
check("legacy code warns, does not fail", legacy.errors.length === 0 &&
  legacy.warnings.some((w) => w.includes("legacy non-conforming")));

// --- registry validation ---
check("real registry validates", validateRegistry(registry).length === 0);
const dup = structuredClone(registry); dup.codes.push(dup.codes[0]);
check("duplicate entry rejected", validateRegistry(dup).some((e) => e.includes("duplicate")));
const badCat = structuredClone(registry); badCat.codes[0].category = "policy";
check("category field mismatch rejected", validateRegistry(badCat).some((e) => e.includes("category field")));
const badStatus = structuredClone(registry); badStatus.codes[0].http_status = 200;
check("out-of-range http_status rejected", validateRegistry(badStatus).some((e) => e.includes("http_status")));
const unsorted = structuredClone(registry);
[unsorted.codes[0], unsorted.codes[1]] = [unsorted.codes[1], unsorted.codes[0]];
check("unsorted registry rejected", validateRegistry(unsorted).some((e) => e.includes("sorted")));
const badRetry = structuredClone(registry); badRetry.codes[0].retryable = "sometimes";
check("non-boolean/variable retryable rejected", validateRegistry(badRetry).some((e) => e.includes("retryable")));

// --- full repo scan ---
const res = runCheck(root);
check(`full repo scan clean (${res.stats.registered} registered, ${res.stats.occurrences} occurrences)`,
  res.errors.length === 0);
if (res.errors.length) for (const e of res.errors) console.error(`  ${e}`);

console.log(`check_error_registry.test: ${passed} passed${process.exitCode ? ", FAILURES above" : ""}`);
