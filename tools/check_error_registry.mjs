#!/usr/bin/env node
// Error-registry checker (spec/ERROR-REGISTRY.md, spec/error-registry.json).
//
// Scans repo code + spec for Merchant Agent Protocol error codes in every form they are
// actually written in this repo, and fails on anything unregistered or
// category-mismatched:
//
//   1. Literal codes:            "merchant-agent-protocol.validation.unknown_quote"
//   2. Concatenated construction: fail(res, 409, "capacity", "slot_unavailable", ...)
//      problem(403, "consent", "cap_mismatch", ...)
//      new RequestError(413, "validation", "body_too_large", ...)
//      [401, "consent", "event_replay_unauthorized", ...]   (tuple form)
//      (the servers build the wire code as `merchant-agent-protocol.${category}.${code}`)
//   3. Payment provider suffixes: new PaymentError("binding_mismatch", ...)
//      (payments/mock-provider.mjs prefixes merchant-agent-protocol.payment.)
//   4. Spec shorthand:            `payment.hold_expired` in spec/*.md tables
//      (category.code, backticked; only schema categories)
//
// Known false positives (filenames, property paths) and legacy
// non-conforming codes are read from the registry itself
// (false_positives_excluded / legacy_nonconforming): false positives are
// ignored, legacy codes warn but do not fail. Everything else that looks
// like merchant-agent-protocol.<category>.<name> must be registered under exactly that
// category; a name registered under a different category is reported as
// a category mismatch, not a plain unknown.
//
// Also validates the registry internally against schemas/error.schema.json
// (category enum + code pattern), duplicate codes, and required fields.
//
// Usage: node tools/check_error_registry.mjs [--root <dir>] [--quiet]
// Exit 0 = clean (warnings allowed), 1 = errors found.
// Not wired into CI yet (parent decision); see spec/ERROR-REGISTRY.md §7.

import { readdirSync, readFileSync } from "node:fs";
import { join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

export const CATEGORIES = [
  "validation", "consent", "payment", "capacity",
  "policy", "transient", "business_fault", "agent_fault", "dispute",
];

// Backticked `category.name` in spec/*.md that is a field/event, not an
// error code. Keep this list tiny and justified; anything else in that
// shape must be a registered code.
export const NON_ERROR_SHORTHAND = new Map([
  ["payment.amount_cap", "field name"],
  ["payment.captured", "lifecycle event type"],
  ["payment.failed", "lifecycle event type"],
  ["payment.refunded", "lifecycle event type"],
  ["payment.required", "field/value name"],
]);

const SKIP_DIRS = new Set([".git", "node_modules", "dist", "__pycache__"]);
// The registry and its normative doc discuss codes (incl. false positives
// and legacy forms) by name; this checker + its test contain fixtures.
const SKIP_FILES = new Set([
  "spec/error-registry.json",
  "spec/ERROR-REGISTRY.md",
  "tools/check_error_registry.mjs",
  "tools/check_error_registry.test.mjs",
]);
const SCAN_EXT = /\.(mjs|js|ts|py|md|json|txt|html|yaml|yml)$/;

/** Extract every error-code occurrence from one file's text. */
export function scanText(text, relPath) {
  const found = []; // {code, category, name, kind, line}
  const lineOf = (idx) => text.slice(0, idx).split("\n").length;
  const push = (category, name, kind, idx) =>
    found.push({ code: `merchant-agent-protocol.${category}.${name}`, category, name, kind, line: lineOf(idx) });

  // 1. Literal merchant-agent-protocol.<category>.<name> (any category: unknown categories
  //    must surface, not be silently skipped).
  for (const m of text.matchAll(/merchant-agent-protocol\.([a-z_]+)\.([a-z_]+)/g)) {
    push(m[1], m[2], "literal", m.index);
  }
  // 2. Helper construction: fail/problem/RequestError[(res,)] status, "cat", "name"
  for (const m of text.matchAll(
    /\b(?:fail|problem|RequestError)\s*\(\s*(?:res\s*,\s*)?(?:\d{3}|[A-Za-z_$][\w$]*)\s*,\s*["']([a-z_]+)["']\s*,\s*["']([a-z_]+)["']/g)) {
    push(m[1], m[2], "helper", m.index);
  }
  // 2b. Tuple form: [401, "consent", "event_replay_unauthorized", ...]
  for (const m of text.matchAll(
    /\[\s*\d{3}\s*,\s*["'](validation|consent|payment|capacity|policy|transient|business_fault|agent_fault|dispute)["']\s*,\s*["']([a-z_]+)["']/g)) {
    push(m[1], m[2], "tuple", m.index);
  }
  // 3. PaymentError("suffix", msg, retryable, category?) -> merchant-agent-protocol.<category|payment>.<suffix>
  for (const m of text.matchAll(/new PaymentError\(\s*["']([a-z_]+)["']([^)]*)\)/g)) {
    const cat = m[2].match(/,\s*["'](validation|consent|payment|capacity|policy|transient|business_fault|agent_fault|dispute)["']\s*$/);
    push(cat ? cat[1] : "payment", m[1], "payment-error", m.index);
  }
  // 4. Spec shorthand `category.name` (spec/*.md only, schema categories).
  if (/^spec\/[^/]+\.md$/.test(relPath)) {
    for (const m of text.matchAll(
      /`(validation|consent|payment|capacity|policy|transient|business_fault|agent_fault|dispute)\.([a-z_]+)`/g)) {
      if (NON_ERROR_SHORTHAND.has(`${m[1]}.${m[2]}`)) continue;
      push(m[1], m[2], "spec-shorthand", m.index);
    }
  }
  return found;
}

export function validateRegistry(registry, schemaCategories) {
  const errors = [];
  const cats = schemaCategories ?? CATEGORIES;
  if (JSON.stringify(registry.categories) !== JSON.stringify(cats)) {
    errors.push(`registry categories ${JSON.stringify(registry.categories)} != schema enum ${JSON.stringify(cats)}`);
  }
  if (!registry.version) errors.push("registry version required");
  const codeList = (registry.codes ?? []).map((e) => e.code);
  if (JSON.stringify(codeList) !== JSON.stringify([...codeList].sort())) {
    errors.push("registry codes must be sorted by code");
  }
  const seen = new Set();
  for (const e of registry.codes ?? []) {
    const at = e.code ?? "<missing code>";
    if (seen.has(e.code)) errors.push(`${at}: duplicate registry entry`);
    seen.add(e.code);
    const m = /^merchant-agent-protocol\.([a-z_]+)\.([a-z_]+)$/.exec(e.code ?? "");
    if (!m) { errors.push(`${at}: does not match merchant-agent-protocol.<category>.<name>`); continue; }
    if (!cats.includes(m[1])) errors.push(`${at}: category ${m[1]} not in schema enum`);
    if (e.category !== m[1]) errors.push(`${at}: category field ${e.category} != code category ${m[1]}`);
    if (e.name !== m[2]) errors.push(`${at}: name field ${e.name} != code name ${m[2]}`);
    // http_status is observed shape: number (one observed), array (several
    // observed), or null (none observed / inherently variable). The
    // normative default lives in http_status_default.
    const obs = e.http_status_observed ?? [];
    const httpOk = e.http_status === null ||
      (Number.isInteger(e.http_status) && e.http_status >= 400 && e.http_status <= 599) ||
      (Array.isArray(e.http_status) && e.http_status.length > 1 &&
        e.http_status.every((s) => Number.isInteger(s) && s >= 400 && s <= 599));
    if (!httpOk) {
      errors.push(`${at}: http_status must be 400-599, an array of such, or null (unobserved/variable), got ${JSON.stringify(e.http_status)}`);
    }
    const expectedHttp = obs.length === 1 ? obs[0] : obs.length > 1 ? obs : null;
    if (JSON.stringify(e.http_status) !== JSON.stringify(expectedHttp)) {
      errors.push(`${at}: http_status ${JSON.stringify(e.http_status)} != observed ${JSON.stringify(expectedHttp)}`);
    }
    if (!(e.http_status_default === null ||
        (Number.isInteger(e.http_status_default) && e.http_status_default >= 400 && e.http_status_default <= 599))) {
      errors.push(`${at}: http_status_default must be 400-599 or null, got ${e.http_status_default}`);
    }
    for (const s of obs) {
      if (!Number.isInteger(s) || s < 400 || s > 599) errors.push(`${at}: observed status ${s} out of range`);
    }
    if (typeof e.retryable_default !== "boolean") errors.push(`${at}: retryable_default must be boolean`);
    if (!(typeof e.retryable === "boolean" || e.retryable === "variable")) {
      errors.push(`${at}: retryable must be boolean or "variable", got ${JSON.stringify(e.retryable)}`);
    } else if (typeof e.retryable === "boolean" && e.retryable !== e.retryable_default) {
      errors.push(`${at}: retryable ${e.retryable} != retryable_default ${e.retryable_default}`);
    }
    if (!e.meaning || typeof e.meaning !== "string") errors.push(`${at}: meaning required`);
    if (!e.introduced) errors.push(`${at}: introduced required`);
    if (!["active", "deprecated"].includes(e.status)) errors.push(`${at}: status must be active|deprecated, got ${e.status}`);
    if (!Array.isArray(e.sources) || e.sources.length === 0) errors.push(`${at}: sources required`);
  }
  return errors;
}

export function checkOccurrences(occurrences, registry) {
  const errors = [], warnings = [];
  const byCode = new Map((registry.codes ?? []).map((e) => [e.code, e]));
  const byName = new Map();
  for (const e of registry.codes ?? []) {
    if (!byName.has(e.name)) byName.set(e.name, []);
    byName.get(e.name).push(e.code);
  }
  const falsePositives = new Set((registry.false_positives_excluded ?? []).map((e) => e.code));
  const legacy = new Set((registry.legacy_nonconforming ?? []).map((e) => e.code));
  const observed = new Set();
  for (const o of occurrences) {
    const at = `${o.file}:${o.line} (${o.kind})`;
    if (falsePositives.has(o.code)) continue;
    if (legacy.has(o.code)) {
      warnings.push(`${at}: legacy non-conforming code ${o.code} (see registry legacy_nonconforming)`);
      continue;
    }
    if (!CATEGORIES.includes(o.category)) {
      errors.push(`${at}: ${o.code} uses category "${o.category}", not in schemas/error.schema.json enum`);
      continue;
    }
    if (byCode.has(o.code)) { observed.add(o.code); continue; }
    const sameName = byName.get(o.name) ?? [];
    if (sameName.length) {
      errors.push(`${at}: category mismatch: ${o.code} is not registered; name "${o.name}" is registered as ${sameName.join(", ")}`);
    } else {
      errors.push(`${at}: unregistered error code ${o.code} — register it in spec/error-registry.json (spec/ERROR-REGISTRY.md §2) or fix the code`);
    }
  }
  for (const e of registry.codes ?? []) {
    if (e.status === "active" && !observed.has(e.code)) {
      warnings.push(`registry: ${e.code} is active but never observed in repo scan (stale, example-only, or shorthand-only?)`);
    }
  }
  return { errors, warnings, observedCount: observed.size };
}

export function collectFiles(root) {
  const files = [];
  (function walk(dir) {
    for (const e of readdirSync(dir, { withFileTypes: true })) {
      if (SKIP_DIRS.has(e.name)) continue;
      const p = join(dir, e.name);
      if (e.isDirectory()) walk(p);
      else if (SCAN_EXT.test(e.name)) {
        const rel = relative(root, p);
        if (!SKIP_FILES.has(rel)) files.push({ path: p, rel });
      }
    }
  })(root);
  return files.sort((a, b) => a.rel.localeCompare(b.rel));
}

export function runCheck(root) {
  const registry = JSON.parse(readFileSync(join(root, "spec/error-registry.json"), "utf8"));
  let schemaCategories = CATEGORIES;
  try {
    const schema = JSON.parse(readFileSync(join(root, "schemas/error.schema.json"), "utf8"));
    schemaCategories = schema.properties.category.enum;
  } catch { /* fall back to built-in list */ }
  const errors = validateRegistry(registry, schemaCategories);
  const occurrences = [];
  const files = collectFiles(root);
  for (const f of files) {
    for (const o of scanText(readFileSync(f.path, "utf8"), f.rel)) {
      occurrences.push({ ...o, file: f.rel });
    }
  }
  const res = checkOccurrences(occurrences, registry);
  return {
    errors: [...errors, ...res.errors],
    warnings: res.warnings,
    stats: {
      filesScanned: files.length,
      occurrences: occurrences.length,
      registered: registry.codes.length,
      observedRegistered: res.observedCount,
    },
  };
}

const isMain = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const args = process.argv.slice(2);
  const rootIdx = args.indexOf("--root");
  const root = rootIdx >= 0 ? resolve(args[rootIdx + 1])
    : resolve(fileURLToPath(new URL("..", import.meta.url)));
  const quiet = args.includes("--quiet");
  const { errors, warnings, stats } = runCheck(root);
  if (!quiet) for (const w of warnings) console.log(`warn  ${w}`);
  for (const e of errors) console.error(`ERROR ${e}`);
  console.log(
    `error-registry: ${stats.registered} registered codes, ${stats.observedRegistered} observed, ` +
    `${stats.occurrences} occurrences in ${stats.filesScanned} files, ` +
    `${warnings.length} warning(s), ${errors.length} error(s)`);
  process.exit(errors.length ? 1 : 0);
}
