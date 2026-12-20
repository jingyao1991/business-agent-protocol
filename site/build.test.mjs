#!/usr/bin/env node
// Tests for site/build.mjs llms.txt handling (cycle 4): the served
// llms.txt must not carry repo-relative links that 404 in site/dist, and
// a dead source link must fail the build.
// Run: node site/build.test.mjs
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { rewriteLlmsTxt } from "./build.mjs";

const siteDir = dirname(fileURLToPath(import.meta.url));
const root = join(siteDir, "..");
let passed = 0;
const check = (name, fn) => { fn(); passed++; console.log(`  PASS  ${name}`); };

check("converted pages become relative .html links", () => {
  const { text, broken } = rewriteLlmsTxt(
    "- [Core](spec/CORE.md)\n- [README](README.md)\n- [Kit](kit/SKILL.md)\n");
  assert.deepEqual(broken, []);
  assert.match(text, /\(\.\/spec\/core\.html\)/);
  assert.match(text, /\(\.\/overview\.html\)/);
  assert.match(text, /\(\.\/kit\.html\)/);
});

check("unconverted docs, code, and directories become GitHub URLs", () => {
  const { text, broken } = rewriteLlmsTxt(
    "- [Grants](spec/GRANTS-AND-REVOCATION.md)\n- [schemas/](schemas/)\n- [Manifest](docs/MANIFEST.md)\n");
  assert.deepEqual(broken, []);
  assert.match(text, /github\.com\/jingyao1991\/business-agent-protocol\/blob\/main\/spec\/GRANTS-AND-REVOCATION\.md/);
  assert.match(text, /github\.com\/jingyao1991\/business-agent-protocol\/tree\/main\/schemas\//);
  assert.match(text, /blob\/main\/docs\/MANIFEST\.md/);
});

check("external and anchor links pass through", () => {
  const src = "- [x](https://example.com/a)\n- [y](#section)\n";
  const { text, broken } = rewriteLlmsTxt(src);
  assert.equal(text, src);
  assert.deepEqual(broken, []);
});

check("dead source link is reported broken (build must fail)", () => {
  const { broken } = rewriteLlmsTxt("- [gone](spec/NO-SUCH-DOC.md)\n- [esc](../outside.md)\n");
  assert.equal(broken.length, 2);
  assert.match(broken[0], /NO-SUCH-DOC/);
});

check("real llms.txt rewrites with no broken links and no repo-relative .md links", () => {
  const src = readFileSync(join(root, "llms.txt"), "utf8");
  const { text, broken } = rewriteLlmsTxt(src);
  assert.deepEqual(broken, []);
  assert.ok(!/\]\((?!https?:|\.\/)[^)]*\.md\)/.test(text),
    "no unrewritten repo-relative markdown links remain");
  assert.ok(!/\]\((schemas|reference|conformance|examples|sdk|gateway|adapters|registry|research)\//.test(text),
    "no unrewritten directory links remain");
});

check("full build serves a llms.txt whose relative links all resolve in dist", () => {
  execFileSync("node", [join(siteDir, "build.mjs")], { stdio: "pipe" });
  const dist = join(siteDir, "dist");
  const llms = readFileSync(join(dist, "llms.txt"), "utf8");
  let relative = 0;
  for (const m of llms.matchAll(/\[[^\]]+\]\(([^)\s]+)\)/g)) {
    const href = m[1];
    if (/^[a-z][a-z0-9+.-]*:/i.test(href)) continue;
    relative++;
    const target = resolve(dist, href.split("#")[0]);
    assert.ok(existsSync(target), `${href} resolves in dist`);
  }
  assert.ok(relative >= 5, `expected several relative llms links, got ${relative}`);
});

console.log(`\nAll ${passed} site build checks passed.`);
