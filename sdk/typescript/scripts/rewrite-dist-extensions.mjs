// Post-build: tsc's rewriteRelativeImportExtensions rewrites `.ts` -> `.js`
// in emitted JS but leaves `.ts` specifiers in emitted .d.ts files. Rewrite
// those too so dist/ is self-contained for any consumer toolchain (the
// published package ships dist/ only, no src/*.ts to resolve against).
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const dist = fileURLToPath(new URL("../dist/", import.meta.url));
for (const name of readdirSync(dist)) {
  if (!name.endsWith(".d.ts")) continue;
  const path = join(dist, name);
  const before = readFileSync(path, "utf8");
  const after = before.replace(/(from\s+["'])(\.\.?\/[^"']+)\.ts(["'])/g, "$1$2.js$3");
  if (after !== before) writeFileSync(path, after);
}
