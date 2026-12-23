#!/usr/bin/env node
// Release-readiness guard for the two SDKs (docs/PUBLISHING.md).
// Read-only: publishes nothing, contacts no registry. Fails loudly on
// version/name/metadata drift so a manual release dispatch cannot ship
// mismatched bits. Run by .github/workflows/release.yml and CI.
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p) => readFileSync(join(root, p), "utf8");
let failures = 0;
const check = (label, ok, detail = "") => {
  console.log(`${ok ? "PASS" : "FAIL"}  ${label}${detail ? ` (${detail})` : ""}`);
  if (!ok) failures++;
};

const pkg = JSON.parse(read("sdk/typescript/package.json"));
const pyInit = read("sdk/python/src/merchant_agent_protocol/__init__.py");
const pyVersion = pyInit.match(/__version__\s*=\s*"([^"]+)"/)?.[1];
// Active TOML only: commented author templates must not trip the scan.
const pyproject = read("sdk/python/pyproject.toml")
  .split("\n")
  .filter((line) => !line.trimStart().startsWith("#"))
  .join("\n");
const workflow = read(".github/workflows/release.yml")
  .split("\n")
  .filter((line) => !line.trimStart().startsWith("#"))
  .join("\n");

check("npm package name", pkg.name === "@merchant-agent-protocol/sdk", pkg.name);
check(
  "PyPI project name",
  /^name\s*=\s*"merchant-agent-protocol"$/m.test(pyproject),
);
check(
  "lockstep versions",
  pkg.version === pyVersion,
  `npm ${pkg.version} / python ${pyVersion}`,
);
check(
  "semver shape",
  /^\d+\.\d+\.\d+$/.test(pkg.version ?? ""),
  pkg.version,
);
if (process.env.CONFIRM_VERSION) {
  check(
    "confirm_version matches SDKs",
    process.env.CONFIRM_VERSION === pkg.version,
    process.env.CONFIRM_VERSION,
  );
}
check(
  "npm publishConfig.access is public (scoped-package footgun)",
  pkg.publishConfig?.access === "public",
);
check(
  "npm files allowlist is dist/README/LICENSE only",
  JSON.stringify(pkg.files) === JSON.stringify(["dist", "README.md", "LICENSE"]),
  (pkg.files ?? []).join(","),
);
check(
  "npm repository URL matches provenance identity",
  pkg.repository?.url ===
    "git+https://github.com/jingyao1991/merchant-agent-protocol.git",
);
check(
  "python version stays dynamic (single-sourced)",
  /dynamic\s*=\s*\["version"\]/.test(pyproject) &&
    // [tool.setuptools.dynamic] legitimately has version = { attr = ... };
    // a static [project] version would be a plain string assignment.
    !/^version\s*=\s*"/m.test(pyproject),
);
// Placeholder identity must never ship: either author metadata is absent
// (maintainer decision pending, docs/PUBLISHING.md section 1) or it is a
// real value with no template markers.
const metadataText = `${JSON.stringify(pkg)}\n${pyproject}`;
check(
  "no placeholder author/maintainer metadata",
  !/TODO|PLACEHOLDER|<[^>]+@[^>]+>|example\.(com|org)/i.test(metadataText),
);
check(
  "release workflow is manual-dispatch only",
  workflow.includes("workflow_dispatch:") &&
    !/^\s{2}(push|pull_request|release):/m.test(workflow),
);
check(
  "release workflow defaults to dry-run",
  /default:\s*dry-run/.test(workflow),
);
check(
  "release workflow uses no stored registry token",
  !/NPM_TOKEN|NODE_AUTH_TOKEN|PYPI_API_TOKEN|secrets\./.test(workflow),
);
for (const env of ["testpypi", "pypi", "npm"]) {
  check(
    `release workflow has ${env} environment`,
    new RegExp(`name:\\s*${env}\\b`).test(workflow),
  );
}
check(
  "OIDC id-token: write is job-scoped (3 publish jobs)",
  (workflow.match(/id-token:\s*write/g) ?? []).length === 3,
);

console.log(
  failures === 0
    ? `\nRelease check OK: @merchant-agent-protocol/sdk + merchant-agent-protocol ${pkg.version} (unpublished; dry-run evidence in docs/PUBLISHING.md)`
    : `\n${failures} release check(s) FAILED`,
);
process.exit(failures === 0 ? 0 : 1);
