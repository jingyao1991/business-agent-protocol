# Publishing the SDKs — checklist (DO NOT PUBLISH YET)

Status: **nothing is published, and nothing should be published until Jing
explicitly approves a first release.** Draft 0.1 has zero adopters; the
packages below are *build-ready* so a first publish is a checklist
exercise, not an engineering project. This document is that checklist.

| Package | Registry | Name | Current version | Source |
|---|---|---|---|---|
| TypeScript SDK | npm | `@merchant-agent-protocol/sdk` | `0.1.0` | `sdk/typescript/` |
| Python SDK | PyPI | `merchant-agent-protocol` | `0.1.0` | `sdk/python/` |

Name availability was checked read-only on 2026-12-20 and re-checked
2026-12-22: npm org `merchant-agent-protocol`, npm
`@merchant-agent-protocol/sdk`, PyPI and TestPyPI
`merchant-agent-protocol` all returned 404 (unclaimed). **Unclaimed is
not reserved** — re-check immediately before publishing, and note the
npm name is *scoped*, so it additionally requires creating the
`merchant-agent-protocol` organization on npm (below). 404 is not
trademark clearance.

## 0. Release gates (all must be true before any publish)

- [ ] Jing explicitly approves publishing (this doc alone is not approval).
- [ ] The hardening gates in `docs/HARDENING-PLAN.md` / announce plan are
      met for a public SDK release; announce drafts are ready to go out
      with (not after) the packages.
- [ ] Full test suites green from a clean checkout: TS lifecycle test,
      TS dist smoke test, Python SDK test, conformance harness.
- [ ] No secrets in either tarball (inspect contents, §4–§5; signing-key
      material must never be in a package — see `docs/KEY-CUSTODY.md`).
- [ ] Versions in both SDKs bumped together (§3) and a git tag prepared.

## 1. Accounts Jing must create (cannot be delegated)

### npm

- [ ] npm account for Jing with **2FA enabled** (auth-and-writes).
- [ ] Create the **`merchant-agent-protocol` organization** on npm
      (free orgs can publish public packages). Without the org, the
      scoped name `@merchant-agent-protocol/sdk` cannot be published.
      Decide the fallback if the org name is taken (e.g. an unscoped
      name) *before* announcing anything.
- [ ] Confirm the package will be **public**: `publishConfig.access` is
      already `"public"` in `sdk/typescript/package.json` (scoped
      packages default to restricted — this is the classic footgun).
- [ ] **First npm publish is manual — trusted publishing cannot do
      it.** npm only lets you attach a trusted publisher to a package
      that already exists, so OIDC cannot perform the first publish.
      Jing picks one of two sequences (decision needed, §7):
      (i) manually publish the real `0.1.0` with 2FA
      (`npm publish --access public`, no provenance attestation for
      that version), then configure the trusted publisher so
      `0.1.1`+ publish from CI with provenance; or
      (ii) manually publish a placeholder `0.0.0` to create the
      package, configure the trusted publisher, then publish the real
      `0.1.0` from CI with provenance (placeholder version stays on
      the registry; deprecate it). Either way, never use a long-lived
      npm token in CI; after configuring trust, set publishing access
      to require 2FA / disallow tokens.
- [ ] Trusted-publisher fields (exact match required): provider
      GitHub Actions, owner `jingyao1991`, repository
      `merchant-agent-protocol`, workflow filename `release.yml`,
      environment `npm`, allowed action **Allow `npm publish`**
      (direct publish, not staged-only). The workflow filename is
      part of the identity: renaming `release.yml` breaks publishing
      until the npm-side config is updated.

### PyPI

- [ ] PyPI account for Jing with **2FA enabled**; same for TestPyPI
      (separate account/database) for the rehearsal in §5.
- [ ] Configure a **pending trusted publisher** (OIDC) before the
      project exists — unlike npm, PyPI supports this and the first
      OIDC publish both claims the name and converts it to a normal
      publisher. Exact fields, on PyPI *and* separately on TestPyPI:
      project `merchant-agent-protocol`, owner `jingyao1991`,
      repository `merchant-agent-protocol`, workflow `release.yml`,
      environment `pypi` (TestPyPI: `testpypi`). All five must match
      the run's OIDC claims exactly or the exchange fails closed.
- [ ] Create the GitHub **environments** `pypi`, `testpypi`, `npm`
      (repo Settings → Environments): required reviewer = Jing on
      each (a second human gate after workflow dispatch), deployment
      rules: `pypi`/`npm` only tags `sdk-v*`, `testpypi` only branch
      `main`. No secrets or variables go in them; the environment
      name is part of the trusted-publisher identity.
- [ ] Decide author identity (§7). It is intentionally absent from
      both packages until Jing picks; commented templates live in
      `sdk/python/pyproject.toml`, npm snippets in §7. Whatever ships
      in `0.1.0` metadata is permanent for that version.

## 2. What "ready" already means in this repo

- **TypeScript** (`sdk/typescript/`): `npm run build` compiles
  `src/*.ts` with strict `tsc` (exact-pinned devDependencies:
  `typescript`, `@types/node`; runtime stays zero-dependency) to
  `dist/` — ES2022 ESM JavaScript + `.d.ts`, usable on **Node ≥ 18**
  (`engines`), no type stripping required. `main`/`types`/`exports`
  point at `dist/`; `files` ships only `dist/`, `README.md`, `LICENSE`.
  `prepack` and `prepublishOnly` rebuild (and `prepublishOnly` also
  runs the dist smoke test), so a stale or missing `dist/` cannot be
  published. `dist/` and `node_modules/` are gitignored. There is no
  committed lockfile (repo convention); the build toolchain is pinned
  exactly in `devDependencies` instead — revisit if CI publishing
  wants `npm ci`.
- **Release workflow** (`.github/workflows/release.yml`, prepared
  2026-12-22): manual `workflow_dispatch` only, defaults to
  `dry-run` (build + test + inspect, publishes nothing), `testpypi`
  is a Python-only rehearsal, `production` refuses to run unless
  dispatched from the `sdk-v<confirm_version>` tag and
  `confirm_version` matches both SDKs (`tools/check_release.mjs`,
  also wired into CI). Publish jobs are the only jobs with
  `id-token: write`; no registry token secret exists. **Push note:**
  like `ci.yml`, this workflow file must go to GitHub via the web UI
  — the Muse GitHub App installation lacks `workflows` permission,
  so connector pushes of `.github/workflows/*` are rejected.
- **Python** (`sdk/python/`): `pyproject.toml` (setuptools, PEP 639
  license expression, classifiers, `py.typed`) builds an sdist + wheel;
  version is single-sourced from
  `merchant_agent_protocol.__version__`. `MANIFEST.in` keeps the sdist
  to sources + README + LICENSE + tests. Stdlib-only at runtime;
  `cryptography` stays an optional extra.

## 3. Versioning policy

- Both SDKs version **in lockstep** with each other (same `x.y.z`),
  starting at `0.1.0` for Draft 0.1 of the protocol. SDK version is
  *not* the protocol version (`merchant_agent_protocol_version: "0.1"` on the wire), but
  while pre-1.0, keep them obviously aligned.
- Pre-1.0 semver: breaking API/protocol changes bump **minor**
  (`0.1.0` → `0.2.0`), fixes bump patch. Nothing is stable until 1.0;
  say so in the README/announce.
- Bump procedure: `sdk/typescript/package.json` `version` **and**
  `sdk/python/src/merchant_agent_protocol/__init__.py` `__version__`
  (Python packaging reads it from there — do not add a version back to
  `pyproject.toml`). Update both READMEs if they mention the version.
- Tag the release commit `sdk-vX.Y.Z` (one tag for both SDKs) and
  write release notes listing protocol/spec changes since the last tag.
- **A published version number is burned forever** on both registries,
  even if yanked/unpublished. Never re-upload different bits under the
  same version; bump patch and publish again.

## 4. TypeScript: dry-run, then publish

Dry-run (safe, repeatable, publishes nothing):

```bash
cd sdk/typescript
npm install                 # devDeps: pinned typescript + @types/node
npm test                    # lifecycle test (needs Node >= 22.6 for .ts source)
npm run test:dist           # build + plain-Node import smoke test of dist/
npm pack --dry-run          # prepack rebuilds; inspect the file list
```

Verify the dry-run tarball contains exactly: `package.json`, `README.md`,
`LICENSE`, and `dist/*.js` + `dist/*.d.ts` (15 files at 0.1.0: 6 dist modules x .js+.d.ts, plus the three) — no
`src/`, no `test/`, no keys, no `.env`. Then smoke-test the real
tarball the way a consumer would:

```bash
npm pack                    # writes merchant-agent-protocol-sdk-X.Y.Z.tgz
mkdir /tmp/merchant-agent-protocol-consumer && cd /tmp/merchant-agent-protocol-consumer && npm init -y
npm install /path/to/merchant-agent-protocol-sdk-X.Y.Z.tgz
node -e "import('@merchant-agent-protocol/sdk').then(m => console.log(Object.keys(m)))"
# and, with a TypeScript consumer, tsc --noEmit a file importing the types
```

Publish (only after §0–§1): first publish manually per §1 sequence
(i) or (ii); subsequent publishes by dispatching `release.yml` with
`target=production` from the `sdk-vX.Y.Z` tag, which runs
`npm publish <tarball> --access public --provenance` under OIDC
(npm >= 11.5.1; the workflow upgrades npm first). Provenance attaches
a signed attestation linking the package to this repo + workflow and
cannot be produced from a laptop publish. No `NODE_AUTH_TOKEN` may be
set in the publish job: a leftover token silently wins over OIDC.

## 5. Python: dry-run, then publish

Dry-run (safe, repeatable, publishes nothing):

```bash
cd sdk/python
python3 -m venv /tmp/merchant-agent-protocol-pub-venv
/tmp/merchant-agent-protocol-pub-venv/bin/pip install build twine
/tmp/merchant-agent-protocol-pub-venv/bin/python -m build        # sdist + wheel into dist/
/tmp/merchant-agent-protocol-pub-venv/bin/twine check dist/*     # must PASS for both
python3 tests/test_sdk.py                    # from repo root, as in CI
```

Inspect contents before trusting them: the wheel should contain only
`merchant_agent_protocol/{__init__,canonical,client,ed25519,signing}.py`,
`py.typed`, and `dist-info/` (incl. `licenses/LICENSE`); the sdist adds
`README.md`, `LICENSE`, `pyproject.toml`, `MANIFEST.in`, `tests/`.
No `__pycache__`, no keys. Smoke-test the wheel in a clean venv:

```bash
/tmp/merchant-agent-protocol-pub-venv/bin/pip install --force-reinstall dist/merchant_agent_protocol-X.Y.Z-py3-none-any.whl
/tmp/merchant-agent-protocol-pub-venv/bin/python -c "import merchant_agent_protocol as b; print(b.__version__)"
```

Rehearse on **TestPyPI** first by dispatching `release.yml` with
`target=testpypi`, `components=python-only` from `main`, then install
from TestPyPI in a clean venv. Only then dispatch `target=production`
from the tag. Both use `pypa/gh-action-pypi-publish` with
`id-token: write` (no stored token) and produce PyPI attestations.
Manual `twine upload` is a fallback only, with a project-scoped token
created for the occasion and revoked after.

## 6. After publishing

- [ ] Verify from a clean machine/venv: `npm install
      @merchant-agent-protocol/sdk` and `pip install
      merchant-agent-protocol`, import both, run the quickstarts.
- [ ] Check registry pages render the README, license (Apache-2.0),
      homepage/repository links, and (npm) the provenance badge.
- [ ] Push the `sdk-vX.Y.Z` tag; publish release notes; only then send
      the announce drafts.
- [ ] If something is wrong: npm unpublish is only possible within
      72 hours and is discouraged (prefer deprecate + patch release);
      PyPI cannot delete/replace files — **yank** the release and
      publish a fixed patch version. Either way the version number
      stays burned (§3).
- [ ] Record the published versions, tarball hashes, and workflow run
      links in the release notes so provenance can be audited later.

## 7. Decisions Jing owns (prepared, not made)

1. **Author identity** for both packages (absent today):
   - **A. GitHub identity, no personal email** — Python
     `authors = [{ name = "jingyao1991" }]` (template commented in
     `pyproject.toml`); npm `"author": { "name": "jingyao1991",
     "url": "https://github.com/jingyao1991" }`. Least disclosure;
     contact path is GitHub issues.
   - **B. Personal name + email** Jing supplies at publish time —
     most conventional for a standard-seeking project, but the email
     is public on both registry pages permanently.
   - **C. Project identity** — `Merchant Agent Protocol
     contributors`, no person. Clean if governance later moves to an
     org; weaker personal accountability signal for reviewers.
   Recommendation: A for `0.1.0` (reversible in later versions'
   metadata), B only if Jing wants the standard personally signed.
2. **npm first-publish sequence** (§1): (i) manual real `0.1.0`, no
   provenance on that version; or (ii) manual placeholder `0.0.0`,
   then CI-published `0.1.0` with provenance. Recommendation: (ii)
   if provenance on the first real version matters for the reviewer
   story, else (i) for simplicity. Note (ii) leaves a deprecated
   `0.0.0` visible forever.
3. **Explicit first-publish approval** itself (§0). Nothing in this
   repo, the release workflow, or a dry-run constitutes it.

## 8. Dry-run evidence (2026-12-22, cycle 19, same-author)

Re-run after any metadata change; hashes of rebuilt artifacts are not
release hashes and are recorded in the release notes at publish time.

- `node tools/check_release.mjs`: all checks PASS (lockstep 0.1.0,
  names, public access, files allowlist, no placeholder identity,
  manual-only OIDC workflow shape).
- npm: `npm pack --dry-run` → `@merchant-agent-protocol/sdk@0.1.0`,
  15 files, 33,263 B tarball / 114,559 B unpacked, exactly
  `package.json` + `README.md` + `LICENSE` + `dist/*.{js,d.ts}`;
  no `src/`, `test/`, `node_modules/`, keys, or `.env`. Real tarball
  installed into a clean consumer project: import OK, 28 exports.
- Python: `python -m build` → wheel 33 KB + sdist 40 KB;
  `twine check` PASSED for both. Wheel contains only
  `merchant_agent_protocol/*.py` + `py.typed` + `dist-info/`
  (incl. `licenses/LICENSE`); sdist adds README/LICENSE/pyproject/
  MANIFEST/tests. No `__pycache__` or key material in either.
  Clean-venv installs of both wheel and sdist import as
  `merchant_agent_protocol` 0.1.0 (31 public names). Author fields
  are empty pending §7 decision 1 — expected, not a defect.
- Nothing was published, no accounts created, nobody contacted.
