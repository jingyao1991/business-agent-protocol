# Publishing the SDKs — checklist (DO NOT PUBLISH YET)

Status: **nothing is published, and nothing should be published until Jing
explicitly approves a first release.** Draft 0.1 has zero adopters; the
packages below are *build-ready* so a first publish is a checklist
exercise, not an engineering project. This document is that checklist.

| Package | Registry | Name | Current version | Source |
|---|---|---|---|---|
| TypeScript SDK | npm | `@merchant-agent-protocol/sdk` | `0.1.0` | `sdk/typescript/` |
| Python SDK | PyPI | `merchant-agent-protocol` | `0.1.0` | `sdk/python/` |

Name availability was checked read-only on 2026-12-20: both names
returned 404 (unclaimed) from their registries. **Unclaimed is not
reserved** — re-check immediately before publishing, and note the npm
name is *scoped*, so it additionally requires creating the
`merchant-agent-protocol` organization on npm (below).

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
- [ ] Prefer **trusted publishing / provenance from GitHub Actions**
      (OIDC, `id-token: write`) over a long-lived npm token. If a token
      is used at all, it must be a granular, package-scoped automation
      token stored only in the CI secret store — never in this repo,
      never in a chat.

### PyPI

- [ ] PyPI account for Jing with **2FA enabled**; same for TestPyPI
      (separate account/database) for the rehearsal in §5.
- [ ] Configure a **trusted publisher** (OIDC) for project
      `merchant-agent-protocol` bound to this GitHub repo + the release
      workflow + environment, so CI publishes without a stored API
      token. PyPI supports a *pending* trusted publisher before the
      project exists, which also claims the name on first publish.
- [ ] Decide the `authors`/`maintainers` metadata (name + email) to add
      to `sdk/python/pyproject.toml`; it is intentionally absent until
      Jing chooses what identity to publish under. Same decision for
      the npm `author` field.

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
`LICENSE`, and `dist/*.js` + `dist/*.d.ts` (13 files at 0.1.0) — no
`src/`, no `test/`, no keys, no `.env`. Then smoke-test the real
tarball the way a consumer would:

```bash
npm pack                    # writes merchant-agent-protocol-sdk-X.Y.Z.tgz
mkdir /tmp/merchant-agent-protocol-consumer && cd /tmp/merchant-agent-protocol-consumer && npm init -y
npm install /path/to/merchant-agent-protocol-sdk-X.Y.Z.tgz
node -e "import('@merchant-agent-protocol/sdk').then(m => console.log(Object.keys(m)))"
# and, with a TypeScript consumer, tsc --noEmit a file importing the types
```

Publish (only after §0–§1, from CI with OIDC where possible):

```bash
npm publish --access public --provenance   # --provenance requires CI/OIDC
```

`--provenance` attaches a signed build-provenance attestation linking
the package to this repo + workflow; it cannot be produced from a
laptop publish, which is one more reason to publish from GitHub Actions
with `permissions: id-token: write`. If publishing manually despite
that, drop `--provenance`, use 2FA, and record why in the release notes.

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
`merchant-agent-protocol/{__init__,canonical,client,ed25519,signing}.py`,
`py.typed`, and `dist-info/` (incl. `licenses/LICENSE`); the sdist adds
`README.md`, `LICENSE`, `pyproject.toml`, `MANIFEST.in`, `tests/`.
No `__pycache__`, no keys. Smoke-test the wheel in a clean venv:

```bash
/tmp/merchant-agent-protocol-pub-venv/bin/pip install --force-reinstall dist/merchant_agent_protocol-X.Y.Z-py3-none-any.whl
/tmp/merchant-agent-protocol-pub-venv/bin/python -c "import merchant_agent_protocol as b; print(b.__version__)"
```

Rehearse on **TestPyPI** first (`twine upload --repository testpypi
dist/*` with a TestPyPI token, or a TestPyPI trusted publisher), install
from there, and only then publish for real — preferably from GitHub
Actions via the trusted publisher (§1), which also produces PyPI
attestations automatically:

```bash
# CI: pypa/gh-action-pypi-publish with id-token: write (no stored token)
# Manual fallback only: twine upload dist/*
```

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
