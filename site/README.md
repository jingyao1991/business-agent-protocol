# Merchant Agent Protocol docs site

Zero-dependency static site generated from the repository's Markdown
(README, `spec/*.md`, the appointments profile, implementation kit, adapter /
conformance / registry READMEs, governance, security, contributing).

## Build locally

```bash
node site/build.mjs        # writes site/dist/ (gitignored)
npx serve site/dist        # or any static file server
```

No install step and no dependencies — Node 18+ builtins only. The build
fails if any generated internal link or `#anchor` does not resolve. Links to
repository files that are not converted to pages (schemas, examples, code)
point at GitHub.

The output includes a landing page (`index.html`), grouped sidebar
navigation, light/dark themes, a simple client-side search over
`search-index.json`, and the repository-root `llms.txt` with its repo-relative links rewritten
for serving (converted pages → relative `.html`, everything else → GitHub;
a dead llms.txt source link fails the build — `node site/build.test.mjs`).

## Deploy (GitHub Pages)

`.github/workflows/pages.yml` builds and deploys `site/dist/` on every push
to `main` (and on manual dispatch).

**One-time maintainer step:** in the repository settings, go to
**Settings → Pages** and set **Build and deployment → Source** to
**GitHub Actions**. Until that is enabled, the workflow's deploy step will
fail even though the build succeeds.
