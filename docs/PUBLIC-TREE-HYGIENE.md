# Public-tree hygiene — inventory and decisions needed before announce

Audit date: 2026-12-20 (adversarial cycle 5, track D). Scope: local tree
at `~/workspace/merchant-agent-protocol/`. This audit did **not** verify
GitHub state (no push, no remote check).

> **Urgency flag.** Parent context says this tree may already be public
> at ~100 commits. If so, everything below marked "remove / move
> private" may already be published, and deleting files in a new commit
> does **not** unpublish them: they remain in git history, forks, and
> caches. Real remediation then is a Jing decision among: (a) accept
> publication (most items are embarrassing-at-worst, not dangerous —
> see secret scan), (b) history rewrite + force-push (breaks clones,
> still doesn't recall forks/caches), or (c) move the project to a
> fresh repo. Decide before announce, not after. Also note: this file
> itself inventories private material — committing it to a public repo
> advertises what was private. Keep it private or trim it first
> (Jing decision).

> **`.gitignore` is not a privacy control.** It only stops *untracked*
> files from being added accidentally. Anything already committed stays
> public until history is rewritten. Current root `.gitignore` covers
> key material and `.env*` well, but does **not** cover
> `docs/design-partners/`, `docs/announce/`, `__pycache__/`,
> `node_modules/`, or a root `dist/` (`site/.gitignore` covers
> `site/dist/` only). Several files below explicitly say "do not push"
> while sitting in the tree with no gitignore protection — that is the
> single most likely accidental-publication path.

## Secret / personal-data scan (2026-12-20, local tree excl. `site/dist/`)

Pattern grep over all text files; counts and locations only, no values
printed. Binary PDF excluded from text patterns (see its row below).

| Pattern | Hits | Assessment |
|---|---|---|
| Private-key block header | 1 (`tools/compile_manifest.test.mjs`) | Test fixture: header-only string used to prove the compiler rejects private keys. Not key material. |
| Password/secret/api-key assignment with literal | 1 (`conformance/event-subscriptions.mjs`) | Dummy subscription secret inside a self-test harness. Not a real credential; still, name it obviously-fake if the harness is ever copied. |
| AWS access key / GitHub token / `sk-` key / bearer literal | 0 / 0 / 0 / 0 | Clean. |
| `"private_key"`-style JSON fields | 0 | Clean; compiler also rejects these in manifests. |
| Key-like filenames (`*.pem`, `*.key`, `id_*`, `.env*`, …) | 0 | Clean; `.gitignore` seatbelt present. |
| Email addresses | 14 in 11 files | All example domains (`*.example.com`, `shop.example`, `example.com`) in examples/tests. No personal emails found. |
| US phone numbers | 0 | Clean. |
| "Do not push / private draft / not submitted / not posted / nobody contacted" markers | 16 in 11 files | See inventory — the risk in this tree is strategy/outreach disclosure, not secrets. |

Caveat: pattern grep is not a real secret scanner. Before announce,
run one (e.g. gitleaks/trufflehog) over full history, not just the
working tree — history is what a public repo exposes.

## Inventory

Recommendation key: **keep** = fine public · **remove** = delete from
public tree · **gitignore** = keep locally, never commit ·
**move private** = private repo/notes · **Jing decision** = either is
defensible, choose deliberately.

### P0 — should not be public; decide/remediate first

| Path | Why | Recommendation | Risk if published |
|---|---|---|---|
| `docs/design-partners/OUTREACH-LIST.md` | Self-labelled "PRIVATE DRAFT — DO NOT PUSH"; named target companies/pattern analysis; nobody contacted | **Move private + gitignore** (`docs/design-partners/`) | Targets learn they're targets and the pitch before outreach; competitors read the wedge map; looks like spam planning. Highest-risk file in tree. |
| `research/beauty-outreach.md` | Draft outreach tiers/pitch for named beauty brands; "no contact made" | **Move private + gitignore** | Same as above for beauty vertical; also contradicts appointments-first wedge publicly. |
| `docs/announce/` (blog, HN, X, LinkedIn, FAQ, checklist) | All "DRAFT — NOT POSTED"; checklist contains launch timing/response plan and "do not push" pointer to outreach list | **Move private** (or keep only after posting, as archive) | Launch posts readable before launch; HN/X drafts look astroturfed if discovered pre-post; checklist reveals timing strategy. |
| `docs/ANNOUNCE.md` | Draft launch post, linked from README repo map + `llms.txt` | **Jing decision**: keep as honest draft (it is well-hedged) or move private until posted; if removed, fix README/llms links | Low content risk; mainly duplicate-content/voice risk at launch. |
| `research/fundamentals-brief-2026-12-20.pdf` | Binary research brief that several docs cite as source of truth; authorship/licence to redistribute not stated in-repo | **Jing decision**: confirm right to publish; else move private and cite by title/date | Copyright/redistribution question; binary in history is permanent and unreviewable in diffs. |
| `docs/upstream/poppy-extension-proposal.md`, `docs/upstream/a2a-extension-proposal.md` | "DRAFT — NOT SUBMITTED, do not submit without approval"; uses `jingyao1991.github.io/merchant-agent-protocol` namespace whose domain control is unverified (BRIEF-COMPLIANCE C4) | **Jing decision**: public drafts are normal in standards work, but only after domain control is verified; else move private | Upstream communities find unsubmitted proposals via search before maintainers engage; namespace claim without proven control undermines credibility. |

### P1 — internal working material; public is a choice, not a default

| Path | Why | Recommendation | Risk if published |
|---|---|---|---|
| `docs/reviews/cycle-1.md` … `cycle-4*.md` (7 files) | Internal adversarial reviews: vulnerability classes found/fixed, remaining holes, harness counts | **Jing decision**: keeping them is a genuine transparency asset ("we attack our own draft"); scrub any not-yet-fixed exploitable detail first | Attackers get a map of historically weak areas; readers may mistake fixed issues for current ones. No secrets found in them. |
| `docs/WORKPLAN.md` | Internal commit-by-commit plan; names owner + agent workflow | **Move private** or trim to public roadmap | Low; reveals process/AI-assistance details and stale plans that read as commitments. |
| `docs/HARDENING-PLAN.md` | Gates A–D, "no broad announcement before Gate A", premature-area inventory | **Jing decision**: keep (honesty asset, supports Draft 0.1 framing) if gate status is current | If announce happens before gates pass, this doc is Exhibit A against the launch. Keep it accurate or private. |
| `docs/BRIEF-COMPLIANCE.md` | Line-by-line self-audit incl. "decisions needing Jing", domain-control gap | **Jing decision**: keep (strong honesty signal) — it is already linked from README/llms | Surfaces open decisions publicly; that is arguably the point. Low risk. |
| `research/adoption-strategy.md`, `research/market-landscape.md`, `research/pap-deep-dive.md` | Competitive/adoption strategy and third-party assessments (PAP partner counts, platform claims, dated 2026-12-19) | **Jing decision**: keep dated research (normal for open protocol) or move strategy private; re-verify third-party numbers before announce | Stale/unflattering claims about named third parties become quotable; strategy visible to the platforms it strategizes about. |
| `ROADMAP.md` | Dated synthesis; PAP numbers as of 2026-12-18 | **Keep** with dated-status banner (added cycle 5D) | Low once dated; undated it read as current fact. |
| This file, `docs/PUBLIC-TREE-HYGIENE.md` | Inventories the private material above | **Move private** or publish trimmed version | Advertises existence/location of outreach material. |

### P2 — build artifacts and local state

| Path | Why | Recommendation | Risk if published |
|---|---|---|---|
| `site/dist/` | Generated site; already covered by `site/.gitignore` | **Keep gitignored**; verify never force-added | Stale generated HTML diverging from source. Low. |
| `tools/__pycache__/`, `sdk/python/**/__pycache__/` | Python bytecode, present locally, **not** gitignored | **Gitignore** (`__pycache__/`, `*.pyc`) | Noise; bytecode can embed local paths. Low. |
| `node_modules/` (none present now) | A2A SDK interop installs into /tmp by design, but a stray local install is plausible | **Gitignore** pre-emptively | Repo bloat; accidental dependency vendoring. Low. |
| Example/test fixtures with example emails, dummy secrets | `examples/*.example.json`, harness literals (scan above) | **Keep** — clearly example-domain/dummy | Secret scanners will flag the two literals; expect false-positive triage. |

### Keep public (no action)

`README.md`, `llms.txt`, `spec/`, `schemas/`, `conformance/`, `kit/`,
`sdk/`, `reference/`, `examples/` (incl. independent seller),
`adapters/`, `gateway/`, `registry/`, `payments/` (mock provider —
labelled simulated), `profiles/`, `tools/`, `site/` source,
`GOVERNANCE.md`, `SECURITY.md`, `CONTRIBUTING.md`,
`CODE_OF_CONDUCT.md`, `LICENSE`, `.github/`,
`docs/CONFORMANCE-BY-BINDING.md`, `docs/MANIFEST.md`,
`docs/GATEWAY.md`, `docs/KEY-CUSTODY.md`, `docs/WATCHLIST.md`.
Notes: the docs site (`site/build.mjs` page manifest) already excludes
announce/reviews/design-partners/research — good; but README/`llms.txt`
links to `docs/ANNOUNCE.md` and `docs/BRIEF-COMPLIANCE.md` resolve to
GitHub, so repo visibility, not site visibility, is the exposure.
`SECURITY.md`/`CONTRIBUTING.md` were outside cycle-5D claim scope;
spot-check showed Draft 0.1 / no-adopters wording present.

## Recommended sequence (Jing decisions in bold)

1. **Confirm whether the repo is already public** and what history
   contains (this audit could not). If public with P0 files in
   history: **accept vs history-rewrite vs fresh repo** — before
   announce, while audience is smallest.
2. Move P0 material private; add gitignore entries for
   `docs/design-partners/`, `docs/announce/` (if kept locally),
   `__pycache__/`, `node_modules/`. Remember gitignore does not
   untrack already-committed files (`git rm --cached` + history
   decision still needed).
3. **Decide P1 transparency posture** (reviews/hardening/brief-audit/
   research): publish-as-honesty-asset is defensible and consistent
   with the Draft 0.1 framing — but choose it, don't drift into it.
4. Verify `jingyao1991.github.io/merchant-agent-protocol` domain control before upstream
   proposals or namespace claims go public (BRIEF-COMPLIANCE C4).
5. Run a real secret scanner over full history; re-run the claims
   audit (test counts decay — see docs/announce/checklist.md).
