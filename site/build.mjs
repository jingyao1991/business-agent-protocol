#!/usr/bin/env node
/**
 * Zero-dependency static docs-site generator for the Merchant Agent Protocol.
 *
 * Converts a curated set of repository Markdown files to HTML in site/dist/.
 * Run from anywhere:  node site/build.mjs
 * The build fails if any generated internal link (or #anchor) does not resolve,
 * including links in the served llms.txt (rewritten from repo-relative to
 * site/GitHub URLs; a dead source link fails the build).
 */
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, posix, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const SITE_DIR = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(SITE_DIR, "..");
const DIST = join(SITE_DIR, "dist");
const REPO = "https://github.com/jingyao1991/merchant-agent-protocol";

// ---------------------------------------------------------------------------
// Page manifest: source Markdown -> output HTML, grouped for the sidebar nav.
// ---------------------------------------------------------------------------
const PAGES = [
  { src: "README.md", out: "overview.html", group: "Start", label: "Overview" },
  { src: "spec/OVERVIEW.md", out: "spec/overview.html", group: "Specification", label: "Overview" },
  { src: "spec/CORE.md", out: "spec/core.html", group: "Specification", label: "Core specification" },
  { src: "spec/CORE-PROFILE.md", out: "spec/core-profile.html", group: "Specification", label: "Core Profile (minimal subset)" },
  { src: "spec/CANONICALIZATION.md", out: "spec/canonicalization.html", group: "Specification", label: "Canonicalization & signing" },
  { src: "spec/TRUST-AND-IDENTITY.md", out: "spec/trust-and-identity.html", group: "Specification", label: "Trust & identity" },
  { src: "spec/APPROVAL-UX.md", out: "spec/approval-ux.html", group: "Specification", label: "Approval UX" },
  { src: "spec/PAYMENTS-AND-LIABILITY.md", out: "spec/payments-and-liability.html", group: "Specification", label: "Payments & liability" },
  { src: "spec/EVENTS-AND-LIFECYCLE.md", out: "spec/events-and-lifecycle.html", group: "Specification", label: "Events & lifecycle" },
  { src: "spec/MULTIPARTY-AND-FAILURE.md", out: "spec/multiparty-and-failure.html", group: "Specification", label: "Multi-party & failure" },
  { src: "spec/DISCOVERY-AND-VERIFICATION.md", out: "spec/discovery-and-verification.html", group: "Specification", label: "Discovery & verification" },
  { src: "spec/PROFILES-AND-EXTENSIONS.md", out: "spec/profiles-and-extensions.html", group: "Specification", label: "Profiles & extensions" },
  { src: "spec/POSITIONING-VS-PAP.md", out: "spec/positioning-vs-pap.html", group: "Specification", label: "Positioning vs PAP" },
  { src: "profiles/appointments/README.md", out: "profiles/appointments.html", group: "Profiles", label: "Appointments / reservations" },
  { src: "kit/SKILL.md", out: "kit.html", group: "Build", label: "Implementation kit (agent skill)" },
  { src: "conformance/README.md", out: "conformance.html", group: "Build", label: "Conformance validator" },
  { src: "registry/README.md", out: "registry.html", group: "Build", label: "Verified registry" },
  { src: "docs/SANDBOX.md", out: "sandbox.html", group: "Build", label: "Design-partner sandbox" },
  { src: "docs/KNOWN-ISSUES.md", out: "known-issues.html", group: "Project", label: "Known issues" },
  { src: "adapters/pap/README.md", out: "adapters/pap.html", group: "Adapters", label: "PAP adapter" },
  { src: "adapters/mcp/README.md", out: "adapters/mcp.html", group: "Adapters", label: "MCP adapter" },
  { src: "GOVERNANCE.md", out: "governance.html", group: "Project", label: "Governance" },
  { src: "SECURITY.md", out: "security.html", group: "Project", label: "Security" },
  { src: "CONTRIBUTING.md", out: "contributing.html", group: "Project", label: "Contributing" },
];
const BY_SRC = new Map(PAGES.map((p) => [p.src, p]));

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------
const esc = (s) =>
  String(s).replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;");

function slugify(text, seen) {
  let slug = text
    .toLowerCase()
    .replace(/<[^>]+>/g, "")
    .replace(/[^\p{L}\p{N}\s\-_]/gu, "")
    .trim()
    .replace(/\s+/g, "-");
  if (!slug) slug = "section";
  let candidate = slug;
  let n = 1;
  while (seen.has(candidate)) candidate = `${slug}-${n++}`;
  seen.add(candidate);
  return candidate;
}

/** Strip Markdown formatting, for titles, descriptions, and the search index. */
function plainText(md) {
  return md
    .replace(/^---\n[\s\S]*?\n---\n/, "")
    .replace(/```[\s\S]*?```/g, " ")
    .replace(/!\[[^\]]*\]\([^)]*\)/g, " ")
    .replace(/\[([^\]]*)\]\([^)]*\)/g, "$1")
    .replace(/<((?:https?|mailto):[^>\s]+)>/g, "$1")
    .replace(/^[#>\s|*-]+/gm, " ")
    .replace(/[*_`~]/g, "")
    .replace(/\s+/g, " ")
    .trim();
}

/** Relative URL from one output file to another (both dist-relative, POSIX). */
function relUrl(fromOut, toOut) {
  const rel = posix.relative(posix.dirname(fromOut), toOut);
  return rel.startsWith(".") ? rel : `./${rel}`;
}

/**
 * Rewrite a Markdown link target for the generated site.
 * - #anchors and absolute URLs pass through.
 * - Links to converted pages become relative .html links.
 * - llms.txt is copied to the site root.
 * - Everything else (schemas, examples, code, directories) links to GitHub.
 */
function rewriteLink(href, page) {
  if (!href || href.startsWith("#") || /^[a-z][a-z0-9+.-]*:/i.test(href) || href.startsWith("//")) return href;
  const hashAt = href.indexOf("#");
  const pathPart = hashAt === -1 ? href : href.slice(0, hashAt);
  const anchor = hashAt === -1 ? "" : href.slice(hashAt);
  if (!pathPart) return href;
  let decoded;
  try {
    decoded = decodeURIComponent(pathPart);
  } catch {
    decoded = pathPart;
  }
  const target = posix.normalize(posix.join(posix.dirname(page.src), decoded));
  if (target === "llms.txt") return relUrl(page.out, "llms.txt") + anchor;
  const dest = BY_SRC.get(target);
  if (dest) return relUrl(page.out, dest.out) + anchor;
  const abs = join(ROOT, target);
  const isDir = decoded.endsWith("/") || (existsSync(abs) && statSync(abs).isDirectory());
  return `${REPO}/${isDir ? "tree" : "blob"}/main/${target}${anchor}`;
}

/**
 * Rewrite repo-root llms.txt for serving from the site root (cycle 4).
 * The source file uses repo-relative Markdown links, which resolve on
 * GitHub but 404 in site/dist (only converted pages are served). Links to
 * converted pages become relative .html links; everything else (schemas,
 * code, directories, unconverted docs) becomes an absolute GitHub URL.
 * A link whose target does not exist in the repo at all is reported in
 * `broken` so the build fails instead of shipping a dead link.
 */
export function rewriteLlmsTxt(text, exists = (target) => existsSync(join(ROOT, target))) {
  const page = { src: "llms.txt", out: "llms.txt" };
  const broken = [];
  const rewritten = text.replace(
    /\[([^\]]+)\]\(([^)\s]+)(\s+"[^"]*")?\)/g,
    (whole, label, href, title = "") => {
      if (!href || href.startsWith("#") || /^[a-z][a-z0-9+.-]*:/i.test(href) || href.startsWith("//"))
        return whole;
      const hashAt = href.indexOf("#");
      const pathPart = hashAt === -1 ? href : href.slice(0, hashAt);
      if (!pathPart) return whole;
      let decoded;
      try { decoded = decodeURIComponent(pathPart); } catch { decoded = pathPart; }
      const target = posix.normalize(decoded.replace(/\/$/, ""));
      if (target.startsWith("../") || target === ".." ||
          (!BY_SRC.has(target) && target !== "llms.txt" && !exists(target))) {
        broken.push(`llms.txt: ${href} -> no such file in repo`);
        return whole;
      }
      return `[${label}](${rewriteLink(href, page)}${title})`;
    },
  );
  return { text: rewritten, broken };
}

// ---------------------------------------------------------------------------
// Inline Markdown: code spans, images, links, autolinks, emphasis.
// Plain segments are HTML-escaped, so raw HTML / <placeholders> in the source
// render as text rather than markup.
// ---------------------------------------------------------------------------
function renderInline(text, page) {
  const pattern =
    /(`+)([\s\S]*?)\1|!\[([^\]]*)\]\(([^)\s]+)(?:\s+"[^"]*")?\)|\[([^\]]+)\]\(([^)\s]+)(?:\s+"[^"]*")?\)|<((?:https?|mailto):[^>\s]+)>|\*\*([^*]+)\*\*|__([^_]+)__|~~([^~]+)~~|\*([^*\n]+)\*|(?<![\w])_([^_\n]+)_(?![\w])/g;
  let html = "";
  let last = 0;
  for (const m of text.matchAll(pattern)) {
    html += esc(text.slice(last, m.index));
    if (m[2] !== undefined) {
      html += `<code>${esc(m[2].trim())}</code>`;
    } else if (m[3] !== undefined) {
      html += `<img src="${esc(rewriteLink(m[4], page))}" alt="${esc(m[3])}" loading="lazy">`;
    } else if (m[5] !== undefined) {
      html += `<a href="${esc(rewriteLink(m[6], page))}">${renderInline(m[5], page)}</a>`;
    } else if (m[7] !== undefined) {
      html += `<a href="${esc(m[7])}">${esc(m[7])}</a>`;
    } else if (m[8] !== undefined || m[9] !== undefined) {
      html += `<strong>${renderInline(m[8] ?? m[9], page)}</strong>`;
    } else if (m[10] !== undefined) {
      html += `<del>${renderInline(m[10], page)}</del>`;
    } else {
      html += `<em>${renderInline(m[11] ?? m[12], page)}</em>`;
    }
    last = m.index + m[0].length;
  }
  return html + esc(text.slice(last));
}

// ---------------------------------------------------------------------------
// Block Markdown: headings, paragraphs, lists, tables, quotes, code, rules.
// ---------------------------------------------------------------------------
const isTableSep = (line) => /^\s*\|?[\s:|-]+\|?\s*$/.test(line) && line.includes("-");
const splitRow = (line) =>
  line.trim().replace(/^\||\|$/g, "").split("|").map((c) => c.trim());
const listItem = (line) => line.match(/^(\s*)([-*+]|\d+[.)])\s+(.*)$/);

function renderList(lines, start, page, ctx) {
  const first = listItem(lines[start]);
  const baseIndent = first[1].length;
  const ordered = /\d/.test(first[2]);
  const startNum = ordered ? parseInt(first[2], 10) : 1;
  const items = [];
  let i = start;
  while (i < lines.length) {
    const m = listItem(lines[i]);
    if (!m || m[1].length !== baseIndent || /\d/.test(m[2]) !== ordered) break;
    const body = [m[3]];
    i++;
    // Continuation lines: indented content, nested lists, wrapped text.
    while (i < lines.length) {
      const line = lines[i];
      if (line.trim() === "") {
        // Blank line: list continues only if a same-level item follows.
        let j = i + 1;
        while (j < lines.length && lines[j].trim() === "") j++;
        const next = j < lines.length ? listItem(lines[j]) : null;
        if (next && next[1].length === baseIndent && /\d/.test(next[2]) === ordered) {
          i = j;
        }
        break;
      }
      const item = listItem(line);
      if (item && item[1].length === baseIndent && /\d/.test(item[2]) === ordered) break;
      const indent = line.match(/^\s*/)[0].length;
      if (indent > baseIndent || !item) {
        body.push(line.slice(Math.min(indent, baseIndent + 2)));
        i++;
      } else break;
    }
    items.push(body);
  }
  const rendered = items
    .map((body) => {
      // A body that is a single line renders inline; multi-line bodies may
      // contain nested lists / paragraphs, so run them through block parsing.
      const inner =
        body.length === 1
          ? renderInline(body[0], page)
          : renderBlocks(body, page, ctx).replace(/^<p>([\s\S]*?)<\/p>/, "$1");
      return `<li>${inner}</li>`;
    })
    .join("\n");
  const tag = ordered ? "ol" : "ul";
  const startAttr = ordered && startNum !== 1 ? ` start="${startNum}"` : "";
  return { html: `<${tag}${startAttr}>\n${rendered}\n</${tag}>`, next: i };
}

function renderBlocks(lines, page, ctx) {
  const out = [];
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (line.trim() === "") {
      i++;
      continue;
    }
    // Fenced code
    const fence = line.match(/^```(\S*)\s*$/);
    if (fence) {
      const buf = [];
      i++;
      while (i < lines.length && !/^```\s*$/.test(lines[i])) buf.push(lines[i++]);
      i++; // closing fence
      const lang = fence[1] ? ` class="language-${esc(fence[1])}"` : "";
      out.push(`<pre><code${lang}>${esc(buf.join("\n"))}\n</code></pre>`);
      continue;
    }
    // Heading (ATX)
    const heading = line.match(/^(#{1,6})\s+(.*?)\s*#*\s*$/);
    if (heading) {
      const level = heading[1].length;
      const text = plainText(heading[2]);
      const id = slugify(text, ctx.slugs);
      ctx.headings.push({ level, text, id });
      out.push(
        `<h${level} id="${id}"><a class="anchor" href="#${id}" aria-label="Link to this section">#</a>${renderInline(heading[2], page)}</h${level}>`,
      );
      i++;
      continue;
    }
    // Horizontal rule
    if (/^\s*(-{3,}|\*{3,}|_{3,})\s*$/.test(line)) {
      out.push("<hr>");
      i++;
      continue;
    }
    // Blockquote
    if (/^\s*>/.test(line)) {
      const buf = [];
      while (i < lines.length && (/^\s*>/.test(lines[i]) || (lines[i].trim() !== "" && buf.length && !listItem(lines[i])))) {
        buf.push(lines[i].replace(/^\s*>\s?/, ""));
        i++;
        if (i < lines.length && lines[i].trim() === "") break;
      }
      out.push(`<blockquote>\n${renderBlocks(buf, page, ctx)}\n</blockquote>`);
      continue;
    }
    // Table
    if (line.includes("|") && i + 1 < lines.length && isTableSep(lines[i + 1])) {
      const head = splitRow(line);
      const aligns = splitRow(lines[i + 1]).map((c) =>
        c.startsWith(":") && c.endsWith(":") ? "center" : c.endsWith(":") ? "right" : "left",
      );
      i += 2;
      const rows = [];
      while (i < lines.length && lines[i].includes("|") && lines[i].trim() !== "") {
        rows.push(splitRow(lines[i++]));
      }
      const cell = (tag, text, a) =>
        `<${tag}${a && a !== "left" ? ` style="text-align:${a}"` : ""}>${renderInline(text ?? "", page)}</${tag}>`;
      out.push(
        `<div class="table-wrap"><table><thead><tr>${head.map((h, k) => cell("th", h, aligns[k])).join("")}</tr></thead>` +
          `<tbody>${rows.map((r) => `<tr>${head.map((_, k) => cell("td", r[k], aligns[k])).join("")}</tr>`).join("")}</tbody></table></div>`,
      );
      continue;
    }
    // List
    if (listItem(line)) {
      const { html, next } = renderList(lines, i, page, ctx);
      out.push(html);
      i = next;
      continue;
    }
    // Paragraph (also catches setext headings)
    const buf = [line.trim()];
    i++;
    let setext = 0;
    while (i < lines.length && lines[i].trim() !== "") {
      if (/^=+\s*$/.test(lines[i])) { setext = 1; i++; break; }
      if (/^-+\s*$/.test(lines[i]) && buf.length === 1) { setext = 2; i++; break; }
      if (/^(#{1,6})\s/.test(lines[i]) || /^```/.test(lines[i]) || /^\s*>/.test(lines[i]) || listItem(lines[i])) break;
      if (lines[i].includes("|") && i + 1 < lines.length && isTableSep(lines[i + 1])) break;
      buf.push(lines[i].trim());
      i++;
    }
    const text = buf.join(" ");
    if (setext) {
      const id = slugify(plainText(text), ctx.slugs);
      ctx.headings.push({ level: setext, text: plainText(text), id });
      out.push(`<h${setext} id="${id}"><a class="anchor" href="#${id}" aria-label="Link to this section">#</a>${renderInline(text, page)}</h${setext}>`);
    } else {
      out.push(`<p>${renderInline(text, page)}</p>`);
    }
  }
  return out.join("\n");
}

function parseMarkdown(md, page) {
  const body = md.replace(/^---\n[\s\S]*?\n---\n/, ""); // YAML frontmatter (kit/SKILL.md)
  const ctx = { slugs: new Set(), headings: [] };
  const html = renderBlocks(body.split(/\r?\n/), page, ctx);
  const h1 = ctx.headings.find((h) => h.level === 1);
  const firstPara = body.split(/\n\s*\n/).map(plainText).find((t) => t.length > 40);
  return {
    html,
    headings: ctx.headings,
    title: h1?.text ?? page.label,
    description: (firstPara ?? "").slice(0, 200),
    text: plainText(body),
  };
}

// ---------------------------------------------------------------------------
// Assets (written to dist/assets/)
// ---------------------------------------------------------------------------
const CSS = `
:root{
  --bg:#ffffff;--surface:#f6f7f9;--surface-2:#eceef2;--text:#171a21;--muted:#5b6472;
  --border:#dde1e8;--accent:#2456c8;--accent-soft:#e7edfb;--code-bg:#f1f3f7;
  --hero-a:#12275e;--hero-b:#2456c8;--shadow:0 10px 30px rgba(18,30,60,.10);
  color-scheme:light;
}
:root[data-theme="dark"]{
  --bg:#101318;--surface:#171b22;--surface-2:#1f242e;--text:#e8ebf1;--muted:#9aa4b4;
  --border:#2a303c;--accent:#7ea4f2;--accent-soft:#1c2947;--code-bg:#171c25;
  --hero-a:#0a173a;--hero-b:#1b3f8f;--shadow:0 10px 30px rgba(0,0,0,.45);
  color-scheme:dark;
}
@media (prefers-color-scheme:dark){
  :root:not([data-theme="light"]){
    --bg:#101318;--surface:#171b22;--surface-2:#1f242e;--text:#e8ebf1;--muted:#9aa4b4;
    --border:#2a303c;--accent:#7ea4f2;--accent-soft:#1c2947;--code-bg:#171c25;
    --hero-a:#0a173a;--hero-b:#1b3f8f;--shadow:0 10px 30px rgba(0,0,0,.45);
    color-scheme:dark;
  }
}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{margin:0;background:var(--bg);color:var(--text);
  font:16px/1.65 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif}
a{color:var(--accent);text-decoration:none}
a:hover{text-decoration:underline}
code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.88em;
  background:var(--code-bg);padding:.12em .35em;border-radius:5px;overflow-wrap:anywhere}
pre{background:var(--code-bg);border:1px solid var(--border);border-radius:10px;
  padding:1rem 1.1rem;overflow-x:auto;line-height:1.5}
pre code{background:none;padding:0;font-size:.86rem;overflow-wrap:normal}
blockquote{margin:1.2rem 0;padding:.6rem 1.1rem;border-left:4px solid var(--accent);
  background:var(--accent-soft);border-radius:0 10px 10px 0}
blockquote p{margin:.4rem 0}
hr{border:none;border-top:1px solid var(--border);margin:2rem 0}
img{max-width:100%}
.table-wrap{overflow-x:auto;margin:1.2rem 0}
table{border-collapse:collapse;width:100%;font-size:.94rem}
th,td{border:1px solid var(--border);padding:.5rem .75rem;text-align:left;vertical-align:top}
th{background:var(--surface)}
tr:nth-child(even) td{background:var(--surface)}

/* Header */
header.top{position:sticky;top:0;z-index:20;display:flex;align-items:center;gap:1rem;
  padding:.65rem 1.25rem;background:var(--bg);border-bottom:1px solid var(--border)}
.brand{font-weight:700;color:var(--text);white-space:nowrap}
.brand .tag{font-weight:600;font-size:.72rem;color:var(--accent);border:1px solid var(--accent);
  border-radius:999px;padding:.08rem .5rem;margin-left:.45rem;vertical-align:2px}
header.top nav{margin-left:auto;display:flex;align-items:center;gap:1rem}
.search{position:relative}
.search input{width:210px;max-width:42vw;padding:.42rem .7rem;border:1px solid var(--border);
  border-radius:8px;background:var(--surface);color:var(--text);font:inherit;font-size:.9rem}
.search-results{position:absolute;right:0;top:calc(100% + 6px);width:min(420px,88vw);max-height:60vh;
  overflow:auto;background:var(--bg);border:1px solid var(--border);border-radius:12px;
  box-shadow:var(--shadow);padding:.4rem}
.search-results a{display:block;padding:.5rem .65rem;border-radius:8px;color:var(--text)}
.search-results a:hover{background:var(--surface);text-decoration:none}
.search-results .r-title{font-weight:600;font-size:.92rem}
.search-results .r-snip{color:var(--muted);font-size:.82rem;line-height:1.45}
.search-results .r-none{padding:.6rem;color:var(--muted);font-size:.9rem}
.icon-btn{border:1px solid var(--border);background:var(--surface);color:var(--text);
  border-radius:8px;padding:.38rem .6rem;cursor:pointer;font:inherit;font-size:.88rem}
#nav-toggle{display:none}

/* Layout */
.layout{display:grid;grid-template-columns:272px minmax(0,1fr);max-width:1280px;margin:0 auto}
aside.side{position:sticky;top:57px;height:calc(100vh - 57px);overflow-y:auto;
  padding:1.4rem 1.1rem 2.5rem;border-right:1px solid var(--border)}
aside.side h3{margin:1.35rem 0 .45rem;font-size:.74rem;letter-spacing:.09em;
  text-transform:uppercase;color:var(--muted)}
aside.side h3:first-child{margin-top:0}
aside.side a{display:block;padding:.34rem .6rem;border-radius:7px;color:var(--text);font-size:.94rem}
aside.side a:hover{background:var(--surface);text-decoration:none}
aside.side a[aria-current="page"]{background:var(--accent-soft);color:var(--accent);font-weight:600}
main.doc{padding:2rem clamp(1.2rem,4vw,3.2rem) 4rem;min-width:0}
main.doc article{max-width:820px}
main.doc h1{font-size:2rem;line-height:1.22;margin:.2rem 0 1.1rem}
main.doc h2{font-size:1.42rem;margin:2.2rem 0 .8rem;padding-bottom:.35rem;border-bottom:1px solid var(--border)}
main.doc h3{font-size:1.14rem;margin:1.7rem 0 .6rem}
main.doc h4{margin:1.4rem 0 .5rem}
main.doc h1 .anchor,main.doc h2 .anchor,main.doc h3 .anchor,main.doc h4 .anchor{
  float:left;margin-left:-1.15em;padding-right:.3em;color:var(--muted);opacity:0;font-weight:400}
main.doc h1:hover .anchor,main.doc h2:hover .anchor,main.doc h3:hover .anchor,main.doc h4:hover .anchor{opacity:1}
.source-note{margin-top:3rem;padding-top:1rem;border-top:1px solid var(--border);
  color:var(--muted);font-size:.88rem}
footer.site{border-top:1px solid var(--border);color:var(--muted);font-size:.88rem;
  padding:1.4rem 1.25rem;text-align:center}

/* Landing */
.hero{background:linear-gradient(135deg,var(--hero-a),var(--hero-b));color:#fff;
  padding:4.2rem clamp(1.2rem,5vw,4rem) 3.6rem}
.hero .inner{max-width:920px;margin:0 auto}
.hero .eyebrow{text-transform:uppercase;letter-spacing:.12em;font-size:.78rem;font-weight:700;opacity:.85}
.hero h1{font-size:clamp(2.1rem,5vw,3.3rem);line-height:1.12;margin:.7rem 0 1rem}
.hero p.lede{font-size:1.18rem;line-height:1.6;max-width:760px;opacity:.95}
.hero .status{display:inline-block;margin-top:.6rem;padding:.35rem .8rem;border:1px solid rgba(255,255,255,.55);
  border-radius:999px;font-size:.88rem}
.hero .cta{display:flex;flex-wrap:wrap;gap:.8rem;margin-top:1.8rem}
.btn{display:inline-block;padding:.68rem 1.25rem;border-radius:10px;font-weight:600;
  background:#fff;color:#173a86;border:1px solid #fff}
.btn:hover{text-decoration:none;opacity:.92}
.btn.ghost{background:transparent;color:#fff;border-color:rgba(255,255,255,.7)}
section.band{max-width:1100px;margin:0 auto;padding:2.8rem clamp(1.2rem,4vw,2rem) .6rem}
section.band h2{font-size:1.65rem;margin:0 0 .6rem}
section.band .sub{color:var(--muted);max-width:780px;margin:0 0 1.6rem}
.lifecycle{display:flex;flex-wrap:wrap;gap:.55rem;align-items:stretch;margin:1.4rem 0 2rem}
.step{flex:1 1 140px;background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:1rem}
.step .n{font-size:.74rem;font-weight:700;letter-spacing:.08em;color:var(--accent);text-transform:uppercase}
.step h3{margin:.3rem 0 .4rem;font-size:1.05rem}
.step p{margin:0;color:var(--muted);font-size:.9rem;line-height:1.55}
.arrow{align-self:center;color:var(--muted);font-weight:700}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:1rem;margin:1.2rem 0 2rem}
.card{background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:1.15rem}
.card h3{margin:.1rem 0 .45rem;font-size:1.05rem}
.card p{margin:0;color:var(--muted);font-size:.93rem;line-height:1.6}
.card .level{font-weight:800;color:var(--accent);font-size:1.3rem}
.quickstart{background:var(--surface);border:1px solid var(--border);border-radius:14px;
  padding:1.4rem 1.5rem;margin:1.2rem 0 2.6rem}
.quickstart ol{margin:.6rem 0;padding-left:1.3rem}
.quickstart li{margin:.45rem 0}

@media (max-width:900px){
  .layout{grid-template-columns:1fr}
  aside.side{position:fixed;inset:57px auto 0 0;width:280px;z-index:15;background:var(--bg);
    transform:translateX(-105%);transition:transform .2s ease;height:auto}
  aside.side.open{transform:none;box-shadow:var(--shadow)}
  #nav-toggle{display:inline-block}
  .brand .name-long{display:none}
}
`;

const JS = `
(function () {
  var root = document.documentElement;
  var saved = null;
  try { saved = localStorage.getItem("merchant-agent-protocol-theme"); } catch (e) {}
  if (saved) root.dataset.theme = saved;
  var toggle = document.getElementById("theme-toggle");
  function isDark() {
    return root.dataset.theme
      ? root.dataset.theme === "dark"
      : window.matchMedia("(prefers-color-scheme: dark)").matches;
  }
  function paint() { if (toggle) toggle.textContent = isDark() ? "Light" : "Dark"; }
  paint();
  if (toggle) toggle.addEventListener("click", function () {
    root.dataset.theme = isDark() ? "light" : "dark";
    try { localStorage.setItem("merchant-agent-protocol-theme", root.dataset.theme); } catch (e) {}
    paint();
  });

  var navToggle = document.getElementById("nav-toggle");
  var side = document.getElementById("sidebar");
  if (navToggle && side) navToggle.addEventListener("click", function () {
    side.classList.toggle("open");
  });

  // Simple client-side search over search-index.json.
  var input = document.getElementById("search-input");
  var box = document.getElementById("search-results");
  if (!input || !box) return;
  var base = document.body.dataset.base || "./";
  var index = null;
  function load() {
    if (index) return Promise.resolve(index);
    return fetch(base + "search-index.json")
      .then(function (r) { return r.json(); })
      .then(function (data) { index = data; return data; })
      .catch(function () { return []; });
  }
  function snippet(text, q) {
    var at = text.toLowerCase().indexOf(q);
    if (at === -1) return text.slice(0, 140) + "…";
    var from = Math.max(0, at - 55);
    return (from ? "…" : "") + text.slice(from, at + q.length + 85) + "…";
  }
  input.addEventListener("input", function () {
    var q = input.value.trim().toLowerCase();
    if (q.length < 2) { box.hidden = true; box.innerHTML = ""; return; }
    load().then(function (data) {
      var hits = data
        .map(function (entry) {
          var titleHit = entry.title.toLowerCase().includes(q) ? 2 : 0;
          var headHit = entry.headings.some(function (h) { return h.toLowerCase().includes(q); }) ? 1 : 0;
          var bodyHit = entry.text.toLowerCase().includes(q) ? 1 : 0;
          return { entry: entry, score: titleHit + headHit + bodyHit };
        })
        .filter(function (h) { return h.score > 0; })
        .sort(function (a, b) { return b.score - a.score; })
        .slice(0, 8);
      box.innerHTML = hits.length
        ? hits.map(function (h) {
            return '<a href="' + base + h.entry.url + '"><div class="r-title">' +
              h.entry.title + '</div><div class="r-snip">' +
              snippet(h.entry.text, q).replace(/</g, "&lt;") + "</div></a>";
          }).join("")
        : '<div class="r-none">No matches.</div>';
      box.hidden = false;
    });
  });
  document.addEventListener("click", function (e) {
    if (!box.contains(e.target) && e.target !== input) box.hidden = true;
  });
})();
`;

// ---------------------------------------------------------------------------
// Page template + landing page
// ---------------------------------------------------------------------------
function navHtml(currentOut, prefix) {
  const groups = [];
  for (const page of PAGES) {
    let group = groups.find((g) => g.name === page.group);
    if (!group) groups.push((group = { name: page.group, pages: [] }));
    group.pages.push(page);
  }
  const home = `<h3>Start</h3><a href="${prefix}index.html"${currentOut === "index.html" ? ' aria-current="page"' : ""}>Home</a>`;
  return (
    home +
    groups
      .map(
        (g) =>
          `<h3>${esc(g.name)}</h3>` +
          g.pages
            .map(
              (p) =>
                `<a href="${prefix}${p.out}"${p.out === currentOut ? ' aria-current="page"' : ""}>${esc(p.label)}</a>`,
            )
            .join(""),
      )
      .join("")
  );
}

function shell({ title, description, out, body, landing = false }) {
  const depth = out.split("/").length - 1;
  const prefix = depth === 0 ? "./" : "../".repeat(depth);
  const doc = landing
    ? body
    : `<div class="layout"><aside class="side" id="sidebar">${navHtml(out, prefix)}</aside><main class="doc">${body}</main></div>`;
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)} · Merchant Agent Protocol</title>
<meta name="description" content="${esc(description)}">
<link rel="stylesheet" href="${prefix}assets/style.css">
</head>
<body data-base="${prefix}">
<header class="top">
  ${landing ? "" : '<button class="icon-btn" id="nav-toggle" aria-label="Toggle navigation">Menu</button>'}
  <a class="brand" href="${prefix}index.html">Merchant Agent Protocol<span class="name-long"> · Merchant Agent Protocol</span><span class="tag">Draft 0.1</span></a>
  <nav>
    <div class="search">
      <input id="search-input" type="search" placeholder="Search docs…" aria-label="Search documentation">
      <div class="search-results" id="search-results" hidden></div>
    </div>
    <a href="${REPO}">GitHub</a>
    <button class="icon-btn" id="theme-toggle" aria-label="Toggle color theme">Dark</button>
  </nav>
</header>
${doc}
<footer class="site">
  Merchant Agent Protocol — Draft 0.1, design draft seeking design partners. No adopters yet; the spec will change.
  <a href="${REPO}">Source on GitHub</a> · <a href="${prefix}llms.txt">llms.txt</a> · Apache-2.0
</footer>
<script src="${prefix}assets/app.js"></script>
</body>
</html>
`;
}

function landingHtml() {
  const steps = [
    ["1 · Discover", "Discover", "The business publishes one signed discovery document: identity, signing keys, endpoints, policies, typed capabilities."],
    ["2 · Quote", "Quote", "A signed, binding commitment — exact price, terms, expiry, cancellation policy, and data required."],
    ["3 · Approve", "Approve", "The user approves the hash of that exact commitment. Approval cannot be reused for a different deal."],
    ["4 · Execute", "Execute", "Approval plus payment authorization bound to the same hash and amount cap. Execution is idempotent."],
    ["5 · Receipt", "Receipt", "A signed receipt: what happened, amount, terms, references, dispute window, support route."],
    ["6 · Follow-up", "Follow-up", "Modify, cancel, refund, and dispute reference the receipt — settled from a signed evidence bundle."],
  ];
  const levels = [
    ["L1", "Discoverable", "Signed discovery document, identity and keys, typed capability schemas."],
    ["L2", "Quotable", "Binding signed quotes and the standard error taxonomy."],
    ["L3", "Transactable", "Approval-hash verification, idempotent execute, payment bound to commitment, signed receipts."],
    ["L4", "Full lifecycle", "Modify / cancel / refund / dispute, lifecycle events, and the dispute evidence bundle."],
  ];
  const body = `
<section class="hero"><div class="inner">
  <div class="eyebrow">Open protocol · Draft 0.1</div>
  <h1>Businesses, transactable by personal agents — first-party.</h1>
  <p class="lede">The Merchant Agent Protocol is the business contract layer for personal agents:
  signed discovery, typed capabilities, binding quotes, user approval bound to the exact deal,
  and signed receipts — instead of bespoke connectors or browser automation.</p>
  <span class="status">Design draft, seeking design partners · No adopters yet · Spec will change</span>
  <div class="cta">
    <a class="btn" href="./overview.html">Read the overview</a>
    <a class="btn ghost" href="./spec/core.html">Core specification</a>
    <a class="btn ghost" href="./kit.html">Implementation kit</a>
    <a class="btn ghost" href="${REPO}">GitHub</a>
  </div>
</div></section>

<section class="band">
  <h2>One lifecycle for every consequential action</h2>
  <p class="sub">Book the table, reschedule the dentist, dispute the charge — the questions a real
  transaction must answer (who is this business, what exactly is offered, did the user approve
  <em>this</em> deal, what proof does each side hold) get answered the same way every time.
  An optional merchant-agent-protocol conversation can advise and negotiate, but it cannot expand consent.</p>
  <div class="lifecycle">
    ${steps.map(([n, t, d], i) => `${i ? '<span class="arrow" aria-hidden="true">→</span>' : ""}<div class="step"><div class="n">${n}</div><h3>${t}</h3><p>${d}</p></div>`).join("")}
  </div>
</section>

<section class="band">
  <h2>Conformance you can test, not a logo</h2>
  <p class="sub">“We support Merchant Agent Protocol” is a claim the public validator checks against a live endpoint —
  including signature verification, wrong-hash approval rejection, and idempotent replay.
  The reference implementation passes 31/31 checks at L4; schemas validate 22/22 and the
  TypeScript / Python SDKs pass 94/94 and 172/172 checks. Self-tested:
  zero independent implementations, simulated payments only. The Poppy live
  guest surface passes 79/79 local checks and Poppy's offline kit validator
  passes on its live-generated poppy.json (2026-12-20, 8/0/0/6; no HTTPS
  deployment, live validator, sign-in, or real PAP host) and the
  A2A adapter interoperates with the official @a2a-js/sdk 1.3.0 client — neither
  is certification; see docs/CONFORMANCE-BY-BINDING.md.</p>
  <div class="cards">
    ${levels.map(([l, t, d]) => `<div class="card"><div class="level">${l}</div><h3>${t}</h3><p>${d}</p></div>`).join("")}
  </div>
  <p><a href="./conformance.html">Run the conformance validator →</a> ·
     <a href="./registry.html">Verified registry with signed, expiring badges →</a></p>
</section>

<section class="band">
  <h2>Quickstart</h2>
  <p class="sub">See the whole lifecycle run in about a second. Requires <strong>Node ≥ 22.6</strong>
  (native TypeScript type stripping) — no <code>npm install</code>, no dependencies. The demo starts
  the reference business server, drives discover → quote → approve → execute → receipt with the agent
  client, then runs the in-repo conformance validator (shares no code with
  the reference server; self-tested) against it (31/31 at L4).</p>
  <div class="quickstart">
    <pre><code>git clone https://github.com/jingyao1991/merchant-agent-protocol
cd merchant-agent-protocol
bash reference/typescript/demo.sh</code></pre>
    <ol>
      <li><strong>Small business?</strong> Don't implement the protocol yourself. Describe your
        business once in a <a href="${REPO}/blob/main/docs/MANIFEST.md">capability manifest</a> and
        compile the discovery documents agents look for (Merchant Agent Protocol, PAP, A2A, MCP) from it — or onboard
        with a <a href="${REPO}/tree/main/gateway">hosted gateway</a> that operates your business
        agent on your own domain under your terms
        (<a href="${REPO}/blob/main/docs/GATEWAY.md">gateway design</a>). Both are prototypes today:
        Draft 0.1, no adopters, simulated payments — a design-partner proposition, not a service
        you can sign up for yet.</li>
      <li><strong>No OAuth server required to start.</strong> Account linking (OAuth-style) is
        optional and capability-scoped; <strong>anonymous/guest mode is first-class</strong> —
        discovery and search need no identity, and guest transactions use a per-business
        pseudonymous ID plus signed, hash-bound approval. Add PAP/OAuth sign-in only for account
        access; a session is never consent. Merchant Agent Protocol composes with PAP/OAuth, MCP/OpenAPI/HTTPS, and
        AP2-style payment mandates — it replaces none of them.</li>
      <li><strong>Implementing a business or vertical SaaS?</strong> Hand your coding agent the
        <a href="./kit.html">implementation kit</a> — survey, choose a conformance level,
        publish signed discovery, implement quote → approve → execute → receipt, then
        <a href="./conformance.html">validate</a>.</li>
      <li><strong>Building an agent?</strong> Start with the
        <a href="./spec/core.html">core specification</a> and
        <a href="./spec/canonicalization.html">canonicalization &amp; signing</a>, use the
        TypeScript (94/94 checks) or Python (172/172 checks) SDKs in the
        <a href="${REPO}">repository</a>, or bridge an existing Merchant Agent Protocol business into MCP hosts with the
        <a href="./adapters/mcp.html">MCP adapter</a>.</li>
      <li><strong>Already on PAP?</strong> Merchant Agent Protocol is designed to run over PAP sessions and add the
        contract layer — see the <a href="./adapters/pap.html">PAP adapter</a> (live guest
        surface, 79/79 local checks; no HTTPS deployment, live validator, sign-in,
        or real PAP host yet) and
        <a href="./spec/positioning-vs-pap.html">positioning</a>.</li>
      <li><strong>Appointments / reservations?</strong> Implement the
        <a href="./profiles/appointments.html">appointments profile</a> on top of the general core —
        profiles add capability schemas and policies, never weaken the core.</li>
    </ol>
    <p><strong>“Binding” is a protocol commitment, not yet a legal conclusion.</strong> A signed
       quote binds the business as a matter of Merchant Agent Protocol conformance; whether it is a legally enforceable
       offer (and hash-bound approval a legal acceptance) by jurisdiction is an open legal-review
       item blocking 1.0 — see <a href="./spec/payments-and-liability.html">payments &amp; liability</a>.
       Nothing here is legal advice.</p>
    <p>Machine-readable summary for agents: <a href="./llms.txt">llms.txt</a> ·
       Schemas (22/22 validated), examples, SDKs, and reference implementation live in the
       <a href="${REPO}">repository</a>.</p>
  </div>
</section>`;
  return shell({
    title: "Merchant Agent Protocol",
    description:
      "The business contract layer for personal agents: signed discovery, typed capabilities, binding quotes, hash-bound approval, signed receipts. Draft 0.1, seeking design partners.",
    out: "index.html",
    body,
    landing: true,
  });
}

// ---------------------------------------------------------------------------
// Build + internal-link verification
// ---------------------------------------------------------------------------
function writeOut(rel, content) {
  const abs = join(DIST, rel);
  mkdirSync(dirname(abs), { recursive: true });
  writeFileSync(abs, content);
}

export function verifyLinks() {
  const htmlFiles = [];
  (function walk(dir) {
    for (const name of readdirSync(dir)) {
      const abs = join(dir, name);
      if (statSync(abs).isDirectory()) walk(abs);
      else if (name.endsWith(".html")) htmlFiles.push(abs);
    }
  })(DIST);

  const idsByFile = new Map();
  for (const abs of htmlFiles) {
    const ids = new Set([...readFileSync(abs, "utf8").matchAll(/\bid="([^"]+)"/g)].map((m) => m[1]));
    idsByFile.set(abs, ids);
  }

  let checked = 0;
  const broken = [];
  for (const abs of htmlFiles) {
    const rel = relative(DIST, abs);
    const html = readFileSync(abs, "utf8");
    for (const m of html.matchAll(/\b(?:href|src)="([^"]+)"/g)) {
      const href = m[1].replaceAll("&amp;", "&");
      if (/^[a-z][a-z0-9+.-]*:/i.test(href) || href.startsWith("//")) continue; // external
      checked++;
      const [pathPart, anchor] = href.split("#");
      const targetAbs = pathPart
        ? resolve(dirname(abs), decodeURIComponent(pathPart))
        : abs;
      if (!existsSync(targetAbs)) {
        broken.push(`${rel}: ${href} -> missing file`);
        continue;
      }
      if (anchor && targetAbs.endsWith(".html")) {
        const ids = idsByFile.get(targetAbs);
        if (ids && !ids.has(decodeURIComponent(anchor))) {
          broken.push(`${rel}: ${href} -> missing #${anchor}`);
        }
      }
    }
  }
  // The served llms.txt is part of the site: its relative links must
  // resolve in dist exactly like HTML links (cycle 4; previously copied
  // verbatim, so every repo-relative link 404ed and nothing checked it).
  const llmsAbs = join(DIST, "llms.txt");
  if (existsSync(llmsAbs)) {
    const llms = readFileSync(llmsAbs, "utf8");
    for (const m of llms.matchAll(/\[[^\]]+\]\(([^)\s]+)(?:\s+"[^"]*")?\)/g)) {
      const href = m[1];
      if (/^[a-z][a-z0-9+.-]*:/i.test(href) || href.startsWith("//")) continue; // external
      checked++;
      const [pathPart, anchor] = href.split("#");
      const targetAbs = pathPart ? resolve(DIST, decodeURIComponent(pathPart)) : llmsAbs;
      if (!existsSync(targetAbs)) {
        broken.push(`llms.txt: ${href} -> missing file`);
        continue;
      }
      if (anchor && targetAbs.endsWith(".html")) {
        const ids = idsByFile.get(targetAbs);
        if (ids && !ids.has(decodeURIComponent(anchor)))
          broken.push(`llms.txt: ${href} -> missing #${anchor}`);
      }
    }
  }
  return { checked, broken, pages: htmlFiles.length };
}

function main() {
  rmSync(DIST, { recursive: true, force: true });
  mkdirSync(DIST, { recursive: true });

  const searchIndex = [];
  for (const page of PAGES) {
    const md = readFileSync(join(ROOT, page.src), "utf8");
    const parsed = parseMarkdown(md, page);
    const prefix = "../".repeat(page.out.split("/").length - 1) || "./";
    const body =
      `<article>\n${parsed.html}\n` +
      `<p class="source-note">Source: <a href="${REPO}/blob/main/${page.src}">${page.src}</a> · ` +
      `<a href="${prefix}llms.txt">llms.txt</a></p></article>`;
    writeOut(
      page.out,
      shell({ title: parsed.title, description: parsed.description, out: page.out, body }),
    );
    searchIndex.push({
      title: parsed.title,
      url: page.out,
      section: page.group,
      headings: parsed.headings.filter((h) => h.level <= 3).map((h) => h.text),
      text: parsed.text.slice(0, 6000),
    });
  }

  writeOut("index.html", landingHtml());
  searchIndex.unshift({
    title: "Merchant Agent Protocol",
    url: "index.html",
    section: "Start",
    headings: ["One lifecycle for every consequential action", "Conformance you can test, not a logo", "Quickstart"],
    text:
      "Merchant Agent Protocol Merchant Agent Protocol business contract layer personal agents signed discovery typed capabilities " +
      "binding quotes hash-bound approval idempotent execute signed receipts conformance L1 L2 L3 L4 quickstart " +
      "appointments reservations design partners draft",
  });

  writeOut("assets/style.css", CSS.trim() + "\n");
  writeOut("assets/app.js", JS.trim() + "\n");
  writeOut("search-index.json", JSON.stringify(searchIndex, null, 2) + "\n");
  const llms = rewriteLlmsTxt(readFileSync(join(ROOT, "llms.txt"), "utf8"));
  writeOut("llms.txt", llms.text);
  writeOut(".nojekyll", "");

  const verified = verifyLinks();
  const { checked, pages } = verified;
  const broken = [...llms.broken, ...verified.broken];
  console.log(`Built ${pages} HTML pages (${PAGES.length} from Markdown + landing) into ${relative(ROOT, DIST)}/`);
  console.log(`Search index: ${searchIndex.length} entries`);
  console.log(`Internal links checked: ${checked}`);
  if (broken.length) {
    console.error(`Broken internal links (${broken.length}):`);
    for (const b of broken) console.error(`  - ${b}`);
    process.exit(1);
  }
  console.log("All internal links resolve.");
}

export { PAGES };
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main();
