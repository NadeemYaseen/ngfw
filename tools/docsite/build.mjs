// Builds the static, versioned documentation site (DOC-01, ADR-0156): for one release, the
// administrator guide, release notes, feature list and a rendered reference of each OpenAPI
// document, under <out>/<version>/, and <out>/index.html listing every version found in <out>.
// Runs in the same container as guide-render.mjs (make docsite):
//   docker run --rm -v "$PWD:/w" -e VERSION=v0.0.3 -e OUT=/w/site mcr.microsoft.com/playwright:v1.49.1-noble sh -c \
//     'cd /tmp && npm i --no-save marked@15.0.4 >/dev/null && cp /w/tools/docsite/build.mjs . && node build.mjs'
import fs from 'node:fs'
import path from 'node:path'
import { marked } from 'marked'

const repo = process.env.REPO || '/w'
const out = process.env.OUT || path.join(repo, 'site')
const version = process.env.VERSION || 'dev'
if (!/^[A-Za-z0-9._-]{1,40}$/.test(version)) throw new Error(`bad VERSION ${version}`)
const dir = path.join(out, version)
const guideDir = path.join(repo, 'docs/guide')

const esc = (s) =>
  String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c])
const slug = (s) =>
  s.toLowerCase().replace(/<[^>]+>/g, '').replace(/&[a-z]+;/g, '').replace(/[^\w\s-]/g, '').trim().replace(/\s+/g, '-')
// Descriptions are plain text with `code`: rendered inline, HTML in them escaped.
const inline = (s) => marked.parseInline(esc(s ?? ''))

const style = `
:root{color-scheme:light dark;--bg:light-dark(#fff,#0f1419);--ink:light-dark(#18202b,#e6eaf0);--muted:light-dark(#5b6575,#9aa5b4);--line:light-dark(#d9dee6,#2a333e);--code:light-dark(#f3f5f8,#1a222c);--accent:light-dark(#0b5bd3,#6aa6ff);--get:light-dark(#0a7d36,#5fd38d);--put:light-dark(#8a5a00,#f0b85a);--post:light-dark(#0b5bd3,#6aa6ff);--delete:light-dark(#b42318,#ff8a80)}
*{box-sizing:border-box}body{font:15px/1.6 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:var(--ink);background:var(--bg);margin:0}
header{border-bottom:1px solid var(--line);padding:12px 20px;display:flex;gap:20px;align-items:baseline;flex-wrap:wrap}
header b{font-size:16px}header nav a{margin-right:14px}header .v{color:var(--muted)}
main{max-width:980px;margin:0 auto;padding:20px 20px 80px}
a{color:var(--accent)}h1{font-size:26px;border-bottom:2px solid var(--accent);padding-bottom:6px}
h2{font-size:21px;margin-top:40px;border-bottom:1px solid var(--line);padding-bottom:4px}h3{font-size:16px;margin-top:26px}
code{background:var(--code);padding:1px 4px;border-radius:3px;font-size:13px}pre{background:var(--code);padding:12px;border-radius:6px;overflow-x:auto;font-size:13px}pre code{padding:0}
.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%;margin:10px 0;font-size:14px}th,td{border:1px solid var(--line);padding:5px 8px;text-align:left;vertical-align:top}th{background:var(--code)}
figure{margin:16px 0}figure img{max-width:100%;border:1px solid var(--line);border-radius:6px}figcaption{color:var(--muted);font-size:13px}
.op{border:1px solid var(--line);border-radius:6px;padding:10px 14px;margin:14px 0}.op h3{margin:0 0 6px;font-family:ui-monospace,monospace;font-size:14px;word-break:break-all}
.m{display:inline-block;min-width:58px;font-weight:700}.m-get{color:var(--get)}.m-put,.m-patch{color:var(--put)}.m-post{color:var(--post)}.m-delete{color:var(--delete)}
.meta{color:var(--muted);font-size:13px}.toc{columns:3 220px;font-size:14px}.toc a{display:block}
`

function page(title, body, rel = '') {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)} · Gencore NGFW ${esc(version)}</title><style>${style}</style></head><body>
<header><b>Gencore NGFW</b><span class="v">${esc(version)}</span><nav>
<a href="${rel}index.html">Contents</a><a href="${rel}admin-guide.html">Administrator guide</a><a href="${rel}release-notes.html">Release notes</a>
<a href="${rel}features.html">Features</a><a href="${rel}hardware-compatibility.html">Hardware</a><a href="${rel}api/agent.html">Appliance API</a><a href="${rel}api/central.html">Central API</a>
<a href="${rel}../index.html">All versions</a></nav></header><main>${body}</main></body></html>`
}

// The guide's pages on the site: a link to one of them (page.md) becomes a link to its HTML.
const sitePages = new Set(['admin-guide', 'release-notes', 'features', 'hardware-compatibility'])

// Markdown pages. Images are copied beside the page; headings get anchors.
function markdown(file) {
  const r = new marked.Renderer()
  r.link = function (token) {
    const m = /^([\w-]+)\.md(#.*)?$/.exec(token.href)
    if (m && sitePages.has(m[1])) token = { ...token, href: `${m[1]}.html${m[2] ?? ''}` }
    return marked.Renderer.prototype.link.call(this, token)
  }
  r.heading = function ({ tokens, depth }) {
    const text = this.parser.parseInline(tokens)
    return `<h${depth} id="${slug(text)}">${text}</h${depth}>\n`
  }
  r.image = ({ href, text }) => `<figure><img src="${esc(href)}" alt="${esc(text)}" loading="lazy"><figcaption>${esc(text)}</figcaption></figure>`
  r.table = function (token) {
    return `<div class="scroll">${marked.Renderer.prototype.table.call(this, token)}</div>`
  }
  return marked.parse(fs.readFileSync(file, 'utf8'), { renderer: r })
}

// --- OpenAPI ---------------------------------------------------------------------------------

const refName = (ref) => ref.replace('#/components/schemas/', '')
const anchor = (name) => 'schema-' + name.replace(/[^A-Za-z0-9_.-]/g, '_')

function typeOf(s) {
  if (!s) return 'any'
  if (s.$ref) {
    const n = refName(s.$ref)
    return `<a href="#${anchor(n)}">${esc(n)}</a>`
  }
  for (const k of ['oneOf', 'anyOf']) if (s[k]) return s[k].map(typeOf).join(' or ')
  if (s.allOf) return s.allOf.map(typeOf).join(' and ')
  let t = Array.isArray(s.type) ? s.type.filter((x) => x !== 'null').join(' | ') + (s.type.includes('null') ? ' (nullable)' : '') : s.type
  if (t === 'array' || (Array.isArray(s.type) && s.type.includes('array'))) return `array of ${typeOf(s.items)}`
  if ((t === 'object' || !t) && s.additionalProperties && typeof s.additionalProperties === 'object')
    return `map of ${typeOf(s.additionalProperties)}`
  if (!t) t = s.properties ? 'object' : 'any'
  if (s.format) t += ` (${esc(s.format)})`
  return esc(t)
}

function constraints(s) {
  const c = []
  if (s.enum) c.push('one of ' + s.enum.map((v) => `<code>${esc(JSON.stringify(v))}</code>`).join(', '))
  for (const [k, l] of [['minimum', '≥'], ['maximum', '≤'], ['minLength', 'length ≥'], ['maxLength', 'length ≤'], ['minItems', 'items ≥'], ['maxItems', 'items ≤']])
    if (s[k] !== undefined) c.push(`${l} ${esc(s[k])}`)
  if (s.pattern) c.push(`pattern <code>${esc(s.pattern)}</code>`)
  if (s.default !== undefined) c.push(`default <code>${esc(JSON.stringify(s.default))}</code>`)
  return c.join('; ')
}

function schemaTable(s) {
  const props = s.properties
  if (!props) {
    const c = constraints(s)
    return `<p>${typeOf(s)}${c ? ' — ' + c : ''}${s.description ? '. ' + inline(s.description) : ''}</p>`
  }
  const req = new Set(s.required ?? [])
  const rows = Object.entries(props)
    .map(([n, p]) => {
      const c = constraints(p)
      return `<tr><td><code>${esc(n)}</code>${req.has(n) ? ' <span class="meta">required</span>' : ''}</td><td>${typeOf(p)}</td><td>${inline(p.description)}${c ? `<div class="meta">${c}</div>` : ''}</td></tr>`
    })
    .join('')
  return `<div class="scroll"><table><tr><th>Field</th><th>Type</th><th>Description</th></tr>${rows}</table></div>`
}

function bodyOf(content) {
  const j = content?.['application/json'] ?? Object.values(content ?? {})[0]
  return j?.schema
}

function apiPage(file, title) {
  const d = JSON.parse(fs.readFileSync(file, 'utf8'))
  const ops = []
  for (const [p, item] of Object.entries(d.paths ?? {}))
    for (const m of ['get', 'put', 'post', 'patch', 'delete'])
      if (item[m]) ops.push({ path: p, method: m, op: item[m], common: item.parameters ?? [] })
  const tags = [...new Set([...(d.tags ?? []).map((t) => t.name), ...ops.map((o) => o.op.tags?.[0] ?? 'other')])]
  const tagDesc = Object.fromEntries((d.tags ?? []).map((t) => [t.name, t.description]))
  let html = `<h1>${esc(d.info?.title ?? title)}</h1><p>${inline(d.info?.description)}</p>
<p class="meta">OpenAPI ${esc(d.openapi)}, API version ${esc(d.info?.version)}; ${ops.length} operations. The machine-readable document is <a href="${esc(path.basename(file))}">${esc(path.basename(file))}</a>.</p>
<h2 id="contents">Contents</h2><div class="toc">${tags.map((t) => `<a href="#tag-${slug(t)}">${esc(t)}</a>`).join('')}<a href="#schemas">Schemas</a></div>`
  for (const t of tags) {
    const list = ops.filter((o) => (o.op.tags?.[0] ?? 'other') === t)
    if (!list.length) continue
    html += `<h2 id="tag-${slug(t)}">${esc(t)}</h2>${tagDesc[t] ? `<p>${inline(tagDesc[t])}</p>` : ''}`
    for (const { path: p, method, op, common } of list) {
      const id = op.operationId ? 'op-' + op.operationId.replace(/[^A-Za-z0-9_.-]/g, '_') : ''
      const meta = []
      if (op['x-gencore-permission']) meta.push(`permission <code>${esc(op['x-gencore-permission'])}</code>`)
      if (op['x-gencore-session-only']) meta.push('browser sessions only')
      if (op['x-gencore-audit'] || op['x-gencore-audited']) meta.push('audited')
      if (op.operationId) meta.push(`operation <code>${esc(op.operationId)}</code>`)
      html += `<div class="op"${id ? ` id="${id}"` : ''}><h3><span class="m m-${method}">${method.toUpperCase()}</span> ${esc(p)}</h3>
<div>${inline(op.summary)}</div>${op.description ? `<p>${inline(op.description)}</p>` : ''}${meta.length ? `<div class="meta">${meta.join(' · ')}</div>` : ''}`
      const params = [...common, ...(op.parameters ?? [])]
      if (params.length)
        html += `<div class="scroll"><table><tr><th>Parameter</th><th>In</th><th>Type</th><th>Description</th></tr>${params
          .map((x) => `<tr><td><code>${esc(x.name)}</code>${x.required ? ' <span class="meta">required</span>' : ''}</td><td>${esc(x.in)}</td><td>${typeOf(x.schema)}</td><td>${inline(x.description)}</td></tr>`)
          .join('')}</table></div>`
      const req = bodyOf(op.requestBody?.content)
      if (req) html += `<p><b>Request body</b>: ${typeOf(req)}</p>`
      const ok = Object.entries(op.responses ?? {}).filter(([c]) => c.startsWith('2'))
      for (const [code, r] of ok) {
        const s = bodyOf(r.content)
        html += `<p><b>${esc(code)}</b>${s ? `: ${typeOf(s)}` : r.description ? `: ${inline(r.description)}` : ''}</p>`
      }
      html += `</div>`
    }
  }
  html += `<h2 id="schemas">Schemas</h2>`
  for (const [n, s] of Object.entries(d.components?.schemas ?? {}).sort(([a], [b]) => a.localeCompare(b)))
    html += `<h3 id="${anchor(n)}">${esc(n)}</h3>${s.description ? `<p>${inline(s.description)}</p>` : ''}${schemaTable(s)}`
  return page(title, html, '../')
}

// --- build -----------------------------------------------------------------------------------

fs.rmSync(dir, { recursive: true, force: true })
fs.mkdirSync(path.join(dir, 'api'), { recursive: true })
fs.cpSync(path.join(guideDir, 'img'), path.join(dir, 'img'), { recursive: true })
for (const [md, html, title] of [
  ['admin-guide.md', 'admin-guide.html', 'Administrator guide'],
  ['release-notes.md', 'release-notes.html', 'Release notes'],
  ['features.md', 'features.html', 'Features'],
  ['hardware-compatibility.md', 'hardware-compatibility.html', 'Hardware compatibility'],
])
  fs.writeFileSync(path.join(dir, html), page(title, markdown(path.join(guideDir, md))))
for (const [json, html, title] of [
  ['agent.v1.json', 'agent.html', 'Appliance API reference'],
  ['central.v1.json', 'central.html', 'Central API reference'],
]) {
  const src = path.join(repo, 'api/openapi', json)
  fs.copyFileSync(src, path.join(dir, 'api', json))
  fs.writeFileSync(path.join(dir, 'api', html), apiPage(src, title))
}
fs.writeFileSync(
  path.join(dir, 'index.html'),
  page(
    'Contents',
    `<h1>Gencore NGFW ${esc(version)} documentation</h1><ul>
<li><a href="admin-guide.html">Administrator guide</a>: install, configure, track connections, operate.</li>
<li><a href="release-notes.html">Release notes</a>: what each release contains and what is not verified.</li>
<li><a href="features.html">Features</a>: what the product does, since which release, and its limits.</li>
<li><a href="hardware-compatibility.html">Hardware compatibility</a>: network cards, validated systems and how hardware is qualified.</li>
<li><a href="api/agent.html">Appliance API reference</a> (<a href="api/agent.v1.json">OpenAPI</a>): the REST API of each appliance.</li>
<li><a href="api/central.html">Central API reference</a> (<a href="api/central.v1.json">OpenAPI</a>): the REST API of Gencore Central.</li>
</ul>`,
  ),
)

// The version list: every <out>/<v>/index.html, newest first by version number.
const num = (v) => v.replace(/^v/, '').split(/[.-]/).map((x) => (/^\d+$/.test(x) ? x.padStart(6, '0') : x)).join('.')
const versions = fs
  .readdirSync(out, { withFileTypes: true })
  .filter((e) => e.isDirectory() && fs.existsSync(path.join(out, e.name, 'index.html')))
  .map((e) => e.name)
  .sort((a, b) => num(b).localeCompare(num(a)))
fs.writeFileSync(path.join(out, 'versions.json'), JSON.stringify(versions, null, 2) + '\n')
fs.writeFileSync(
  path.join(out, 'index.html'),
  `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Gencore NGFW documentation</title><style>${style}</style></head><body><main>
<h1>Gencore NGFW documentation</h1><p>Choose a release.</p><ul>${versions.map((v) => `<li><a href="${esc(v)}/index.html">${esc(v)}</a></li>`).join('')}</ul></main></body></html>`,
)
console.log(`docs site ${version} written to ${dir}; versions: ${versions.join(', ')}`)
