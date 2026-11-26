// Renders docs/guide/admin-guide.md into a self-contained HTML file (images embedded) and a PDF:
//   docker run --rm -v "$PWD:/w" mcr.microsoft.com/playwright:v1.49.1-noble sh -c \
//     'cd /tmp && npm i --no-save playwright@1.49.1 marked@15.0.4 >/dev/null && cp /w/tools/install/guide-render.mjs . && node guide-render.mjs'
import fs from 'node:fs'
import path from 'node:path'
import { marked } from 'marked'
import { chromium } from 'playwright'

const dir = '/w/docs/guide'
const md = fs.readFileSync(path.join(dir, 'admin-guide.md'), 'utf8')
const slug = (s) => s.toLowerCase().replace(/<[^>]+>/g, '').replace(/[^\w\s-]/g, '').trim().replace(/\s+/g, '-')
marked.use({
  renderer: {
    heading({ tokens, depth }) {
      const text = this.parser.parseInline(tokens)
      return `<h${depth} id="${slug(text)}">${text}</h${depth}>\n`
    },
    image({ href, text }) {
      const data = fs.readFileSync(path.join(dir, href)).toString('base64')
      return `<figure><img src="data:image/png;base64,${data}" alt="${text}"><figcaption>${text}</figcaption></figure>`
    },
  },
})
const body = marked.parse(md)
const html = `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Gencore NGFW administrator guide</title>
<style>
:root { --text:#1b2330; --muted:#5b6575; --line:#d9dee6; --code:#f3f5f8; --accent:#0b5bd3; }
body { font: 15px/1.6 -apple-system, "Segoe UI", Roboto, sans-serif; color: var(--text); max-width: 900px; margin: 0 auto; padding: 24px 16px 64px; background:#fff; }
h1 { font-size: 28px; border-bottom: 2px solid var(--accent); padding-bottom: 8px; }
h2 { font-size: 22px; margin-top: 40px; border-bottom: 1px solid var(--line); padding-bottom: 4px; page-break-after: avoid; }
h3 { font-size: 17px; margin-top: 28px; page-break-after: avoid; }
a { color: var(--accent); }
code { background: var(--code); padding: 1px 4px; border-radius: 3px; font-size: 13px; }
pre { background: var(--code); padding: 12px; border-radius: 6px; overflow-x: auto; font-size: 13px; line-height: 1.45; page-break-inside: avoid; }
pre code { padding: 0; }
table { border-collapse: collapse; width: 100%; margin: 12px 0; font-size: 14px; page-break-inside: avoid; }
th, td { border: 1px solid var(--line); padding: 6px 8px; text-align: left; vertical-align: top; }
th { background: #f6f8fa; }
figure { margin: 16px 0; page-break-inside: avoid; }
figure img { max-width: 100%; border: 1px solid var(--line); border-radius: 6px; }
figcaption { color: var(--muted); font-size: 13px; margin-top: 4px; }
hr { border: 0; border-top: 1px solid var(--line); }
</style></head><body>${body}</body></html>`
fs.writeFileSync(path.join(dir, 'admin-guide.html'), html)

// A page variant for sharing as a hosted page: content only (the host adds the document
// skeleton), light and dark themes, tables that scroll on a phone.
const wrapped = body.replace(/<table>/g, '<div class="scroll"><table>').replace(/<\/table>/g, '</table></div>')
fs.writeFileSync(path.join(dir, 'admin-guide.page.html'), `<title>Gencore NGFW Admin Guide</title>
<meta name="claude:viewport-fit-sides" content="cover">
<style>
/* VOICE work, a manual to read
   IDEA a printed administrator handbook
   PICTURE the product's own screens, one per task
   COLOUR white, ink, one sober blue
   TYPE system sans for text and headings
   LAYOUT one readable column, screenshots at full column width */
:root{color-scheme:light dark;--bg:light-dark(#ffffff,#0f1419);--ink:light-dark(#18202b,#e6eaf0);--muted:light-dark(#5b6575,#9aa5b4);--line:light-dark(#d9dee6,#2a333e);--code:light-dark(#f3f5f8,#1a222c);--accent:light-dark(#0b5bd3,#6aa6ff)}
:root[data-theme=light]{color-scheme:light}
:root[data-theme=dark]{color-scheme:dark}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]){color-scheme:dark}}
*{box-sizing:border-box;min-width:0}
body{background:var(--bg);color:var(--ink);font:16px/1.6 -apple-system,"Segoe UI",Roboto,sans-serif;overflow-x:clip}
main{max-width:920px;margin:0 auto;padding-block:32px 64px;padding-left:max(5vw,16px,env(safe-area-inset-left,0px));padding-right:max(5vw,16px,env(safe-area-inset-right,0px))}
h1{font-size:clamp(28px,4vw,40px);line-height:1.1;letter-spacing:-.02em;margin:0 0 12px}
h2{font-size:24px;margin-top:48px;padding-bottom:6px;border-bottom:1px solid var(--line)}
h3{font-size:18px;margin-top:28px}
a{color:var(--accent)}
code{background:var(--code);padding:1px 5px;border-radius:4px;font-size:14px;overflow-wrap:anywhere}
pre{background:var(--code);padding:12px 14px;border-radius:8px;overflow-x:auto;font-size:14px;line-height:1.45}
pre code{padding:0;overflow-wrap:normal}
.scroll{overflow-x:auto;margin:14px 0}
table{border-collapse:collapse;width:100%;font-size:15px}
th,td{border:1px solid var(--line);padding:7px 9px;text-align:left;vertical-align:top}
th{background:var(--code)}
figure{margin:18px 0}
figure img{display:block;width:100%;height:auto;border:1px solid var(--line);border-radius:8px}
figcaption{color:var(--muted);font-size:14px;margin-top:6px}
hr{border:0;border-top:1px solid var(--line)}
@media(max-width:600px){table{font-size:13px}th,td{padding:6px 5px}}
</style>
<main>${wrapped}</main>
`)

const browser = await chromium.launch()
const page = await browser.newPage()
await page.setContent(html, { waitUntil: 'load' })
await page.pdf({
  path: path.join(dir, 'admin-guide.pdf'), format: 'A4', printBackground: true,
  margin: { top: '16mm', bottom: '16mm', left: '12mm', right: '12mm' },
  displayHeaderFooter: true, headerTemplate: '<span></span>',
  footerTemplate: '<div style="font-size:9px;width:100%;text-align:center;color:#888">Gencore NGFW administrator guide — page <span class="pageNumber"></span> of <span class="totalPages"></span></div>',
})
await browser.close()
console.log('rendered admin-guide.html and admin-guide.pdf')
