// Export the rendered Starlight articles so MDX examples, tabs and tables
// have the same content as the site. No browser or network calls required.
import { readFileSync, writeFileSync, readdirSync } from 'node:fs';
import { parse } from 'parse5';
import assert from 'node:assert/strict';

const version = readFileSync('../Cargo.toml', 'utf8').match(/^version = "([^"]+)"/m)[1];
const attr = (node, key) => node.attrs?.find(a => a.name === key)?.value;
const has = (node, cls) => attr(node, 'class')?.split(/\s+/).includes(cls);
function* walk(node) {
  yield node;
  for (const child of node.childNodes ?? []) yield* walk(child);
}
const all = (node, tag) => [...walk(node)].filter(n => n.tagName === tag);
const text = node => node.value ?? (node.childNodes ?? []).map(text).join('');
const compact = s => s.replace(/\s+/g, ' ').trim();

function article(document, url) {
  const nodes = [...walk(document)];
  const content = nodes.find(n => has(n, 'sl-markdown-content'));
  assert(content, `Missing article at ${url}`);
  const headings = [];
  const tabs = new Map(nodes.filter(n => attr(n,'role') === 'tab').map(n => [attr(n,'id'), text(n)]));
  function render(node) {
    if (node.nodeName === '#text') return node.value.replace(/\s+/g, ' ');
    const tag = node.tagName;
    if (!tag || ['style','script','svg','button','noscript'].includes(tag) ||
        has(node,'sl-anchor-link') || attr(node,'role') === 'tablist') return '';
    if (tag === 'pre') {
      const lines = [...walk(node)].filter(n => has(n, 'ec-line'));
      const code = lines.length ? lines.map(text).join('\n') : text(node);
      const fence = '`'.repeat(Math.max(3, ...[...code.matchAll(/`+/g)].map(m => m[0].length + 1)));
      return `\n\n${fence}${attr(node, 'data-language') ?? ''}\n${code}\n${fence}\n\n`;
    }
    if (tag === 'table') {
      const rows = all(node, 'tr').map(row => row.childNodes
        .filter(c => ['td','th'].includes(c.tagName))
        .map(cell => compact(render(cell)).replaceAll('|','\\|')));
      if (!rows.length) return '';
      rows.splice(1, 0, rows[0].map(() => '---'));
      return '\n\n' + rows.map(row => `| ${row.join(' | ')} |`).join('\n') + '\n\n';
    }
    if (tag === 'ul' || tag === 'ol') {
      const items = node.childNodes.filter(c => c.tagName === 'li');
      return '\n\n' + items.map((item, i) => {
        const prefix = tag === 'ol' ? `${i + 1}. ` : '- ';
        return prefix + render(item).trim().replaceAll('\n', '\n' + ' '.repeat(prefix.length));
      }).join('\n') + '\n\n';
    }
    const value = node.childNodes.map(render).join('');
    const label = value.trim();
    if (tag === 'figcaption' && label === 'Terminal window') return '';
    if (has(node, 'description')) return ` — ${label}\n\n`;
    if (tag === 'small') return ` ${label}\n\n`;
    if (/^h[2-6]$/.test(tag)) {
      const marker = `\x00${headings.length}\x00`;
      headings.push({ label: compact(label), anchor: attr(node,'id'), level: Number(tag[1]) });
      return `\n\n${marker}`;
    }
    if (attr(node,'role') === 'tabpanel') return `\n\n**${tabs.get(attr(node,'aria-labelledby'))}**\n\n${label}\n\n`;
    if (tag === 'a' && label && attr(node,'href')) return `[${label}](${new URL(attr(node,'href'), url)})`;
    if (tag === 'code') return '`' + text(node) + '`';
    if (tag === 'strong') return `**${label}**`;
    if (tag === 'em') return `*${label}*`;
    if (tag === 'br') return '\n';
    if (['p','section','article','summary','figcaption','details'].includes(tag)) return `\n\n${label}\n\n`;
    return value;
  }
  const chunks = render(content).split(/\x00\d+\x00/);
  assert.equal(chunks.length, headings.length + 1);
  return chunks.map((body, i) => ({
    ...headings[i - 1],
    body: body.trim().replace(/\n[ ]*\n(?:[ ]*\n)+/g, '\n\n'),
  }));
}

const pages = readdirSync('dist', { recursive: true }).filter(f => /(^|\/)index\.html$/.test(f)).sort();
const sections = [];
const links = [];
const corpus = [];
for (const file of pages) {
  const doc = parse(readFileSync(`dist/${file}`, 'utf8'));
  const url = attr(all(doc,'link').find(n => attr(n,'rel') === 'canonical'), 'href');
  const description = attr(all(doc,'meta').find(n => attr(n,'name') === 'description'), 'content');
  const title = compact(text(all(doc,'h1')[0]));
  const markdown = new URL('index.md', url).href;
  const parts = article(doc, url);
  const page = [`# ${title}\n\n> Qora ${version} · [Source](${url})\n\n${description}`];
  for (const {label, anchor, level, body} of parts) {
    if (label) page.push(`${'#'.repeat(level)} ${label}`);
    if (body) page.push(body);
    if (body || !label) sections.push({
      title, heading: label ?? title, url: anchor ? `${url}#${anchor}` : url,
      markdown, text: label ? body : `${description}\n\n${body}`.trim(),
    });
  }
  const output = page.join('\n\n') + '\n';
  writeFileSync(`dist/${file.replace(/\.html$/, '.md')}`, output);
  corpus.push(output);
  links.push(`- [${title}](${markdown}): ${description}`);
}
const base = sections.find(s => s.title === 'Qora').url;
const full = corpus.join('\n---\n\n');
for (const sample of ['fn qora_request_v1', 'impl middleware::Server for Policy', 'qora_http_requests_total', '```yaml']) {
  assert(full.includes(sample), `Missing rendered content: ${sample}`);
}
writeFileSync('dist/llms.txt', `# Qora ${version}

> Rust reverse proxy for HTTP/1.1, HTTP/2 and HTTP/3. Use the linked Markdown pages for exact configuration and deployment examples.

## Full text

- [Complete Markdown](${base}llms-full.txt)
- [Section index, JSON](${base}search-index.json)
- [Offline search, Python 3](${base}qora-search.py)

## Documentation

${links.join('\n')}
`);
writeFileSync('dist/llms-full.txt', full);
writeFileSync('dist/search-index.json', JSON.stringify({ schema: 1, version, sections }) + '\n');
console.log(`Exported Qora ${version}: ${pages.length} pages, ${sections.length} sections`);
