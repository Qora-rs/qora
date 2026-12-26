---
title: Documentation for AI and offline search
description: Retrieve Markdown pages, search local documentation from the command line and cite a specific Qora section.
---

For a single configuration question, search first and read the matching
section. For a tool that follows links, start with the page directory.
For an offline corpus, download the complete Markdown file. The same
build produces the site and these files, including the code examples
and data tables inside tabs.

## Published files

| File relative to the site root | Contents |
| --- | --- |
| [llms.txt](../../llms.txt) | Version, page titles, descriptions and Markdown URLs |
| [llms-full.txt](../../llms-full.txt) | Every article, separated by horizontal rules, with canonical source URLs |
| [search-index.json](../../search-index.json) | UTF-8 JSON with full text and citation links per section |
| [qora-search.py](../../qora-search.py) | Offline CLI; Python 3.9+ standard library |
| [configure/plugins/index.md](../../configure/plugins/index.md) | One page; append `index.md` to any article URL ending in `/` |

Use the search box on the HTML site for browser search. Pagefind powers
that interface. The CLI reads the separate section index, which works
without JavaScript or a running proxy.

## Search a checkout

From the repository root with Node 24 and npm:

```sh
npm ci --prefix docs
npm run build --prefix docs
python3 docs/dist/qora-search.py "trusted_proxies"
python3 docs/dist/qora-search.py "body buffered" --limit 2 --json
```

`npm run build` generates the exports under `docs/dist`. Use `npm run
preview --prefix docs` to browse the resulting site. The development
server renders source pages; static exports are produced at build time.
Use `GITHUB_ACTIONS=true npm run build --prefix docs` for the default
GitHub project path, or set `PAGES_ORIGIN` and `PAGES_BASE_PATH` for a mirror.

## Search a downloaded copy

Download the index once. Use a reviewed copy of `qora-search.py` from
the release checkout. Search queries and document contents stay local.

```sh
curl -fSL https://qora-rs.github.io/qora/search-index.json -o search-index.json
python3 docs/public/qora-search.py --index search-index.json --json 'qora_reload_errors_total'
```

All space-separated terms must appear within one section's title, heading
or text. Search is case-insensitive, matches substrings and preserves
punctuation in keys like `x-forwarded-for`. Quoting a shell argument keeps
it together in the shell; the CLI still splits it into terms. The default
limit is five. A heading match ranks above a body match. If nothing
matches, try fewer terms or a literal field from the English reference.

## Integrate a retrieval tool

1. Read `schema` (currently `1`) and `version` from the index. Compare
   `version` with `qora --version`. For an older release build the
   documentation from its tag when available.
2. Each member of `sections` has `title`, `heading`, `url`, `markdown`
   and `text`. `url` points to the HTML section; `markdown` points to
   its entire page. `text` includes example commands and configuration.
3. CLI `--json` returns `version` and a ranked `results` array. Each hit
   also has `score` and a short `excerpt`. Use `text` for exact examples;
   the excerpt collapses whitespace. An empty array means no match.
   Invalid input or an unreadable index returns a nonzero exit status.
4. Cite `url` alongside any suggested setting. Keep the route and global
   scopes distinct, redact real credentials and run `qora --check` using
   the intended configuration before deployment.

Example instruction for an assistant:

```text
Find the Qora version and the sections on health checks and failover.
Explain when a request can return 503. Cite each section URL, distinguish
defaults from example values, and list the probes needed to confirm it.
```
