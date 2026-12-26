#!/usr/bin/env python3
"""Offline full-text search for the Qora documentation. Python 3.9+, no dependencies."""
import argparse
import json
import re
from pathlib import Path


def search(sections, query):
    terms = [term.casefold() for term in query.split()]
    for section in sections:
        title = section["title"].casefold()
        heading = section["heading"].casefold()
        body = section["text"].casefold()
        if not all(term in title or term in heading or term in body for term in terms):
            continue
        score = sum(10 * (t in heading) + 4 * (t in title) + min(5, body.count(t)) for t in terms)
        if " ".join(terms) in body:
            score += 6
        flat = re.sub(r"\s+", " ", section["text"])
        pos = min((flat.casefold().find(t) for t in terms if t in flat.casefold()), default=0)
        start = max(0, pos - 80)
        excerpt = ("…" if start else "") + flat[start:start + 280]
        yield dict(section, score=score, excerpt=excerpt)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("query", nargs="+", help="all terms must occur within one section")
    parser.add_argument("--index", type=Path, default=Path(__file__).with_name("search-index.json"))
    parser.add_argument("--limit", type=int, default=5)
    parser.add_argument("--json", action="store_true", help="include full Markdown for each hit")
    args = parser.parse_args()
    query = " ".join(args.query).strip()
    if not query or args.limit < 1:
        parser.error("provide a nonempty query and a positive limit")
    try:
        data = json.loads(args.index.read_text(encoding="utf-8"))
        if data.get("schema") != 1:
            parser.error("expected Qora search index schema 1")
        hits = sorted(search(data["sections"], query), key=lambda s: -s["score"])[:args.limit]
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        parser.error(f"cannot read {args.index}: {error}")
    if args.json:
        print(json.dumps({"version": data["version"], "results": hits}, ensure_ascii=False))
    else:
        for hit in hits:
            print(f"{hit['title']} › {hit['heading']}\n{hit['url']}\n{hit['excerpt']}\n")
        if not hits:
            print("No matching sections.")


if __name__ == "__main__":
    main()
