"""Verify the downloadable index, section anchors and CLI against a static build."""
import json
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit


dist = Path(__file__).resolve().parents[1] / "dist"
index = json.loads((dist / "search-index.json").read_text())
directory = (dist / "llms.txt").read_text()
pages = {urlsplit(s["markdown"]).path for s in index["sections"]}
base = urlsplit(next(s["url"] for s in index["sections"] if s["title"] == "Qora")).path
assert len(pages) == len(list(dist.rglob("index.html")))
for section in index["sections"]:
    url = urlsplit(section["url"])
    assert url.path.startswith(base)
    page = dist / url.path.removeprefix(base)
    assert (page / "index.md").is_file() and section["markdown"] in directory
    if url.fragment:
        assert f'id="{url.fragment}"' in (page / "index.html").read_text(), url


def search(query):
    output = subprocess.check_output(
        [sys.executable, dist / "qora-search.py", "--json", "--limit", "1", query]
    )
    result = json.loads(output)
    assert result["version"] == index["version"]
    return result["results"]


assert search("body BUFFERED")[0]["url"].endswith("/configure/plugins/#body-events")
assert "fn qora_request_v1" in search("fn qora_request_v1")[0]["text"]
assert search("qora_missing_field_67890") == []
print(f"Verified {len(pages)} Markdown pages and {len(index['sections'])} search sections.")
