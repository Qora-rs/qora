#!/usr/bin/env python3
"""Exercise the three Rust examples from the repository root."""
import hashlib
import http.server
import json
import os
import socket
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
from contextlib import ExitStack
from pathlib import Path


class Origin(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"origin:" + (body if body.isupper() else b"bad input"))

    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(json.dumps([self.path, self.headers.get("x-trial-use"),
                                     self.headers.get("x-tier")]).encode())


def main(tmp, stack):
    binary = Path("target/debug")
    guest = Path("examples/middleware/wasm-counter/target/wasm32-unknown-unknown/release/wasm_counter.wasm")
    data = guest.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    (tmp / f"{digest}.wasm").write_bytes(data)
    origin = stack.enter_context(http.server.HTTPServer(("127.0.0.1", 0), Origin))
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    stack.callback(origin.shutdown)
    upstream = f"http://127.0.0.1:{origin.server_port}"
    routes = [
        {"path": "/native", "middlewares": ["trial"]},
        {"path": "/rpc", "middlewares": [{"external": {
            "service": "policy", "headers": ["x-plan"],
            "request": {"reads": ["headers"], "writes": ["rewrite", "context"]},
            "response": {"reads": ["context"], "writes": ["headers"]},
        }}]},
        {"path": "/quota"},
        {"path": "/body", "middlewares": [{"external": {
            "service": "policy",
            "request": {"reads": ["body"], "writes": ["body"], "body": "buffered", "limit": 4096},
            "response": {"reads": ["body"], "writes": ["body"], "body": "stream"},
        }}]},
    ]
    for path in ["/a", "/b", "/c", "/d"]:
        counter = {"header": "x-tenant", "ttl_secs": 60, "max_keys": 32}
        if path in ["/c", "/d"]:
            counter["group"] = "shared"
        routes.append({"path": path, "middlewares": [{"wasm": {
            "url": "https://cdn.invalid/filter.wasm", "sha256": digest, "counter": counter,
            "request": {"reads": ["counter"], "writes": ["headers", "respond", "reroute"]},
        }}]})
    config = tmp / "qora.yaml"
    config.write_text(json.dumps({
        "listeners": {"http": ["127.0.0.1:49182"], "https": [], "quic": []},
        "tls": {"self_signed": {"enabled": False}}, "docker": {"enabled": False},
        "metrics": {"listen": None}, "runtime": {"threads": 1, "quic_threads": 1},
        "plugins": {"cache_dir": str(tmp), "allowed_hosts": ["cdn.invalid"],
                    "services": {"policy": {"capnp": "127.0.0.1:9701"}}},
        "routes": [dict(route, upstream=upstream) for route in routes],
    }))
    for port, args in [(9701, [binary / "examples/capnp"]), (49182, [binary / "qora", "--config", config])]:
        child = subprocess.Popen(args, env={**os.environ, "RUST_LOG": "warn"})
        stack.callback(child.wait)
        stack.callback(child.terminate)
        for _ in range(100):
            assert child.poll() is None
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                    break
            except OSError:
                time.sleep(0.05)
        else:
            raise TimeoutError(f"server on {port} did not start")
    client = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def get(path, tenant="alice"):
        headers = {"x-plan": "trial"}
        if tenant:
            headers["x-tenant"] = tenant
        req = urllib.request.Request("http://127.0.0.1:49182" + path, headers=headers)
        try:
            with client.open(req, timeout=4) as response:
                if path == "/rpc":
                    assert response.headers["x-policy"] == "trial"
                return json.load(response)
        except urllib.error.HTTPError as error:
            return error.code

    for i in range(1, 4):
        assert get("/native")[1] == str(i)
        assert get("/a")[2] == "trial"
        assert get("/c")[2] == "trial"
    assert get("/native") == 429
    assert get("/rpc")[0] == "/trial"
    assert get("/a")[0] == "/quota"
    assert get("/a", "bob")[2] == "trial"
    assert get("/a", None) == 400
    assert get("/b")[2] == "trial"
    assert get("/d")[0] == "/quota"
    url = "http://127.0.0.1:49182/body"
    with client.open(url, data=b"hello\x00\xff", timeout=4) as response:
        assert response.read() == b"ORIGIN:HELLO\x00\xff"
    try:
        client.open(url, data=b"x" * 4097, timeout=4)
    except urllib.error.HTTPError as error:
        assert error.code == 413
    else:
        raise AssertionError("oversized request accepted")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        main(Path(tmp), stack)
    print("Rust middleware examples passed")
