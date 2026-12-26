#!/usr/bin/env python3
"""Exercise the published WASM and RPC examples on loopback. Run from repo root."""
import hashlib
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from contextlib import ExitStack


def start(stack, port, args, **kwargs):
    child = subprocess.Popen(args, **kwargs)
    stack.callback(child.wait)
    stack.callback(child.terminate)
    for _ in range(100):
        if child.poll() is not None:
            raise RuntimeError(f"{args[0]} exited during startup")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                return
        except OSError:
            time.sleep(0.05)
    raise TimeoutError(f"{args[0]} did not listen on {port}")


def main(directory, stack):
    binary = Path(sys.argv[1] if len(sys.argv) > 1 else "target/release/qora").resolve()
    schema = Path("crates/qora-server/contracts/v1")
    subprocess.run([sys.executable, "-m", "grpc_tools.protoc", "-I", schema,
                    f"--python_out={directory}", f"--grpc_python_out={directory}",
                    "hook.proto"], check=True)
    guest = directory / "filter.wasm"
    subprocess.run(["clang", "--target=wasm32", "-O2", "-nostdlib", "-Wl,--no-entry",
                    "-Wl,--export-memory", "-o", guest, "examples/middleware/filter.c"], check=True)
    digest = hashlib.sha256(guest.read_bytes()).hexdigest()
    guest.rename(directory / f"{digest}.wasm")

    offline = stack.enter_context(socket.socket())
    offline.bind(("127.0.0.1", 0))
    config = directory / "qora.yaml"
    config.write_text(f"""
listeners: {{http: ["127.0.0.1:49180"], https: [], quic: []}}
metrics: {{listen: null}}
docker: {{enabled: false}}
tls: {{self_signed: {{enabled: false}}}}
runtime: {{threads: 1, quic_threads: 1}}
plugins:
  cache_dir: "{directory}"
  allowed_hosts: [cdn.invalid]
  services:
    primary: {{capnp: "127.0.0.1:9701"}}
    fallback: {{capnp: "127.0.0.1:{offline.getsockname()[1]}", grpc: "127.0.0.1:9702"}}
middlewares:
  - wasm: {{url: "https://cdn.invalid/filter.wasm", sha256: "{digest}"}}
  - require_header: {{name: x-via, value: qora-wasm}}
routes:
  - upstream: http://127.0.0.1:49181
    path: /fallback
    middlewares: [{{external: {{service: fallback}}}}]
  - upstream: http://127.0.0.1:49181
    middlewares: [{{external: {{service: primary}}}}]
""")
    start(stack, 9701, [sys.executable, "examples/middleware/service.py"],
          env={**os.environ, "PYTHONPATH": str(directory)})
    start(stack, 49181, [binary.with_name("bench-backend"), "127.0.0.1:49181", "128"])
    start(stack, 49180, [binary, "--config", config])
    client = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for path in ["/", "/fallback", "/private"]:
        try:
            response = client.open("http://127.0.0.1:49180" + path, timeout=5)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            if path == "/private":
                assert response.status == 403 and response.read() == b"denied\n"
            else:
                assert response.status == 200 and len(response.read()) == 128
                assert response.headers["x-original-method"] == "GET"
                assert response.headers["x-filter"] == "v1"


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        main(Path(tmp), stack)
    print("Middleware examples passed")
