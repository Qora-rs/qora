#!/usr/bin/env python3
"""Exercise qora routing, failover, auth, metrics and reload over real sockets."""

import base64
import concurrent.futures
import hashlib
import http.server
import json
import os
from pathlib import Path
import re
import shutil
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time


class Origin(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/ws":
            return self.websocket()
        status, body, headers = 200, self.server.identity, {}
        if self.path == "/health" and not self.server.healthy:
            status = 503
        elif self.path.startswith("/echo"):
            body = "|".join(
                [self.path, self.headers.get("X-Forwarded-Prefix", "-"),
                 self.headers.get("X-Forwarded-For", "-"), self.headers.get("X-Auth-User", "-")]
            )
        elif self.path == "/auth":
            if self.headers.get("Authorization") == "Bearer smoke":
                headers["X-Auth-User"] = "verified"
            else:
                status = 401
        elif self.path == "/failure":
            status = 500
        elif self.path == "/compressed":
            body = self.headers["X-Payload"]
            headers["Content-Type"] = "text/plain"
            headers["X-Payload"] = body
            for index in range(10):
                name = f"X-Extra-{index}"
                headers[name] = self.headers[name]
        elif self.path == "/slow":
            self.server.slow.set()
            time.sleep(0.5)
        body = body.encode()
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def websocket(self):
        self.protocol_version = "HTTP/1.1"
        accept = hashlib.sha1(
            (self.headers["Sec-WebSocket-Key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()
        ).digest()
        self.send_response(101)
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", base64.b64encode(accept).decode())
        self.end_headers()
        opcode, length = self.rfile.read(2)
        assert opcode == 0x81 and length == 0x84
        mask = self.rfile.read(4)
        payload = bytes(byte ^ mask[index] for index, byte in enumerate(self.rfile.read(4)))
        self.wfile.write(b"\x81\x04" + payload)
        self.close_connection = True

    def log_message(self, *_):
        pass


def origin(identity, tls=None):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Origin)
    server.identity = identity
    server.healthy = True
    server.slow = threading.Event()
    if tls is not None:
        server.socket = tls.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def free_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def curl(url, *options):
    response = subprocess.run(
        ["curl", "-sSk", "--max-time", "4", "-w", "\n%{http_code}", *options, url],
        capture_output=True, check=True, text=True,
    )
    body, status = response.stdout.rsplit("\n", 1)
    return int(status), body


def wait_for(test, description):
    end = time.monotonic() + 6
    while time.monotonic() < end:
        try:
            if test():
                return
        except subprocess.CalledProcessError:
            pass
        time.sleep(0.1)
    raise AssertionError(description)


class DockerApi(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        payload = self.server.payload.get(self.path)
        body = json.dumps(payload).encode()
        self.send_response(200 if payload is not None else 404)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def swarm_mock(path, port):
    engine = socketserver.ThreadingUnixStreamServer(str(path), DockerApi)
    engine.payload = {
        "/networks": [{"Id": "network", "Name": "overlay"}],
        "/services": [{"ID": "svc", "Spec": {"Name": "app", "Labels": {
            "qora.host": "swarm.test", "qora.port": str(port), "qora.network": "overlay",
        }}}],
        "/tasks": [
            {"ID": f"replica-{ip}", "ServiceID": "svc", "DesiredState": "running",
             "Status": {"State": "running"}, "NetworksAttachments": [
                 {"Network": {"ID": "network"}, "Addresses": [f"127.0.0.{ip}/8"]},
             ]}
            for ip in [1, 2]
        ],
    }
    threading.Thread(target=engine.serve_forever, daemon=True).start()
    return engine


def proxy_request(port, envelope, source="127.0.0.1"):
    with socket.create_connection(("127.0.0.1", port), timeout=3, source_address=(source, 0)) as connection:
        connection.sendall(
            envelope + b"GET /proxy-source HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
        with connection.makefile("rb") as stream:
            return stream.read()


def check_websocket(port):
    with socket.create_connection(("127.0.0.1", port), timeout=3) as connection:
        connection.sendall(
            b"GET /ws HTTP/1.1\r\nHost: qora.test\r\nConnection: Upgrade\r\n"
            b"Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n"
            b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
        with connection.makefile("rb") as stream:
            assert b" 101 " in stream.readline()
            assert b"\r\n" in iter(stream.readline, b"")
            mask = b"\x01\x02\x03\x04"
            connection.sendall(b"\x81\x84" + mask + bytes(byte ^ mask[index] for index, byte in enumerate(b"ping")))
            assert stream.read(6) == b"\x81\x04ping"


def tls_origin(directory):
    def openssl(*args):
        subprocess.run(["openssl", *args], cwd=directory, capture_output=True, check=True)

    openssl("req", "-new", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-nodes", "-subj", "/CN=Qora smoke CA", "-days", "1", "-keyout", "ca.key", "-out", "ca.crt")
    openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-nodes", "-subj", "/CN=Origin", "-keyout", "server.key", "-out", "server.csr")
    (directory / "extensions.cnf").write_text("subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n")
    openssl("x509", "-req", "-in", "server.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial",
            "-days", "1", "-extfile", "extensions.cnf", "-out", "server.crt")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(directory / "server.crt", directory / "server.key")
    return origin("secure origin", context)


def h2_origin():
    if shutil.which("node") is None:
        return None, None
    node = subprocess.Popen(["node", "-e", """
        const server = require('node:http2').createServer();
        server.on('stream', stream => {
            stream.respond({':status': 200});
            stream.end('h2c origin');
        });
        server.listen(0, '127.0.0.1', () => console.log(server.address().port));
    """], stdout=subprocess.PIPE, text=True)
    return node, int(node.stdout.readline())


def smoke(binary, directory):
    one, two = origin("one"), origin("two")
    secure_origin = tls_origin(directory)
    h2_process, h2_port = h2_origin()
    http_port, https_port, metrics_port, proxy_port = [free_port() for _ in range(4)]
    http = f"http://127.0.0.1:{http_port}"
    https = f"https://127.0.0.1:{https_port}"
    metrics = f"http://127.0.0.1:{metrics_port}"
    first = f"http://127.0.0.1:{one.server_port}"
    second = f"http://127.0.0.1:{two.server_port}"
    config = directory / "qora.yaml"
    basic_users = directory / "basic-users"
    basic_users.write_text("smoke:$2b$05$abcdefghijklmnopqrstuu0ANPjrl01cLP0UGa/sT8OXPiwzPfk1m\n")
    digest_users = directory / "digest-users"
    ha1 = hashlib.sha256(b"smoke:qora:test-only").hexdigest()
    digest_users.write_text(f"smoke:qora:{ha1}\n")
    digest_users.chmod(0o600)
    settings = {
        "listeners": {"http": [f"127.0.0.1:{http_port}", f"127.0.0.1:{proxy_port}"],
                      "https": [f"127.0.0.1:{https_port}"],
                      "quic": [f"127.0.0.1:{https_port}"],
                      "named": {"secure-bind": {"protocol": "https", "address": f"127.0.0.1:{https_port}"}},
                      "proxy_protocol": {f"127.0.0.1:{proxy_port}": ["127.0.0.1/32"]}},
        "runtime": {"threads": 2, "quic_threads": 2, "http_redirect": "off",
                    "basic_auth": {"workers": 1}},
        "metrics": {"listen": f"127.0.0.1:{metrics_port}"},
        "docker": {"enabled": False},
        "tls": {"http2": True, "tls12": True,
                "self_signed": {"dir": str(directory / "certs"), "hosts": ["127.0.0.1"]}},
        "routes": [
            {"id": "weighted", "path": "/weighted", "upstreams": [first, second],
             "upstream_weights": [2, 1],
             "health_check": {"interval_ms": 250, "timeout_ms": 200}},
            {"id": "stick", "path": "/stick", "upstreams": [first, second],
             "sticky_cookie": {"secure": False}},
            {"path": "/private", "access": {"allowed_ips": ["192.0.2.0/24"]}, "upstream": first},
            {"path": "/basic", "access": {"basic_users_file": str(basic_users)}, "upstream": first},
            {"path": "/digest", "access": {"digest": {"realm": "qora", "users_file": str(digest_users)}},
             "upstream": first},
            {"path": "/proxy-source", "access": {"allowed_ips": ["192.0.2.0/24"]},
             "rewrite": {"replacement": "/echo"}, "upstream": first},
            {"path": "/auth", "access": {"forward_auth": {
                "url": first + "/auth", "response_headers": ["X-Auth-User"]}},
             "upstream": first, "rewrite": {"replacement": "/echo"}},
            {"id": "rewrite", "path": "/v2", "strip_prefix": True, "upstream": first,
             "rewrite": {"regex": "^/(.*)$", "replacement": "/echo/$1"},
             "rules": {"priority": 10, "methods": ["GET"], "headers": {"X-Mode": "test"},
                       "query": {"match": "yes"}, "entrypoints": ["secure-bind", "quic"]}},
            {"path": "/failure", "upstream": first,
             "circuit_breaker": {"consecutive_failures": 1, "open_ms": 10_000}},
            {"path": "/slow", "upstream": first, "max_in_flight": 1},
            {"path": "/compressed", "upstream": first,
             "middlewares": [{"name": "compression", "options": {"algorithms": ["gzip"]}}]},
            {"path": "/secure-origin", "upstream": f"https://127.0.0.1:{secure_origin.server_port}"},
            {"path": "/old", "upstream": first, "middlewares": [
                {"redirect": {"regex": "^/old/(.*)$", "location": "/new/$1", "permanent": True}},
            ]},
            {"id": "default", "upstream": first},
        ],
    }
    if h2_port is not None:
        settings["routes"].append({"path": "/h2c", "upstream": f"h2c://127.0.0.1:{h2_port}"})
    default_route = next(route for route in settings["routes"] if route.get("id") == "default")
    config.write_text(json.dumps(settings))
    engine = swarm_mock(directory / "engine.sock", one.server_port)
    log_path = directory / "qora.log"
    with log_path.open("w") as log:
        environment = {**os.environ, "SSL_CERT_FILE": str(directory / "ca.crt")}
        process = subprocess.Popen([binary, "--config", config], stdout=log, stderr=log, env=environment)
    try:
        wait_for(lambda: curl(metrics + "/ping") == (200, "OK\n"), "metrics listener did not start")
        assert curl(http + "/") == (200, "one")
        # Both directions exceed the HTTP/1 parser's initial buffer capacity.
        payload = "abc" * 4096
        extra_headers = [part for index in range(10) for part in ("-H", f"X-Extra-{index}: {index}")]
        status, response = curl(http + "/compressed", "-i", "--compressed",
                                "-H", "Accept-Encoding: gzip", "-H", "X-Payload: " + payload,
                                *extra_headers)
        headers, body = response.split("\n\n", 1)
        assert status == 200 and body == payload
        assert "content-encoding: gzip" in headers.lower()
        assert "x-payload: " + payload in headers.lower()
        assert all(f"x-extra-{index}: {index}\n" in headers.lower() + "\n" for index in range(10))
        check_websocket(http_port)
        assert proxy_request(proxy_port, b"PROXY TCP4 192.0.2.42 127.0.0.1 4321 80\r\n").endswith(
            b"/echo|-|192.0.2.42|-")
        payload = socket.inet_aton("192.0.2.43") + socket.inet_aton("127.0.0.1") + struct.pack("!HH", 4321, 80)
        v2 = b"\r\n\r\n\0\r\nQUIT\n\x21\x11" + struct.pack("!H", len(payload)) + payload
        assert proxy_request(proxy_port, v2).endswith(b"/echo|-|192.0.2.43|-")
        try:
            rejected = proxy_request(proxy_port, v2, "127.0.0.2")
        except (ConnectionResetError, BrokenPipeError):
            rejected = b""
        assert b" 200 " not in rejected
        assert curl(https + "/", "--tls-max", "1.2") == (200, "one")
        assert curl(http + "/secure-origin") == (200, "secure origin")
        if h2_port is not None:
            assert curl(http + "/h2c") == (200, "h2c origin")
        status, headers = curl(http + "/old/value", "-i")
        assert status == 301 and "location: /new/value" in headers.lower()
        for platform in [http, https]:
            assert curl(platform + "/private", "-H", "X-Forwarded-For: 192.0.2.42")[0] == 403
            assert curl(platform + "/auth", "-H", "X-Auth-User: injected")[0] == 401
            assert curl(platform + "/auth", "-H", "Authorization: Bearer smoke") == (
                200, "/echo|-|127.0.0.1|verified")
        assert curl(https + "/digest", "--digest", "-u", "smoke:test-only") == (200, "one")
        with concurrent.futures.ThreadPoolExecutor(max_workers=24) as executor:
            responses = list(executor.map(
                lambda _: curl(https + "/basic", "-u", "smoke:test-only"), range(24)))
        assert responses == [(200, "one")] * 24, responses
        assert "qora_basic_auth_checks_total 1\n" in curl(metrics + "/metrics")[1]
        assert curl(https + "/digest", "--digest", "-u", "smoke:wrong")[0] == 401
        status, challenge = curl(https + "/digest", "-i")
        assert status == 401
        nonce = re.search(r'nonce="([^"]+)"', challenge).group(1)
        ha2 = hashlib.sha256(b"GET:/digest").hexdigest()
        response = hashlib.sha256(f"{ha1}:{nonce}:00000001:smoketest:auth:{ha2}".encode()).hexdigest()
        authorization = (
            f'Digest username="smoke", realm="qora", nonce="{nonce}", uri="/digest", '
            f'response="{response}", algorithm=SHA-256, qop=auth, nc=00000001, cnonce="smoketest"'
        )
        assert curl(https + "/digest", "-H", "Authorization: " + authorization) == (200, "one")
        assert curl(https + "/digest", "-H", "Authorization: " + authorization)[0] == 401
        assert curl(http + "/v2/foo?match=yes", "-H", "X-Mode: test") == (200, "one")
        assert curl(https + "/v2/foo?match=yes", "-H", "X-Mode: test",
                    "-H", "X-Forwarded-For: 192.0.2.42") == (200, "/echo/foo?match=yes|/v2|127.0.0.1|-")
        if "HTTP3" in subprocess.check_output(["curl", "-V"], text=True):
            assert curl(https + "/v2/foo?match=yes", "--http3-only", "-H", "X-Mode: test") == (
                200, "/echo/foo?match=yes|/v2|127.0.0.1|-")
            assert curl(https + "/weighted", "--http3-only")[0] == 200
            assert curl(https + "/secure-origin", "--http3-only") == (200, "secure origin")
            if h2_port is not None:
                assert curl(https + "/h2c", "--http3-only") == (200, "h2c origin")

        responses = [curl(http + "/weighted")[1] for _ in range(6)]
        assert responses.count("one") == 4 and responses.count("two") == 2, responses
        first_cookie = directory / "cookies.txt"
        status, selected = curl(http + "/stick", "-c", str(first_cookie))
        assert status == 200
        assert curl(http + "/stick", "-b", str(first_cookie)) == (200, selected)

        two.healthy = False
        wait_for(lambda: [endpoint["healthy"] for route in json.loads(curl(metrics + "/api/routes")[1])
                          if route["id"] == "weighted" for endpoint in route["upstreams"]] == [True, False],
                 "health check did not eject the second origin")
        assert all(curl(http + "/weighted") == (200, "one") for _ in range(3))
        two.healthy = True
        wait_for(lambda: any(curl(http + "/weighted") == (200, "two") for _ in range(3)),
                 "recovered origin did not rejoin rotation")

        assert curl(http + "/failure")[0] == 500
        assert curl(http + "/failure")[0] == 503
        with concurrent.futures.ThreadPoolExecutor() as executor:
            pending = executor.submit(curl, http + "/slow")
            assert one.slow.wait(3)
            assert curl(http + "/slow")[0] == 429
            assert pending.result()[0] == 200

        default_route["upstream"] = "invalid"
        config.write_text(json.dumps(settings))
        wait_for(lambda: "qora_reload_errors_total 1\n" in curl(metrics + "/metrics")[1],
                 "invalid reload was not recorded")
        assert curl(http + "/") == (200, "one")
        default_route["upstream"] = second
        basic_users.write_text("smoke:$2b$05$abcdefghijklmnopqrstuuZHDdPPl57vGSi2Jpi.TeOSHlzyP0rb6\n")
        config.write_text(json.dumps(settings))
        wait_for(lambda: curl(http + "/") == (200, "two"), "valid reload was not applied")
        assert curl(https + "/basic", "-u", "smoke:test-only")[0] == 401
        assert curl(https + "/basic", "-u", "smoke:changed") == (200, "one")
        fragments = directory / "routes.d"
        fragments.mkdir()
        settings["providers"] = {"file": {"directory": "routes.d"}}
        config.write_text(json.dumps(settings))
        route = fragments / "api.toml"
        route.write_text(f'[[routes]]\npath = "/fragment"\nupstream = "{first}"\n')
        wait_for(lambda: curl(http + "/fragment") == (200, "one"), "missing TOML route")
        route.write_text('[[routes]]\npath = "/fragment"\nupstream = "invalid"\n')
        wait_for(lambda: "qora_reload_errors_total 2\n" in curl(metrics + "/metrics")[1],
                 "bad fragment was not rejected")
        assert curl(http + "/fragment") == (200, "one")
        route.write_text(f'[[routes]]\npath = "/fragment"\nupstream = "{second}"\n')
        wait_for(lambda: curl(http + "/fragment") == (200, "two"), "fragment edit ignored")
        route.unlink()
        wait_for(lambda: curl(http + "/fragment") == (200, "two") and
                 not any("api.toml" in r["source"] for r in json.loads(curl(metrics + "/api/routes")[1])),
                 "deleted fragment still active")
        exposition = curl(metrics + "/metrics")[1]
        assert '# TYPE qora_http_request_duration_seconds histogram\n' in exposition
        assert 'qora_http_requests_total{protocol="http1",class="2xx"}' in exposition

        settings["docker"] = {"enabled": True, "swarm_mode": True, "poll_interval_ms": 500,
                              "socket": str(directory / "engine.sock")}
        config.write_text(json.dumps(settings))
        def discovered():
            routes = json.loads(curl(metrics + "/api/routes")[1])
            return [endpoint["address"] for route in routes if route["source"] == "docker:swarm:svc"
                    for endpoint in route["upstreams"]]

        wait_for(lambda: len(discovered()) == 2, "Swarm discovery did not group two replicas")
        assert curl(http + "/", "-H", "Host: swarm.test") == (200, "one")
        engine.payload["/tasks"] = engine.payload["/tasks"][:1]
        wait_for(lambda: len(discovered()) == 1, "removed Swarm task remained in rotation")
    except BaseException:
        print(log_path.read_text(), file=sys.stderr)
        raise
    finally:
        process.terminate()
        process.wait(timeout=10)
        engine.shutdown()
        engine.server_close()
        one.shutdown()
        two.shutdown()
        secure_origin.shutdown()
        if h2_process is not None:
            h2_process.terminate()
            h2_process.wait(timeout=5)


if __name__ == "__main__":
    binary = Path(sys.argv[1] if len(sys.argv) > 1 else "target/release/qora").resolve()
    with tempfile.TemporaryDirectory(prefix="qora-smoke-") as path:
        smoke(binary, Path(path))
    print("Qora integration smoke test passed")
