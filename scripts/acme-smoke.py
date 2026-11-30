#!/usr/bin/env python3
"""Verify all three ACME challenges against local Pebble test containers."""

import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time


def free_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def run(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True).stdout


def wait_for(predicate, message, timeout=20):
    until = time.monotonic() + timeout
    while time.monotonic() < until:
        try:
            if predicate():
                return
        except subprocess.CalledProcessError:
            pass
        time.sleep(0.2)
    raise AssertionError(message)


def smoke(binary, directory):
    dns_port, management_port, directory_port, root_port, http_port, tls_port = [
        free_port() for _ in range(6)
    ]
    suffix = directory.name
    dns = f"dns-{suffix}"
    ca = f"ca-{suffix}"
    containers = []
    log_paths = []
    directory_url = f"https://localhost:{directory_port}/dir"
    ca_file = directory / "pebble-ca.pem"
    try:
        run("docker", "run", "--rm", "-d", "--name", dns, "--network", "host",
            "ghcr.io/letsencrypt/pebble-challtestsrv:latest",
            "-dnsserver", f"127.0.0.1:{dns_port}", "-management", f"127.0.0.1:{management_port}",
            "-http01", "", "-https01", "", "-tlsalpn01", "", "-doh", "", "-defaultIPv6", "")
        containers.append(dns)
        config = directory / "pebble.json"
        config.write_text(json.dumps({
            "pebble": {
                "listenAddress": f"127.0.0.1:{directory_port}",
                "managementListenAddress": f"127.0.0.1:{root_port}",
                "certificate": "test/certs/localhost/cert.pem",
                "privateKey": "test/certs/localhost/key.pem",
                "httpPort": http_port, "tlsPort": tls_port,
            },
        }))
        run("docker", "run", "--rm", "-d", "--name", ca, "--network", "host",
            "-e", "PEBBLE_VA_NOSLEEP=1", "-e", "PEBBLE_WFE_NONCEREJECT=0",
            "-v", f"{config}:/pebble-smoke.json:ro", "ghcr.io/letsencrypt/pebble:latest",
            "-strict=false", "-config", "/pebble-smoke.json", "-dnsserver", f"127.0.0.1:{dns_port}")
        containers.append(ca)
        run("docker", "cp", f"{ca}:/test/certs/pebble.minica.pem", str(ca_file))
        wait_for(lambda: run("curl", "-fsS", "--cacert", str(ca_file), directory_url), "Pebble did not start")
        root = directory / "issued-root.pem"
        root.write_text(run("curl", "-fsS", "--cacert", str(ca_file),
                            f"https://localhost:{root_port}/roots/0"))
        hook = directory / "dns-hook"
        interpreter = shutil.which("python3")
        if interpreter is None:
            raise RuntimeError("Python 3 must be available on PATH for the test hook")
        hook.write_text(f"""#!{interpreter}
import json, sys, urllib.request
action, host, value = sys.argv[1:]
endpoint = 'set-txt' if action == 'present' else 'clear-txt'
body = {{'host': f'{{host}}.', 'value': value}}
request = urllib.request.Request('http://127.0.0.1:{management_port}/' + endpoint,
    data=json.dumps(body).encode(), headers={{'Content-Type': 'application/json'}}, method='POST')
opener = urllib.request.build_opener(urllib.request.ProxyHandler({{}}))
opener.open(request, timeout=5).close()
""")
        hook.chmod(0o700)
        for challenge, host, server_name in [
            ("http-01", "http.qora.test", "http.qora.test"),
            ("tls-alpn-01", "tls.qora.test", "tls.qora.test"),
            ("dns-01", "*.dns.qora.test", "child.dns.qora.test"),
        ]:
            state = directory / challenge
            config = directory / "qora.json"
            config.write_text(json.dumps({
                "listeners": {"http": [f"127.0.0.1:{http_port}"], "https": [f"127.0.0.1:{tls_port}"]},
                "metrics": {"listen": None},
                "docker": {"enabled": False},
                "runtime": {"threads": 2, "quic_threads": 2},
                "tls": {"self_signed": {"enabled": False}, "acme": {
                    "enabled": True, "directory": directory_url, "state_dir": str(state),
                    "challenge": challenge, "hosts": [host], "dns_hook": str(hook), "dns_wait_secs": 1,
                }},
            }))
            log_path = directory / f"{challenge}.log"
            log_paths.append(log_path)
            with log_path.open("w") as log:
                process = subprocess.Popen([binary, "--config", config], stdout=log, stderr=log,
                                           env={**os.environ, "SSL_CERT_FILE": str(ca_file)})
            try:
                wait_for(lambda: list(state.glob("*.pem")), f"{challenge} certificate was not issued")
                bundle, = state.glob("*.pem")
                assert bundle.stat().st_mode & 0o777 == 0o600
                for _ in range(2):
                    result = subprocess.run(
                        ["openssl", "s_client", "-connect", f"127.0.0.1:{tls_port}",
                         "-servername", server_name, "-verify_hostname", server_name,
                         "-verify_return_error", "-CAfile", str(root)],
                        input="", text=True, capture_output=True, timeout=5,
                    )
                    if result.returncode == 0:
                        break
                    time.sleep(0.2)
                assert result.returncode == 0, result.stderr
                print(f"{challenge}: issued, persisted and served")
            finally:
                process.terminate()
                process.wait(timeout=10)
    except BaseException:
        for path in log_paths:
            print(path.read_text(), file=sys.stderr)
        for container in containers:
            subprocess.run(["docker", "logs", container], check=False)
        raise
    finally:
        for container in reversed(containers):
            subprocess.run(["docker", "stop", "-t", "1", container], capture_output=True, check=False)


if __name__ == "__main__":
    qora = Path(sys.argv[1] if len(sys.argv) > 1 else "target/release/qora").resolve()
    with tempfile.TemporaryDirectory(prefix="qora-acme-") as path:
        smoke(qora, Path(path))
