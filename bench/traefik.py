#!/usr/bin/env python3
"""Compare Qora, nginx and Traefik against the same local origin at fixed offered rates."""

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import resource
import socket
from statistics import median
import subprocess
import tempfile
import time
import uuid


PROTOCOLS = {
    "h1": ("http", "1.1"),
    "h2": ("https", "2"),
    "h3": ("https", "3"),
}
PERCENTILES = ("p10", "p25", "p50", "p75", "p90", "p95", "p99", "p99.9")
CLOCK_TICKS = os.sysconf("SC_CLK_TCK")


def command(*args):
    return subprocess.check_output(args, text=True).strip()


def cpu_set(value):
    cpus = set()
    for part in value.split(","):
        start, _, end = part.partition("-")
        cpus.update(range(int(start), int(end or start) + 1))
    return cpus


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def write_configs(tmp, origin, http, https, workers):
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
         "-nodes", "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
         "-keyout", str(tmp / "key.pem"), "-out", str(tmp / "cert.pem")],
        check=True, capture_output=True,
    )
    certificates = {"cert": "/bench/cert.pem", "key": "/bench/key.pem"}
    (tmp / "qora.json").write_text(json.dumps({
        "listeners": {"http": [f"127.0.0.1:{http}"], "https": [f"127.0.0.1:{https}"],
                      "quic": [f"127.0.0.1:{https}"]},
        "tls": {"http2": True, "strict_sni": True, "self_signed": {"enabled": False},
                "certs": [{"hosts": ["localhost"], **certificates}]},
        "docker": {"enabled": False}, "metrics": {"listen": None},
        "runtime": {"threads": workers, "quic_threads": workers, "browser_cache_secs": 0,
                    "http_redirect": "off", "upstream_keepalive_pool_size": 256},
        "log": {"access_log": False, "errors": False},
        "routes": [{"host": "localhost", "upstream": origin}],
    }))
    (tmp / "traefik-v3.yml").write_text(f"""entryPoints:
  web:
    address: "127.0.0.1:{http}"
  secure:
    address: "127.0.0.1:{https}"
    http3: {{}}
providers:
  file:
    filename: /bench/routes.yml
    watch: false
log:
  level: ERROR
serversTransport:
  maxIdleConnsPerHost: 256
""")
    (tmp / "routes.yml").write_text(f"""http:
  routers:
    plain:
      entryPoints: [web]
      rule: "Host(`localhost`)"
      service: origin
    secure:
      entryPoints: [secure]
      rule: "Host(`localhost`)"
      service: origin
      tls: {{}}
  services:
    origin:
      loadBalancer:
        servers:
          - url: "{origin}"
tls:
  certificates:
    - certFile: /bench/cert.pem
      keyFile: /bench/key.pem
  options:
    default:
      minVersion: VersionTLS13
""")
    (tmp / "traefik-v1.toml").write_text(f"""defaultEntryPoints = ["web", "secure"]
logLevel = "ERROR"
maxIdleConnsPerHost = 256
checkNewVersion = false
sendAnonymousUsage = false

[entryPoints.web]
address = "127.0.0.1:{http}"

[entryPoints.secure]
address = "127.0.0.1:{https}"
  [entryPoints.secure.tls]
  minVersion = "VersionTLS12"
    [[entryPoints.secure.tls.certificates]]
    certFile = "/bench/cert.pem"
    keyFile = "/bench/key.pem"

[file]
[backends.origin.servers.local]
url = "{origin}"
[frontends.local]
backend = "origin"
  [frontends.local.routes.host]
  rule = "Host:localhost"
""")
    (tmp / "nginx.conf").write_text(f"""worker_processes {workers};
error_log /dev/stderr error;
pid /tmp/qora-bench-nginx.pid;
events {{ worker_connections 4096; }}
http {{
    access_log off;
    gzip off;
    upstream origin {{
        server {origin.removeprefix("http://")};
        keepalive 256;
        keepalive_requests 100000;
    }}
    server {{
        listen 127.0.0.1:{http};
        listen 127.0.0.1:{https} ssl;
        listen 127.0.0.1:{https} quic reuseport;
        server_name localhost;
        http2 on;
        ssl_protocols TLSv1.3;
        ssl_certificate /bench/cert.pem;
        ssl_certificate_key /bench/key.pem;
        location / {{
            proxy_pass http://origin;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_set_header Host $http_host;
            proxy_set_header X-Forwarded-Host $http_host;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
            proxy_set_header X-Forwarded-Proto $scheme;
            proxy_buffering off;
        }}
    }}
}}
""")


@contextmanager
def proxy(image, args, tmp, cpus):
    name = f"qora-bench-{uuid.uuid4().hex[:12]}"
    command(
        "docker", "run", "-d", "--name", name, "--network", "host",
        "--cpuset-cpus", cpus, "-e", f"GOMAXPROCS={len(cpu_set(cpus))}", "-e", "RUST_LOG=error",
        "-v", f"{tmp}:/bench:ro", image, *args,
    )
    try:
        yield int(command("docker", "inspect", "-f", "{{.State.Pid}}", name))
    except BaseException:
        subprocess.run(["docker", "logs", "--tail", "20", name], check=False)
        raise
    finally:
        subprocess.run(["docker", "rm", "-f", name], stdout=subprocess.DEVNULL, check=False)


def probe(url, protocol, body_size, tls_version="1.3"):
    version = {"h1": "--http1.1", "h2": "--http2", "h3": "--http3-only"}[protocol]
    tls = [f"--tlsv{tls_version}", "--tls-max", tls_version, "--insecure"] if protocol != "h1" else []
    body, negotiated = command(
        "curl", "--noproxy", "*", "--ipv4", "--fail", "--silent", "--show-error", "--max-time", "2",
        version, *tls, "-w", "\n%{http_version}", url,
    ).rsplit("\n", 1)
    if negotiated != PROTOCOLS[protocol][1] or len(body.encode()) != body_size:
        raise ValueError(f"{url}: unexpected HTTP/{negotiated} or response body")


def wait_ready(url, body_size, process):
    for _ in range(40):
        if process == 0 or not Path(f"/proc/{process}").is_dir():
            raise RuntimeError(f"Proxy or origin exited before {url} was ready")
        try:
            probe(url, "h1", body_size)
            return
        except subprocess.CalledProcessError:
            time.sleep(0.15)
    raise RuntimeError(f"Timed out waiting for {url}")


def cpu_seconds(pid):
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / CLOCK_TICKS


def container_cgroup(pid):
    for line in Path(f"/proc/{pid}/cgroup").read_text().splitlines():
        if line.startswith("0::/"):
            path = Path("/sys/fs/cgroup") / line[4:]
            if (path / "memory.stat").is_file() and (path / "cpu.stat").is_file():
                return path
    raise RuntimeError("Docker must expose the proxy's CPU and memory stats in cgroup v2")


def stat_value(path, key):
    return next(int(line.split()[1]) for line in path.read_text().splitlines() if line.startswith(key + " "))


def memory_mib(cgroup):
    current = int((cgroup / "memory.current").read_text())
    inactive = stat_value(cgroup / "memory.stat", "inactive_file")
    return max(0, current - inactive) / 1024**2


def client_cpu():
    stats = resource.getrusage(resource.RUSAGE_CHILDREN)
    return stats.ru_utime + stats.ru_stime


def load_command(args, protocol, url, rate, duration):
    return [
        "taskset", "-c", args.client_cpus, "oha",
        "--worker-threads", str(len(cpu_set(args.client_cpus))),
        "--ipv4", "--disable-compression", "--http-version", PROTOCOLS[protocol][1],
        "--insecure", "--wait-ongoing-requests-after-deadline",
        "-c", str(args.connections), "-p", "1", "-q", str(rate), "-z", f"{duration}s",
        "-t", "2s", "--latency-correction", "--no-tui",
        "--stats-success-breakdown", "--output-format", "json", url,
    ]


def measure(args, url, protocol, rate, cgroup, origin_pid, output):
    before_proxy = stat_value(cgroup / "cpu.stat", "usage_usec")
    before_origin = cpu_seconds(origin_pid)
    before_client = client_cpu()
    memory = [memory_mib(cgroup)]
    start = time.monotonic()
    with output.open("w") as raw:
        runner = subprocess.Popen(load_command(args, protocol, url, rate, args.seconds), stdout=raw)
        try:
            while runner.poll() is None:
                if time.monotonic() - start > args.seconds + 20:
                    raise TimeoutError(f"Load client did not finish {output.name}")
                memory.append(memory_mib(cgroup))
                time.sleep(0.12)
            if runner.returncode:
                raise RuntimeError(f"Load client failed for {output.name}: {runner.returncode}")
        finally:
            if runner.poll() is None:
                runner.kill()
                runner.wait()
    elapsed = time.monotonic() - start
    proxy_cpu = (stat_value(cgroup / "cpu.stat", "usage_usec") - before_proxy) / 1_000_000
    origin_cpu = cpu_seconds(origin_pid) - before_origin
    generator_cpu = client_cpu() - before_client
    result = json.loads(output.read_text())
    statuses = result["statusCodeDistribution"]
    failures = result["errorDistribution"]
    responses = sum(statuses.values())
    total = responses + sum(failures.values())
    ok = statuses.get("200", 0)
    if total == 0:
        raise RuntimeError(f"No attempts counted in {output.name}")
    if responses and ok == responses and result["summary"]["sizePerRequest"] != args.body_bytes:
        raise RuntimeError(f"Unexpected response size in {output.name}")
    latency = result["latencyPercentilesSuccessful"]
    return {
        "elapsed_s": round(result["summary"]["total"], 5),
        "ok_rps": round(ok / result["summary"]["total"], 2),
        "attempted": total,
        "ok": ok,
        "statuses": statuses,
        "errors": failures,
        "latency_ms": {key: None if latency[key] is None else round(latency[key] * 1000, 4)
                       for key in PERCENTILES},
        "proxy_cores": round(proxy_cpu / elapsed, 4),
        "origin_cores": round(origin_cpu / elapsed, 4),
        "client_cores": round(generator_cpu / elapsed, 4),
        "cpu_us_per_ok": round(proxy_cpu * 1_000_000 / ok, 2) if ok else None,
        "memory_median_mib": round(median(memory), 2),
        "memory_peak_mib": round(max(memory), 2),
    }


def run(args):
    origin_port, http = free_port(), free_port()
    with socket.socket() as tcp:
        tcp.bind(("127.0.0.1", 0))
        https = tcp.getsockname()[1]
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.bind(("127.0.0.1", https))
    origin = f"http://127.0.0.1:{origin_port}"
    targets = {
        "qora": (args.qora_image, ("--config", "/bench/qora.json"), {"h1", "h2", "h3"}),
        "qora-baseline": (args.qora_baseline_image, ("--config", "/bench/qora.json"), {"h1", "h2", "h3"}),
        "nginx": (args.nginx_image, ("nginx", "-g", "daemon off;", "-c", "/bench/nginx.conf"), {"h1", "h2", "h3"}),
        "traefik3": (args.traefik_image, ("--configFile=/bench/traefik-v3.yml",), {"h1", "h2", "h3"}),
        "traefik1": (args.legacy_image, ("--configFile=/bench/traefik-v1.toml",), {"h1", "h2"}),
    }
    targets = {name: targets[name] for name in args.targets}
    metadata = {
        "recorded_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "host": {
            "cpu": next(line.split(":", 1)[1].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
                        if line.startswith("model name")),
            "kernel": platform.release(),
            "proxy_cpus": args.proxy_cpus, "origin_cpus": args.origin_cpus, "client_cpus": args.client_cpus,
        },
        "oha": command("oha", "--version"),
        "images": {name: {key: info[key] for key in ("Id", "RepoDigests")} | {
            "tag": image, "revision": (info["Config"]["Labels"] or {}).get("org.opencontainers.image.revision"),
        } for name, (image, _, _) in targets.items()
            for info in json.loads(command("docker", "image", "inspect", image))},
        "rates": args.rates, "seconds": args.seconds, "repetitions": args.repetitions,
        "connections": args.connections, "body_bytes": args.body_bytes,
        "proxy_cores": len(cpu_set(args.proxy_cpus)),
        "memory_metric": "cgroup v2 memory.current minus inactive_file",
    }
    runs = []
    args.output.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix="qora-compare-") as config, (args.output / "origin.log").open("w") as log:
        tmp = Path(config).resolve()
        write_configs(tmp, origin, http, https, len(cpu_set(args.proxy_cpus)))
        backend = subprocess.Popen(
            ["taskset", "-c", args.origin_cpus, str(args.backend.resolve()), f"127.0.0.1:{origin_port}",
             str(args.body_bytes)], stdout=log, stderr=log,
        )
        try:
            # The origin is not a proxy and does not depend on Host.
            wait_ready(origin, args.body_bytes, backend.pid)
            names = list(targets)
            for repetition in range(1, args.repetitions + 1):
                offset = (repetition - 1) % len(names)
                for name in names[offset:] + names[:offset]:
                    image, options, supported = targets[name]
                    for protocol in args.protocols:
                        if protocol not in supported:
                            continue
                        with proxy(image, options, tmp, args.proxy_cpus) as pid:
                            wait_ready(f"http://localhost:{http}", args.body_bytes, pid)
                            time.sleep(0.5)
                            cgroup = container_cgroup(pid)
                            idle_mib = round(memory_mib(cgroup), 2)
                            scheme, _ = PROTOCOLS[protocol]
                            url = f"{scheme}://localhost:{http if protocol == 'h1' else https}/"
                            probe(url, protocol, args.body_bytes, "1.2" if name == "traefik1" else "1.3")
                            subprocess.run(load_command(args, protocol, url, min(args.rates), 1),
                                           stdout=subprocess.DEVNULL, check=True)
                            for rate in args.rates:
                                path = args.output / f"{name}-{protocol}-{rate}-r{repetition}.json"
                                sample = measure(args, url, protocol, rate, cgroup, backend.pid, path)
                                runs.append({"target": name, "protocol": protocol, "rate": rate,
                                             "repetition": repetition, "memory_idle_mib": idle_mib, **sample})
                                print(f"{name} {protocol} r{repetition} @ {rate}: "
                                      f"{sample['ok_rps']:.0f} ok/s, {sample['proxy_cores']:.2f} cores",
                                      flush=True)
        finally:
            backend.terminate()
            backend.wait(timeout=8)
    (args.output / "samples.json").write_text(json.dumps({"method": metadata, "samples": runs}, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new directory for JSON results and logs")
    parser.add_argument("--backend", type=Path, default=Path("target/release/bench-backend"))
    parser.add_argument("--qora-image", default="qora:benchmark")
    parser.add_argument("--qora-baseline-image", help="second Qora image for an interleaved comparison")
    parser.add_argument("--nginx-image", default="nginx:alpine")
    parser.add_argument("--traefik-image", default="traefik:v3.8.0")
    parser.add_argument("--legacy-image", default="traefik:v1.7.30")
    parser.add_argument("--proxy-cpus", default="0,1")
    parser.add_argument("--origin-cpus", default="2,3")
    parser.add_argument("--client-cpus", default="4-7")
    parser.add_argument("--protocols", nargs="+", choices=PROTOCOLS, default=list(PROTOCOLS))
    target_names = ("qora", "nginx", "traefik3", "traefik1")
    parser.add_argument("--targets", nargs="+", choices=(*target_names, "qora-baseline"),
                        default=list(target_names))
    parser.add_argument("--rates", nargs="+", type=int, default=[2000, 8000, 16000, 32000, 64000])
    parser.add_argument("--seconds", type=int, default=4)
    parser.add_argument("--repetitions", type=int, default=3)
    parser.add_argument("--connections", type=int, default=64)
    parser.add_argument("--body-bytes", type=int, default=128)
    args = parser.parse_args()
    if "qora-baseline" in args.targets and not args.qora_baseline_image:
        parser.error("--targets qora-baseline requires --qora-baseline-image")
    cpu_groups = [cpu_set(cpus) for cpus in (args.proxy_cpus, args.origin_cpus, args.client_cpus)]
    if any(not group for group in cpu_groups) or sum(map(len, cpu_groups)) != len(set.union(*cpu_groups)):
        parser.error("CPU groups must be nonempty and must not overlap")
    if args.rates != sorted(set(args.rates)) or min(args.rates) < 1:
        parser.error("rates must be positive, unique and in ascending order")
    if min(args.seconds, args.repetitions, args.connections, args.body_bytes) <= 0:
        parser.error("duration, repetitions, connections and body size must be positive")
    run(args)


if __name__ == "__main__":
    main()
