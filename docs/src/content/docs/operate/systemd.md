---
title: Run Qora with systemd
description: Install the release binary under a dedicated Linux account, validate the unit, rotate configuration and roll back.
---

## Install a local service

These commands assume Linux with systemd, a release build from the
[quick start](../../start/quickstart/) and a local origin on port 9000.
Run the account creation step once. If your distribution uses a
different path for `nologin`, use the installed path.

```sh
sudo useradd --system --home-dir /var/lib/qora --shell /usr/sbin/nologin qora
sudo install -d -o root -g qora -m 0750 /etc/qora
sudo install -d -o qora -g qora -m 0750 /var/lib/qora
sudo install -m 0755 target/release/qora /usr/local/bin/qora
```

Save this as `qora.yaml` in your working directory:

```yaml
listeners:
  http: ["127.0.0.1:8080"]
  https: []
  quic: []
docker: {enabled: false}
tls: {self_signed: {enabled: false}}
metrics: {listen: "127.0.0.1:9090"}
routes:
  - id: local
    upstream: http://127.0.0.1:9000
```

```sh
sudo install -o root -g qora -m 0640 qora.yaml /etc/qora/qora.yaml
sudo -u qora /usr/local/bin/qora --config /etc/qora/qora.yaml --check
```

## Service unit

Save as `/etc/systemd/system/qora.service`. All writable application
state should live under `/var/lib/qora`. Use absolute certificate and
configuration paths so manual checks see the same files as systemd.

```ini
[Unit]
Description=Qora reverse proxy
After=network-online.target
Wants=network-online.target

[Service]
User=qora
Group=qora
WorkingDirectory=/var/lib/qora
StateDirectory=qora
Environment=RUST_LOG=info
ExecStartPre=/usr/local/bin/qora --config /etc/qora/qora.yaml --check
ExecStart=/usr/local/bin/qora --config /etc/qora/qora.yaml
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
UMask=0077

[Install]
WantedBy=multi-user.target
```

`ExecStartPre` runs a real configuration check. A required snapshot can
be fetched once in this process and again at startup. Size the service
startup timeout for the number of sources and their response times.
For ports 80 or 443, grant `AmbientCapabilities=CAP_NET_BIND_SERVICE`
and `CapabilityBoundingSet=CAP_NET_BIND_SERVICE` in `[Service]` on systems
that require the capability. No elevated port privilege is needed here.

```sh
sudo systemd-analyze verify /etc/systemd/system/qora.service
sudo systemctl daemon-reload
sudo systemctl enable --now qora
sudo journalctl -u qora -n 50 --no-pager
curl -fsS http://127.0.0.1:9090/ping
curl -fsS http://127.0.0.1:8080/ -o /dev/null -w '%{http_code}\n'
```

## Change the running service

For route changes install the new YAML as `qora.yaml.next` beside the
live file with the same owner and permissions. Validate that file as
`qora`, then rename it over the original on the same filesystem. Observe
the route list and a real request. Qora watches the file modification
time. This unit defines no `ExecReload`.

Use `systemctl daemon-reload` after editing the unit, and
`systemctl restart qora` after changing the executable, listeners,
plugin trust policy or runtime settings. For continuous service use a
second instance and move traffic before restarting. Keep the previous
binary and configuration together for [rollback](../../start/upgrade/).
