# Qora

Qora is a Rust reverse proxy for HTTP/1.1, HTTP/2 and HTTP/3. It uses Pingora
for TCP and Quinn for QUIC. Routes come from YAML, TOML or Docker Compose and Swarm
services labeled with `qora.*`. Qora supports health-based load balancing,
route-level access policies, ACME certificates and Prometheus metrics.

**[Documentation](https://qora-rs.github.io/qora/)** ·
[Worker scaling and memory](https://qora-rs.github.io/qora/operate/worker-benchmark/) ·
[Qora vs. nginx and Traefik](https://qora-rs.github.io/qora/operate/traefik-benchmark/) ·
[Quick start source](docs/src/content/docs/start/quickstart.mdx) ·
[Configuration reference source](docs/src/content/docs/configure/reference.md)

## Qora 0.3.1

Basic Auth now shares concurrent password checks, queues bursts and caches
successful checks for 60 seconds by default. See [settings and security
considerations](docs/src/content/docs/configure/access.md#basic-auth-concurrency-and-caching).

### Separate route files

Try the [main TOML file](deploy/toml/qora.toml) and its
[API route](deploy/toml/routes.d/api.toml) with a build from this checkout:

```sh
./target/release/qora --config deploy/toml/qora.toml --check
./target/release/qora --config deploy/toml/qora.toml
```

Set `providers.file.filename` for one file or `providers.file.directory`
for a directory of YAML and TOML routes. See [file discovery and reload](docs/src/content/docs/configure/files.md).

## Qora 0.3.0

Read the [upgrade notes](docs/src/content/docs/start/upgrade.md) before
switching an existing proxy. This release adds middleware contracts,
native Rust and WASM examples, Cap’n Proto and gRPC services, optional
body processing and routing improvements.

For assistants: [page directory](https://qora-rs.github.io/qora/llms.txt),
[complete Markdown](https://qora-rs.github.io/qora/llms-full.txt) and
[section index](https://qora-rs.github.io/qora/search-index.json).
Build and search a local copy with Node 24 and Python 3.9+:

```sh
npm ci --prefix docs
npm run build --prefix docs
python3 docs/dist/qora-search.py "reroute" --json --limit 3
```

See [offline full-text search](docs/src/content/docs/start/ai.md) for
the JSON format and how to cite matching sections.

## Build and run

Requires Rust 1.95 or newer, CMake and a C toolchain.

```sh
cargo build --workspace --release --locked
./target/release/qora --version
```

With an origin listening on port `9000`, save this as `qora.yaml`:

```yaml
listeners:
  http: ["127.0.0.1:8080"]
docker:
  enabled: false
tls:
  self_signed:
    enabled: false
routes:
  - upstream: http://127.0.0.1:9000
```

Use `./target/release/bench-backend 127.0.0.1:9000 128` in a separate terminal
if you need a test origin.

```sh
./target/release/qora --config qora.yaml --check
./target/release/qora --config qora.yaml
```

Send a request to `http://127.0.0.1:8080/`. The separate monitoring listener at
`127.0.0.1:9090` serves `/ping`, `/metrics` and `/api/routes`.

## Deploy and operate

- [Container deployment](docs/src/content/docs/start/deploy.mdx) and the
  [example YAML](deploy/qora.example.yaml)
- [Docker and Swarm labels](docs/src/content/docs/configure/docker.md)
- [Custom middleware: native Rust, WASM, Cap’n Proto and gRPC](docs/src/content/docs/configure/plugins.md)
- [Build three middleware handlers in Rust](docs/src/content/docs/configure/rust-middleware.mdx)
- [Proxy configuration recipes using `qora.*` labels](docs/src/content/docs/configure/label-recipes.md)
- [Routing](docs/src/content/docs/configure/routing.md),
  [access policies](docs/src/content/docs/configure/access.md) and
  [TLS and ACME](docs/src/content/docs/configure/tls.md)
- [Metrics and health](docs/src/content/docs/operate/observability.md) and the
  [operations runbook](docs/src/content/docs/operate/runbook.md)
- [Migration from Traefik 1.7](docs/src/content/docs/start/migrate.md)

The container workflow builds `linux/amd64` for Docker Hub. See
the [release guide](docs/src/content/docs/operate/release.md) for tags,
credentials and GitHub Pages setup.

## Verify changes

```sh
cargo test --workspace --locked
python3 scripts/qora-smoke.py target/release/qora
```

[Benchmarks and tests](docs/src/content/docs/operate/benchmarks.md) covers
live Docker and ACME tests and repeatable performance comparisons.

To preview the documentation locally with Node 24 or newer:

```sh
cd docs
npm ci
npm run dev
```

## License

Qora is available under the [MIT License](LICENSE). Vendored Pingora code
retains its [Apache 2.0 license](vendor/pingora-core/LICENSE).
