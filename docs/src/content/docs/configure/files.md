---
title: TOML and separate route files
description: Configure Qora with YAML or TOML and reload routes from a single file or a directory.
---

Available since Qora 0.3.1. The file
provider follows the same split as Traefik: put listeners and shared
settings in the main configuration, and change routing independently.
Use Qora's [route fields](../routing/) in both formats.

## Start with one file

Save `/etc/qora/qora.toml`:

```toml
[listeners]
http = ["127.0.0.1:8080"]
https = []
quic = []

[docker]
enabled = false

[tls.self_signed]
enabled = false

[providers.file]
filename = "api.toml"
```

Save `/etc/qora/api.toml`. Each `[[routes]]` starts a new route.
Nested `[routes.rules]` or `[routes.access]` tables apply to the last route.

```toml
[[routes]]
id = "api"
path = "/api"
strip_prefix = true
upstream = "http://127.0.0.1:9000"
middlewares = ["request_id", { headers = { response_set = { x-route = "api" } } }]
```

```sh
qora --config /etc/qora/qora.toml --check
qora --config /etc/qora/qora.toml
```

With the [test origin](../../start/quickstart/) running, try
`curl -i http://127.0.0.1:8080/api/orders`. Look for `x-route: api`.
Change the header value in `api.toml` and repeat after a second.

For a single self-contained TOML configuration, omit `[providers.file]`
and put `[[routes]]` directly in `qora.toml`. Inline routes can also
coexist with external ones. Set `QORA_CONFIG` or `--config` to select
the main file explicitly. For containers, mount the parent directory
and override the image's default command with `--config /etc/qora/qora.toml`.

## Switch to a directory

Move `api.toml` into `/etc/qora/routes.d/` and replace the provider
section with:

```toml
[providers.file]
directory = "routes.d"
```

An existing YAML installation can use the same directory:

```yaml
providers:
  file:
    directory: routes.d
```

Add `routes.d/web.yaml`:

```yaml
routes:
  - id: web
    path: /
    upstream: http://127.0.0.1:9001
```

Choose exactly one of `filename` and `directory`. Relative paths start
at the main configuration's directory. Keep the main file outside the
watched directory. Qora reads visible `.toml`, `.yaml` and `.yml` files
in filename order, without recursing. Inline routes come first; duplicate
static matches fail validation. Docker retains its usual precedence.

## Reload safely

- Each external file must contain only a `routes` list. Keep global
  middleware, plugin trust settings and listeners in the main file.
  Restrict write access: a route author can select origins and policies.
- Qora checks file metadata about every 500 ms. Write to a temporary
  `.tmp` file and rename it into place. Separate edits may be observed
  on different ticks. For a coordinated update use one route file.
- A missing configured path, malformed document or invalid static route
  fails startup and `--check`. During reload the previous routes keep
  serving. Correct the file and save it again. Inspect `qora_reload_errors_total`
  and the `source` field in `/api/routes`.
- Removing a directory member removes its routes. An empty directory
  is valid. For a single configured file, use `routes = []` in TOML
  or `routes: []` in YAML to remove all its routes deliberately.
- Changing listener binds or plugin trust policy still requires a
  [restart](../reference/#reload-or-restart).
