---
title: Production security checklist
description: Review network exposure, deployment permissions, TLS, discovery, plugins and sensitive data before accepting traffic.
---

## Decide who controls routes

The YAML file, Docker labels and mounted state can all change what a
client reaches. Restrict changes to trusted deployers. Keep the YAML and
private key directories writable only by their owners. Give Qora read
access to supplied keys and write access to dedicated state directories.

| Surface | Review before deployment |
| --- | --- |
| Listeners | Bind only intended interfaces. Publish TCP and UDP separately. Block direct access to private origins. |
| Metrics | Keep port 9090 on loopback or a private observation network. `/api/routes` exposes internal addresses. |
| Docker | Disable discovery if unused. Docker daemon access is privileged. A read-only filesystem mount of a Unix socket still allows API calls. |
| Forwarded identity | Allow only known proxy CIDRs. Give PROXY-framed traffic a dedicated bind. Clear untrusted identity headers. |
| Certificates | Protect private keys, ACME account state and DNS provider credentials. Keep encrypted backups and test restoration. |
| Logs | Restrict log readers. Avoid retaining tokens, query data or raw plugin payloads in service logs. |

## Review each TLS boundary

Downstream TLS establishes the client's connection to Qora. Upstream
TLS authenticates the origin separately. Use the certificate's DNS
identity for `upstream_tls.sni` when connecting to an address by IP.
Keep `verify_cert` and `verify_hostname` enabled. If validation fails,
check the trust chain, certificate names and system clock.

Use `tls.client_ca_files` for required downstream client certificates.
`client_cert_optional: true` allows clients without certificates.
For an origin requiring its own client identity, supply a matched
`upstream_tls.client_cert` and `client_key` pair. A forwarded TLS tunnel
is authenticated by the destination gateway; verify the destination's
policies independently.

## Limit extension privileges

1. Treat native Rust as trusted application code. Review blocking calls,
   unbounded state, background threads and administrator-defined paths.
2. Obtain the WASM digest from a trusted release channel. Prefer a
   dedicated artifact host. Review every hostname in `plugins.allowed_hosts`
   and restrict outbound connectivity independently. The allow-list
   covers hostnames; it does not restrict every URL path on a host.
3. Keep `cache_dir` outside web roots and user-writable directories.
   Plan disk cleanup around the set of hashes needed for rollback.
4. Declare only required input fields. Selecting `authorization`,
   `cookie` or a body can expose credentials and personal information.
   Base64 is a transport encoding. Treat the decoded content as sensitive.
5. Keep plaintext Cap’n Proto and gRPC on loopback or an isolated network.
   Use authenticated transport outside the proxy when crossing trust
   boundaries. A timeout can cause the fallback to repeat an operation.
6. Bound counter cardinality and TTL. Use a verified identity as the key.
   A client-selected tenant header is suitable for examples only.

## Exercise failure cases

In staging, try a wrong hostname, an unauthorized client, a disabled
origin and an unavailable auth service. Confirm the origin does not see
denied requests. Test plugin startup without its first snapshot, then
test a refresh failure after activation. Qora keeps the last successful
snapshot; decide how long stale data is acceptable. For time-sensitive
decisions, include an expiry in the snapshot and check it in the handler.

Document who can revert the policy, where the previous artifact is
stored and how to verify the restored version. See [diagnostics](../diagnostics/).
