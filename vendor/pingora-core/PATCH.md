pingora-core 0.9.1 with the following local changes:

1. Downstream rustls listeners default to TLS 1.3; `TlsSettings::enable_tls12`
   adds TLS 1.2 when requested.
2. `TlsSettings::set_config_hook` lets Qora configure session tickets and
   the ACME TLS-ALPN protocol.
3. Run the pre-TLS callback on plain TCP listeners as well, for PROXY protocol.
4. The L4 stream accepts independent read and write buffer sizes, including
   zero to disable buffering for a direction.
5. The HTTP/1 upstream parser gives bytes read past the response header to the
   body reader without copying. It transfers the final body buffer to the
   proxy once framing is complete.
6. HTTP/1 uses httparse's uninitialized header slots to avoid clearing all
   256 slots for each parse. Downstream request and serialized response
   buffers start at 1 KiB and 512 bytes respectively and grow as needed.
7. HTTP/1 stores up to eight parsed header offsets inline; larger sets spill
   over to heap storage.
8. The cancel-safe HTTP/1 writer allocates its body-task state on the first
   queued body task.

Reapply or retire these changes when upgrading Pingora.
