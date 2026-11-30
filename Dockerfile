# syntax=docker/dockerfile:1
# Build a static musl qora. The scratch image contains the binary, CA roots and /tmp.

FROM rust:1-alpine AS builder

# Pingora's libz-ng-sys dependency requires CMake.
RUN apk add --no-cache build-base cmake perl

# Use an explicit target so crt-static does not apply to host tools or proc macros.
ENV RUSTFLAGS="-C target-feature=+crt-static" \
    CARGO_BUILD_TARGET=x86_64-unknown-linux-musl \
    CARGO_TERM_COLOR=never \
    CARGO_INCREMENTAL=0

WORKDIR /build
# Cargo needs all workspace members and the local Pingora patch.
COPY Cargo.toml Cargo.lock ./
COPY vendor ./vendor
COPY crates ./crates

RUN cargo build --release --locked -p qora-server \
    && mkdir -p /rootfs/tmp /rootfs/etc/ssl/certs /rootfs/etc/qora /rootfs/var/lib/qora \
    && chmod 1777 /rootfs/tmp \
    && cp /etc/ssl/certs/ca-certificates.crt /rootfs/etc/ssl/certs/ \
    && cp target/$CARGO_BUILD_TARGET/release/qora /rootfs/qora

# ---------------------------------------------------------------------------
# Mount the runtime configuration at /etc/qora/qora.yaml.
# ---------------------------------------------------------------------------
FROM scratch

ARG GIT_REVISION=unknown
LABEL org.opencontainers.image.revision=$GIT_REVISION

COPY --from=builder /rootfs/ /

ENV RUST_LOG=info
# The configuration controls the actual listen addresses.
EXPOSE 80 443 443/udp

ENTRYPOINT ["/qora"]
CMD ["--config", "/etc/qora/qora.yaml"]
