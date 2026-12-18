# ECyc-SIS production image — multi-stage Debian-slim build producing a
# minimal STATIC binary (musl) that serves the node API and the web demo.
#
# Build (repo root):   docker build -f deploy/Dockerfile -t ecyc-sis:live .
# Run:                  docker run -p 8080:8080 ecyc-sis:live
# Or:                   docker compose -f deploy/docker-compose.yml up

# ---- Stage 1: build the static node binary with musl --------------------
FROM rust:1-bookworm AS builder

RUN apt-get update \
    && apt-get install -y --no-install-recommends musl-tools \
    && rm -rf /var/lib/apt/lists/*
RUN rustup target add x86_64-unknown-linux-musl

WORKDIR /build
# the whole rust workspace (sources, Cargo.toml/lock, benches)
COPY rust/ ./
# deterministic, offline-friendly build: the lockfile pins every dep
RUN cargo build --release --target x86_64-unknown-linux-musl -p ecyc-node

# ---- Stage 2: minimal static runtime ------------------------------------
FROM debian:bookworm-slim

# non-root service user
RUN useradd --system --home /var/www --shell /usr/sbin/nologin ecyc
COPY --from=builder \
    /build/target/x86_64-unknown-linux-musl/release/ecyc-node \
    /usr/local/bin/ecyc-node
# the web demo + the WASM package built by gate 4 (wasm-pack)
COPY deploy/web-demo /var/www/web-demo

ENV ECYC_PORT=8080 \
    ECYC_WEB_DIR=/var/www/web-demo
USER ecyc
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/ecyc-node", "--healthcheck"] || exit 1

# the binary embeds the demo index page (include_str!) and serves
# /health, /v1/cycle/prove, /v1/cycle/verify,
# /v1/cycle/prove-and-verify, /v1/obf/*, /metrics, /pkg/*
ENTRYPOINT ["/usr/local/bin/ecyc-node"]
