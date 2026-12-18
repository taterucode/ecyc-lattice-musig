#!/usr/bin/env bash
# ECyc-SIS one-command VPS installer.
#
#   sudo ./deploy/vps-install.sh [--domain example.com] [--native] [--port 8080]
#
#     --domain X   enable automatic HTTPS via Caddy (Docker path only)
#     --native     systemd deployment instead of Docker (builds from source,
#                  needs ~2 GB RAM and a Rust toolchain install)
#     --port N     host port for the native path (default 8080)
#
# What it does: preflight -> install runtime (docker OR rust toolchain)
# -> load or build the node -> start it -> wait for health -> smoke test.
# Exit code 0 only if /health answers 200 at the end.
set -euo pipefail

DOMAIN=""
NATIVE=0
PORT="${ECYC_PORT:-8080}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

while [ $# -gt 0 ]; do
  case "$1" in
    --domain) DOMAIN="${2:?}"; shift 2 ;;
    --native) NATIVE=1; shift ;;
    --port)   PORT="${2:?}"; shift 2 ;;
    *) echo "usage: $0 [--domain example.com] [--native] [--port 8080]"; exit 2 ;;
  esac
done

say()  { printf '\n== %s ==\n' "$*"; }
die()  { echo "FAIL: $*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "run as root (sudo)"
command -v curl >/dev/null || die "curl required"

# ---------------------------------------------------------------- preflight
say "preflight"
echo "host   : $(hostname)"
echo "os     : $(. /etc/os-release 2>/dev/null && echo "$PRETTY_NAME" || uname -s)"
echo "cpus   : $(nproc 2>/dev/null || echo '?')   ram: $(free -h 2>/dev/null | awk '/^Mem:/{print $2}')"
[ -f "$ROOT/deploy/Dockerfile" ] || die "run from inside the extracted ecyc-sis/ tree"

# ---------------------------------------------------------------- docker path
if [ "$NATIVE" -eq 0 ]; then
  say "docker runtime"
  if ! command -v docker >/dev/null; then
    echo "installing docker (get.docker.com)..."
    curl -fsSL https://get.docker.com | sh || die "docker install failed"
  fi
  docker --version || die "docker unavailable"

  say "node image"
  if [ -f "$ROOT/build/daemonless/image-ecyc-sis-live.tar" ]; then
    echo "loading pre-built image (no compile on this host)..."
    docker load -i "$ROOT/build/daemonless/image-ecyc-sis-live.tar" \
      || die "image load failed"
  else
    echo "no image tarball; building from source..."
    docker compose -f "$ROOT/deploy/docker-compose.yml" build \
      || die "image build failed"
  fi

  say "start"
  if [ -n "$DOMAIN" ]; then
    echo "TLS termination via Caddy for $DOMAIN"
    DOMAIN="$DOMAIN" docker compose -f "$ROOT/deploy/compose.prod.yml" up -d \
      || die "compose up failed"
    BASE="https://$DOMAIN"
  else
    echo "plain HTTP (use --domain for automatic HTTPS)"
    docker run -d --name ecyc-sis-node --restart unless-stopped \
      --ulimit stack=16777216 --memory 1g --cpus 4 \
      --cap-drop ALL --security-opt no-new-privileges:true \
      -p "$PORT:8080" ecyc-sis:live || die "container start failed"
    BASE="http://localhost:$PORT"
  fi

# ---------------------------------------------------------------- native path
else
  say "native (systemd) deployment"
  command -v cargo >/dev/null || {
    echo "installing rust toolchain (rustup, static musl target)..."
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y \
      --profile minimal --target x86_64-unknown-linux-musl
    source "$HOME/.cargo/env"
  }
  (cd "$ROOT/rust" && cargo build --release -p ecyc-node) \
    || die "build failed"

  id -u ecyc >/dev/null 2>&1 || useradd --system --home /opt/ecyc-sis \
    --shell /usr/sbin/nologin ecyc
  install -d -o ecyc -g ecyc /opt/ecyc-sis /var/lib/ecyc-sis
  install -m 0755 "$ROOT/rust/target/release/ecyc-node" /opt/ecyc-sis/ecyc-node
  cp -r "$ROOT/deploy/web-demo" /opt/ecyc-sis/web-demo
  install -m 0644 "$ROOT/deploy/ecyc-sis.service" /etc/systemd/system/ecyc-sis.service
  systemctl daemon-reload
  systemctl enable --now ecyc-sis || die "service start failed"
  BASE="http://localhost:$PORT"
fi

# ------------------------------------------------------------------ smoke
say "waiting for health"
ok=0
for _ in $(seq 1 60); do
  if curl -sf "$BASE/health" >/dev/null 2>&1; then ok=1; break; fi
  sleep 1
done
[ "$ok" -eq 1 ] || die "node did not become healthy within 60 s"

H="$(curl -sf "$BASE/health")"
echo "$H" | grep -q '"status":"ok"' && echo "  ok    status" || die "bad /health body"
echo "$H" | grep -q '"q1":2146959361' && echo "  ok    locked q1" || die "bad q1"
echo "  ok    $BASE is live"

say "done"
echo "service    : $BASE"
echo "health     : $BASE/health"
echo "demo       : $BASE/"
echo "metrics    : $BASE/metrics"
echo "next step  : point your reverse proxy / DNS at this host"
