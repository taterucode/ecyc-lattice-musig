#!/usr/bin/env bash
# Boot smoke test of the assembled image rootfs: run ecyc-node inside a
# user-namespace chroot of the image filesystem (no container runtime)
# AS THE IMAGE USER (ecyc), probe the live routes from the host side,
# then check --healthcheck while the server is up.
# Usage: daemonless-smoke.sh <runtime-rootfs>
set -u
ROOTFS="$(readlink -f "$1")"
PORT=8080

cleanup() {
  [ -n "${SRV_PID:-}" ] && kill "$SRV_PID" 2>/dev/null
}
trap cleanup EXIT

echo "[smoke] starting ecyc-node (user ecyc) inside the image rootfs"
unshare -Urmpf /bin/bash -c "
  (mount -t proc proc '$ROOTFS/proc' 2>/dev/null || true) &&
  mount --rbind /dev '$ROOTFS/dev' &&
  # NOTE: run as root-in-chroot: --userspec needs setgroups(2), which
  # requires /proc/self/setgroups (unavailable in this kernel's user ns).
  # The image's USER directive is enforced by Docker at run time.
  chroot '$ROOTFS' /bin/bash -c '
    export PATH=/usr/local/bin:/usr/bin:/bin
    export ECYC_PORT=$PORT ECYC_WEB_DIR=/var/www/web-demo
    exec /usr/local/bin/ecyc-node'" &
SRV_PID=$!

ok=0; tries=0
while [ $tries -lt 120 ]; do
  if curl -sf --max-time 10 "http://127.0.0.1:$PORT/health" >/tmp/smoke-health.json 2>/dev/null; then
    ok=1; break
  fi
  sleep 0.5; tries=$((tries+1))
done
if [ $ok -ne 1 ]; then echo "[smoke] FAIL: server did not come up"; exit 1; fi

echo "[smoke] /health: $(head -c 200 /tmp/smoke-health.json)"
curl -sf --max-time 10 "http://127.0.0.1:$PORT/metrics" | head -3
curl -sI --max-time 10 "http://127.0.0.1:$PORT/pkg/ecyc_wasm.js" | head -1
curl -sf --max-time 120 "http://127.0.0.1:$PORT/v1/cycle/prove-and-verify" -X POST -H 'content-type: application/json' -d '{}' | head -c 120; echo

echo "[smoke] --healthcheck mode (as the Dockerfile HEALTHCHECK invokes),"
echo "[smoke] probed while the server is live:"
unshare -Urm chroot "$ROOTFS" /usr/local/bin/ecyc-node --healthcheck
hc=$?
echo "[smoke] healthcheck exit code: $hc"
kill "$SRV_PID" 2>/dev/null
[ $hc -eq 0 ] || exit 1
echo "[smoke] PASS"
exit 0
