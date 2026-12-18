# ECyc-SIS in production

This is the operational companion to `GO_LIVE_RUNBOOK`-style deployment:
three supported production paths, what is verified, and what to watch.

## Paths (pick one)

| Path | Command | Verified where |
|---|---|---|
| A. Docker + TLS | `DOMAIN=your.domain docker compose -f deploy/compose.prod.yml up -d` | YAML syntax-checked; identical service verified native |
| B. Docker, image tar | `docker load -i build/daemonless/image-ecyc-sis-live.tar && docker run ...` | image built daemonlessly in-sandbox, ran, smoke-tested |
| C. Native systemd | `sudo ./deploy/vps-install.sh --native` | this is the sandbox-verified path (hardened unit included) |

`deploy/vps-install.sh` automates all three: it installs the runtime,
loads the pre-built image (no compile on the host) or builds, starts the
service, waits for `/health`, and smoke-tests the locked parameters.

## Security posture

- The node binary is a **static musl build (2.4 MB)**, runs as a
  dedicated non-root user, writes nothing, needs no capabilities.
- Both the container and the systemd unit ship with: no-new-privileges,
  `cap_drop: ALL` / empty `CapabilityBoundingSet`, read-only filesystem /
  `ProtectSystem=strict`, memory-write-execute denied, syscall filter
  `@system-service`, address families restricted to inet/inet6/unix.
- Public TLS terminates at Caddy (automatic Let's Encrypt, HSTS,
  1 MB body cap, security headers). The node itself binds loopback or an
  internal bridge only.
- Parameters are **locked** at boot and re-checked by the health smoke:
  `q1 = 2146959361`, CRT companion `4608273696973897729` — a wrong
  build fails the installer, not your users.

## Capacity planning (measured on 1 sandbox vCPU class)

| Operation | Cost | Ceiling driver |
|---|---|---|
| v3 sign | ~8 ms | CPU (9 rejection tries typical) |
| v2 prove | ~1 s | CPU (908 tries typical) — keep for demos/audit, not hot path |
| verify (C++ port) | 2.4 ms | CPU, trivially parallel per-request |
| obf eval | ~46 ms | CPU |

4 CPUs / 1 GB (the compose default) sustains ~100 v3 signs/s; raises
fail loudly at the resource limits rather than degrading. Set
`--cpus`/`CPUQuota` to your budget.

## Operations

- **Monitoring**: Prometheus scrape of `/metrics`
  (`ecyc_http_requests_total`, `ecyc_cycle_proofs_total`,
  `ecyc_cycle_verifies_total`, `ecyc_cycle_microseconds_total`,
  `ecyc_obf_*`). Alert on `rate(ecyc_http_requests_total[5m])` anomaly
  and on healthcheck failure (built into both unit and compose).
- **Upgrades**: replace the image/binary, restart; state is stateless —
  keys are derived per-request from BLAKE3 seeds, there is no database.
- **Backups**: nothing to back up but the tree tarball itself; keep
  `ecyc-sis.tar.gz` as the restore point (it has survived two sandbox
  incidents by design).

## What production does NOT change (honesty section)

Deploying does not certify. The primitive is still estimator-audited
(SECURITY_ESTIMATES §7-8), not third-party audited (see
`AUDIT_DOSSIER.md` for the gap list), and not NIST-standardized. Run it
as a signing/verification service and pilot; do not route other
people's value through it yet.
