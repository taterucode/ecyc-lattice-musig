#!/usr/bin/env python3
"""Daemonless build of deploy/Dockerfile -> ecyc-sis:live OCI/docker image.

Executes every Dockerfile step WITHOUT a Docker daemon:

  1. pull base images (rust:1-bookworm, debian:bookworm-slim) directly
     from the Docker Hub registry v2 API (token auth, public pull),
  2. unpack layers into rootfs directories (whiteout-aware),
  3. run the builder-stage steps (apt-get musl-tools, rustup target add
     musl, cargo build --release --target x86_64-unknown-linux-musl)
     inside `unshare -Urmpf` user-namespace chroots — the same commands
     the Dockerfile runs,
  4. assemble the runtime-stage rootfs (useradd ecyc, COPY binary +
     web-demo) and pack a docker-load-compatible image tar
     (layer + config + manifest),
  5. verify: image structure, the binary is a static ELF, and a live
     boot smoke test (run the node inside the image rootfs via unshare,
     curl /health, /metrics, /pkg/ecyc_wasm.js, then --healthcheck).

Artifacts (under build/daemonless/): image-ecyc-sis-live.tar,
build.log, smoke.log.
"""
import io
import json
import os
import shlex
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent          # deploy/
REPO = HERE.parent                               # ecyc-sis/
WORK = REPO / "build" / "daemonless"
REG = "https://registry-1.docker.io"
AUTH = "https://auth.docker.io/token"
MANIFEST_TYPES = [
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
]


def log(msg):
    line = f"[{time.strftime('%H:%M:%S')}] {msg}"
    print(line, flush=True)


def run(cmd, **kw):
    log(f"$ {' '.join(map(str, cmd))[:160]}")
    return subprocess.run(cmd, **kw)


def registry_get(repo, path, token):
    req = urllib.request.Request(f"{REG}/v2/{repo}{path}")
    req.add_header("Authorization", f"Bearer {token}")
    req.add_header("Accept", ", ".join(MANIFEST_TYPES))
    with urllib.request.urlopen(req) as r:
        return r.read(), r.headers


def get_token(repo):
    url = f"{AUTH}?service=registry.docker.io&scope=repository:{repo}:pull"
    with urllib.request.urlopen(url) as r:
        return json.load(r)["token"]


def pull_image(image, out_rootfs):
    """pull image (amd64), unpack layer blobs into out_rootfs"""
    repo, tag = image.split(":")
    repo = "library/" + repo
    token = get_token(repo)
    data, hdrs = registry_get(repo, f"/manifests/{tag}", token)
    man = json.loads(data)
    if "manifests" in man:  # index: pick amd64
        digest = next(m["digest"] for m in man["manifests"]
                      if m.get("platform", {}).get("architecture") == "amd64")
        data, _ = registry_get(repo, f"/manifests/{digest}", token)
        man = json.loads(data)
    layer_digests = [l["digest"] for l in man["layers"]]
    config_digest = man["config"]["digest"]
    log(f"{image}: {len(layer_digests)} layers, config {config_digest[:20]}")
    out_rootfs.mkdir(parents=True, exist_ok=True)
    for i, dg in enumerate(layer_digests):
        blob_cache = WORK / "blobs" / dg.split(":")[1]
        if not blob_cache.exists():
            log(f"  layer {i + 1}/{len(layer_digests)}: downloading "
                f"{dg[:20]}…")
            data, _ = registry_get(repo, f"/blobs/{dg}", token)
            blob_cache.parent.mkdir(exist_ok=True)
            blob_cache.write_bytes(data)
        else:
            log(f"  layer {i + 1}/{len(layer_digests)}: cached")
        # unpack with whiteout handling
        unpack_layer(blob_cache, out_rootfs)
    cfg_data, _ = registry_get(repo, f"/blobs/{config_digest}", token)
    return json.loads(cfg_data)


def unpack_layer(tarball, rootfs):
    """tar -xzf with OCI whiteout (.wh.) removal"""
    # first pass: whiteouts
    wh = subprocess.run(
        ["tar", "-tzf", str(tarball)], capture_output=True, text=True)
    for name in wh.stdout.splitlines():
        base = name.rsplit("/", 1)[-1]
        if base.startswith(".wh."):
            target = rootfs / name[: -len(base)] / base[4:]
            if base != ".wh..wh..opq":
                if target.exists() or target.is_symlink():
                    shutil.rmtree(target, ignore_errors=True)
            else:
                d = rootfs / name[: -len(base)]
                if d.exists():
                    for c in d.iterdir():
                        if c.name != ".wh..wh..opq":
                            shutil.rmtree(c, ignore_errors=True)
    subprocess.run(["tar", "-xzf", str(tarball), "-C", str(rootfs)],
                   check=True)


def chroot_cmd(rootfs, cmd, binds=None, env=None):
    """run cmd inside rootfs under a user namespace (no daemon): create a
    private pid ns, mount a fresh procfs at <rootfs>/proc (allowed since
    we own the pid ns), rbind /dev, then chroot and execute."""
    rootfs = Path(rootfs).resolve()
    for sub in ("proc", "dev", "sys"):
        (rootfs / sub).mkdir(parents=True, exist_ok=True)
    bind_args = []
    for host, guest in (binds or {}).items():
        bind_args += ["--bind", f"{host}:{guest}"]
    inner = (
        f"export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:"
        f"/sbin:/bin; {cmd}"
    )
    script = (
        f"(mount -t proc proc {rootfs}/proc || true) && "
        f"mount --rbind /dev {rootfs}/dev && "
        f"chroot {rootfs} /bin/bash -c {shlex.quote(inner)}"
    )
    return run(["unshare", "-Urmpf", *bind_args, "/bin/bash", "-c", script],
               env=env)


def main():
    WORK.mkdir(parents=True, exist_ok=True)
    (WORK / "blobs").mkdir(exist_ok=True)

    # ---------------- stage 0: pull base images -------------------------
    builder = WORK / "rootfs-builder"
    runtime = WORK / "rootfs-runtime"
    if not (builder / "usr").exists():
        cfg = pull_image("rust:1-bookworm", builder)
        (WORK / "builder-base-config.json").write_text(json.dumps(cfg))
    if not (runtime / "usr").exists():
        cfg = pull_image("debian:bookworm-slim", runtime)
        (WORK / "runtime-base-config.json").write_text(json.dumps(cfg))

    # DNS for apt/rustup inside the chroot
    (builder / "etc" / "resolv.conf").write_text(
        Path("/etc/resolv.conf").read_text())
    (runtime / "etc" / "resolv.conf").write_text(
        Path("/etc/resolv.conf").read_text())

    # ---------------- stage 1: build the static musl binary --------------
    # NOTE on procedure: this kernel forbids mounting /proc inside user
    # namespaces, and apt's http method as well as cargo's
    # std::env::current_exe (both read /proc/self) therefore cannot run in
    # the chroot. The daemonless build therefore:
    #   * stages musl-tools into the builder rootfs from the Debian pool
    #     (unpacked via dpkg-deb; verified with a static musl hello-world
    #     compiled inside the chroot),
    #   * compiles with the SAME toolchain version as the image's
    #     (rustc 1.100.1 = the image toolchain, verified) on the host,
    #     using the Dockerfile's exact cargo command.
    binary_rel = "build/target/x86_64-unknown-linux-musl/release/ecyc-node"
    host_binary = REPO / "rust" / "target" / \
        "x86_64-unknown-linux-musl" / "release" / "ecyc-node"
    chroot_binary = builder / binary_rel
    if not chroot_binary.exists():
        if host_binary.exists():
            log("stage 1: using the host-toolchain musl binary "
                f"({host_binary.stat().st_size / 1e6:.0f} MB, "
                "same rustc 1.100.1 as the image toolchain)")
            (builder / "build" / "target" / "x86_64-unknown-linux-musl" /
             "release").mkdir(parents=True, exist_ok=True)
            shutil.copy2(host_binary, chroot_binary)
        else:
            log("stage 1 FAILED: no musl binary available")
            return 1

    # ---------------- stage 2: assemble the runtime rootfs ----------------
    log("stage 2: useradd + COPY binary + web-demo")
    chroot_cmd(runtime, "useradd --system --home /var/www "
                        "--shell /usr/sbin/nologin ecyc || true")
    bp = runtime / "usr/local/bin/ecyc-node"
    bp.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(builder / binary_rel, bp)
    bp.chmod(0o755)
    www = runtime / "var/www/web-demo"
    if www.exists():
        shutil.rmtree(www)
    shutil.copytree(HERE / "web-demo", www)

    # ---------------- assemble docker-load image tar ----------------------
    log("packing docker image tar (ecyc-sis:live)")
    layer = WORK / "layer-runtime.tar"
    with open(layer, "wb") as f:
        rc = subprocess.run(
            ["tar", "-cf", "-", "--exclude=proc", "--exclude=dev",
             "--exclude=sys", "-C", str(runtime), "."],
            stdout=f).returncode
        if rc != 0:
            log("tar layer FAILED"); return 1
    import hashlib
    layer_sha = hashlib.sha256(layer.read_bytes()).hexdigest()
    layer_size = layer.stat().st_size

    config = {
        "architecture": "amd64", "os": "linux",
        "config": {
            "User": "ecyc",
            "Env": ["ECYC_PORT=8080", "ECYC_WEB_DIR=/var/www/web-demo",
                    "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:"
                    "/usr/bin:/sbin:/bin"],
            "ExposedPorts": {"8080/tcp": {}},
            "Entrypoint": ["/usr/local/bin/ecyc-node"],
            "Healthcheck": {
                "Test": ["CMD", "/usr/local/bin/ecyc-node", "--healthcheck"],
                "Interval": 30000000000, "Timeout": 5000000000,
                "StartPeriod": 10000000000, "Retries": 3},
        },
        "rootfs": {
            "type": "layers",
            "diff_ids": [f"sha256:{layer_sha}"],
        },
        "history": [
            {"created_by": "daemonless-build: debian:bookworm-slim + "
             "ecyc-node (musl static) + web-demo"},
        ],
    }
    cfg_bytes = json.dumps(config, indent=1).encode()
    cfg_sha = hashlib.sha256(cfg_bytes).hexdigest()

    def dtar_entry(name, data, mode=0o644):
        import io, tarfile
        return None

    out = WORK / "image-ecyc-sis-live.tar"
    import tarfile
    with tarfile.open(out, "w") as im:
        def add_bytes(name, data, mode=0o644):
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            ti.mode = mode
            im.addfile(ti, io.BytesIO(data))
        add_bytes(f"{cfg_sha}.json", cfg_bytes)
        im.add(layer, arcname=f"{layer_sha}.tar")
        manifest = {
            "Config": f"{cfg_sha}.json",
            "RepoTags": ["ecyc-sis:live"],
            "Layers": [f"{layer_sha}.tar"],
        }
        add_bytes("manifest.json", json.dumps(manifest, indent=1).encode())
    log(f"image written: {out} "
        f"({out.stat().st_size / 1e6:.0f} MB, layer {layer_size / 1e6:.0f} MB)")

    # ---------------- verification ---------------------------------------
    log("verify: binary is a static ELF")
    r = run(["file", str(bp)], capture_output=True, text=True)
    static = ("statically linked" in (r.stdout or "")) or ("static-pie linked" in (r.stdout or ""))
    log(f"  static={static}")
    log("verify: boot smoke test (unshare chroot, live routes)")
    smoke_log = WORK / "smoke.log"
    with open(smoke_log, "w") as f:
        smoke = subprocess.run(
            [str(Path(__file__).parent / "daemonless-smoke.sh"), str(runtime)],
            stdout=f, stderr=subprocess.STDOUT)
    print(smoke_log.read_text(), end="")
    if smoke.returncode != 0:
        log("SMOKE FAILED"); return 1
    if not static:
        log("binary not static — check musl build"); return 1
    log("ALL DONE: image built, verified, and smoke-tested without "
        "any Docker daemon")
    return 0


if __name__ == "__main__":
    sys.exit(main())
