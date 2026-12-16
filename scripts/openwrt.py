"""Build OpenWrt IPKs and native APK v3 files from the approved Linux payload."""

import io
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile

from build import ROOT, VERSION, KEYDIR, files

BUILDER = os.getenv(
    "APK_BUILDER",
    "alpine@sha256:2dea97a48e36f00d50cb2bb9dda99384da355affd1e2041e85dcf20321d9cc83",
)
(ROOT / ".work").mkdir(exist_ok=True)

OUT = ROOT / "dist/openwrt"
OUT.mkdir(parents=True, exist_ok=True)
ARCHES = {"amd64": "x86_64", "arm64": "aarch64_cortex-a53"}
DEPS = ["python3", "python3-cryptography", "openssh-keygen", "ip-full"]


def owner(info):
    info.uid = info.gid = 0
    info.uname = info.gname = "root"
    return info


def pack(paths):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", format=tarfile.GNU_FORMAT) as tar:
        for name, path in paths:
            tar.add(path, "./" + name, recursive=False, filter=owner)
    return buf.getvalue()


def build(cpu, arch, core, work):
    name = "axis-core" if core else "axis"
    payload = work / name
    for item in files(cpu, core):
        dest = payload / item["dst"].lstrip("/")
        dest.parent.mkdir(parents=True, exist_ok=True)
        if item.get("type") == "symlink":
            dest.symlink_to(item["src"])
        else:
            data = Path(item["src"]).read_bytes()
            if not core:
                data = data.replace(b"/var/lib/axis-mesh", b"/etc/axis-mesh")
                data = data.replace(b"/run/axis", b"/var/run/axis")
                if dest.name == "mvp.py":
                    data = data.replace(
                        b'    sockets = Path("/var/run/axis")',
                        b'    Path("/var/run").mkdir(exist_ok=True)\n    sockets = Path("/var/run/axis")',
                    )
            dest.write_bytes(data)
            dest.chmod(item["file_info"]["mode"])
    description = (
        "AXIS tunnel engine" if core else "AXIS Mesh client and network management"
    )
    if core:
        old = f"{name}_{VERSION}-1_{arch}.ipk"
        shutil.copyfile(ROOT / "downloads" / old, OUT / old)
    else:
        deps = ", ".join([f"axis-core (= {VERSION}-1)", *DEPS])
        (work / "control").write_text(
            f"Package: axis\nVersion: {VERSION}-1\nArchitecture: {arch}\n"
            f"Depends: {deps}\nSection: net\nPriority: optional\n"
            f"Maintainer: AXIS Packages\nDescription: {description}\n"
        )
        (work / "debian-binary").write_text("2.0\n")
        (work / "control.tar.gz").write_bytes(pack([("control", work / "control")]))
        (work / "data.tar.gz").write_bytes(
            pack((str(p.relative_to(payload)), p) for p in sorted(payload.rglob("*")))
        )
        parts = ["debian-binary", "control.tar.gz", "data.tar.gz"]
        (OUT / f"axis_{VERSION}-1_{arch}.ipk").write_bytes(
            pack((n, work / n) for n in parts)
        )
    info = [
        f"name:{name}",
        f"version:{VERSION}-r1",
        f"arch:{arch}",
        f"description:{description}",
        "license:MIT",
        "origin:axis",
    ]
    if not core:
        info.append("depends:" + " ".join([f"axis-core={VERSION}-r1", *DEPS]))
    apk = f"{name}-{VERSION}-r1_{arch}.apk"
    subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "--network=none",
            "-v",
            f"{payload}:/src:ro",
            "-v",
            f"{OUT}:/out",
            BUILDER,
            "sh",
            "-ec",
            'cp -R /src /tree; chown -Rh 0:0 /tree; out=$1; shift; apk mkpkg --compat 3.0.0 --files /tree --output "/out/$out" "$@"',
            "build",
            apk,
            *(v for entry in info for v in ("--info", entry)),
        ],
        check=True,
    )


for cpu, arch in ARCHES.items():
    with tempfile.TemporaryDirectory(dir=ROOT / ".work") as directory:
        for core in (True, False):
            build(cpu, arch, core, Path(directory))

shutil.copyfile(ROOT / "docs/axis.rsa.pub", OUT / "axis-openwrt.pem")
with (KEYDIR / "axis.rsa").open("rb") as key:
    subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "-i",
            "--network=none",
            "--tmpfs",
            "/keys",
            "-v",
            f"{OUT}:/out",
            BUILDER,
            "sh",
            "-ec",
            "umask 077; cat >/keys/sign.rsa; for f in /out/*.apk; do apk adbsign --allow-untrusted --sign-key /keys/sign.rsa $f; done",
        ],
        stdin=key,
        check=True,
    )
