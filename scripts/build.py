"""Build native packages from the approved preview payloads."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
os.chdir(ROOT)
VERSION = Path("VERSION").read_text().strip()
KEYDIR = Path(
    os.getenv("AXIS_SIGNING_DIR", str(Path.home() / ".local/share/axis-packages"))
)
DIST = Path("dist")
DIST.mkdir(exist_ok=True)
NFPM = os.environ.get("NFPM", "nfpm")
NAMES = {"arm64": "aarch64", "amd64": "x86_64"}
DEPS = {
    "deb": ["python3 (>= 3.10)", "python3-cryptography", "iproute2", "openssh-client"],
    "rpm": ["python3 >= 3.10", "python3-cryptography", "iproute", "openssh-clients"],
    "apk": ["python3>=3.10", "py3-cryptography", "iproute2", "openssh-client-default"],
    "archlinux": ["python>=3.10", "python-cryptography", "iproute2", "openssh"],
}


def content(src, dst, mode=0o644):
    return {"src": str(src), "dst": "/usr/" + dst, "file_info": {"mode": mode}}


def link(src, dst):
    return {"type": "symlink", "src": src, "dst": "/usr/" + dst}


def files(cpu, core):
    if core:
        return [
            content(f"sources/linux/axis-tun-{cpu}", "bin/axis-core", 0o755),
            link("axis-core", "bin/axis-tun"),
        ] + [
            content(path, "share/doc/axis-core/" + path.name)
            for path in sorted(Path("notices").iterdir())
        ]
    return [
        content("runtime/axis", "bin/axis", 0o755),
        link("../../bin/axis-core", "lib/axis/axis-tun"),
        content("VERSION", "lib/axis/VERSION"),
        content("runtime/QUICKSTART.md", "share/doc/axis/QUICKSTART.md"),
    ] + [
        content(path, "lib/axis/axis_mesh/" + path.name)
        for path in sorted(Path("runtime/axis_mesh").glob("*.py"))
    ]


def package(fmt, cpu, core, temp):
    name = "axis-core" if core else "axis"
    cfg = {
        "name": name,
        "arch": cpu,
        "platform": "linux",
        "version": VERSION,
        "release": "1",
        "maintainer": "AXIS Packages <86253726+Zichao-xu@users.noreply.github.com>",
        "homepage": "https://github.com/Zichao-xu/AXIS-packages",
        "description": "AXIS tunnel engine"
        if core
        else "AXIS secure network with Mesh management",
        "contents": files(cpu, core),
        "section": "net",
        "priority": "optional",
    }
    if not core:
        dep = {
            "deb": f"axis-core (= {VERSION}-1)",
            "rpm": f"axis-core = {VERSION}-1",
            "apk": f"axis-core={VERSION}-r1",
            "archlinux": f"axis-core={VERSION}-1",
        }[fmt]
        cfg["depends"] = [dep] + DEPS[fmt]
    if fmt == "ipk":
        cfg["ipk"] = {"arch": "aarch64_cortex-a53" if cpu == "arm64" else "x86_64"}
    if fmt == "rpm":
        cfg["rpm"] = {"signature": {"key_file": str(temp / "rpm.asc")}}
    if fmt == "apk":
        cfg["apk"] = {
            "signature": {
                "key_file": str(KEYDIR / "axis.rsa"),
                "key_name": "axis.rsa.pub",
            }
        }
    config = temp / "config.json"
    config.write_text(json.dumps(cfg))
    subprocess.run(
        [NFPM, "package", "-p", fmt, "-f", config, "-t", str(DIST) + "/"], check=True
    )


def archive(cpu):
    with tempfile.TemporaryDirectory() as d:
        base = Path(d) / "axis"
        for item in files(cpu, True) + files(cpu, False):
            dest = base / item["dst"].removeprefix("/usr/")
            dest.parent.mkdir(parents=True, exist_ok=True)
            if item.get("type") == "symlink":
                dest.symlink_to(item["src"])
            else:
                shutil.copyfile(item["src"], dest)
                dest.chmod(item["file_info"]["mode"])
        for p in [base, *base.rglob("*")]:
            if p.is_dir():
                p.chmod(0o755)
        subprocess.run(
            [
                "tar",
                "-czf",
                DIST / f"axis-{VERSION}-linux-{cpu}.tar.gz",
                "-C",
                d,
                "axis",
            ],
            check=True,
            env={**os.environ, "COPYFILE_DISABLE": "1"},
        )


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        temp = Path(directory)
        with (temp / "rpm.asc").open("wb") as f:
            subprocess.run(
                [
                    "gpg",
                    "--homedir",
                    KEYDIR / "gnupg",
                    "--batch",
                    "--armor",
                    "--export-secret-keys",
                    "86F80F6A688C62D3D498EF1D40ECFA19FD66B2E6",
                ],
                stdout=f,
                check=True,
            )
        for cpu in NAMES:
            for fmt in [*DEPS, "ipk"]:
                package(fmt, cpu, True, temp)
                if fmt != "ipk":
                    package(fmt, cpu, False, temp)
            archive(cpu)
