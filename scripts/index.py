"""Generate signed repository metadata. Run createrepo_c on docs/rpm first."""

import base64
import email.utils
import gzip
import hashlib
import io
import os
from pathlib import Path
import shutil
import subprocess
import tarfile

os.chdir(Path(__file__).resolve().parents[1])
D = Path("dist")
WEB = Path("docs")
BASE = "https://zichao-xu.github.io/AXIS-packages"
KEY = Path(
    os.getenv("AXIS_SIGNING_DIR", str(Path.home() / ".local/share/axis-packages"))
)
V = Path("VERSION").read_text().strip()
ARCH = {"amd64": "x86_64", "arm64": "aarch64"}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def sign(file, out, mode="--detach-sign"):
    subprocess.run(
        [
            "gpg",
            "--homedir",
            KEY / "gnupg",
            "--local-user",
            "86F80F6A688C62D3D498EF1D40ECFA19FD66B2E6",
            "--batch",
            "--yes",
            "--armor"
            if out.suffix == ".asc" or mode == "--clearsign"
            else "--no-armor",
            "--output",
            out,
            mode,
            file,
        ],
        check=True,
    )


def apt():
    root = WEB / "apt"
    pool = root / "pool"
    pool.mkdir(parents=True, exist_ok=True)
    suite = root / "dists/preview"
    sums = []
    for cpu in ARCH:
        folder = suite / f"main/binary-{cpu}"
        folder.mkdir(parents=True, exist_ok=True)
        index = ""
        for p in sorted(D.glob(f"*_{cpu}.deb")):
            shutil.copyfile(p, pool / p.name)
            index += (
                subprocess.check_output(["dpkg-deb", "-f", p], text=True).rstrip()
                + "\n"
            )
            index += f"Filename: pool/{p.name}\nSize: {p.stat().st_size}\nSHA256: {sha(p)}\n\n"
        (folder / "Packages").write_text(index)
        (folder / "Packages.gz").write_bytes(gzip.compress(index.encode(), mtime=0))
        for p in sorted(folder.glob("Packages*")):
            sums.append(f" {sha(p)} {p.stat().st_size} {p.relative_to(suite)}")
    release = suite / "Release"
    release.write_text(
        f"""Origin: AXIS
Label: AXIS
Suite: preview
Codename: preview
Date: {email.utils.formatdate(usegmt=True)}
Architectures: amd64 arm64
Components: main
SHA256:
"""
        + "\n".join(sums)
        + "\n"
    )
    sign(release, suite / "InRelease", "--clearsign")
    sign(release, suite / "Release.gpg")
    (WEB / "axis.sources").write_text(f"""Types: deb
URIs: {BASE}/apt
Suites: preview
Components: main
Architectures: amd64 arm64
Signed-By: /etc/apt/keyrings/axis.gpg
""")


def add(tf, name, data):
    obj = tarfile.TarInfo(name)
    obj.size = len(data)
    tf.addfile(obj, io.BytesIO(data))


def archlinux(arch):
    repo = WEB / "arch" / arch
    repo.mkdir(parents=True, exist_ok=True)
    db = repo / "axis.db"
    with tarfile.open(db, "w:gz") as tf:
        for p in sorted(D.glob(f"*-{arch}.pkg.tar.zst")):
            shutil.copyfile(p, repo / p.name)
            sig = repo / (p.name + ".sig")
            sign(p, sig)
            fields = {}
            for line in subprocess.check_output(
                ["tar", "-xOf", p, ".PKGINFO"], text=True
            ).splitlines():
                if " = " in line:
                    key, val = line.split(" = ", 1)
                    fields.setdefault(key, []).append(val)
            name = fields["pkgname"][0]
            version = fields["pkgver"][0]
            desc = {
                "FILENAME": p.name,
                "NAME": name,
                "BASE": name,
                "VERSION": version,
                "DESC": fields["pkgdesc"][0],
                "ARCH": arch,
                "CSIZE": p.stat().st_size,
                "ISIZE": fields["size"][0],
                "SHA256SUM": sha(p),
                "PGPSIG": base64.b64encode(sig.read_bytes()).decode(),
            }
            if "depend" in fields:
                desc["DEPENDS"] = "\n".join(fields["depend"])
            add(
                tf,
                name + "-" + version + "/desc",
                "".join(f"%{k}%\n{v}\n\n" for k, v in desc.items()).encode(),
            )
    sign(db, repo / "axis.db.sig")


def alpine(arch):
    repo = WEB / "alpine" / arch
    repo.mkdir(parents=True, exist_ok=True)
    for p in D.glob(f"*_{arch}.apk"):
        dest = repo / (p.name.removesuffix(f"_{arch}.apk").replace("_", "-") + ".apk")
        shutil.copyfile(p, dest)
    subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "-v",
            f"{repo.resolve()}:/out",
            "-v",
            f"{(WEB / 'axis.rsa.pub').resolve()}:/etc/apk/keys/axis.rsa.pub:ro",
            "alpine:3.20",
            "sh",
            "-ec",
            "cd /out; apk index -o APKINDEX.tar.gz ./*.apk",
        ],
        check=True,
    )
    index = repo / "APKINDEX.tar.gz"
    signature = subprocess.check_output(
        ["openssl", "dgst", "-sha1", "-sign", KEY / "axis.rsa", index]
    )
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        add(t, ".SIGN.RSA.axis.rsa.pub", signature)
        cutoff = t.offset
    index.write_bytes(
        gzip.compress(buf.getvalue()[:cutoff], mtime=0) + index.read_bytes()
    )


def rpm():
    repo = WEB / "rpm"
    for p in D.glob("*.rpm"):
        assert sha(p) == sha(repo / p.name)
    sign(repo / "repodata/repomd.xml", repo / "repodata/repomd.xml.asc")
    (WEB / "axis.repo").write_text(f"""[axis-preview]
name=AXIS preview
baseurl={BASE}/rpm/
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey={BASE}/axis.asc
""")


if __name__ == "__main__":
    apt()
    rpm()
    for arch in ARCH.values():
        archlinux(arch)
        alpine(arch)
