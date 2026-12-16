"""Collect exact signed release inputs. CI only verifies and publishes them."""

import argparse
import hashlib
import os
import shutil
import subprocess
from pathlib import Path

os.chdir(Path(__file__).resolve().parents[1])
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--sign", action="store_true")
args = parser.parse_args()
version = Path("VERSION").read_text().strip()
out = Path(".work/release")
out.mkdir(parents=True, exist_ok=True)
web = Path("docs")
assets = {
    p.name: p
    for pattern in (
        "apt/pool/*.deb",
        "rpm/*.rpm",
        "arch/*/*.pkg.tar.zst",
        "axis.gpg",
        "axis.asc",
        "axis.rsa.pub",
        "install.sh",
    )
    for p in web.glob(pattern)
}
assets.update({p.name: p for p in Path("downloads").glob("*") if p.is_file()})
for p in web.glob("alpine/*/*.apk"):
    assets[f"{p.stem}_{p.parent.name}.apk"] = p
if len(assets) != 28:
    raise SystemExit("unexpected asset count, check for missing or stale builds")
sums = "".join(
    f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {name}\n"
    for name, p in sorted(assets.items())
)
if args.sign:
    from index import sign

    Path("SHA256SUMS").write_text(sums)
    sign(Path("SHA256SUMS"), Path("SHA256SUMS.asc"))
if sums != Path("SHA256SUMS").read_text():
    raise SystemExit("signed release inputs differ")
for file in ("SHA256SUMS", "SHA256SUMS.asc"):
    assets[file] = Path(file)
if any(p.name not in assets for p in out.iterdir()):
    raise SystemExit("unexpected file in staging directory")
for name, p in assets.items():
    shutil.copyfile(p, out / name)
subprocess.run(
    ["gpgv", "--keyring", web.resolve() / "axis.gpg", "SHA256SUMS.asc", "SHA256SUMS"],
    check=True,
)
print(f"Verified AXIS {version} with {len(assets)} release files")
