"""Build Homebrew tarballs for both Intel and Apple silicon."""

import hashlib
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

os.chdir(Path(__file__).resolve().parents[1])
version = Path("VERSION").read_text().strip()
formula = f'''class AxisCore < Formula
  desc "AXIS secure tunnel engine"
  homepage "https://github.com/Zichao-xu/AXIS"
  version "{version}"
  license "MIT"

  on_macos do
'''
for cpu, brew in [("arm64", "arm"), ("amd64", "intel")]:
    out = Path(f"downloads/axis-core-{version}-macos-{cpu}.tar.gz")
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp) / "axis-core"
        d.mkdir()
        shutil.copyfile(f"sources/darwin/axis-tun-darwin-{cpu}", d / "axis-core")
        (d / "axis-core").chmod(0o755)
        shutil.copytree("notices", d / "notices")
        subprocess.run(
            ["tar", "czf", out, "-C", tmp, "axis-core"],
            env={**os.environ, "COPYFILE_DISABLE": "1"},
            check=True,
        )
    formula += f'''    on_{brew} do
      url "https://github.com/Zichao-xu/AXIS-packages/releases/download/v{version}/{out.name}"
      sha256 "{hashlib.sha256(out.read_bytes()).hexdigest()}"
    end
'''
formula += """  end

  depends_on :macos

  def install
    bin.install "axis-core"
    bin.install_symlink "axis-core" => "axis-tun"
    doc.install "notices"
  end

  test do
    public_key = shell_output("#{bin}/axis-core genkey key")
    assert_equal public_key, shell_output("#{bin}/axis-tun pubkey key")
  end
end
"""
Path("Formula/axis-core.rb").write_text(formula)
