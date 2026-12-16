class AxisCore < Formula
  desc "AXIS secure tunnel engine"
  homepage "https://github.com/Zichao-xu/AXIS"
  version "0.1.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/Zichao-xu/AXIS-packages/releases/download/v0.1.0/axis-core-0.1.0-macos-arm64.tar.gz"
      sha256 "6f7fb35c8174bc3448a0114c64e2e1e590b188e97a1da9343f61749d9e98b792"
    end
    on_intel do
      url "https://github.com/Zichao-xu/AXIS-packages/releases/download/v0.1.0/axis-core-0.1.0-macos-amd64.tar.gz"
      sha256 "adfe41c257b260f3c36de8027064312e1ac0ba3838e12ea60f1810d33e50fc1e"
    end
  end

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
