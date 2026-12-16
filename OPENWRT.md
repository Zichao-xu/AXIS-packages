# AXIS for OpenWrt

[OpenWrt preview downloads](https://github.com/Zichao-xu/AXIS-packages/releases/tag/openwrt-v0.1.0) · [Mesh quickstart](runtime/QUICKSTART.md)

Choose your firmware's native package manager. Both formats support x86_64 and aarch64_cortex-a53. The full client depends on matching axis-core, Python 3, python3-cryptography, openssh-keygen and ip-full. Allow space for dependencies and ensure /dev/net/tun is available before starting a tunnel. If needed, install kmod-tun matching your running kernel. Installation does not start a tunnel. State lives in /etc/axis-mesh. Protect this directory and include it in your private backups.

## iStoreOS / OpenWrt 24.10 x86_64

Run as root. Skip the core download and its install argument if axis-core 0.1.0-1 is already installed. Check the signed SHA256SUMS before installing.

```sh
cd /tmp
base=https://github.com/Zichao-xu/AXIS-packages/releases/download/openwrt-v0.1.0
wget "$base/axis-core_0.1.0-1_x86_64.ipk"
wget "$base/axis_0.1.0-1_x86_64.ipk"
opkg update
opkg install ./axis-core_0.1.0-1_x86_64.ipk ./axis_0.1.0-1_x86_64.ipk
axis --version
```

## OpenWrt 25.12 x86_64

These are signed OpenWrt APK v3 packages. Use the project public key for this invocation only, alongside the firmware keys.

```sh
cd /tmp
base=https://github.com/Zichao-xu/AXIS-packages/releases/download/openwrt-v0.1.0
wget "$base/axis-core-0.1.0-r1_x86_64.apk"
wget "$base/axis-0.1.0-r1_x86_64.apk"
keys=$(mktemp -d)
cp /etc/apk/keys/* "$keys/"
wget -O "$keys/axis-openwrt.pem" "$base/axis-openwrt.pem" &&
echo "3b292a647e5faa391c992b49548d66dc249ca105e682fb848b6f77895ee44303  $keys/axis-openwrt.pem" | sha256sum -c - &&
apk --keys-dir "$keys" add ./axis-core-0.1.0-r1_x86_64.apk ./axis-0.1.0-r1_x86_64.apk
axis --version
```

For ARM, replace x86_64 in the filenames with aarch64_cortex-a53 only on matching targets.

## Verification

Use the project OpenPGP key and [verification instructions](README.md#verification-and-provenance) with the checksums from this release. Run `axis init 10.77.0.1` with an unused private address. Share only the public card. Follow the Mesh quickstart as root without sudo, substituting your LAN device. Stop foreground commands with Ctrl+C.

The x86_64 packages were installed on OpenWrt 24.10.5 and 25.12.6 root filesystems under QEMU. Separate TUN nodes exchanged traffic in both directions. The first ping during setup timed out. Under emulation the host QEMU process crashed once during status and pidfd shutdown was unavailable. Hardware, WAN traversal and ARM device acceptance remain pending.

Build from this checkout with `python3 scripts/openwrt.py` using Docker and the local APK signing key. The existing core IPKs are reused.
