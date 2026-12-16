#!/bin/sh
# Run in a disposable OpenWrt rootfs with the release mounted at /test.
set -eu
cd /test
sha256sum -c SHA256SUMS
case "$(uname -m)" in
    x86_64) arch=x86_64 ;;
    aarch64) arch=aarch64_cortex-a53 ;;
    *) exit 2 ;;
esac
if command -v opkg >/dev/null; then
    opkg install ./axis-core_*_"$arch".ipk ./axis_*_"$arch".ipk
else
    keys=$(mktemp -d)
    cp /etc/apk/keys/* axis-openwrt.pem "$keys/"
    apk --keys-dir "$keys" verify ./*.apk
    apk --keys-dir "$keys" add ./axis-core-*_"$arch".apk ./axis-0*_"$arch".apk
fi
axis --version
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
axis --home "$d/a" init 10.77.0.1 >"$d/a.json"
axis --home "$d/a" init 10.77.0.1 >"$d/again"
cmp "$d/a.json" "$d/again"
axis --home "$d/b" init 10.77.0.2 >"$d/b.json"
axis --home "$d/a" sign "$d/network" "$d/a.json" "$d/b.json"
test -s "$d/network/members.json.sig"
