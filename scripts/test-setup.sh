#!/bin/sh
# Run inside a disposable Linux container as root.
set -eu
case "$1" in
    apt) apt-get update; apt-get install -y curl ca-certificates; set -- apt install -y axis ;;
    apk) apk add curl; set -- apk add axis ;;
    dnf) set -- dnf install -y axis ;;
    arch) pacman-key --init; pacman-key --populate archlinux; set -- pacman -Syu --noconfirm axis ;;
    *) exit 2 ;;
esac
for pass in 1 2; do
    sh /test/setup.sh
    for bin in axis axis-core axis-tun; do
        if command -v "$bin"; then echo "Unexpected install during setup"; exit 1; fi
    done
done
echo SETUP_ONLY_OK
"$@"
axis --version
axis init 10.77.0.1 >/dev/null
echo INSTALL_OK
