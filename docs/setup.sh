#!/bin/sh
# Configure the signed AXIS feed without installing packages.
set -eu
{
base=https://zichao-xu.github.io/AXIS-packages
case "$(uname -m)" in x86_64|aarch64|arm64) ;; *) echo "AXIS needs 64-bit x86 or ARM" >&2; exit 1;; esac
[ "$(id -u)" = 0 ] || { echo "Run repository setup as root" >&2; exit 1; }
tmp=$(mktemp -d)
trap 'rm -f "$tmp/key" "$tmp/source"; rmdir "$tmp"' EXIT
key() {
    curl -fsSL "$base/$1" -o "$tmp/key"
    echo "$2  $tmp/key" | sha256sum -c -
}
command -v curl >/dev/null || { echo "curl is required" >&2; exit 1; }
if command -v apt-get >/dev/null; then
    key axis.gpg 67a11735e2e7a5e4bb6ae1c748364045d6d67d8710aaa3297f7d673362fe0eaa
    install -d -m755 /etc/apt/keyrings
    install -m644 "$tmp/key" /etc/apt/keyrings/axis.gpg
    printf 'Types: deb\nURIs: %s/apt\nSuites: preview\nComponents: main\nArchitectures: amd64 arm64\nSigned-By: /etc/apt/keyrings/axis.gpg\n' "$base" > "$tmp/source"
    install -m644 "$tmp/source" /etc/apt/sources.list.d/axis.sources
    apt-get update -o APT::Update::Error-Mode=any
    next="apt install axis"
elif command -v dnf >/dev/null; then
    key axis.asc 1d24b65901428280988a376fed8552ba93892ee470205253f025e96500a04204
    install -d -m755 /etc/pki/rpm-gpg
    install -m644 "$tmp/key" /etc/pki/rpm-gpg/AXIS
    printf '[axis-preview]\nname=AXIS preview\nbaseurl=%s/rpm/\nenabled=1\ngpgcheck=1\nrepo_gpgcheck=1\ngpgkey=file:///etc/pki/rpm-gpg/AXIS\n' "$base" > "$tmp/source"
    install -m644 "$tmp/source" /etc/yum.repos.d/axis.repo
    dnf -y --repo=axis-preview makecache --refresh
    next="dnf install axis"
elif [ -f /etc/alpine-release ]; then
    key axis.rsa.pub 3b292a647e5faa391c992b49548d66dc249ca105e682fb848b6f77895ee44303
    install -m644 "$tmp/key" /etc/apk/keys/axis.rsa.pub
    grep -Fqx "$base/alpine" /etc/apk/repositories || printf '\n%s/alpine\n' "$base" >> /etc/apk/repositories
    apk update
    next="apk add axis"
elif command -v pacman-key >/dev/null; then
    key axis.gpg 67a11735e2e7a5e4bb6ae1c748364045d6d67d8710aaa3297f7d673362fe0eaa
    if grep -Eq '^[[:space:]]*\[axis\]' /etc/pacman.conf; then
        grep -Fxq "Server = $base/arch/\$arch" /etc/pacman.conf || { echo "Check existing [axis] in pacman.conf" >&2; exit 1; }
    fi
    pacman-key --add "$tmp/key"
    pacman-key --lsign-key 86F80F6A688C62D3D498EF1D40ECFA19FD66B2E6
    if ! grep -Eq '^[[:space:]]*\[axis\]' /etc/pacman.conf; then
        printf '\n[axis]\nSigLevel = Required\nServer = %s/arch/$arch\n' "$base" >> /etc/pacman.conf
    fi
    next="pacman -Syu axis"
else
    echo 'See the AXIS-packages release for other systems.' >&2
    exit 1
fi
echo "AXIS repository configured. Run as root to install: $next"
} </dev/null
