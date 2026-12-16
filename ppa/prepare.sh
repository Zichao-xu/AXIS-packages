#!/bin/sh
# From the packaging checkout, export the Ubuntu source tree to a fresh directory.
set -eu
src=${1:?AXIS core checkout}
out=${2:?New output directory}
mkdir "$out"
git -C "$src" archive 943776d10deb844f6443751ca38a8b07e427301e core/Makefile core/include core/src core/tools/axis-tun.c 'core/tools/*.h' 'core/arch/aarch64/*linux64.S' core/arch/aarch64/arm_arch.h 'core/arch/x86_64/*elf.S' core/arch/x86_64/openssl/asm_base.h platform/kernel/axis_kif.h platform/kernel/kprefix.h platform/linux/kmod/axis_uapi.h third_party/fiat/curve25519_64.h third_party/mlkem-native/mlkem >"$out/input.tar"
tar xf "$out/input.tar" -C "$out"
rm "$out/input.tar"
cp -R ppa/debian "$out/"
mkdir -p "$out/runtime/axis_mesh"
cp VERSION "$out/"
cp runtime/axis runtime/QUICKSTART.md "$out/runtime/"
cp runtime/axis_mesh/*.py "$out/runtime/axis_mesh/"
{
    echo "AXIS, its packaged Mesh runtime and Debian packaging:"
    cat notices/AXIS
    for name in BoringSSL OpenSSL fiat mlkem-native; do
        printf '\nThird-party notices for %s\n' "$name"
        cat "notices/$name"
    done
} > "$out/debian/copyright"
