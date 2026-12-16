# AXIS Packages

[Install](https://zichao-xu.github.io/AXIS-packages/) · [Download v0.1.0](https://github.com/Zichao-xu/AXIS-packages/releases/tag/v0.1.0) · [Mesh quickstart](runtime/QUICKSTART.md)

This is an experimental distribution for testing. On Linux, **axis** installs Mesh and the matching **axis-core** engine. Install **axis-core** alone for the tunnel CLI, also named `axis-tun`. Packages do not start a service or change routes on installation.

## Linux

Use 64-bit x86 with AES-NI or 64-bit ARM with crypto extensions. Mesh requires Python 3.10+, cryptography, OpenSSH client tools, iproute2 and TUN for nodes. As root, omit sudo. Choose one repository per machine.

### Ubuntu 24.04 LTS

Check the [PPA installation results](https://github.com/Zichao-xu/AXIS-packages/actions/runs/49688011046) first. Use the project feed below until your architecture passes.

**1. Add the [AXIS PPA](https://launchpad.net/~zichao-xu/+archive/ubuntu/axis)**

```sh
sudo add-apt-repository ppa:zichao-xu/axis
```

**2. Install AXIS**

```sh
sudo apt install axis
```

Use `axis-core` for the engine alone. Minimal Ubuntu images may need `software-properties-common` for `add-apt-repository`.

### Project feed for other Linux systems

This setup method requires curl.

**1. Add the repository once** · [Review the setup script](docs/setup.sh)

```sh
curl -fsSL https://zichao-xu.github.io/AXIS-packages/setup.sh | sudo sh
```

**2. Install AXIS** · Choose the command for your system. Substitute `axis-core` for the engine alone.

| System | Install |
|---|---|
| Debian / Ubuntu (alternative) | `sudo apt install axis` |
| Fedora | `sudo dnf install axis` |
| Alpine (root) | `apk add axis` |
| Arch Linux | `sudo pacman -Syu axis` |

Setup registers the signed feed without installing packages. Arch refreshes the index during the system upgrade in step 2. Use your distribution's package manager for later updates and removal. The original distribution repositories supply system dependencies. Private state under `/var/lib/axis-mesh` remains after package removal.

### Manual APT feed configuration

For manual setup, verify the key fingerprint before trusting it.

```sh
base=https://zichao-xu.github.io/AXIS-packages
curl -fsSLo axis.gpg "$base/axis.gpg"
gpg --show-keys --fingerprint axis.gpg
```

Expected fingerprint **86F8 0F6A 688C 62D3 D498 EF1D 40EC FA19 FD66 B2E6**.

```sh
sudo install -d -m755 /etc/apt/keyrings
sudo install -m644 axis.gpg /etc/apt/keyrings/axis.gpg
curl -fsSLo axis.sources "$base/axis.sources"
sudo install -m644 axis.sources /etc/apt/sources.list.d/axis.sources
sudo apt update
sudo apt install axis
```

After installation, run `axis --help`. Use `sudo axis init 10.77.0.1` on the first node. Follow the [guide](runtime/QUICKSTART.md) to exchange public cards, sign membership and connect. Use `sudo axis status` for axis0 and `sudo axis down` to stop the command running with the default home. Use the same `--home DIR` for a nondefault instance.

### Fedora, Alpine and Arch

- Fedora users can inspect [axis.repo](docs/axis.repo) or use the setup command. Run `sudo dnf install axis` once configured.
- Alpine users can run setup as root. Run `apk add axis` once configured. The [APK key](docs/axis.rsa.pub) is distinct from the OpenPGP key.
- Arch users can add the verified OpenPGP key with `sudo pacman-key --add axis.gpg` and `sudo pacman-key --lsign-key 86F80F6A688C62D3D498EF1D40ECFA19FD66B2E6`. Append the following to pacman.conf and use `sudo pacman -Syu axis`.

```ini
[axis]
SigLevel = Required
Server = https://zichao-xu.github.io/AXIS-packages/arch/$arch
```

### Other platforms

| Platform | Preview coverage |
|---|---|
| macOS | Core only. Run `brew tap zichao-xu/axis https://github.com/Zichao-xu/AXIS-packages.git` then `brew install zichao-xu/axis/axis-core`. Uses utun. |
| OpenWrt | Core IPKs for opkg targets x86_64 and aarch64_cortex-a53. Check `opkg print-architecture` first. The Alpine packages are not OpenWrt APKs. |
| Windows | The original [v5 bundles](https://github.com/Zichao-xu/AXIS/releases/tag/v5) for x64 and ARM64 contain test-signed drivers. Use only on appropriate test machines. No WinGet submission. |
| Containers | Run `docker run --rm ghcr.io/zichao-xu/axis:v0.1.0 --version` on Linux amd64 or arm64. Persist state and provide TUN and NET_ADMIN only for tunnel nodes. |
| Other Linux | Extract the matching signed-release tarball into a protected directory. Keep bin, lib and share together and use `axis/bin/axis`. Install the prerequisites above. |
| FreeBSD | Awaiting a native tunnel implementation. |

These are project feeds. No distribution or app store endorsement is implied.

## Verification and provenance

Download `SHA256SUMS`, `SHA256SUMS.asc` and the selected assets. With the independently checked key above, run `gpgv --keyring "$PWD/axis.gpg" SHA256SUMS.asc SHA256SUMS` and `sha256sum -c --ignore-missing SHA256SUMS` in the download directory. Confirm your chosen file is listed and passes.

Linux uses the managed AXIS userspace preview at 943776d with Mesh runtime snapshot 20ffac6. macOS and Windows use the upstream v5 core. Package version numbers are independent of the wire version. Keep both Mesh endpoints and the hub on the same build. See [release notes](RELEASE.md) and [packaging](BUILD.md).

## Preview checks for v0.1.0

- Public feeds installed both packages and initialized a node on Ubuntu 24.04, Fedora 43 and Alpine 3.23 (arm64). [CI](https://github.com/Zichao-xu/AXIS-packages/actions/runs/49680959283) installed the amd64 Debian packages and initialized a node.
- The public container image initialized a node on arm64 and emulated amd64. Homebrew installed the macOS core and passed its key test. Arch used a local signed repository for the core test.
- OpenWrt IPK payloads matched the Linux core hashes. OpenWrt and Windows still need device tests. These packaging checks do not establish end-to-end connectivity. First WAN contact requires a reachable hub.
