# Publishing

Release inputs include stripped, tested Linux binaries, the approved Python runtime and the macOS v5 binaries. The upstream core license and dependency notices are in notices. The Mesh runtime is supplied for use with this preview. Windows archives retain their upstream layout. Do not include credentials, signing keys, host settings or test state.

1. Update VERSION, the approved inputs and source digests. Check `sha256sum -c SOURCES.sha256`. Use separate clean output directories per version. Check both Windows bundles against the upstream v5 checksums.
2. Use Python 3.11+, nFPM 2.45.2, GnuPG, dpkg-deb, a zstd-capable tar, OpenSSL and Docker. Point AXIS_SIGNING_DIR at a private directory with the release gnupg home and axis.rsa. Keep private keys off the repository and runners.
3. Run `python3 scripts/build.py`. Copy the RPMs into docs/rpm and generate metadata with `createrepo_c docs/rpm`. Run `python3 scripts/index.py`. Include only the current Linux tarballs, IPKs, verified Windows bundles and macOS tarballs in downloads. Run `python3 scripts/macos.py` to refresh the formula and macOS archives.
4. Run `python3 scripts/release.py --sign` offline on the signing machine. The verification-only invocation requires no private key. Run fresh installation and removal checks on the candidate repositories. Inspect the public file list before pushing.
5. The main branch serves docs via GitHub Pages. Push the matching v-prefixed tag to verify the signed artifacts, publish the preview and build the container. Registry visibility is independent of repository visibility. The workflow never receives the package signing keys.

Rotate the signing key before expiry in December 2028. Pin the replacement public key in the installer and build scripts and update the documentation before use.
