# Ubuntu preview

The axis-vpn source package builds axis-core and axis on Ubuntu 24.04 for amd64 and arm64. The packaged AXIS code, Mesh runtime in runtime/ and Debian packaging are distributed under the [MIT license](../notices/AXIS). Bundled dependencies retain their own licenses.

From the packaging repository, run `sh ppa/prepare.sh /path/to/axis /tmp/axis-vpn` with the pinned core revision available. In the exported tree, build with `dpkg-buildpackage -us -uc -b`, then test both packages together. Use `dpkg-buildpackage -S -kFINGERPRINT` with a registered Launchpad key for the source upload. Verify the source changes file with `dput --simulate ppa:zichao-xu/axis FILE_source.changes` before publishing. Keep private keys outside the build tree.
