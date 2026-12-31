# voidwire (npm installer)

End-to-end encrypted access to any TCP port behind NAT. `voidwire serve` runs
on the machine with the app, `voidwire connect <link>` wherever you want to
reach it. See the [voidwire repository](https://github.com/taha-svc/voidwire)
for what it does and how to use it.

```sh
npm install -g voidwire
voidwire --version
```

This package installs the `voidwire` and `vw` commands. voidwire itself is a
Rust binary; the package holds only a small Node script (Node 18 or newer)
that fetches it from the
[GitHub release](https://github.com/taha-svc/voidwire/releases) for the
package's version. It does that at install time, or on the first run if the
install script didn't run (for example with `--ignore-scripts`). It picks the
build for your platform (Linux or macOS, x64 or arm64; the Linux builds are
static), checks the download's SHA-256 against the checksums shipped in the
package, and refuses to run it if they differ. It unpacks the binary inside
the package directory with the system `tar`, and later runs start it
directly with your arguments.

`VOIDWIRE_DOWNLOAD_BASE` replaces the download base,
`https://github.com/taha-svc/voidwire/releases/download`, for example with a
mirror. The checksums still apply.

## Coming from 0.1

voidwire 0.2 is a rewrite in Rust with a new protocol. The 0.1 package, a
TypeScript CLI and library, is gone, and 0.1 links, homes and relays don't
work with 0.2. `voidwire migrate` copies a 0.1 home's tunnels into the 0.2
store, but every device has to pair again with a new link. See
[Coming from 0.1](https://github.com/taha-svc/voidwire#coming-from-01) in the
repository.

## License

Apache License 2.0. See the
[repository](https://github.com/taha-svc/voidwire) for `LICENSE` and `NOTICE`.
