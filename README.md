# SigmaOS-shred

shred(1)-compatible secure file overwrite/removal

Faithful port of GNU coreutils `shred.c`: ISAAC PRNG (`--random-source`
reads raw bytes for deterministic output), run-length-encoded pattern
groups with Bresenham-DDA pass scheduling, 60/64 KiB fill buffers,
fdatasync/fsync/sync fallback, `-u`/`--remove=unlink|wipe|wipesync`
name-obfuscation via `incname`, and getopt_long permutation semantics.
Verified byte-identical vs GNU shred 9.4 (stdout, stderr, exit status,
post-shred file contents) across the option matrix.

Part of the SigmaOS multi-repository component ecosystem.

## Build & Test

```sh
cargo build
cargo test
```

## License

GPL-3.0-or-later — see [LICENSE](LICENSE).
