# Changelog

All notable changes to `zd` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [v0.1.0] - 2026-12-27

Initial public release of `zd` — a zero-dependency, pure-Go (`CGO_ENABLED=0`) executable-aware binary delta patcher, solid directory delta bundler, and 2-RTT SSH / stateless HTTP `Range` directory sync engine.

### Added
- **Single-File Binary Delta (`zd.Diff`, `zd.Patch`, `ZDP1`):** Sampled bijective ARM64 (`B`/`BL`/`ADRP`) and x86-64 (`E8`/`E9`) branch target filtering, 8-partition parallel 12-byte open-addressed anchor indexing + `±32 KiB` 4-way 6-byte L2 ring table, 64-bit SWAR zero-byte alignment scoring (`equalBytes64`), 5-stream sparse residual decomposition (`16-lane GOEXPERIMENT=simd` rANS / 4-way table Huffman / SA-IS BWT), and multi-core window reconstruction — beating `bsdiff 4.3` on patch size while running **23–33× faster** on diff, **6.3× faster** on patch (up to **2.27 GB/s** at `-1`), and using **2.3–3.3× less Peak RSS**.
- **Solid Directory Delta Bundles (`zd.DiffDir`, `zd.PatchDir`, `ZDD1`):** Prefix-compressed metadata delta coding, dual 128-bit `SHA-256-128` base-tree & referenced-content cryptographic verification (`ErrBaseMismatch` with only `32 B` fixed header overhead), `0`-byte cross-tree move/copy cloning, `(Dir, Stem)` + FastCDC chunk-overlap base auto-pairing for relocated + edited files, and solid tree-wide residual + literal streams (`4.14 KB` bundle in `0.33s` across `3,287` Go stdlib files).
- **2-RTT Wire & OpenSSH Remote Sync (`zd.SyncWire`, `zd.RunSender`, `zd.RunReceiver`, `zd.SyncSSH`, `ZDS1`):** Blind 2-party directory sync over arbitrary `io.Reader`/`io.Writer` pipes and OpenSSH (`[user@]host:path`, bracketed IPv6, POSIX-quoted remote commands, `-e <rsh>`, `--delete`), transferring mixed binary+source SDK upgrades **3.3× faster** and **19% smaller** over the wire than `rsync -az`.
- **Stateless HTTP/HTTPS `Range` Sync (`zd.BuildHTTPFileIndex`, `zd.BuildHTTPDirIndex`, `zd.SyncHTTPFile`, `zd.SyncHTTPDir`):** Static `.zdi` and `.zdmanifest` FastCDC indexes with concurrent sliding-window `206 Partial Content` range fetching, `Content-Range` & `ETag` consistency checks, and `SHA-256` target verification against plain S3/CDN endpoints with zero custom server process.
- **CLI (`cmd/zd`), Wire Spec, & Security Hardening:**
  - Subcommands `diff`, `patch`, `dir-diff`, `dir-patch`, `sync`, `http-index`, `http-sync`, `version`, and `help`, plus automatic `>= 8 MiB` read-only `mmap` in `cmd/zd` (keeping `package zd` `SIGBUS`-free).
  - End-to-end hardware Castagnoli `CRC-32C` + `SHA-256` verification, `os.OpenRoot` kernel-confined directory traversal, atomic sibling temp-file replacement, strict 32-bit/64-bit `WithMaxMemory` budgets, cross-ISA determinism (`arm64`, `amd64`, `386`, `s390x`), wire specification in [`docs/FORMAT.md`](docs/FORMAT.md), threat model in [`SECURITY.md`](SECURITY.md), and adversarial regression + fuzz suites (`FuzzDiffPatch`, `FuzzPatchMalformed`).
