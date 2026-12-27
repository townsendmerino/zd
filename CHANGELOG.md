# Changelog

All notable changes to `zd` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **Single-File Binary Delta (`zd.Diff`, `zd.Patch`, `ZDP1`):** Sampled bijective ARM64 (`B`/`BL`/`ADRP`) and x86-64 (`E8`/`E9`) branch target filtering, 8-partition parallel 12-byte anchor indexing + `±32 KiB` 2-way 6-byte L2 table, 64-bit SWAR zero-byte alignment scoring (`equalBytes64`), 5-stream sparse residual decomposition, and multi-core window reconstruction (up to **2.08 GB/s** patching at `-1`).
- **Solid Directory Delta Bundles (`zd.DiffDir`, `zd.PatchDir`, `ZDD1`):** Prefix-compressed metadata delta coding, `0`-byte cross-tree move/copy cloning, FastCDC chunk-overlap base auto-pairing for relocated + edited files, and solid tree-wide residual + literal streams.
- **2-RTT Wire & OpenSSH Remote Sync (`zd.SyncWire`, `zd.RunSender`, `zd.RunReceiver`, `zd.SyncSSH`, `ZDS1`):** Blind 2-party directory sync over arbitrary `io.Reader`/`io.Writer` pipes and OpenSSH (`[user@]host:path`, bracketed IPv6, `-e <rsh>`).
- **Stateless HTTP/HTTPS `Range` Sync (`zd.BuildHTTPFileIndex`, `zd.BuildHTTPDirIndex`, `zd.SyncHTTPFile`, `zd.SyncHTTPDir`):** Static `.zdi` and `.zdmanifest` FastCDC indexes enabling `zsync`-style byte-range updates against plain S3/CDN endpoints with zero custom server process.
- **CLI (`cmd/zd`) & Security Hardening:** `>= 8 MiB` read-only `mmap` fast path in `cmd/zd` (keeping `package zd` `SIGBUS`-free), `os.OpenRoot` filesystem confinement, atomic sibling temp-file replacement, 32-bit/64-bit `WithMaxMemory` enforcement, and adversarial regression + fuzz suites (`FuzzDiffPatch`, `FuzzPatchMalformed`).
