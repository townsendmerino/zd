# `zd` — Executable-Aware Binary Delta, Directory Patch, & Remote Sync in Pure Go

[![Go Reference](https://pkg.go.dev/badge/github.com/townsendmerino/zd.svg)](https://pkg.go.dev/github.com/townsendmerino/zd)
[![CI](https://github.com/townsendmerino/zd/actions/workflows/ci.yml/badge.svg)](https://github.com/townsendmerino/zd/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

`zd` is a zero-dependency, pure-Go (`CGO_ENABLED=0`) binary diff/patch, solid directory delta, and remote synchronization library and CLI—unifying the jobs of **`bsdiff` / `xdelta3` / `zstd --patch-from`**, **`rsync`**, and **`zsync`** in one static binary and importable Go package.

## Table of Contents

- [Introduction](#zd--executable-aware-binary-delta-directory-patch--remote-sync-in-pure-go)
- [Highlights](#highlights)
- [Installation](#installation)
  - [Go Library](#go-library)
  - [CLI (`zd`)](#cli-zd)
- [Algorithms & Transports](#algorithms--transports)
- [Go Library Usage](#go-library-usage)
  - [1. Single-File Binary Diff & Patch (`Diff` / `Patch`)](#1-single-file-binary-diff--patch-diff--patch)
  - [2. Solid Directory Delta Bundles (`DiffDir` / `PatchDir`)](#2-solid-directory-delta-bundles-diffdir--patchdir)
  - [3. Blind 2-Party Wire & OpenSSH Sync (`SyncWire` / `SyncSSH`)](#3-blind-2-party-wire--openssh-sync-syncwire--syncssh)
  - [4. Stateless HTTP/HTTPS `Range` Sync (`SyncHTTPFile` / `SyncHTTPDir`)](#4-stateless-httphttps-range-sync-synchttpfile--synchttpdir)
- [CLI Reference (`cmd/zd`)](#cli-reference-cmdzd)
- [Benchmarks](#benchmarks-apple-m1-pro-8-cores)
  - [1. Single-File Binary Patching (vs. `bsdiff`, `xdelta3`, `zstd --patch-from`)](#1-single-file-binary-patching-vs-bsdiff-xdelta3-zstd---patch-from)
  - [2. Binary Diff & Patch Memory Footprint (Peak RSS)](#2-binary-diff--patch-memory-footprint-peak-rss)
  - [3. Directory Sync & Stateless CDN Sync (vs. `rsync`)](#3-directory-sync--stateless-cdn-sync-vs-rsync)
  - [4. Release Directory Delta Bundles (vs. `tar + xdelta3`, `tar + zstd`)](#4-release-directory-delta-bundles-vs-tar--xdelta3-tar--zstd)
  - [5. Real-World Cross-OS Scale Test (`24.32 GB` ML Workspace over OpenSSH)](#5-real-world-cross-os-scale-test-2432-gb-ml-workspace-over-openssh)
- [Documentation](#documentation)
- [License](#license)

## Highlights

- **Zero external dependencies:** Pure Go standard library only (`CGO_ENABLED=0`), compiling cleanly across macOS, Linux, Windows, BSD, and 32-bit or big-endian architectures.
- **Smaller & 17–33× faster than `bsdiff`, with 2.3–3.3× lower Peak RSS:** Replaces `bsdiff`'s single-threaded `17×` suffix sort with a 16-partition parallel 12-byte tag-filtered anchor index, `±32 KiB` L2 neighborhood table, zero-heap sampled ARM64/x86-64 branch pre-filtering, 64-bit SWAR zero-byte alignment scoring, and 5-stream sparse residual coding—beating `bsdiff` on **both** small and large compiled binaries while **`zd -1` applies patches at 1.86–2.27 GB/s** (`zd -2` at `138–349 MB/s`).
- **Move-, refactor-, & duplicate-aware directory deltas and multi-GiB streaming sync:** Automatically clones renamed, moved, swapped, or intra-transfer duplicate files across directories for **0 wire bytes**, pairs relocated *and* edited files via 8×-unrolled Gear-hash FastCDC chunk-overlap similarity, and streams multi-tens-of-GiB repositories (including `> 4 GiB` `.safetensors` / VM images) in bounded `16 MiB` batches (`~170–340 MiB` Peak RSS on a `24.3 GB` / `223k`-file workspace vs. `4.07 GiB` for `rsync -az`).
- **Two production remote sync modes:**
  1. **OpenSSH 2-RTT push & pull (`zd sync local/ user@host:/srv/app`):** Up to **3.3× faster** and **1.4–1.8× smaller** on incremental release trees (up to **7× smaller** on heavy package refactors) than `rsync -az`.
  2. **Stateless HTTP/HTTPS `Range` sync (`zd sync https://cdn.example.com/release/ ./local`):** `zsync`-style static CDN/S3 sync using compact `.zdi` / `.zdmanifest` sidecars—no custom server daemon required.
- **Optional Go 1.27+ hardware SIMD:** Building with `GOEXPERIMENT=simd` enables ARM64 NEON or runtime-detected AMD64 AVX2 acceleration for 16-lane `Cdf16` rANS probability mixing while producing bit-identical patches across all platforms.
- **Defense-in-depth security:** Hardware Castagnoli CRC-32C + SHA-256 integrity checks (including base-tree and referenced base-content `SHA-256-128` verification on directory patches), `os.OpenRoot` symlink-confined extraction, case-insensitive collision guards, atomic `O_EXCL` / sibling temp-file writes, `https`→`http` downgrade blocking, strict `206 Content-Range` validation, and `SIGBUS`-free library I/O.

---

## Installation

### Go Library

```bash
go get github.com/townsendmerino/zd@latest
```

### CLI (`zd`)

**From source (`go install`):**
```bash
# Standard portable build:
go install github.com/townsendmerino/zd/cmd/zd@latest

# With Go 1.27+ hardware SIMD acceleration (ARM64 NEON / AMD64 AVX2):
GOEXPERIMENT=simd go install github.com/townsendmerino/zd/cmd/zd@latest
```

**Homebrew (macOS & Linux):**
```bash
brew install --cask townsendmerino/tap/zd
```

**Scoop (Windows):**
```powershell
scoop bucket add townsendmerino https://github.com/townsendmerino/scoop-bucket
scoop install zd
```

---

## Algorithms & Transports

| Primitive / Format | Core Algorithms | Primary Use Case |
|---|---|---|
| **Single-File Patch (`ZDP1`)** | Zero-heap sampled bijective ARM64 (`B`/`BL`/`ADRP`) & x86-64 (`E8`/`E9`) branch target filtering · 16-partition parallel 12-byte tag-packed anchor index + `±32 KiB` 2-way 6-byte L2 table · SWAR 8-byte zero-count scoring (`equalBytes64`) · LPT-scheduled 5-stream sparse residual coding (`quick` at `-1`, 16-lane rANS `lz` / SA-IS `BWT+runs` at `-2`/`-3`) | Self-updating CLI/desktop/server binaries, container layer or VM image deltas, firmware OTA patches |
| **Directory Bundle (`ZDD1`)** | Sorted metadata with `SHA-256-128` base-tree & base-content verification · `0`-byte cross-tree move/copy cloning · FastCDC chunk-overlap similarity auto-pairing · solid tree-wide residual & separated text/binary literal streams | Multi-file SDK, game, or release upgrade bundles without `tar` re-transmission bloat |
| **2-Party Wire / SSH Sync (`ZDS1` / `ZDS2`)** | Streaming `SHA-256-128` receiver manifest · cross-tree & intra-transfer (`wOpSelfClone`) `0`-byte duplicate cloning · selective 8×-unrolled adaptive FastCDC (`1..128 KiB`) signatures *only* for modified files · bounded `16 MiB` streaming batches with `ReadAt` / zero-copy donor staging & completion ACKs | Fast `rsync` replacement over OpenSSH (`[user@]host:path`, IPv6 `[user@][::1]:/path`, `-e <rsh>`) or custom `net.Conn` / stdio pipes — from small source trees to `25+ GB` ML/monorepo workspaces |
| **Stateless HTTP `Range` (`ZDHI` / `ZDHD`)** | Static `.zdi` (full SHA-256) and `.zdmanifest` FastCDC indexes · coalesced multi-connection HTTP `206 Partial Content` byte-range fetching · single-flight `200 OK` fallback | Updating clients or servers directly from static S3, GCS, Cloudflare R2, or Nginx/CDN buckets |

---

## Go Library Usage

### 1. Single-File Binary Diff & Patch (`Diff` / `Patch`)

```go
package main

import (
	"fmt"
	"log"

	"github.com/townsendmerino/zd"
)

func main() {
	patch, err := zd.Diff(nil, oldBinary, newBinary, zd.WithLevel(zd.LevelDefault))
	if err != nil {
		log.Fatal(err)
	}

	restored, err := zd.Patch(nil, oldBinary, patch, zd.WithMaxMemory(512<<20))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("patch=%d bytes restored=%d bytes\n", len(patch), len(restored))
}
```

### 2. Solid Directory Delta Bundles (`DiffDir` / `PatchDir`)

```go
bundle, err := zd.DiffDir("./release-v1", "./release-v2", zd.WithLevel(zd.LevelDefault))
if err != nil {
	log.Fatal(err)
}

if err := zd.PatchDir("./release-v1", "./release-v2-out", bundle); err != nil {
	log.Fatal(err)
}
```

### 3. Blind 2-Party Wire & OpenSSH Sync (`SyncWire` / `SyncSSH`)

```go
// Sync over OpenSSH (push or pull; requires `zd` on the remote PATH or WithRemoteBinary):
stats, err := zd.SyncSSH("./build-out", "deploy@prod.example.com:/srv/app",
	zd.WithLevel(zd.LevelDefault),
	zd.WithDelete(true),
)

// Or run directly over any bidirectional io.Reader / io.Writer stream (TLS conn, QUIC stream, pipe):
// Receiver side: zd.RunReceiver(dstDir, conn, conn, zd.WithDelete(true))
// Sender side:   zd.RunSender(srcDir, conn, conn, &stats, zd.WithLevel(zd.LevelFast))
```

### 4. Stateless HTTP/HTTPS `Range` Sync (`SyncHTTPFile` / `SyncHTTPDir`)

```go
// Build static sidecar manifest at publish time (upload alongside directory to S3 / CDN):
manifest, err := zd.BuildHTTPDirIndex("./public-release")

// Client updates local directory directly from static HTTPS URL via coalesced HTTP Range requests:
httpStats, err := zd.SyncHTTPDir("https://cdn.example.com/releases/latest/", "./local-install",
	zd.WithDelete(true),
)
```

---

## CLI Reference (`cmd/zd`)

```text
Usage:
  zd diff       [-1|-2|-3] [-j N] [--max-memory-mb M] [-q] <old_file> <new_file> <patch.zd>
  zd patch      [-j N] [--max-memory-mb M] [-q]            <old_file> <patch.zd> <out_file>
  zd dir-diff   [-1|-2|-3] [-j N] [--strict-paths] [--max-memory-mb M] [-q] <old_dir>  <new_dir>  <patch.zdd>
  zd dir-patch  [-j N] [--delete] [--strict-paths] [--max-memory-mb M] [-q] <old_dir>  <patch.zdd> <out_dir>
  zd sync       [-1|-2|-3] [-j N] [--delete] [--strict-paths] [-e rsh] [--remote-path bin] [--max-memory-mb M] [-q] <src> <dst>
                (supports local paths, [user@]host:path over SSH, and http(s):// static Range sync)
  zd http-index [-1|-2|-3] [-j N] [--strict-paths] [--max-memory-mb M] [-q] <file_or_dir> [out_index]
  zd version                                               Print version, toolchain, and SIMD status
  zd help                                                  Show this help text
```

```bash
# Single-file binary diff & 1.9-2.3 GB/s fast patch:
zd diff -2 app-v1 app-v2 app.zd
zd patch app-v1 app.zd app-v2-restored

# Push a directory update over SSH (deleting removed files on destination):
zd sync -2 --delete ./dist/ deploy@10.0.0.12:/opt/app/

# Publish a static CDN directory manifest & sync clients over HTTPS Range:
zd http-index ./dist/
zd sync --delete https://cdn.example.com/dist/ ./local-app/
```

> **Semantics, permissions, & operational limits:**
> - **Directory mirroring (`zd sync <src> <dst>`):** `zd sync` always mirrors the *contents* of `<src>` directly into `<dst>` regardless of whether `<src>` ends with a trailing `/` (unlike `rsync`, where omitting a trailing `/` creates `<dst>/<basename(src)>`). Identical or nested `<src>` and `<dst>` directories are rejected up front.
> - **Symlinks & `--delete`:** `zd` operates strictly on regular files and directories within `os.Root` containment (skipping symlinks, special device nodes, and non-portable path names with a warning unless `--strict-paths` is passed). Under `--delete` / `WithDelete(true)`, existing destination symlinks and their ancestor directories are left intact with their permissions preserved unless they obstruct a path required by the target tree.
> - **Permissions & special bits:** Regular file and directory permission bits (`0000`–`0777`) are preserved verbatim. `setuid`, `setgid`, and `sticky` bits (`07000`) are carried in manifests/bundles and applied when running as `root` (`euid == 0`).
> - **Live mutations, timeouts, & bounds:** If a source file changes or disappears mid-transfer during `zd sync`, `zd` logs a warning, skips that file without disturbing any existing destination copy, and finishes transferring the remaining tree. Wire streams enforce a 5-minute idle I/O timeout by default (`WithIOTimeout`), up to `1,048,576` entries per tree, and cumulative extracted output bounded by `128 × WithMaxMemory` (`WithMaxOutput` to override).

---

## Benchmarks (Apple M1 Pro, 8 Cores)

![zd 4-Panel Pareto Frontier vs. Standard C Tools (bsdiff, xdelta3, zstd, rsync)](docs/pareto.svg)

Reproducible via `GOEXPERIMENT=simd go run ./internal/zdbench` (every output verified bit-for-bit by SHA-256).

### 1. Single-File Binary Patching (vs. `bsdiff`, `xdelta3`, `zstd --patch-from`)

#### Workload A: Compiled ARM64 CLI Release Upgrade (`4.50 MB` → `4.72 MB` Mach-O)

| Tool | Patch Size | % of New | Diff Time | Diff MB/s | Patch Time | Patch MB/s |
|---|---:|---:|---:|---:|---:|---:|
| **`zd -1` (Fast)** | **1,829.41 KB** | **37.87%** | **40.5 ms** | **117 MB/s** | **2.5 ms** | **1,862 MB/s** |
| **`zd -2` (Default)** | **1,734.03 KB** | **35.90%** | **146.0 ms** | **32 MB/s** | **34.2 ms** | **138 MB/s** |
| **`zd -3` (Best)** | **1,729.10 KB** | **35.79%** | **223.3 ms** | **21 MB/s** | **33.9 ms** | **139 MB/s** |
| `zstd --patch-from -3 -T0` (C) | 2,191.57 KB | 45.37% | 21.8 ms | 217 MB/s | 10.1 ms | 466 MB/s |
| `zstd --patch-from -19 -T0` (C) | 1,823.42 KB | 37.75% | 1,763.8 ms | 3 MB/s | 10.9 ms | 434 MB/s |
| `xdelta3 -1` (C) | 2,094.53 KB | 43.36% | 340.6 ms | 14 MB/s | 57.9 ms | 82 MB/s |
| `xdelta3 -9` (C) | 1,953.11 KB | 40.43% | 626.3 ms | 8 MB/s | 59.4 ms | 79 MB/s |
| `bsdiff 4.3` / `bspatch` (C) | 1,792.52 KB | 37.11% | 2,482.5 ms | 2 MB/s | 94.2 ms | 50 MB/s |

#### Workload B: Large ARM64 Server/Toolchain Binary Update (`14.85 MB` → `15.26 MB` Mach-O)

| Tool | Patch Size | % of New | Diff Time | Diff MB/s | Patch Time | Patch MB/s |
|---|---:|---:|---:|---:|---:|---:|
| **`zd -1` (Fast)** | **5,260.90 KB** | **33.67%** | **56.6 ms** | **269 MB/s** | **6.7 ms** | **2,269 MB/s** |
| **`zd -2` (Default)** | **4,962.39 KB** | **31.76%** | **361.3 ms** | **42 MB/s** | **43.8 ms** | **349 MB/s** |
| **`zd -3` (Best)** | **4,944.99 KB** | **31.65%** | **520.3 ms** | **29 MB/s** | **44.1 ms** | **346 MB/s** |
| `zstd --patch-from -3 -T0` (C) | 6,774.96 KB | 43.36% | 56.0 ms | 272 MB/s | 41.5 ms | 367 MB/s |
| `zstd --patch-from -19 -T0` (C) | 5,344.24 KB | 34.20% | 8,556.6 ms | 2 MB/s | 46.6 ms | 328 MB/s |
| `xdelta3 -1` (C) | 6,351.76 KB | 40.65% | 1,238.8 ms | 12 MB/s | 188.2 ms | 81 MB/s |
| `xdelta3 -9` (C) | 5,789.57 KB | 37.05% | 2,471.9 ms | 6 MB/s | 162.1 ms | 94 MB/s |
| `bsdiff 4.3` / `bspatch` (C) | 5,008.07 KB | 32.05% | 11,918.3 ms | 1 MB/s | 275.2 ms | 55 MB/s |

> **Level selection note:** Workloads A and B measure cross-release upgrades. On near-identical same-source rebuilds (e.g. a two-line edit plus version string where relocations shift across `1 MiB` vs. `2 MiB` windows), `-1` can occasionally produce a smaller patch than `-2`/`-3` while running significantly faster.

### 2. Binary Diff & Patch Memory Footprint (Peak RSS)

Measured via `/usr/bin/time -l` on a **25.86 MiB → 26.11 MiB** ARM64 Go compiler binary (`go tool compile`) upgrade:

| Tool | Patch Size | Diff Peak RSS | Patch Peak RSS | Notes |
|---|---:|---:|---:|---|
| **`zd -1` (Fast, 8T)** | **1,362.1 KB** | **152.6 MiB** | **69.8 MiB** | **`3.3×` lower Diff RSS** than `bsdiff`, multi-core `mmap` |
| **`zd -2` (Default, 8T)** | **1,360.9 KB** | **217.1 MiB** | **73.0 MiB** | **Smallest patch & lower Diff RSS** than `bsdiff`, `zstd -19`, and `xdelta3 -9` |
| **`zd -3` (Best, 8T)** | **1,361.0 KB** | **219.5 MiB** | **72.9 MiB** | Shared LPT `u32Arena` recycling + zero-heap ARM64 probe |
| `bsdiff 4.3` / `bspatch` (C, 1T) | 1,419.8 KB | 499.8 MiB | 57.7 MiB | `O(17 × N)` suffix sort (`~2 GiB` on a 120 MiB binary) |
| `zstd --patch-from -19 -T0` | 1,507.0 KB | 263.3 MiB | 57.5 MiB | `10.7%` larger patch & higher Diff RSS than `zd -2` |
| `xdelta3 -9` (C, 1T) | 2,131.8 KB | 240.5 MiB | 41.2 MiB | `56.6%` larger patch & higher Diff RSS than `zd -2` |

### 3. Directory Sync & Stateless CDN Sync (vs. `rsync`)

#### Go Stdlib `src` Point-Release & Package Refactor (`3,287` files, `29.14 MB` — 120 edited `.go` files, relocated subpackages, 15 new files)

| Sync Tool | Wire / HTTP Bytes | % of Tree | Wall Time | Eff. MB/s | Details |
|---|---:|---:|---:|---:|---|
| **`zd sync -1` (Fast)** | **167.95 KB** | **0.56%** | **426.4 ms** | **68 MB/s** | `tx=71.6KB rx=96.3KB` (`cloned=8 patched=63 new=27`) |
| **`zd sync -2` (Default)** | **148.98 KB** | **0.50%** | **452.5 ms** | **64 MB/s** | **`1.84×` fewer wire bytes** than `rsync -az` |
| **`zd sync -3` (Best)** | **147.62 KB** | **0.49%** | **514.2 ms** | **57 MB/s** | `tx=57.4KB rx=90.2KB` |
| **`zd sync` (stateless HTTP `Range`)** | **589.16 KB** | **1.97%** | **287.0 ms** | **102 MB/s** | **Zero custom server daemon** (`idx=406KB range=183KB`) |
| `rsync -az` (stdio pipe, 0 SSH crypto) | 273.44 KB | 0.92% | 343.5 ms | 85 MB/s | Re-transmits relocated packages + per-file zlib |

#### Mixed SDK Distribution Update (`1,729` files, `43.12 MB` — Updated ARM64 Binaries, Moved Binary, & Source Tree)

| Sync Tool | Wire / HTTP Bytes | % of Tree | Wall Time | Eff. MB/s |
|---|---:|---:|---:|---:|
| **`zd sync -1` (Fast)** | **10,473.49 KB** | **23.72%** | **385.5 ms** | **112 MB/s** |
| **`zd sync -2` (Default)** | **9,362.22 KB** | **21.20%** | **792.5 ms** | **54 MB/s** |
| **`zd sync -3` (Best)** | **9,254.62 KB** | **20.96%** | **1,411.7 ms** | **31 MB/s** |
| **`zd sync` (stateless HTTP `Range`)** | **18,467.09 KB** | **41.82%** | **256.9 ms** | **168 MB/s** |
| `rsync -az` (stdio pipe, 0 SSH crypto) | 12,985.74 KB | 29.41% | 1,280.3 ms | 34 MB/s |

### 4. Release Directory Delta Bundles (vs. `tar + xdelta3`, `tar + zstd`)

| Workload | `zd dir-diff -1` | `zd dir-diff -2` | `zd dir-diff -3` | `tar + xdelta3 -9` | `tar + zstd --patch-from -19` |
|---|---:|---:|---:|---:|---:|
| **Go `src` Refactor** (`29.14 MB`, 3,287 files) | **4.92 KB** (`0.31s`) | **4.14 KB** (`0.33s`) | **4.08 KB** (`0.32s`) | 11.34 KB (`2.02s`) | 20.04 KB (`11.77s`) |
| **Mixed SDK Release** (`43.12 MB`, 1,729 files) | **7,120 KB** (`0.49s`) | **6,717 KB** (`1.02s`) | **6,695 KB** (`1.48s`) | 7,770 KB (`4.06s`) | 7,233 KB (`24.56s`) |

### 5. Real-World Cross-OS Scale Test (`24.32 GB` ML Workspace over OpenSSH)

End-to-end LAN OpenSSH round-trip of a full **`24.32 GB`** (`24,315,360,488` B) [`goinfer`](https://github.com/townsendmerino/goinfer) development workspace (**`223,005` regular files, `11,026` directories**, including `.git` packfiles, multiple local worktrees, and **`4.25 GB` `.safetensors` model weights**) between **macOS Apple M1 Pro (`darwin/arm64` NEON, APFS)** and **Nobara Linux (`linux/amd64` AVX2, ext4)** — every file and permission bit verified bit-for-bit via parallel full-tree `SHA-256`:

- **Cold Push (`macOS → Linux`, `24.32 GB`, `223,005` files via `zd sync -1`):**
  - Sent **`8.18 GB` (`33.65%` — `2.97×` wire reduction on a cold copy)** in **`4m 57.9s`**, automatically cloning **`84,396` duplicate files across worktrees (`0` wire bytes via `wOpSelfClone`)** while peaking at just **`261.8 MiB` RSS** on macOS and **`170.9 MiB` RSS** on Linux.
- **Cold Multi-GiB Weight Pull (`Linux → macOS`, `4.30 GB` `decoder/` subtree incl. `4.25 GB` `model.safetensors` via `zd sync -1`):**
  - Transferred in **`46.9s` (`91.8 MB/s` effective over OpenSSH)**, compressing `.safetensors` weights to **`2.63 GB` (`61.2%`)** on the wire with **`135.8 MiB` Peak RSS**.
- **Incremental `24.32 GB` Round-Trip Pull (`Linux → macOS`, `223,013` files — Head-to-Head vs. `rsync -az`):**
  - Applied a `4 KiB` fine-tune delta at offset **`2.5 GiB`** inside the **`4.25 GB` `model.safetensors`** file, relocated directory `chat/` → `chat_v2/` (`140` files), edited `20` `.go` files, and added `8` new JSON files:

| Tool (`Linux → macOS` over OpenSSH) | Wall Time | Downloaded (`rx`) | Total Wire (`tx + rx`) | Receiver Peak RSS | Integrity & Move Handling |
|---|---:|---:|---:|---:|---|
| **`zd sync -2 --delete`** | **`65.8s`** | **`3.48 MiB`** | `11.42 MiB` (`0.049%`) | **`338.1 MiB`** | **Full `SHA-256-128` + `CRC-32C` across all `223,013` files** · `140` moved files cloned for **`0` wire bytes** |
| `rsync -az --no-links --delete` | `70.8s` | `9.90 MiB` (`2.84×` more) | `10.34 MiB` (`0.045%`) | `4,163.3 MiB` (`12.3×` more) | `mtime + size` heuristic only · re-transmitted moved `chat_v2/` files & paged `4.25 GB` basis file into RSS |

---

## Documentation

- **Wire & File Format Specification:** [`docs/FORMAT.md`](docs/FORMAT.md) (`ZDP1`, `ZDD1`, `ZDS1` / `ZDS2`, `ZDHI`, `ZDHD`)
- **Security Policy & Threat Model:** [`SECURITY.md`](SECURITY.md)
- **Release Notes:** [`CHANGELOG.md`](CHANGELOG.md)
- **API Reference:** [`pkg.go.dev/github.com/townsendmerino/zd`](https://pkg.go.dev/github.com/townsendmerino/zd)

## License

Licensed under the [Apache License, Version 2.0](LICENSE) (`Apache-2.0`). See [NOTICE](NOTICE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for third-party attributions and algorithmic acknowledgments.
