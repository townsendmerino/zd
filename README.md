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
- [Documentation](#documentation)
- [License](#license)

## Highlights

- **Zero external dependencies:** Pure Go standard library only (`CGO_ENABLED=0`), compiling cleanly across macOS, Linux, Windows, BSD, and 32-bit or big-endian architectures.
- **Smaller & 6–21× faster than `bsdiff`, with 1.7–3.0× lower Peak RSS:** Replaces `bsdiff`'s single-threaded `17×` suffix sort with an 8-partition parallel 12-byte anchor index, `±32 KiB` L2 hash table, sampled ARM64/x86-64 branch pre-filtering, 64-bit SWAR zero-byte alignment scoring, and 5-stream sparse residual coding—while **`zd -1` applies patches at 1.59–2.08 GB/s**.
- **Move- & refactor-aware directory deltas and sync:** Automatically clones renamed, moved, or swapped files across directories for **0 wire bytes**, pairs relocated *and* edited files via FastCDC chunk-overlap similarity, and compresses tree-wide residuals solidly.
- **Two production remote sync modes:**
  1. **OpenSSH 2-RTT push & pull (`zd sync local/ user@host:/srv/app`):** Transfers up to **6× fewer wire bytes** than `rsync -az`.
  2. **Stateless HTTP/HTTPS `Range` sync (`zd sync https://cdn.example.com/release/ ./local`):** `zsync`-style static CDN/S3 sync using compact `.zdi` / `.zdmanifest` sidecars—no custom server daemon required.
- **Optional Go 1.26+ hardware SIMD:** Building with `GOEXPERIMENT=simd` enables ARM64 NEON or runtime-detected AMD64 AVX2 acceleration for 16-lane `Cdf16` rANS probability mixing while producing bit-identical patches across all platforms.
- **Defense-in-depth security:** Hardware Castagnoli CRC-32C + SHA-256 integrity checks, `os.OpenRoot` symlink-confined extraction, atomic sibling temp-file writes, `https`→`http` downgrade blocking, strict `206 Content-Range` validation, and `SIGBUS`-free library I/O.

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

# With Go 1.26+ hardware SIMD acceleration (ARM64 NEON / AMD64 AVX2):
GOEXPERIMENT=simd go install github.com/townsendmerino/zd/cmd/zd@latest
```

**Homebrew (macOS & Linux — once first stable tag is published):**
```bash
brew install --cask townsendmerino/tap/zd
```

**Scoop (Windows — once first stable tag is published):**
```powershell
scoop bucket add townsendmerino https://github.com/townsendmerino/scoop-bucket
scoop install zd
```

---

## Algorithms & Transports

| Primitive / Format | Core Algorithms | Primary Use Case |
|---|---|---|
| **Single-File Patch (`ZDP1`)** | Sampled bijective ARM64 (`B`/`BL`/`ADRP`) & x86-64 (`E8`/`E9`) branch target filtering · 8-partition parallel 12-byte anchor index + `±32 KiB` 2-way 6-byte L2 table · SWAR 8-byte zero-count scoring (`equalBytes64`) · 5-stream sparse residual coding (`quick` at `-1`, 16-lane rANS `lz` / SA-IS `BWT+runs` at `-2`/`-3`) | Self-updating CLI/desktop binaries, container layer or VM image deltas, firmware OTA patches |
| **Directory Bundle (`ZDD1`)** | Sorted prefix-delta metadata · `0`-byte cross-tree move/copy cloning · FastCDC chunk-overlap similarity auto-pairing · solid tree-wide residual & separated text/binary literal streams | Multi-file SDK, game, or release upgrade bundles without `tar` re-transmission bloat |
| **2-RTT Wire / SSH Sync (`ZDS1`)** | Parallel SHA-256-128 + CRC-32C receiver manifest · cross-tree move/swap cloning · selective adaptive FastCDC (`1..8 KiB`) signatures *only* for modified files · solid multi-lane delta framing | Fast `rsync` replacement over OpenSSH (`[user@]host:path`, IPv6 `[user@][::1]:/path`, `-e <rsh>`) or custom `net.Conn` / stdio pipes |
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
  zd diff       [-1|-2|-3] [-j N] <old_file> <new_file> <patch.zd>
  zd patch      [-j N]            <old_file> <patch.zd> <out_file>
  zd dir-diff   [-1|-2|-3] [-j N] <old_dir>  <new_dir>  <patch.zdd>
  zd dir-patch  [-j N] [--delete] <old_dir>  <patch.zdd> <out_dir>
  zd sync       [-1|-2|-3] [-j N] [--delete] [-e ssh] <src> <dst>
                (supports local paths, [user@]host:path over SSH, and http(s):// static Range sync)
  zd http-index [-1|-2|-3] [-j N] <file_or_dir> [out_index]
  zd version                      Print version, toolchain, and SIMD status
  zd help                         Show this help text
```

```bash
# Single-file binary diff & 1.6-2.1 GB/s fast patch:
zd diff -2 app-v1 app-v2 app.zd
zd patch app-v1 app.zd app-v2-restored

# Push a directory update over SSH (deleting removed files on destination):
zd sync -2 --delete ./dist/ deploy@10.0.0.12:/opt/app/

# Publish a static CDN directory manifest & sync clients over HTTPS Range:
zd http-index ./dist/
zd sync --delete https://cdn.example.com/dist/ ./local-app/
```

---

## Benchmarks (Apple M1 Pro, 8 Cores)

![zd Pareto Frontier vs. Standard C Tools](docs/pareto.svg)

Reproducible via `GOEXPERIMENT=simd go run ./internal/zdbench` (every output verified bit-for-bit by SHA-256).

### 1. Single-File Binary Patching (vs. `bsdiff`, `xdelta3`, `zstd --patch-from`)

#### Workload A: Compiled ARM64 CLI Release Upgrade (`4.50 MB` → `4.72 MB` Mach-O)

| Tool | Patch Size | % of New | Diff Time | Diff MB/s | Patch Time | Patch MB/s |
|---|---:|---:|---:|---:|---:|---:|
| **`zd -1` (Fast)** | **1,825.40 KB** | **37.79%** | **50.3 ms** | **94 MB/s** | **3.0 ms** | **1,589 MB/s** |
| **`zd -2` (Default)** | **1,745.38 KB** | **36.13%** | **227.5 ms** | **21 MB/s** | **56.9 ms** | **83 MB/s** |
| **`zd -3` (Best)** | **1,738.96 KB** | **36.00%** | **358.6 ms** | **13 MB/s** | **57.0 ms** | **83 MB/s** |
| `zstd --patch-from -3 -T0` (C) | 2,191.31 KB | 45.36% | 27.3 ms | 173 MB/s | 11.1 ms | 423 MB/s |
| `zstd --patch-from -19 -T0` (C) | 1,823.43 KB | 37.75% | 1,685.9 ms | 3 MB/s | 11.0 ms | 430 MB/s |
| `xdelta3 -1` (C) | 2,094.54 KB | 43.36% | 339.4 ms | 14 MB/s | 59.4 ms | 79 MB/s |
| `xdelta3 -9` (C) | 1,953.28 KB | 40.43% | 629.9 ms | 7 MB/s | 55.9 ms | 84 MB/s |
| `bsdiff 4.3` / `bspatch` (C) | 1,792.97 KB | 37.12% | 2,371.4 ms | 2 MB/s | 96.0 ms | 49 MB/s |

#### Workload B: Large ARM64 Server/Toolchain Binary Update (`14.85 MB` → `15.26 MB` Mach-O)

| Tool | Patch Size | % of New | Diff Time | Diff MB/s | Patch Time | Patch MB/s |
|---|---:|---:|---:|---:|---:|---:|
| **`zd -1` (Fast)** | **5,468.47 KB** | **35.00%** | **93.8 ms** | **163 MB/s** | **7.3 ms** | **2,077 MB/s** |
| **`zd -2` (Default)** | **5,184.81 KB** | **33.18%** | **607.8 ms** | **25 MB/s** | **125.5 ms** | **122 MB/s** |
| **`zd -3` (Best)** | **5,157.20 KB** | **33.01%** | **1,104.6 ms** | **14 MB/s** | **122.5 ms** | **125 MB/s** |
| `zstd --patch-from -3 -T0` (C) | 6,774.67 KB | 43.36% | 44.0 ms | 346 MB/s | 20.6 ms | 741 MB/s |
| `zstd --patch-from -19 -T0` (C) | 5,344.40 KB | 34.20% | 8,347.2 ms | 2 MB/s | 26.2 ms | 583 MB/s |
| `xdelta3 -1` (C) | 6,351.74 KB | 40.65% | 1,239.7 ms | 12 MB/s | 171.3 ms | 89 MB/s |
| `xdelta3 -9` (C) | 5,789.33 KB | 37.05% | 2,418.6 ms | 6 MB/s | 148.7 ms | 103 MB/s |
| `bsdiff 4.3` / `bspatch` (C) | 5,008.59 KB | 32.05% | 11,875.9 ms | 1 MB/s | 247.1 ms | 62 MB/s |

### 2. Binary Diff & Patch Memory Footprint (Peak RSS)

Measured via `/usr/bin/time -l` on a **25.86 MiB** ARM64 toolchain binary (`go tool compile` upgrade):

| Tool | Diff Peak RSS | Patch Peak RSS | Notes |
|---|---:|---:|---|
| **`zd -1` (Fast, 8T)** | **167.8 MiB** | **89.4 MiB** | **`3.0×` lower Diff RSS** than `bsdiff`, multi-core `mmap` |
| **`zd -2` (Default, 8T)** | **295.6 MiB** | **142.1 MiB** | **`1.7×` lower Diff RSS** & **`15–20×` faster** than `bsdiff` |
| `bsdiff 4.3` / `bspatch` (C, 1T) | 497.3 MiB | 61.2 MiB | `O(17 × N)` suffix sort (`~2 GiB` on a 120 MiB binary) |
| `zstd --patch-from -19 -T0` | 241.5 MiB | 58.4 MiB | Larger patch & `7–14×` slower diff than `zd -2` |
| `xdelta3 -9` (C, 1T) | 94.8 MiB | 42.6 MiB | `11–14%` larger patch & `3–4×` slower diff than `zd -2` |

### 3. Directory Sync & Stateless CDN Sync (vs. `rsync`)

#### Go Stdlib `src` Point-Release & Package Refactor (`3,287` files, `29.14 MB` — 120 edited `.go` files, relocated subpackages, 15 new files)

| Sync Tool | Wire / HTTP Bytes | % of Tree | Wall Time | Eff. MB/s | Details |
|---|---:|---:|---:|---:|---|
| **`zd sync -1` (Fast)** | **193.16 KB** | **0.65%** | **1,615.5 ms** | **18 MB/s** | `tx=96.9KB rx=96.2KB` (`cloned=3208 patched=63`) |
| **`zd sync -2` (Default)** | **174.75 KB** | **0.59%** | **1,663.5 ms** | **18 MB/s** | **`6.0×` fewer wire bytes** than `rsync -az` |
| **`zd sync -3` (Best)** | **172.94 KB** | **0.58%** | **1,707.4 ms** | **17 MB/s** | `tx=82.8KB rx=90.2KB` |
| **`zd sync` (stateless HTTP `Range`)** | **588.89 KB** | **1.97%** | **319.1 ms** | **91 MB/s** | **`1.8×` smaller & `6.1×` faster** than `rsync -az` (0 server daemon) |
| `rsync -az` (stdio pipe, 0 SSH crypto) | 1,049.45 KB | 3.52% | 1,962.0 ms | 15 MB/s | Re-transmits relocated packages + per-file zlib |

#### Mixed SDK Distribution Update (`1,729` files, `43.12 MB` — Updated ARM64 Binaries, Moved Binary, & Source Tree)

| Sync Tool | Wire Bytes | % of Tree | Wall Time | Eff. MB/s |
|---|---:|---:|---:|---:|
| **`zd sync -1` (Fast)** | **10,486.58 KB** | **23.75%** | **1,350.9 ms** | **32 MB/s** |
| **`zd sync -2` (Default)** | **9,241.43 KB** | **20.93%** | **1,884.4 ms** | **23 MB/s** |
| **`zd sync -3` (Best)** | **9,124.05 KB** | **20.66%** | **2,595.0 ms** | **17 MB/s** |
| `rsync -az` (stdio pipe, 0 SSH crypto) | 13,414.40 KB | 30.38% | 2,163.8 ms | 20 MB/s |

### 4. Release Directory Delta Bundles (vs. `tar + xdelta3`, `tar + zstd`)

| Workload | `zd dir-diff -1` | `zd dir-diff -2` | `tar + xdelta3 -9` | `tar + zstd --patch-from -19` |
|---|---:|---:|---:|---:|
| **Go `src` Refactor** (`29.14 MB`, 3,287 files) | **4.77 KB** (`0.34s`) | **4.02 KB** (`0.34s`) | 40.35 KB (`1.96s`) | 52.93 KB (`13.23s`) |
| **Mixed SDK Release** (`43.12 MB`, 1,729 files) | **7,321 KB** (`0.71s`) | **6,945 KB** (`1.68s`) | 7,787 KB (`4.05s`) | 7,255 KB (`25.86s`) |

---

## Documentation

- **Wire & File Format Specification:** [`docs/FORMAT.md`](docs/FORMAT.md) (`ZDP1`, `ZDD1`, `ZDS1`, `ZDHI`, `ZDHD`)
- **Security Policy & Threat Model:** [`SECURITY.md`](SECURITY.md)
- **Release Notes:** [`CHANGELOG.md`](CHANGELOG.md)
- **API Reference:** [`pkg.go.dev/github.com/townsendmerino/zd`](https://pkg.go.dev/github.com/townsendmerino/zd)

## License

Licensed under the [Apache License, Version 2.0](LICENSE) (`Apache-2.0`). See [NOTICE](NOTICE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for third-party attributions and algorithmic acknowledgments.
