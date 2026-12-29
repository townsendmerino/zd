# Changelog

All notable changes to `zd` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [v0.1.5] - 2026-12-29

December 2026 correctness review remediation release hardening crash-safe staging, resumable in-place `PatchDir`, overlapping-tree containment guards, in-place metadata updates, live source mutation tolerance, wire idle timeouts, mode `0000` / special-bit fidelity, and non-portable path handling (**100% backward-compatible decoder** for all `v0.1.0`–`v0.1.4` `ZDP1`, `ZDD1\x00\x01`/`\x02`, `ZDS1`/`ZDS2`, `.zdi`, and `.zdmanifest` artifacts).

### Fixed & Hardened
- **Crash-Safe Staging, Non-Destructive Large-Donor Hardlinks, & `SIGHUP` Handling (`cdc.go`, `sync.go`, `cmd/zd`):**
  - Staged all non-empty file writes and local clones via `.zd.<16hex>.tmp` + atomic link/rename so `SIGKILL` mid-copy never leaves truncated files at target paths, staged overwritten multi-`MiB` donors via hardlinks so destination paths never disappear mid-run, added `SIGHUP` signal handling in `cmd/zd`, and swept stale `.zd.*` staging files on startup.
- **Resumable In-Place `PatchDir` & Overlapping-Tree Containment Guards (`tree.go`, `sync.go`):**
  - Made interrupted in-place `PatchDir` (`outDir == oldDir`) re-runnable to completion via preflight target reconciliation and two-wave execution while preserving strict cryptographic `ErrBaseMismatch` rejection on wrong or tampered bases, and rejected overlapping ancestor/descendant `srcDir`/`dstDir` paths across `PatchDir`, `SyncDir`, and `SyncWire`.
- **In-Place Metadata Updates, Live Source Mutation Tolerance, & Wire Idle Watchdogs (`sync.go`, `transport_http.go`, `codec.go`):**
  - Applied metadata-only (`chmod`/`mtime`) changes in place (`0` content bytes transferred), preserved existing destination directory permissions across temporary owner-`0700` staging, warned and skipped concurrently modified or deleted live source files mid-sync (`syncBatchFlagSkipped`), rejected unknown `ZDS*` plan magics immediately without hanging peers, and added configurable wire idle timeouts via `WithIOTimeout` (default `5m`).
- **Mode `0000` Preservation, Root Special Bits (`07000`), & Non-Portable Path Policy (`cdc.go`, `codec.go`, `cmd/zd`, `README.md`):**
  - Preserved explicit `0000` file and directory permissions without substituting `0644`/`0755` defaults, carried `setuid`/`setgid`/`sticky` bits (`07000`) and restored them when running as root, and skipped non-portable paths during directory walks with warnings by default while adding `WithWarningHandler`, `WithStrictPaths` / `--strict-paths`, and `ErrInvalidPath`.

## [v0.1.4] - 2026-12-28

Anthropic Claude Sonnet audit remediation release hardening large-donor alias safety, whole-bundle `ZDD1\x00\x02` `SHA-256` integrity, `PatchDir` containment/pruning safety, zero-alloc executable header parsing, and HTTP `WithMaxOutput`/SSRF guards (**100% backward-compatible decoder** for all `v0.1.0`–`v0.1.3` `ZDP1`, `ZDD1\x00\x01`, `ZDS1`/`ZDS2`, `.zdi`, and `.zdmanifest` artifacts).

### Fixed & Hardened
- **Unchanged Large-Donor Alias Preservation (`sync.go`, `cdc.go`, `transport_http.go`):**
  - Prevented `RunReceiver` (`ZDS2`) from moving `wOpUnchanged` files `> 2 MiB` into temporary `.zd.donor.*` staging when reached via an aliased destination symlink or hardlink/case sibling, removed premature non-type-conflict deletion of hardlinked/case-aliased files in `clearTypeConflictsInRoot`, deferred stale `.zd.donor.<idx>.<16hex>.tmp` cleanup until sync completion, and narrowed `.zd.donor.*` matching to the exact generated temp-file pattern.
- **Whole-Bundle `ZDD1\x00\x02` `SHA-256` Trailer & `PatchDir` Containment/Prune Safety (`tree.go`, `docs/FORMAT.md`):**
  - Added a trailing 32-byte whole-bundle `SHA-256` digest (`ZDD1\x00\x02`, rejecting 100% of single-bit header and metadata flips with `ErrChecksum` before disk access while retaining `ZDD1\x00\x01` read support in `PatchDir`).
  - Rejected overlapping ancestor/descendant `oldDir`/`outDir` paths in `PatchDir` (`oldDir != outDir`) so `--delete` can never wipe `oldDir`, and deferred `PatchDir` `--delete` pruning until after all target files are reconstructed and `CRC-32C`-verified.
- **Zero-Allocation ELF/PE/Mach-O Section-Header Parsing (`internal/exe/exe.go`):**
  - Replaced stdlib `debug/elf`, `debug/pe`, and `debug/macho` calls with direct bounds-checked raw header parsing, eliminating multi-`GiB` memory-limit bypasses from crafted ELF compressed `.shstrtab` and shared PE relocation tables.
- **HTTP `WithMaxOutput` Underflow, Dial-Time SSRF Guard, & Determinism (`transport_http.go`, `cdc.go`, `bdiff.go`, `cmd/zd`):**
  - Fixed `uint64` underflow on `maxExpected - szU` in `SyncHTTPDir` (and enforced `WithMaxOutput` in `SyncHTTPFile`), added dial-time `net.Dialer.Control` resolved-IP blocking + trailing-dot `localhost.` matching on cross-origin HTTP redirects, guarded `200 OK` Range fallback double-buffer memory against `WithMaxMemory`, bucketed non-ASCII `NFC`/`NFD` parent directories identically in `foldCaseKey`, made `DiffDir` multi-window splitting worker-count-invariant, and refused non-regular CLI output paths in `cmd/zd`.

## [v0.1.3] - 2026-12-28

Data-safety, symlink-preserving `--delete`, 128-bit entropy/optimal-pricing precision, concurrent hot-directory CRC verification, and transport hardening release (**100% backward-compatible decoder** for all `v0.1.0`–`v0.1.2` `ZDP1`, `ZDD1`, `ZDS1`/`ZDS2`, `.zdi`, and `.zdmanifest` artifacts).

### Fixed & Hardened
- **Non-Regular Entry Preservation Under `--delete` & Safe Type-Conflict Clearing (`cdc.go`, `tree.go`, `sync.go`, `transport_http.go`, `README.md`):**
  - Updated `WithDelete(true)` (`--delete`) so destination symlinks and other non-regular entries (which `zd` intentionally skips on source scan) are preserved unless a synced regular file or directory explicitly occupies that path, and preflighted non-empty directory obstructions cleanly with `ErrDirNotEmpty` before mutating disk state.
  - Fixed nested case-alias directory obstructions (`foldCaseKey`), protected sibling hardlink aliases during overwrite/donor staging, verified pre-commit `CRC-32C` on whole-file clones (`ErrBaseMismatch` / `ErrChecksum`), and automatically cleaned stale `.zd.donor.*.tmp` staging files on startup and directory scans.
- **Concurrent Hot-Directory `CRC-32C` Verification (`tree.go`, `cdc.go`, `transport_http.go`):**
  - Added streaming and full-buffer `CRC-32C` re-verification across `DiffDir` (`newRoot` and `oldRoot`) and `BuildHTTPDirIndex` (`streamFastCDCFileCRC`) so concurrent same-size in-place source edits between `scanTree` and payload reading fail cleanly instead of emitting self-contradictory `.zdd` or `.zdmanifest` outputs.
- **Exact 128-Bit Fixed-Point `log2` Tables & Deadlock-Free Memory Limiting (`internal/delta/delta.go`, `internal/lz/optimal.go`, `codec.go`, `tree.go`):**
  - Fixed 64-bit fixed-point squaring overflow in `log2FracQ16` (plus `ulog2Q16` counts `>= 2^17`) and `log2FracQ4` using 128-bit `bits.Mul64(m, m)`, improving medium-entropy delta gating and `-2`/`-3` binary LZ token pricing.
  - Separated base-file and working-output `memLimiter` budgets in `PatchDir` and capped streaming `batchLimit` against `WithMaxMemory` so tight multi-worker memory caps never self-deadlock.
- **SSH, HTTP `Range`, & Wire Transport Hardening (`transport_ssh.go`, `transport_http.go`, `sync.go`, `cmd/zd`):**
  - Added `scp`/`rsync`-compatible remote `~/` tilde expansion and post-ACK slow-hangup grace handling in `SyncSSH`, explicit CLI diagnostics for unsupported HTTP write destinations, non-`http`/`https` redirect scheme rejection in `defaultSafeHTTPClient`, `UTF-8` path enforcement in `validateRelPath`, and automatic `SetReadDeadline`/`SetWriteDeadline` context unblocking in `RunSender` and `RunReceiver` against wedged peers.
  - Expanded CI and adversarial suites with stateful filesystem fault-injection soak tests, concurrent hot-directory `-race` mutation tests, hostile filename / OpenSSH / URL-escaping tests, malicious HTTP `Range` / wedged `ZDS2` peer tests, `8 MiB ± 1 B` `mmap` in-place patch tests, and `50,000,000+` `GOEXPERIMENT=simd` fuzz executions.

## [v0.1.2] - 2026-12-27

Multi-tens-of-GiB streaming synchronization, intra-transfer `0`-byte duplicate cloning, `O(1)` directory alias canonicalization, and 4-panel Pareto visualization release.

### Added & Improved
- **Bounded `16 MiB` Streaming Sync for Multi-GiB Repositories & `> 4 GiB` Files (`sync.go`, `cdc.go`, `codec.go`, `docs/FORMAT.md`):**
  - Extended 2-party wire/SSH sync with `ZDS2\x00\x01` streaming batch framing (retaining backward-compatible `ZDS1\x00\x01` receiver support), 64-bit file offsets (`streamFastCDCFile64`), sliding-window FastCDC cuts (`splitFastCDCStream`), adaptive `1..128 KiB` FastCDC chunks, zero-copy root-level staging (`.zd.donor.*`) with automatic error rollback for overwritten multi-GiB donor files, and final receiver completion ACKs so `SyncSSH` waits for large remote disk commits without premature timeouts.
  - Added **intra-transfer `0`-byte duplicate cloning (`wOpSelfClone`)**, deduplicating identical new files across subdirectories/worktrees even on a cold initial sync (`24.32 GB` / `223,005`-file cross-OS macOS ARM64 ↔ Linux x86_64 workspace cold-pushed in **`8.18 GB` wire bytes (`33.65%`)** with **`84,396` `0`-byte clones** at **`261.8 MiB` Mac / `170.9 MiB` Linux Peak RSS**, and incrementally synced faster than `mtime`-only `rsync -az` with **`2.84×` fewer downloaded bytes** and **`12.3×` lower Peak RSS**).
- **`O(1)` Cached Destination Alias & Conflict Canonicalization (`cdc.go`):**
  - Cached parent `fs.ReadDir` scans in `canonicalizeAliasesInRoot` (with a 1-`ReadDir` empty-destination fast path) and indexed missing wanted paths by parent directory in `clearTypeConflictsInRoot`, `pruneDestinationRoot`, and `detectAliasedOverwrites`, eliminating redundant `Lstat` syscalls on canonical trees while preserving APFS/NTFS case-only and Unicode `NFC`/`NFD` rename safety.
- **Documentation & Benchmarks (`docs/pareto.svg`, `README.md`):**
  - Split `docs/pareto.svg` into a `2×2` 4-panel apples-to-apples Pareto grid (Single-File Binary Patch, Known-Base Directory Delta Bundles, Blind Remote & CDN Directory Sync, and Binary Diff Peak RSS Memory Pareto) and added the `24.32 GB` cross-OS OpenSSH benchmark case study.

## [v0.1.1] - 2026-12-27

100% wire-compatible safety, memory-footprint, and throughput release addressing all findings from independent Anthropic Claude Sonnet & Claude Opus engineering and security audits (`ZDP1`, `ZDD1`, `ZDS1`, `.zdi`, and `.zdmanifest` formats unchanged).

### Fixed & Improved
- **Case-Insensitive & Unicode-Normalizing Filesystem `--delete` Safety (`cdc.go`, `sync.go`, `transport_http.go`, `tree.go`):**
  - Fixed a case-only / Unicode-normalization (`NFC`/`NFD`) rename bug on APFS/NTFS where writing a renamed file (`Readme.txt` → `README.txt`, `Src/a.go` → `src/a.go`, or NFD → NFC `café.txt`) preserved the old directory entry spelling and caused post-write `--delete` pruning to remove the newly synced file.
  - Added pre-write `os.SameFile` alias detection and temp-hop spelling canonicalization, donor preload protection for aliased overwrites, `O_CREATE|O_EXCL` intra-manifest Unicode/case collision rejection, and `os.SameFile` prune guards.
- **Deterministic Blocking Memory Budgets & Lower Peak RSS (`codec.go`, `cdc.go`, `tree.go`, `sync.go`, `transport_http.go`):**
  - Replaced non-blocking atomic budget checks (which could fail spuriously at `-j > 1` when concurrent workers temporarily held buffers) with a context-aware blocking weighted semaphore (`memLimiter`), failing with `ErrLimitExceeded` only when a single item exceeds `WithMaxMemory`.
  - Streamed file clones `> 128 KiB` directly through pooled `128 KiB` scratch buffers (eliminating whole-file heap allocations on directory renames/clones), shared reference-counted base buffers across concurrent `PatchDir` delta workers, preloaded in-place `PatchDir` donors only on actual path/prune conflicts, verified out-of-place `PatchDir` base digests *before* `--delete` pruning, switched `SyncHTTPFile` from `io.ReadAll` to streaming FastCDC + `ReadAt`, and raised `SharedU32` pool retention to `20 MiB` so `-3` (`LevelBest`) reuses pooled arenas.
- **Throughput, Ratio, & DoS Hardening (`bdiff.go`, `tree.go`, `internal/exe`, `codec.go`, `transport_http.go`, `transport_ssh.go`, `cmd/zd`):**
  - **False-positive ARM64 elimination on high-entropy data:** Required ARM64 function prologue/return anchors and consecutive 4 KiB raw code windows in `exe.DetectSpans` (and disabled unanchored fallback filtering in `bdiff.go`), eliminating ~58 KB of false span headers and wasted filter copies on random/compressed files.
  - **Linear-time near-copy alignment & parallel intra-file `DiffDir`:** Short-circuited `lastoffset` exact-run resumptions and cached long candidate matches in `alignWindowWithWSCtx` (`91s` → `< 5 ms` on 1 MiB adversarial near-copy inputs), added multi-window intra-file parallelism + largest-first LPT scheduling + lazy FastCDC old-tree indexing in `DiffDir` (**~2.5× faster `dir-diff`** on large single files), and shared 64-bit SWAR residual addition in `PatchDir`.
  - **HTTP/SSH & Untrusted Input Hardening:** Replaced `O(N^2)` chunk job insertion sort with `slices.SortStableFunc`, enforced `>= 4 KiB` non-final sub-chunks, capped path depth (`<= 128`) and cumulative `ZDS1`/HTTP chunk/piece allocations, added `zd.WithMaxOutput`, split large fresh HTTP downloads into `<= 8 MiB` parallel ranges with idle-watchdog timeouts (replacing the fixed 5-minute whole-body timeout), stripped cross-origin `Referer`/`Authorization` headers and redacted query tokens in HTTP errors, and prevented trailing remote stdout bytes from hanging `SyncSSH`.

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
