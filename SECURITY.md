# Security Policy & Threat Model

`zd` is designed to safely compute, inspect, and apply binary patches, directory delta bundles, SSH sync streams, and HTTP `Range` manifests against **untrusted** inputs in both Go servers (`package zd`) and CLI workflows (`cmd/zd`).

---

## Built-In Defenses Against Untrusted Input

### 1. Memory & Integer-Overflow Governance (`WithMaxMemory` / `--max-memory-mb`)
- **32-bit & 64-bit safe memory caps:** Every entry point (`Diff`, `Patch`, `DiffDir`, `PatchDir`, `SyncWire`, `RunSender`, `RunReceiver`, `SyncSSH`, `SyncHTTPFile`, `SyncHTTPDir`) enforces `WithMaxMemory` (clamped to `int64(uint(math.MaxInt)>>2)` so `maxMemory * 2` can never overflow on 32-bit or 64-bit architectures).
- **Unsigned header & seek validation:** All `uvarint` sizes are validated in `uint64` before `int` conversion; `Patch` and `PatchDir` validate signed `seekDelta` offsets via overflow-free subtraction bounds (`seekDelta > int64(len(old)-addLen)-int64(oldCur)`) and reject sub-chunk metadata or `LZP` amplification bombs (`lzpLen >= rLen`) prior to allocation.
- **Progressive wire framing:** Wire frames larger than `4 MiB` grow progressively in bounded chunks rather than pre-allocating multi-hundred-megabyte buffers from an untrusted 8-byte frame header.

### 2. Filesystem Confinement & Atomic Extraction
- **Kernel-confined `os.Root` traversal:** Directory reads and writes operate through Go's `os.OpenRoot` handles (`openat` / `RESOLVE_BENEATH` semantics) combined with `Lstat` directory verification so neither external nor intra-root symlinks are traversed.
- **Canonical path order & prefix collision guards:** Incoming manifests and directory bundles enforce canonical relative forward-slash paths (`..`, `\`, NUL, and control bytes rejected), strict lexicographic ordering, duplicate rejection, and file-vs-directory ancestor collision checks.
- **Atomic sibling temp-file replacement:** Destination files are written via `O_CREATE | O_EXCL` random sibling temporary files followed by `Rename`, preventing intra-root symlinks from clobbering sibling files; read-only directory permissions (such as `0o555`) are applied bottom-up after child extraction completes.

### 3. Transport Hardening (SSH & HTTP `Range`)
- **SSH command safety:** `ParseEndpoint` and `SyncSSH` validate hosts (including bracketed IPv6 `[user@][2001:db8::1]:/path`), reject leading `-` option injection in hostnames and control characters in remote paths, preserve UTF-8 paths in `-e` remote-shell arguments, cap captured remote `stderr` at `64 KiB`, and close pipes + cancel the child context before `cmd.Wait()` on early protocol errors to prevent pipe deadlocks.
- **HTTP/HTTPS `Range` integrity:** `.zdi` file indexes verify full 256-bit **SHA-256** plus **CRC-32C**; `.zdmanifest` directory syncs verify SHA-256-128 + CRC-32C per file; URL joining preserves presigned query tokens (`?token=...`); `https://` → `http://` downgrade redirects are blocked; `206 Partial Content` responses require exact `Content-Range` and byte-count verification; and servers ignoring `Range` (`200 OK`) trigger a race-free single-flight fallback cancelling redundant worker requests.

### 4. `SIGBUS` Isolation Between Library and CLI
- **`package zd` never calls `mmap`:** Long-running Go processes importing `github.com/townsendmerino/zd` are completely immune to `SIGBUS` crashes from concurrent file truncation.
- **`cmd/zd` `>= 8 MiB` read-only `mmap` fast path:** Only the standalone `cmd/zd` CLI maps regular input files `>= 8 MiB` read-only and unmaps inputs prior to atomic output writes.

---

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for suspected security vulnerabilities. Report vulnerabilities privately via **[GitHub Private Vulnerability Reporting](https://github.com/townsendmerino/zd/security/advisories/new)** with a minimal reproduction case and commit SHA or tag.
