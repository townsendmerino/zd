# `zd` Wire & File Format Specification

All `zd` formats use unsigned LEB128 (`uvarint`), ZigZag-encoded signed LEB128 (`zvarint`), little-endian fixed-width integers, Castagnoli **CRC-32C** (`0x82F63B78` polynomial), and SHA-256 digests. Compressed sub-streams share a uniform framing envelope (`nChunks` followed by `{rawLen, subCodecFlags, compLen, [lzpLen], payload}`) supporting `stored (0)`, `quick` table-Huffman LZ77 `(1)`, context-mixed 4-state rANS `lz` `(2)`, and SA-IS `BWT + runs` `(3)` with optional branch/delta/LZP pre-filters.

---

## 1. Single-File Binary Patch (`ZDP1`)

Magic: `"ZDP1\x00\x01"` (6 bytes).

```text
+-------------------------------------------------------------------+
| Magic: "ZDP1\x00\x01" (6 B)                                       |
| Flags: uint8                                                      |
|   bit 0 (0x01): pFlagIdentical (target == base)                   |
|   bit 1 (0x02): pFlagEmptyNew  (target length == 0)               |
|   bit 2 (0x04): pFlagOldExe    (base pre-filtered via exe spans)  |
|   bit 3 (0x08): pFlagNewExe    (target pre-filtered via exe spans)|
|   bit 4 (0x10): pFlagDenseDiff (dense residual stream at -3)      |
| OldLen: uvarint  | NewLen: uvarint                                |
| OldCRC32C: uint32 LE | NewCRC32C: uint32 LE                       |
| [if pFlagOldExe]: nOldSpans uvarint + {Arch u8, Off uvar, Sz uvar}|
| [if pFlagNewExe]: nNewSpans uvarint + {Arch u8, Off uvar, Sz uvar}|
| NumWindows: uvarint | WindowSize: uvarint                         |
| RawLengths[5]: uvarint (ctrl, gaps, lens, vals, extra)            |
| CompLengths[5]: uvarint                                           |
| Payloads[5]: compressed sub-streams                               |
+-------------------------------------------------------------------+
```

For each target window (`1 MiB` at `-1`, `2 MiB` at `-2`/`-3`), `ctrl` emits `{addLen uvarint, copyLen uvarint, seekDelta zvarint}` records:
- **Sparse mode (default):** `addLen` copies `old[oldCur : oldCur+addLen]` into `out` and adds non-zero residual runs `{gap uvarint, runLen uvarint, vals[runLen]}` modulo 256; `copyLen` appends unmatched literal bytes from `extra`; `oldCur += addLen + seekDelta`.
- **Dense mode (`pFlagDenseDiff`):** `gaps` holds raw bytewise `(new[i] - old[i]) & 0xFF` residuals (`lens` and `vals` are empty).

After all windows reconstruct in parallel, `[if pFlagNewExe]` applies `exe.FilterInverse` in-place and verifies `NewCRC32C`.

---

## 2. Solid Directory Delta Bundle (`ZDD1`)

Magic: `"ZDD1\x00\x01"` (6 bytes).

```text
+-------------------------------------------------------------------+
| Magic: "ZDD1\x00\x01" (6 B)                                       |
| 6x {RawLen uvarint, CompLen uvarint} stream descriptors:          |
|   0: meta   (prefix-compressed sorted paths, modes, mtimes, ops)  |
|   1: ctrl   (per-delta-entry baseIdx, exe flags, add/copy/seek)   |
|   2: gaps   (solid tree-wide sparse residual zero-gap lengths)    |
|   3: lens   (solid tree-wide sparse residual non-zero run lengths)|
|   4: vals   (solid tree-wide sparse residual non-zero byte deltas)|
|   5: textEx (solid UTF-8/source unmatched literal stream)         |
|   +1: binEx {RawLen uvarint, CompLen uvarint} (binary literals)   |
| Compressed stream payloads [meta, ctrl, gaps, lens, vals,         |
|                             textEx, binEx]                        |
+-------------------------------------------------------------------+
```

Entry opcodes in `meta`:
- `0 (dEntryDir)`: directory (`mode`, ZigZag `mtime` delta)
- `1 (dEntryEmpty)`: 0-byte regular file
- `2 (dEntrySameIdx)`: byte-identical to sorted base entry `baseIdx` (`0` payload bytes)
- `3 (dEntryClone)`: moved/copied/renamed duplicate of arbitrary base entry `baseIdx` (`0` payload bytes)
- `4 (dEntryDelta)`: binary/text patch against auto-paired base entry `baseIdx` + target `CRC-32C`
- `5 (dEntryNewT)` / `6 (dEntryNewB)`: brand-new file routed to solid `textEx` or `binEx` + `CRC-32C`

---

## 3. Blind 2-Party Wire Sync Protocol (`ZDS1`)

Magic: `"ZDS1\x00\x01"` (6 bytes). Framed packets carry `{RawLen uint32 LE, CompLen uint32 LE, Payload[CompLen]}`:

1. **Frame 1 (Receiver → Sender — Tree Manifest):** Sorted relative paths, modes, sizes, `CRC-32C`, and `SHA-256-128` (`16 B`) digests of the destination tree.
2. **Frame 2 (Sender → Receiver — Selective Signature Request):** Indices of receiver files selected as FastCDC delta bases (unchanged files and cross-tree moves/renames/swaps require **zero** block signatures).
3. **Frame 3 (Receiver → Sender — Adaptive FastCDC Signatures):** Normalized Gear-hash FastCDC (`1..8 KiB` target chunk size scaled by file size) `{chunkLen uvarint, sha256_128[16]}` lists only for requested base files.
4. **Frame 4 (Sender → Receiver — Solid Delta & Instruction Plan):** Operations (`wOpDir`, `wOpEmpty`, `wOpUnchanged`, `wOpClone`, `wOpRecipe` mixing local FastCDC chunk references `{fileIdx, off, len}` with solid `textLit` / `binLit` spans) verified per file via `CRC-32C`.

---

## 4. Stateless HTTP `Range` Indexes (`ZDHI` & `ZDHD`)

- **Single-File Sidecar (`.zdi`, Magic `"ZDHI\x00\x02"`):** `{Magic, RawIndexLen uvarint, CompressedIndex}` where `RawIndex` encodes `{Magic, FileSize uvarint, CRC32C uint32 LE, FullSHA256[32], CDCBits uint8, NumChunks uvarint, Chunks[{Len uvarint, SHA256_128[16]}]}`.
- **Directory Manifest (`.zdmanifest`, Magic `"ZDHD\x00\x02"`):** `{Magic, RawManifestLen uvarint, CompressedManifest}` indexing the sorted directory tree and per-file FastCDC chunk lists so clients reuse unchanged/moved local files and coalesce missing chunks (`gap <= 2 KiB`) into bounded HTTP `Range` (`206 Partial Content`) requests against any static CDN or object store.
