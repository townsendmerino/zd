# `zd` Wire & File Format Specification

All `zd` formats use unsigned LEB128 (`uvarint`), ZigZag-encoded signed LEB128 (`zvarint`), little-endian fixed-width integers, Castagnoli **CRC-32C** (`0x82F63B78` polynomial), and SHA-256 digests (`SHA-256-128` = leading 16 bytes of SHA-256).

## Compressed Sub-Stream Envelope

Every compressed sub-stream begins with `NumChunks: uvarint` (`0` for an empty 0-byte stream), followed by `NumChunks` independent sub-chunk records (`<= 1 MiB` raw bytes per sub-chunk by default):

- **`stored` (`flags == 0x00`):**
  `{RawLen uvarint, Flags uint8 = 0x00, RawBytes[RawLen]}` (no `CompLen` field).
- **Compressed (`codec = flags & 0x07` in `{1: quick (RawLen <= 2 MiB), 2: lz, 3: BWT+runs (BWT len < 16 MiB)}`, bit `0x80` reserved `0`; non-final sub-chunks `>= 4 KiB`):**
  ```text
  RawLen:  uvarint (1 .. 16 MiB)
  Flags:   uint8   (bits 0..2 = codec; bit 3 = subFlagExe [codec in {1,2}, mutually exclusive with subFlagDelta];
                    bit 4 = subFlagDelta [codec in {1,2}]; bit 5 = subFlagWordDict [codec == 3 only, 1 <= MidLen <= RawLen];
                    bit 6 = subFlagLZP [codec == 3 only, 1 <= LZPLen < (MidLen if subFlagWordDict else RawLen), LZPLen < 16 MiB])
  PayLen:  uvarint (byte length of Payload below)
  [if subFlagExe]:      nSpans uvarint + nSpans * {Arch uint8, Offset uvarint, Size uvarint}
  [if subFlagDelta]:    DeltaStride uint8
  [if subFlagWordDict]: DictLen uvarint + DictBytes[DictLen] + MidLen uvarint
  [if subFlagLZP]:      LZPLen uvarint (valid only when codec == 3)
  Payload: byte[PayLen] (for codec == 3, leading 20 B BWT header + runs-encoded stream)
  ```

---

## 1. Single-File Binary Patch (`ZDP1`)

Magic: `"ZDP1\x00\x01"` (6 bytes).

```text
+-------------------------------------------------------------------+
| Magic: "ZDP1\x00\x01" (6 B)                                       |
| Flags: uint8                                                      |
|   bit 0 (0x01): pFlagIdentical (target == base; header-only)      |
|   bit 1 (0x02): pFlagEmptyNew  (target length == 0; header-only)  |
|   bit 2 (0x04): pFlagOldExe    (base pre-filtered via exe spans)  |
|   bit 3 (0x08): pFlagNewExe    (target pre-filtered via exe spans)|
|   bits 4..7:    reserved (must be 0)                              |
| OldLen: uvarint  | NewLen: uvarint                                |
| OldCRC32C: uint32 LE | NewCRC32C: uint32 LE                       |
| --- End of patch if pFlagIdentical or pFlagEmptyNew is set ---    |
| [if pFlagOldExe]: nOldSpans uvarint + {Arch u8, Off uvar, Sz uvar}|
| [if pFlagNewExe]: nNewSpans uvarint + {Arch u8, Off uvar, Sz uvar}|
| NumWindows: uvarint | WindowSize: uvarint                         |
| WindowRawLengths[NumWindows][5]: uvarint                          |
|   per window: {ctrlLen, gapsLen, lensLen, valsLen, extraLen}      |
| CompLengths[5]: uvarint (compCtrl, compGaps, compLens,            |
|                          compVals, compExtra)                     |
| Payloads[5]: compressed sub-streams                               |
+-------------------------------------------------------------------+
```

For each target window (`1 MiB` at `-1`, `2 MiB` at `-2`/`-3`), `oldCur` and `newCur` start at `0`, and `ctrl` emits 4-tuple `{addLen uvarint, extraLen uvarint, numRes uvarint, seekDelta zvarint}` records:
1. If `addLen > 0`: `oldPos = oldCur + seekDelta`; copies `oldFilt[oldPos : oldPos+addLen]` into `window[newCur : newCur+addLen]`, then applies `numRes` sparse non-zero residual runs `{zeroGap uvarint, runLen uvarint, vals[runLen]}` from `(gaps, lens, vals)` modulo 256 (`dst[resCur+k] += vals[vp+k]`), and sets `oldCur = oldPos + addLen`, `newCur += addLen`. (If `addLen == 0`, `extraLen` must be `> 0`, and both `numRes` and `seekDelta` must be `0`.)
2. If `extraLen > 0`: copies `extra[ep : ep+extraLen]` into `window[newCur : newCur+extraLen]` and advances `newCur += extraLen`.

After all windows reconstruct in parallel, `[if pFlagNewExe]` applies `exe.FilterInverse` in-place and verifies `NewCRC32C`.

---

## 2. Solid Directory Delta Bundle (`ZDD1`)

Magic: `"ZDD1\x00\x02"` (6 bytes; `"ZDD1\x00\x01"` without trailing `BundleSHA256` remains accepted by `PatchDir` for backward compatibility).

```text
+-------------------------------------------------------------------+
| Magic: "ZDD1\x00\x02" (6 B)                                       |
| 6x {RawLen uvarint, CompLen uvarint} stream descriptors:          |
|   0: meta      (base-tree digest + sorted target entry table)     |
|   1: ctrl      (concatenated per-delta-file control 4-tuples)     |
|   2: resMeta   (per-delta-file {gapsLen uvarint, gaps, lens})     |
|   3: resVals   (solid tree-wide sparse residual non-zero deltas)  |
|   4: textEx    (solid UTF-8/source literals + new text files)     |
|   5: binEx     (solid binary/EXE literals + new binary files)     |
| Compressed stream payloads [meta, ctrl, resMeta, resVals,         |
|                             textEx, binEx]                        |
| BundleSHA256[32] (SHA-256 over all preceding bytes in the bundle) |
+-------------------------------------------------------------------+
```

`meta` begins with `{NumOldEntries uvarint, BaseTreeSHA256_128[16], RefBaseContentSHA256_128[16], NumNewEntries uvarint}`, where `BaseTreeSHA256_128` hashes `{uint32 LE len(Path), uint32 LE Mode, uint64 LE Size, Path}` across all sorted base entries and `RefBaseContentSHA256_128` hashes `{uint32 LE OldIdx, uint32 LE OldCRC32C}` across all referenced non-empty base files (`ErrBaseMismatch` on mismatch), followed by `NumNewEntries` strictly sorted target records:
- `2 (dEntrySameIdx)`: `{Kind=2, BaseIdxDelta zvarint}` — unchanged entry (`baseIdx = prevSameIdx + BaseIdxDelta`, advancing `prevSameIdx = baseIdx + 1` from initial `0`; `Path`, `Mode`, `ModTime`, `Size`, and content `CRC-32C` match sorted base entry `baseIdx`; `0` literal bytes).
- All other opcodes carry `{Kind uint8, PathLen uvarint, Path[PathLen], Mode uvarint, ModTimeUnix zvarint}` (where `Mode` encodes Go `io/fs.FileMode` permission and `fs.ModeDir` bits) followed by:
  - `0 (dEntryDir)`: directory (no additional fields).
  - `1 (dEntryEmpty)`: 0-byte regular file (no additional fields).
  - `3 (dEntryClone)`: `{BaseIdx uvarint}` — moved/copied/renamed duplicate of base entry `BaseIdx` (`0` literal bytes; verified via `RefBaseContentSHA256_128`).
  - `4 (dEntryDelta)`: `{TargetSize uvarint, TargetCRC32C uint32 LE, BaseIdx uvarint, BaseCRC32C uint32 LE, DeltaFlags uint8 (0x01=dDeltaOldExe, 0x02=dDeltaNewExe, 0x04=dDeltaTextEx; bits 3..7 reserved 0), [OldSpans], [NewSpans], CtrlLen uvarint, ResMetaLen uvarint (0 bytes in resMeta when ResMetaLen == 0), ResValsLen uvarint, ExtraLen uvarint}`.
  - `5 (dEntryNewT)` / `6 (dEntryNewB)`: `{TargetSize uvarint, TargetCRC32C uint32 LE}` — brand-new file stored solidly in `textEx` or `binEx`.

---

## 3. Blind 2-Party Wire Sync Protocol (`ZDS1` / `ZDS2` Streaming Batches)

Handshake Magic: `"ZDS1\x00\x01"` (6 bytes). Framed packets carry `{RawLen uint32 LE, CompLen uint32 LE, CompressedSubStream[CompLen]}`:

1. **Frame 1 (Receiver → Sender — Destination Tree Manifest):** `{Magic "ZDS1\x00\x01", NumOld uvarint}` followed by sorted entries `{PathLen uvarint, Path, Mode uvarint, ModTimeUnix zvarint, [if file: Size uvarint, SHA256_128[16]]}`.
2. **Frame 2 (Sender → Receiver — Selective Signature Request):** `{NumReq uvarint, OldFileIdx[NumReq] uvarint}` requesting block signatures *only* for modified candidate base files (`>= 256 B`; unchanged files and cross-tree or intra-transfer clones require **zero** block signatures).
3. **Frame 3 (Receiver → Sender — Adaptive FastCDC Signatures):** `{NumReq uvarint}` lists of `{NumSpans uvarint, Spans[{ChunkLen uvarint, SHA256_128[16]}]}` using normalized Gear-hash FastCDC (`1..128 KiB` target chunk size scaled by file size), implicitly assigning sequential `0`-based global `ChunkID`s.
4. **Frame 4 (Sender → Receiver — `ZDS2\x00\x01` Target Manifest Header):** `{Magic "ZDS2\x00\x01", NumTargets uvarint}` sorted target instructions `{Op uint8, PathLen uvarint, Path[PathLen], Mode uvarint, ModTimeUnix zvarint}` followed by op-specific metadata: `wOpDir (0)`, `wOpEmpty (1)`, `wOpUnchanged (2)`, `wOpClone (3)` `{Size uvarint, CRC32C uint32 LE, OldIdx uvarint}`, `wOpRecipe (4)` `{Size uvarint, CRC32C uint32 LE}`, and `wOpSelfClone (5)` `{Size uvarint, CRC32C uint32 LE, DonorTargetIdx uvarint}` (`DonorTargetIdx < TargetIdx`, cloning duplicate new files locally for `0` wire bytes). *(Receivers remain backward-compatible with legacy V1 Frame 4, which omits the `"ZDS2\x00\x01"` prefix—disambiguated because `'Z'=0x5A < 0x80` and `'D'=0x44 > 4`—and omits Frame 6 `"OK"`.)*
5. **Frames 5..K (Sender → Receiver — Bounded `16 MiB` Streaming Batches):** Repeats `{batchCtrl, textLits, binLits}` frame triplets until a 1-byte EOF `batchCtrl` (`NumRecords = 0`), where each record encodes `{TargetIdx uvarint, WindowOff uvarint, WindowLen uvarint, IsFinal uint8, NumPieces uvarint, Pieces}` mixing `{tag=0, GlobalChunkID uvarint}` donor chunks with `{tag=1, TextLitLen uvarint}` and `{tag=2, BinLitLen uvarint}` literal runs.
6. **Completion ACK Frame (Receiver → Sender):** `{Payload "OK"}` emitted after all target files, `wOpSelfClone`s, `--delete` prunes, and directory metadata updates commit cleanly on disk.

---

## 4. Stateless HTTP `Range` Indexes (`ZDHI` & `ZDHD`)

- **Single-File Sidecar (`.zdi`, Magic `"ZDHI\x00\x02"`):** `{Magic, RawIndexLen uvarint, CompressedSubStream}` where the uncompressed payload encodes `{Magic, FileSize uvarint, CRC32C uint32 LE, FullSHA256[32], CDCBits uint8 (10..20), NumChunks uvarint, Chunks[{Len uvarint, SHA256_128[16]}]}`.
- **Directory Manifest (`.zdmanifest`, Magic `"ZDHD\x00\x02"`):** `{Magic, RawManifestLen uvarint, CompressedSubStream}` where the uncompressed payload encodes `{Magic, NumEntries uvarint}` sorted tree entries `{PathLen, Path, Mode, ModTimeUnix, [if file: Size, CRC32C uint32 LE, SHA256_128[16], [if Size > 0: CDCBits uint8 (10..20), NumChunks uvarint, Chunks[{Len uvarint, SHA256_128[16]}]]]}`, enabling clients to reuse unchanged/relocated local chunks and coalesce missing byte intervals (`gap <= 2 KiB`, `span <= 8 MiB`) into bounded HTTP `Range` (`206 Partial Content`) requests against any static CDN or object store.
