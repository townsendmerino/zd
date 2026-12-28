// Single-file binary delta engine (ZDP1):
//   - Sampled bijective ARM64 (B/BL/ADRP) and x86-64 (E8/E9) branch target filtering
//   - 8-partition parallel 12-byte open-addressed hash anchor index + +-32 KiB 2-way 6-byte L2 table
//   - Percival-style SWAR 8-byte zero-count scoring (equalBytes64) across shifted pointer tables
//   - Multi-core 5-stream sparse residual decomposition (ctrl, gaps, lens, vals, extra)
package zd

import (
	"bytes"
	"context"
	"encoding/binary"
	"math/bits"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/townsendmerino/zd/internal/exe"
)

const (
	patchMagic = "ZDP1\x00\x01"

	pFlagIdentical uint8 = 1 << 0
	pFlagEmptyNew  uint8 = 1 << 1
	pFlagOldExe    uint8 = 1 << 2
	pFlagNewExe    uint8 = 1 << 3

	winSizeFast = 1 << 20
	winSizeHigh = 2 << 20

	swarHiBits64 = 0x8080808080808080
)

func slicesOverlap(dst, src []byte) bool {
	if cap(dst) == 0 || len(src) == 0 {
		return false
	}
	dStart := uintptr(unsafe.Pointer(unsafe.SliceData(dst)))
	dEnd := dStart + uintptr(cap(dst))
	sStart := uintptr(unsafe.Pointer(unsafe.SliceData(src)))
	sEnd := sStart + uintptr(len(src))
	return dStart < sEnd && sStart < dEnd
}

func subBytesSWAR64(a, b uint64) uint64 {
	return ((a | swarHiBits64) - (b &^ swarHiBits64)) ^ ((a ^ ^b) & swarHiBits64)
}

func addBytesSWAR64(a, b uint64) uint64 {
	return ((a &^ swarHiBits64) + (b &^ swarHiBits64)) ^ ((a ^ b) & swarHiBits64)
}

// equalBytes64 returns the exact number of zero bytes (0..8) in x = a ^ b.
func equalBytes64(x uint64) int {
	z := ^(((x & 0x7F7F7F7F7F7F7F7F) + 0x7F7F7F7F7F7F7F7F) | x | 0x7F7F7F7F7F7F7F7F)
	return bits.OnesCount64(z)
}

func matchLenBytes(a, b []byte) int {
	n := min(len(a), len(b))
	i := 0
	for i+8 <= n {
		diff := binary.LittleEndian.Uint64(a[i:]) ^ binary.LittleEndian.Uint64(b[i:])
		if diff != 0 {
			return i + (bits.TrailingZeros64(diff) >> 3)
		}
		i += 8
	}
	for i < n && a[i] == b[i] {
		i++
	}
	return i
}

func backMatchBytes(a, b []byte, aPos, bPos, maxBack int) int {
	limit := min(maxBack, min(aPos, bPos))
	back := 0
	for back+8 <= limit {
		diff := binary.LittleEndian.Uint64(a[aPos-back-8:]) ^ binary.LittleEndian.Uint64(b[bPos-back-8:])
		if diff != 0 {
			return back + (bits.LeadingZeros64(diff) >> 3)
		}
		back += 8
	}
	for back < limit && a[aPos-back-1] == b[bPos-back-1] {
		back++
	}
	return back
}

// oldIndex is a deterministic, parallel-constructed multi-slot anchor table over oldFilt.
// Stride-sampled 12-byte keys defeat high-frequency function prologues while guaranteeing
// via pigeonhole + backward extension that any >= (11+step)-byte match at any alignment is found.
type oldIndex struct {
	table    []uint32 // numBuckets * slots entries; packed (tag << tagShift) | (pos/step + 1)
	bBits    uint
	shift    uint
	slotMask uint32
	slotBits uint
	tagShift uint
	tagMask  uint32
	posMask  uint32
	step     int
}

func hash12(u8 uint64, u4 uint32) uint64 {
	h := (u8 ^ (uint64(u4) * 0x9E3779B97F4A7C15)) * 0xBF58476D1CE4E5B9
	h ^= h >> 31
	h *= 0x94D049BB133111EB
	return h ^ (h >> 31)
}

func buildOldIndex(old []byte, level int, workers int) *oldIndex {
	n := len(old)
	if n < 16 {
		return &oldIndex{step: 1}
	}

	step := 4
	slotBits := uint(3) // 8 slots/bucket at -2
	if level == LevelFast {
		if n >= 8<<20 {
			step = 8
		}
		slotBits = 1 // 2 slots/bucket at -1
	} else {
		if n <= 32<<20 {
			step = 2
		} else if n > 192<<20 {
			step = 8
		}
		if level >= LevelBest {
			slotBits = 4 // 16 slots/bucket at -3
		}
	}

	limit := n - 12
	totalSamples := limit/step + 1
	samples := max(16, (n-12)/step)
	slots := 1 << slotBits
	targetBuckets := max(256, samples/slots)
	bBits := uint(min(23, max(8, bits.Len(uint(targetBuckets)))))
	numBuckets := 1 << bBits
	shift := 64 - bBits

	const (
		numParts   = 16
		partBits   = 4
		blkBits    = 8
		blkSamples = 1 << blkBits
		blkMask    = blkSamples - 1
	)
	localBits := bBits - partBits
	rawFlatTag := max(0, 32-int(localBits)-blkBits)
	rawTabTag := max(0, 32-bits.Len(uint(totalSamples)))
	tagBits := uint(min(8, min(rawFlatTag, rawTabTag)))
	tagShift := 32 - tagBits
	var tagMask uint32
	var posMask uint32 = 0xFFFFFFFF
	if tagBits > 0 {
		tagMask = (uint32(1) << tagBits) - 1
		posMask = (uint32(1) << tagShift) - 1
	}

	idx := &oldIndex{
		table:    make([]uint32, numBuckets<<slotBits),
		bBits:    bBits,
		shift:    shift,
		slotMask: uint32(slots - 1),
		slotBits: slotBits,
		tagShift: tagShift,
		tagMask:  tagMask,
		posMask:  posMask,
		step:     step,
	}
	cnts := make([]uint8, numBuckets)

	numBlocks := (totalSamples + blkSamples - 1) / blkSamples
	if numBlocks <= 8 || workers <= 1 || n < 512<<10 {
		slotMask := uint8(slots - 1)
		sIdx := uint32(1)
		for pos := 0; pos <= limit; pos += step {
			u8 := binary.LittleEndian.Uint64(old[pos:])
			u4 := binary.LittleEndian.Uint32(old[pos+8:])
			h := hash12(u8, u4)
			bkt := uint32(h >> shift)
			c := cnts[bkt]
			entry := sIdx
			if tagBits > 0 {
				entry |= (uint32(h) & tagMask) << tagShift
			}
			idx.table[(bkt<<slotBits)|uint32(c&slotMask)] = entry
			cnts[bkt] = c + 1
			sIdx++
		}
		return idx
	}

	localMask := uint32((1 << localBits) - 1)
	tagFlatShift := localBits + blkBits

	flat := make([]uint32, totalSamples)
	blkOffs := make([][numParts + 1]uint16, numBlocks)

	scanBlock := func(blk int) {
		sStart := blk * blkSamples
		m := min(blkSamples, totalSamples-sStart)
		var tmpBkt [blkSamples]uint32
		var tmpTag [blkSamples]uint32
		var cnt [numParts]uint16
		pos := sStart * step
		for i := range m {
			u8 := binary.LittleEndian.Uint64(old[pos:])
			u4 := binary.LittleEndian.Uint32(old[pos+8:])
			h := hash12(u8, u4)
			bkt := uint32(h >> shift)
			tmpBkt[i] = bkt
			tmpTag[i] = uint32(h) & tagMask
			cnt[bkt>>localBits]++
			pos += step
		}
		var offs [numParts + 1]uint16
		var acc uint16
		for p := range numParts {
			offs[p] = acc
			acc += cnt[p]
		}
		offs[numParts] = acc
		blkOffs[blk] = offs

		cur := offs
		out := flat[sStart : sStart+m]
		for i := range m {
			bkt := tmpBkt[i]
			p := bkt >> localBits
			dstIdx := cur[p]
			cur[p] = dstIdx + 1
			out[dstIdx] = (tmpTag[i] << tagFlatShift) | ((bkt & localMask) << blkBits) | uint32(i)
		}
	}

	nW := min(workers, numBlocks)
	var nextBlk atomic.Uint32
	var wg sync.WaitGroup
	wg.Add(nW)
	for range nW {
		go func() {
			defer wg.Done()
			for {
				blk := int(nextBlk.Add(1) - 1)
				if blk >= numBlocks {
					return
				}
				scanBlock(blk)
			}
		}()
	}
	wg.Wait()

	scatterPart := func(p int) {
		bBase := uint32(p) << localBits
		slotMask := uint8(slots - 1)
		for blk := range numBlocks {
			baseSample := uint32(blk * blkSamples)
			o0 := int(blkOffs[blk][p])
			o1 := int(blkOffs[blk][p+1])
			if o0 == o1 {
				continue
			}
			sStart := int(baseSample)
			for _, v := range flat[sStart+o0 : sStart+o1] {
				bkt := bBase + ((v >> blkBits) & localMask)
				sample1 := baseSample + (v & blkMask) + 1
				entry := sample1
				if tagBits > 0 {
					entry |= (v >> tagFlatShift) << tagShift
				}
				c := cnts[bkt]
				idx.table[(bkt<<slotBits)|uint32(c&slotMask)] = entry
				cnts[bkt] = c + 1
			}
		}
	}

	nWP := min(workers, numParts)
	var nextPart atomic.Uint32
	wg.Add(nWP)
	for range nWP {
		go func() {
			defer wg.Done()
			for {
				p := int(nextPart.Add(1) - 1)
				if p >= numParts {
					return
				}
				scatterPart(p)
			}
		}()
	}
	wg.Wait()
	return idx
}

const localH6Buckets = 16384
const localH6Mask = localH6Buckets - 1

// localHash4 is a step=1, 2-way associative 6-byte L2-resident neighborhood index (+-32 KiB)
// catching short 6..11-byte unaligned matches in shifted DWARF, pclntab, and rodata sections.
type localHash4 struct {
	tab       [localH6Buckets][2]uint32
	winCenter int
	lo        int
	hi        int
	inited    bool
}

func hash6Local(u8 uint64) uint32 {
	h := (u8 & 0xFFFFFFFFFFFF) * 0x9E3779B97F4A7C15
	return uint32(h >> (64 - 14))
}

func (lh *localHash4) ensureAround(old []byte, center int) {
	if len(old) < 8 {
		return
	}
	if center < 0 {
		center = 0
	} else if center >= len(old) {
		center = len(old) - 1
	}
	if lh.inited && center >= lh.winCenter-16384 && center <= lh.winCenter+16384 {
		return
	}
	lo := max(0, center-32768)
	hi := min(len(old)-8, center+32768)
	startP := lo
	if lh.inited && lo >= lh.lo && lo <= lh.hi+1 && hi >= lh.hi {
		startP = lh.hi + 1
	} else {
		clear(lh.tab[:])
	}
	lh.inited = true
	lh.winCenter = center
	lh.lo = lo
	lh.hi = hi
	for p := startP; p <= hi; p++ {
		h := hash6Local(binary.LittleEndian.Uint64(old[p:])) & localH6Mask
		lh.tab[h][1] = lh.tab[h][0]
		lh.tab[h][0] = uint32(p + 1)
	}
}

func (idx *oldIndex) findSeed(old, win []byte, scan int, expectedOld int, allowLocal bool, lh *localHash4) (bestPos int, bestLen int) {
	rem := len(win) - scan
	if rem < 4 || len(old) < 4 {
		return 0, 0
	}

	// 1. Check exact alignment at expectedOld first (O(1), zero hash probe).
	if expectedOld >= 0 && expectedOld+4 <= len(old) {
		if binary.LittleEndian.Uint32(old[expectedOld:]) == binary.LittleEndian.Uint32(win[scan:]) {
			ml := 4 + matchLenBytes(old[expectedOld+4:], win[scan+4:])
			bestPos = expectedOld
			bestLen = ml
			if bestLen >= 64 {
				return bestPos, bestLen
			}
		}
	}

	// 2. Global 12-byte anchor lookup across entire old buffer with packed tag pre-filter.
	if rem >= 12 && len(idx.table) > 0 {
		u8 := binary.LittleEndian.Uint64(win[scan:])
		u4 := binary.LittleEndian.Uint32(win[scan+8:])
		h := hash12(u8, u4)
		bkt := uint32(h >> idx.shift)
		wantTag := uint32(h) & idx.tagMask
		tagShift := idx.tagShift
		posMask := idx.posMask
		slots := int(idx.slotMask + 1)
		base := bkt << idx.slotBits
		bktSlice := idx.table[base : base+uint32(slots)]
		for _, entry := range bktSlice {
			if entry == 0 {
				break
			}
			if tagShift < 32 && (entry>>tagShift) != wantTag {
				continue
			}
			cand := int((entry&posMask)-1) * idx.step
			if cand+12 > len(old) {
				continue
			}
			if bestLen >= 12 && scan+bestLen < len(win) && cand+bestLen < len(old) &&
				old[cand+bestLen] != win[scan+bestLen] {
				continue
			}
			if binary.LittleEndian.Uint64(old[cand:]) == u8 && binary.LittleEndian.Uint32(old[cand+8:]) == u4 {
				fwd := 12 + matchLenBytes(old[cand+12:], win[scan+12:])
				if fwd > bestLen || (fwd == bestLen && absInt(cand-expectedOld) < absInt(bestPos-expectedOld)) {
					bestLen = fwd
					bestPos = cand
					if bestLen >= 128 {
						return bestPos, bestLen
					}
				}
			}
		}
	}

	// 3. Local +-32 KiB step=1 6-byte 2-way neighborhood lookup around expectedOld for 6..11-byte unaligned resyncs.
	if bestLen < 12 && allowLocal && rem >= 8 && len(old) >= 8 {
		lh.ensureAround(old, expectedOld)
		u8 := binary.LittleEndian.Uint64(win[scan:])
		u6 := u8 & 0xFFFFFFFFFFFF
		pair := lh.tab[hash6Local(u8)&localH6Mask]
		for _, c1 := range pair {
			if c1 == 0 {
				continue
			}
			cand := int(c1) - 1
			if cand >= lh.lo && cand <= lh.hi && (binary.LittleEndian.Uint64(old[cand:])&0xFFFFFFFFFFFF) == u6 {
				ml := 6 + matchLenBytes(old[cand+6:], win[scan+6:])
				if ml > bestLen || (ml == bestLen && absInt(cand-expectedOld) < absInt(bestPos-expectedOld)) {
					bestLen = ml
					bestPos = cand
				}
			}
		}
	}

	return bestPos, bestLen
}

func absInt(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

func arm64FilterWord(ins uint32, spanStart, offInSpan, wWords, totalPages int32) uint32 {
	if (ins & 0x7C000000) == 0x14000000 {
		pc := offInSpan >> 2
		if pc < wWords {
			rel := int32((ins&0x03FFFFFF)<<6) >> 6
			if rel >= -pc && rel < wWords-pc {
				rel += pc
			} else if rel >= wWords-pc && rel < wWords {
				rel -= wWords
			}
			return (ins & 0xFC000000) | (uint32(rel) & 0x03FFFFFF)
		}
		return ins
	}
	if (ins & 0x9F000000) == 0x90000000 {
		pcPage := (spanStart + offInSpan) >> 12
		if pcPage < totalPages {
			u0 := ((ins >> 5) & 0x7FFFF << 2) | ((ins >> 29) & 3)
			rel := int32(u0<<11) >> 11
			if rel >= -pcPage && rel < totalPages-pcPage {
				rel += pcPage
			} else if rel >= totalPages-pcPage && rel < totalPages {
				rel -= totalPages
			}
			u := uint32(rel) & 0x1FFFFF
			return (ins & 0x9F00001F) | ((u & 3) << 29) | ((u >> 2) << 5)
		}
	}
	return ins
}

func arm64WordAt(raw []byte, pos int, spans []exe.CodeSpan, totalPages int32) uint32 {
	ins := binary.LittleEndian.Uint32(raw[pos:])
	if (ins&0x7C000000) != 0x14000000 && (ins&0x9F000000) != 0x90000000 {
		return ins
	}
	uPos := uint32(pos)
	for i := range spans {
		sp := spans[i]
		if uPos >= sp.Offset && uPos+4 <= sp.Offset+sp.Size {
			wWords := min(int32((sp.Size&^3)>>2), 1<<24)
			return arm64FilterWord(ins, int32(sp.Offset), int32(uPos-sp.Offset), wWords, totalPages)
		}
	}
	return ins
}

// probeARM64Filter evaluates probeFilterWin directly on raw ARM64 buffers using stack scratch,
// avoiding full-file ob/nb heap allocations whenever raw PC-relative instructions match as well or better.
func probeARM64Filter(oldRaw, newRaw []byte, oldSpans, newSpans []exe.CodeSpan) (supported bool, beneficial bool) {
	for _, sp := range oldSpans {
		if sp.Arch != exe.ArchARM64 {
			return false, false
		}
	}
	for _, sp := range newSpans {
		if sp.Arch != exe.ArchARM64 {
			return false, false
		}
	}
	bestSp := newSpans[0]
	var totalSpanBytes uint64
	for _, sp := range newSpans {
		totalSpanBytes += uint64(sp.Size)
		if sp.Size > bestSp.Size {
			bestSp = sp
		}
	}
	if bestSp.Size < 16384 || len(oldRaw) < 16384 {
		return true, bestSp.Size >= 4096 && totalSpanBytes*2 >= uint64(len(newRaw))
	}

	oldPages := min(int32((len(oldRaw)+4095)>>12)+16384, 1<<19)
	newPages := min(int32((len(newRaw)+4095)>>12)+16384, 1<<19)

	const tabBits = 16
	const tabSize = 1 << tabBits
	var tab [tabSize]int32
	for i := range tab {
		tab[i] = -1
	}
	step := max(4, (len(oldRaw)/32768)&^3)
	for p := 0; p+12 <= len(oldRaw); p += step {
		var u8 uint64
		var u4 uint32
		if (p & 3) == 0 {
			w0 := arm64WordAt(oldRaw, p, oldSpans, oldPages)
			w1 := arm64WordAt(oldRaw, p+4, oldSpans, oldPages)
			u8 = uint64(w0) | (uint64(w1) << 32)
			u4 = arm64WordAt(oldRaw, p+8, oldSpans, oldPages)
		} else {
			u8 = binary.LittleEndian.Uint64(oldRaw[p:])
			u4 = binary.LittleEndian.Uint32(oldRaw[p+8:])
		}
		h := hash12(u8, u4) >> (64 - tabBits)
		tab[h] = int32(p)
	}

	rawEq, filtEq, matched := 0, 0, 0
	const probeLen = 4096
	newW := min(int32((bestSp.Size&^3)>>2), 1<<24)
	for q := 1; q <= 4; q++ {
		wOff := int(bestSp.Offset) + int(uint64(bestSp.Size)*uint64(q)/5)
		wOff &= ^3
		if wOff+probeLen+16 > len(newRaw) {
			continue
		}
		for s := wOff; s < wOff+1024; s += 4 {
			sw0 := arm64FilterWord(binary.LittleEndian.Uint32(newRaw[s:]), int32(bestSp.Offset), int32(s-int(bestSp.Offset)), newW, newPages)
			sw1 := arm64FilterWord(binary.LittleEndian.Uint32(newRaw[s+4:]), int32(bestSp.Offset), int32(s+4-int(bestSp.Offset)), newW, newPages)
			u8 := uint64(sw0) | (uint64(sw1) << 32)
			u4 := arm64FilterWord(binary.LittleEndian.Uint32(newRaw[s+8:]), int32(bestSp.Offset), int32(s+8-int(bestSp.Offset)), newW, newPages)
			cand := int(tab[hash12(u8, u4)>>(64-tabBits)])
			if cand < 0 || cand+probeLen > len(oldRaw) || s+probeLen > len(newRaw) || (cand&3) != 0 {
				continue
			}
			cw0 := arm64WordAt(oldRaw, cand, oldSpans, oldPages)
			cw1 := arm64WordAt(oldRaw, cand+4, oldSpans, oldPages)
			cw2 := arm64WordAt(oldRaw, cand+8, oldSpans, oldPages)
			if (uint64(cw0)|(uint64(cw1)<<32)) != u8 || cw2 != u4 {
				continue
			}
			rawEq += countMatchesAtOffset(oldRaw, newRaw, s, s+probeLen, cand-s)
			for off := 0; off < probeLen; off += 4 {
				ow := arm64WordAt(oldRaw, cand+off, oldSpans, oldPages)
				nw := arm64FilterWord(binary.LittleEndian.Uint32(newRaw[s+off:]), int32(bestSp.Offset), int32(s+off-int(bestSp.Offset)), newW, newPages)
				d := ow ^ nw
				if d == 0 {
					filtEq += 4
				} else {
					if byte(d) == 0 {
						filtEq++
					}
					if byte(d>>8) == 0 {
						filtEq++
					}
					if byte(d>>16) == 0 {
						filtEq++
					}
					if byte(d>>24) == 0 {
						filtEq++
					}
				}
			}
			matched++
			break
		}
	}
	if matched == 0 {
		return true, false
	}
	return true, filtEq > rawEq
}

// probeFilterWin samples up to 4 executable windows across newSpans, aligns each window to old
// via a fast 12-byte anchor index on non-branch instructions, and returns true iff FilterForward
// yields strictly more matching bytes than raw PC-relative instructions.
func probeFilterWin(oldRaw, newRaw, oldFilt, newFilt []byte, newSpans []exe.CodeSpan) bool {
	// Find largest executable span in newSpans.
	bestSp := newSpans[0]
	var totalSpanBytes uint64
	for _, sp := range newSpans {
		totalSpanBytes += uint64(sp.Size)
		if sp.Size > bestSp.Size {
			bestSp = sp
		}
	}
	if bestSp.Size < 16384 || len(oldRaw) < 16384 {
		return bestSp.Size >= 4096 && totalSpanBytes*2 >= uint64(len(newRaw))
	}

	// Build a lightweight 64K-entry direct 12-byte anchor table on oldFilt across [0..len(oldFilt)).
	const tabBits = 16
	const tabSize = 1 << tabBits
	var tab [tabSize]int32
	for i := range tab {
		tab[i] = -1
	}
	step := max(4, (len(oldFilt)/32768)&^3)
	for p := 0; p+12 <= len(oldFilt); p += step {
		h := hash12(binary.LittleEndian.Uint64(oldFilt[p:]), binary.LittleEndian.Uint32(oldFilt[p+8:])) >> (64 - tabBits)
		tab[h] = int32(p)
	}

	rawEq, filtEq, matched := 0, 0, 0
	const probeLen = 4096
	for q := 1; q <= 4; q++ {
		wOff := int(bestSp.Offset) + int(uint64(bestSp.Size)*uint64(q)/5)
		wOff &= ^3
		if wOff+probeLen+16 > len(newFilt) {
			continue
		}
		// Find first 12-byte anchor inside [wOff .. wOff+1024).
		for s := wOff; s < wOff+1024; s += 4 {
			u8 := binary.LittleEndian.Uint64(newFilt[s:])
			u4 := binary.LittleEndian.Uint32(newFilt[s+8:])
			cand := int(tab[hash12(u8, u4)>>(64-tabBits)])
			if cand >= 0 && cand+probeLen <= len(oldFilt) && s+probeLen <= len(newFilt) &&
				binary.LittleEndian.Uint64(oldFilt[cand:]) == u8 &&
				binary.LittleEndian.Uint32(oldFilt[cand+8:]) == u4 {
				filtEq += countMatchesAtOffset(oldFilt, newFilt, s, s+probeLen, cand-s)
				rawEq += countMatchesAtOffset(oldRaw, newRaw, s, s+probeLen, cand-s)
				matched++
				break
			}
		}
	}
	if matched == 0 {
		return false
	}
	return filtEq > rawEq
}

func countMatchesAtOffset(old, win []byte, start, end, offset int) int {
	if start >= end {
		return 0
	}
	// Clamp to valid range [oStart, oEnd) in old.
	if start+offset < 0 {
		shift := -(start + offset)
		start += shift
	}
	if start >= end {
		return 0
	}
	if end+offset > len(old) {
		end = len(old) - offset
	}
	if start >= end {
		return 0
	}
	cnt := 0
	i := start
	for i+8 <= end {
		x := binary.LittleEndian.Uint64(old[i+offset:]) ^ binary.LittleEndian.Uint64(win[i:])
		cnt += equalBytes64(x)
		i += 8
	}
	for ; i < end; i++ {
		if old[i+offset] == win[i] {
			cnt++
		}
	}
	return cnt
}

// extendForward chooses 0 <= lenf <= maxSteps maximizing (2*matches - lenf) using 8-byte SWAR chunks.
func extendForward(old, win []byte, oldStart, newStart, maxSteps int) int {
	if oldStart < 0 || oldStart >= len(old) || newStart >= len(win) || maxSteps <= 0 {
		return 0
	}
	limit := min(maxSteps, min(len(old)-oldStart, len(win)-newStart))
	score := 0
	bestScore := 0
	lenf := 0
	i := 0
	for i+8 <= limit {
		x := binary.LittleEndian.Uint64(old[oldStart+i:]) ^ binary.LittleEndian.Uint64(win[newStart+i:])
		if x == 0 {
			score += 8
			i += 8
			if score > bestScore {
				bestScore = score
				lenf = i
			}
			continue
		}
		eq := equalBytes64(x)
		// Only inspect byte-by-byte if this 8-byte word could set a new bestScore or trigger early exit.
		if score+2*eq > bestScore || score+(2*eq-8) < bestScore-16 {
			for k := range 8 {
				if old[oldStart+i+k] == win[newStart+i+k] {
					score++
				} else {
					score--
				}
				if score > bestScore {
					bestScore = score
					lenf = i + k + 1
				}
			}
			i += 8
		} else {
			score += 2*eq - 8
			i += 8
		}
		if score < bestScore-16 {
			return lenf
		}
	}
	for ; i < limit; i++ {
		if old[oldStart+i] == win[newStart+i] {
			score++
		} else {
			score--
		}
		if score > bestScore {
			bestScore = score
			lenf = i + 1
		} else if score < bestScore-16 {
			break
		}
	}
	return lenf
}

// extendBackward chooses 0 <= lenb <= maxSteps maximizing (2*matches - lenb).
func extendBackward(old, win []byte, oldEnd, newEnd, maxSteps int) int {
	if oldEnd <= 0 || oldEnd > len(old) || newEnd <= 0 || maxSteps <= 0 {
		return 0
	}
	limit := min(maxSteps, min(oldEnd, newEnd))
	score := 0
	bestScore := 0
	lenb := 0
	i := 1
	for i+8 <= limit+1 {
		x := binary.LittleEndian.Uint64(old[oldEnd-i-7:]) ^ binary.LittleEndian.Uint64(win[newEnd-i-7:])
		if x == 0 {
			score += 8
			i += 8
			if score > bestScore {
				bestScore = score
				lenb = i - 1
			}
			continue
		}
		eq := equalBytes64(x)
		if score+2*eq > bestScore || score+(2*eq-8) < bestScore-16 {
			for k := range 8 {
				if old[oldEnd-(i+k)] == win[newEnd-(i+k)] {
					score++
				} else {
					score--
				}
				if score > bestScore {
					bestScore = score
					lenb = i + k
				}
			}
			i += 8
		} else {
			score += 2*eq - 8
			i += 8
		}
		if score < bestScore-16 {
			return lenb
		}
	}
	for ; i <= limit; i++ {
		if old[oldEnd-i] == win[newEnd-i] {
			score++
		} else {
			score--
		}
		if score > bestScore {
			bestScore = score
			lenb = i
		} else if score < bestScore-16 {
			break
		}
	}
	return lenb
}

type winResult struct {
	ctrl    []byte
	resMeta []byte // used by tree.go single-file mode
	resVals []byte
	extra   []byte
}

type alignWS struct {
	lh             localHash4
	ctrl           []byte
	gaps           []byte
	lens           []byte
	vals           []byte
	ext            []byte
	hasFirstAdd    bool
	firstSeekStart int
	firstSeekEnd   int
	firstAddOldPos int
	endOldCursor   int
}

var alignWSPool = sync.Pool{
	New: func() any { return &alignWS{} },
}

func acquireAlignWS() *alignWS {
	aws := alignWSPool.Get().(*alignWS)
	aws.reset()
	return aws
}

func (aws *alignWS) reset() {
	aws.lh.inited = false
	aws.ctrl = aws.ctrl[:0]
	aws.gaps = aws.gaps[:0]
	aws.lens = aws.lens[:0]
	aws.vals = aws.vals[:0]
	aws.ext = aws.ext[:0]
	aws.hasFirstAdd = false
	aws.firstSeekStart = 0
	aws.firstSeekEnd = 0
	aws.firstAddOldPos = 0
	aws.endOldCursor = 0
}

func releaseAlignWS(aws *alignWS) {
	if aws == nil {
		return
	}
	for _, sp := range []*[]byte{&aws.ctrl, &aws.gaps, &aws.lens, &aws.vals, &aws.ext} {
		if cap(*sp) > maxPoolRetain {
			*sp = nil
		}
	}
	alignWSPool.Put(aws)
}

func appendUvarFast(dst []byte, v uint64) []byte {
	if v < 0x80 {
		return append(dst, byte(v))
	}
	return putUvar(dst, v)
}

// extractSparseResiduals compares oldSlice and newSlice, encoding homogeneous gap and length
// streams (all zeroGaps followed by all runLens within the block) so BWT/runs compresses stride patterns tightly.
func extractSparseResiduals(oldSlice, newSlice []byte, resGaps, resLens, resVals []byte) ([]byte, []byte, []byte, uint32) {
	n := len(newSlice)
	var runs uint32
	pos := 0
	lastEnd := 0

	for pos < n {
		for pos+32 <= n {
			d0 := binary.LittleEndian.Uint64(oldSlice[pos:]) ^ binary.LittleEndian.Uint64(newSlice[pos:])
			if d0 != 0 {
				pos += bits.TrailingZeros64(d0) >> 3
				goto foundDiff
			}
			d1 := binary.LittleEndian.Uint64(oldSlice[pos+8:]) ^ binary.LittleEndian.Uint64(newSlice[pos+8:])
			if d1 != 0 {
				pos += 8 + (bits.TrailingZeros64(d1) >> 3)
				goto foundDiff
			}
			d2 := binary.LittleEndian.Uint64(oldSlice[pos+16:]) ^ binary.LittleEndian.Uint64(newSlice[pos+16:])
			if d2 != 0 {
				pos += 16 + (bits.TrailingZeros64(d2) >> 3)
				goto foundDiff
			}
			d3 := binary.LittleEndian.Uint64(oldSlice[pos+24:]) ^ binary.LittleEndian.Uint64(newSlice[pos+24:])
			if d3 != 0 {
				pos += 24 + (bits.TrailingZeros64(d3) >> 3)
				goto foundDiff
			}
			pos += 32
		}
		for pos+8 <= n {
			diff := binary.LittleEndian.Uint64(oldSlice[pos:]) ^ binary.LittleEndian.Uint64(newSlice[pos:])
			if diff != 0 {
				pos += bits.TrailingZeros64(diff) >> 3
				goto foundDiff
			}
			pos += 8
		}
		for pos < n && oldSlice[pos] == newSlice[pos] {
			pos++
		}
		if pos >= n {
			break
		}
	foundDiff:
		runStart := pos
		pos++
		for pos < n {
			if oldSlice[pos] != newSlice[pos] {
				pos++
				continue
			}
			zStart := pos
			pos++
			if pos < n && oldSlice[pos] == newSlice[pos] {
				pos++
				if pos < n && oldSlice[pos] == newSlice[pos] {
					pos = zStart
					break
				}
			}
			if pos == n {
				pos = zStart
				break
			}
		}
		runLen := pos - runStart
		zeroGap := runStart - lastEnd
		resGaps = appendUvarFast(resGaps, uint64(zeroGap))
		resLens = appendUvarFast(resLens, uint64(runLen))

		vBase := len(resVals)
		if cap(resVals)-vBase < runLen {
			grown := make([]byte, vBase+runLen, max((vBase+runLen)*2, vBase+runLen+1024))
			copy(grown, resVals)
			resVals = grown
		} else {
			resVals = resVals[:vBase+runLen]
		}
		vDst := resVals[vBase : vBase+runLen]
		nSub := newSlice[runStart : runStart+runLen]
		oSub := oldSlice[runStart : runStart+runLen]
		k := 0
		for ; k+8 <= runLen; k += 8 {
			nv := binary.LittleEndian.Uint64(nSub[k:])
			ov := binary.LittleEndian.Uint64(oSub[k:])
			binary.LittleEndian.PutUint64(vDst[k:], subBytesSWAR64(nv, ov))
		}
		for ; k < runLen; k++ {
			vDst[k] = nSub[k] - oSub[k]
		}
		runs++
		lastEnd = pos
	}
	return resGaps, resLens, resVals, runs
}

func alignWindow(ctx context.Context, oldFilt []byte, idx *oldIndex, win []byte, wStart int, level int) (winResult, error) {
	aws := acquireAlignWS()
	defer releaseAlignWS(aws)
	if err := alignWindowWithWSCtx(ctx, oldFilt, idx, win, wStart, level, aws); err != nil {
		return winResult{}, err
	}

	var out winResult
	if len(aws.ctrl) > 0 {
		out.ctrl = bytes.Clone(aws.ctrl)
	}
	if len(aws.vals) > 0 {
		out.resVals = bytes.Clone(aws.vals)
	}
	if len(aws.ext) > 0 {
		out.extra = bytes.Clone(aws.ext)
	}
	if len(aws.gaps) > 0 || len(aws.lens) > 0 {
		out.resMeta = make([]byte, 0, 10+len(aws.gaps)+len(aws.lens))
		out.resMeta = putUvar(out.resMeta, uint64(len(aws.gaps)))
		out.resMeta = append(out.resMeta, aws.gaps...)
		out.resMeta = append(out.resMeta, aws.lens...)
	}
	return out, nil
}

// alignMultiWindowForTree splits large single files inside DiffDir into fixed windows aligned
// concurrently across workers, then stitches their control/residual/extra streams into one ZDD1 file record.
func alignMultiWindowForTree(ctx context.Context, oldFilt []byte, idx *oldIndex, newFilt []byte, level int, workers int) (winResult, error) {
	winSize := winSizeHigh
	if level == LevelFast {
		winSize = winSizeFast
	}
	if len(newFilt) <= winSize || workers <= 1 {
		return alignWindow(ctx, oldFilt, idx, newFilt, 0, level)
	}
	nWins := (len(newFilt) + winSize - 1) / winSize
	type partOut struct {
		ctrl           []byte
		gaps           []byte
		lens           []byte
		vals           []byte
		ext            []byte
		hasFirstAdd    bool
		firstSeekStart int
		firstSeekEnd   int
		firstAddOldPos int
		endOldCursor   int
	}
	parts := make([]partOut, nWins)
	var fe firstErr
	var nextW atomic.Uint32
	nW := min(workers, nWins)
	var wg sync.WaitGroup
	wg.Add(nW)
	for range nW {
		go func() {
			defer wg.Done()
			aws := acquireAlignWS()
			defer releaseAlignWS(aws)
			for !fe.Failed() {
				w := int(nextW.Add(1) - 1)
				if w >= nWins {
					return
				}
				aws.reset()
				s := w * winSize
				e := min(len(newFilt), s+winSize)
				if err := alignWindowWithWSCtx(ctx, oldFilt, idx, newFilt[s:e], s, level, aws); err != nil {
					fe.Set(err)
					return
				}
				parts[w] = partOut{
					ctrl:           bytes.Clone(aws.ctrl),
					gaps:           bytes.Clone(aws.gaps),
					lens:           bytes.Clone(aws.lens),
					vals:           bytes.Clone(aws.vals),
					ext:            bytes.Clone(aws.ext),
					hasFirstAdd:    aws.hasFirstAdd,
					firstSeekStart: aws.firstSeekStart,
					firstSeekEnd:   aws.firstSeekEnd,
					firstAddOldPos: aws.firstAddOldPos,
					endOldCursor:   aws.endOldCursor,
				}
			}
		}()
	}
	wg.Wait()
	if err := fe.Err(); err != nil {
		return winResult{}, err
	}

	var totCtrl, totGaps, totLens, totVals, totExt int
	for w := range parts {
		totCtrl += len(parts[w].ctrl) + 10
		totGaps += len(parts[w].gaps)
		totLens += len(parts[w].lens)
		totVals += len(parts[w].vals)
		totExt += len(parts[w].ext)
	}
	var out winResult
	out.ctrl = make([]byte, 0, totCtrl)
	if totVals > 0 {
		out.resVals = make([]byte, 0, totVals)
	}
	if totExt > 0 {
		out.extra = make([]byte, 0, totExt)
	}
	var allGaps, allLens []byte
	if totGaps > 0 || totLens > 0 {
		allGaps = make([]byte, 0, totGaps)
		allLens = make([]byte, 0, totLens)
	}

	curOld := 0
	for w := range parts {
		pt := &parts[w]
		if pt.hasFirstAdd && curOld != 0 {
			out.ctrl = append(out.ctrl, pt.ctrl[:pt.firstSeekStart]...)
			out.ctrl = appendUvarFast(out.ctrl, zigZagEncode(int64(pt.firstAddOldPos-curOld)))
			out.ctrl = append(out.ctrl, pt.ctrl[pt.firstSeekEnd:]...)
		} else {
			out.ctrl = append(out.ctrl, pt.ctrl...)
		}
		if pt.hasFirstAdd {
			curOld = pt.endOldCursor
		}
		allGaps = append(allGaps, pt.gaps...)
		allLens = append(allLens, pt.lens...)
		out.resVals = append(out.resVals, pt.vals...)
		out.extra = append(out.extra, pt.ext...)
		parts[w] = partOut{}
	}
	if len(allGaps) > 0 || len(allLens) > 0 {
		out.resMeta = make([]byte, 0, 10+len(allGaps)+len(allLens))
		out.resMeta = putUvar(out.resMeta, uint64(len(allGaps)))
		out.resMeta = append(out.resMeta, allGaps...)
		out.resMeta = append(out.resMeta, allLens...)
	}
	return out, nil
}

func alignWindowWithWS(oldFilt []byte, idx *oldIndex, win []byte, wStart int, level int, aws *alignWS) {
	_ = alignWindowWithWSCtx(nil, oldFilt, idx, win, wStart, level, aws)
}

func alignWindowWithWSCtx(ctx context.Context, oldFilt []byte, idx *oldIndex, win []byte, wStart int, level int, aws *alignWS) error {
	wLen := len(win)
	if wLen == 0 {
		return nil
	}
	if len(oldFilt) == 0 {
		aws.ctrl = appendUvarFast(aws.ctrl, 0)
		aws.ctrl = appendUvarFast(aws.ctrl, uint64(wLen))
		aws.ctrl = appendUvarFast(aws.ctrl, 0)
		aws.ctrl = appendUvarFast(aws.ctrl, 0)
		aws.ext = append(aws.ext, win...)
		return nil
	}

	lh := &aws.lh
	lastscan := 0
	lastpos := min(wStart, len(oldFilt)-1)
	if p0, ml0 := idx.findSeed(oldFilt, win, 0, lastpos, level >= LevelDefault, lh); ml0 >= 8 {
		lastpos = p0
	}
	lastoffset := lastpos
	curOldCursor := 0

	emitStep := func(addOldPos, addNewPos, addLen, extraLen int) {
		var seekDelta int64
		var numRes uint32
		if addLen > 0 {
			seekDelta = int64(addOldPos - curOldCursor)
			aws.gaps, aws.lens, aws.vals, numRes = extractSparseResiduals(
				oldFilt[addOldPos:addOldPos+addLen],
				win[addNewPos:addNewPos+addLen],
				aws.gaps, aws.lens, aws.vals,
			)
			curOldCursor = addOldPos + addLen
			aws.endOldCursor = curOldCursor
		}
		aws.ctrl = appendUvarFast(aws.ctrl, uint64(addLen))
		aws.ctrl = appendUvarFast(aws.ctrl, uint64(extraLen))
		aws.ctrl = appendUvarFast(aws.ctrl, uint64(numRes))
		seekStart := len(aws.ctrl)
		aws.ctrl = appendUvarFast(aws.ctrl, zigZagEncode(seekDelta))
		if addLen > 0 && !aws.hasFirstAdd {
			aws.hasFirstAdd = true
			aws.firstSeekStart = seekStart
			aws.firstSeekEnd = len(aws.ctrl)
			aws.firstAddOldPos = addOldPos
		}
		if extraLen > 0 {
			eStart := addNewPos + addLen
			aws.ext = append(aws.ext, win[eStart:eStart+extraLen]...)
		}
	}

	scan := 0
	pos := lastpos
	matchLenCur := 0
	curDip := 0
	reanchoredAt := -1
	iterCount := 0

	for scan < wLen {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		oldscore := 0
		ftStart := scan

		// Fast-track identical and high-density (>=6/8 byte equal) shifted regions at lastoffset.
		for scan < wLen {
			off := scan + lastoffset
			if off < 0 || off >= len(oldFilt) {
				break
			}
			eq := matchLenBytes(oldFilt[off:], win[scan:])
			scan += eq
			off += eq
			if scan+8 <= wLen && off+8 <= len(oldFilt) {
				x := binary.LittleEndian.Uint64(oldFilt[off:]) ^ binary.LittleEndian.Uint64(win[scan:])
				if equalBytes64(x) >= 6 {
					scan += 8
					continue
				}
			}
			break
		}
		if curDip < 0 && scan > ftStart {
			curDip = min(0, curDip+(scan-ftStart)/2)
		}
		if scan >= wLen {
			lenf := extendForward(oldFilt, win, lastpos, lastscan, wLen-lastscan)
			extraLen := (wLen - lastscan) - lenf
			if lenf > 0 || extraLen > 0 {
				emitStep(lastpos, lastscan, lenf, extraLen)
			}
			lastscan = wLen
			break
		}

		resyncStart := scan
		scsc := scan
		missStart := scan
		resumedLast := false
		cachedOff := 0
		cachedEnd := -1

		for scan < wLen {
			iterCount++
			if (iterCount&4095) == 0 && ctx != nil {
				if err := ctx.Err(); err != nil {
					return err
				}
			}

			// If lastoffset itself resumed a >=16-byte exact run after a brief mismatch, immediately
			// return to the outer fast-track loop without rescanning long suffix matches byte-by-byte.
			if scan > resyncStart && scan+16 <= wLen {
				if off := scan + lastoffset; off >= 0 && off+16 <= len(oldFilt) &&
					binary.LittleEndian.Uint64(oldFilt[off:]) == binary.LittleEndian.Uint64(win[scan:]) &&
					binary.LittleEndian.Uint64(oldFilt[off+8:]) == binary.LittleEndian.Uint64(win[scan+8:]) {
					resumedLast = true
					break
				}
			}

			allowLocal := level >= LevelDefault && (scan-missStart) <= 512
			if scan < cachedEnd && scan+cachedOff >= 0 && scan+cachedOff < len(oldFilt) {
				pos = scan + cachedOff
				matchLenCur = cachedEnd - scan
			} else {
				pos, matchLenCur = idx.findSeed(oldFilt, win, scan, scan+lastoffset, allowLocal, lh)
				if matchLenCur >= 64 && pos-scan != lastoffset {
					cachedOff = pos - scan
					cachedEnd = scan + matchLenCur
				}
			}

			// At LevelFast (-1), scan advances by 4 bytes, so check phase offsets 1..3 if needed.
			if level == LevelFast && matchLenCur < 12 && idx.step > 1 {
				maxPhase := min(3, wLen-scan-12)
				for r := 1; r <= maxPhase; r++ {
					p2, ml2 := idx.findSeed(oldFilt, win, scan+r, scan+r+lastoffset, false, lh)
					if ml2 >= 12 {
						back := backMatchBytes(oldFilt, win, p2, scan+r, r)
						if back == r {
							pos = p2 - r
							matchLenCur = ml2 + r
							break
						}
						endSub := min(scan+r, scsc)
						for p := scan; p < endSub; p++ {
							if off := p + lastoffset; off >= 0 && off < len(oldFilt) && oldFilt[off] == win[p] {
								oldscore--
							}
						}
						scan += r
						if scsc < scan {
							scsc = scan
						}
						pos = p2
						matchLenCur = ml2
						break
					}
				}
			}

			if pos-scan == lastoffset && matchLenCur >= 16 {
				resumedLast = true
				break
			}

			if matchLenCur >= 8 {
				missStart = scan
			}

			targetSc := min(wLen, scan+matchLenCur)
			if targetSc > scsc {
				oldscore += countMatchesAtOffset(oldFilt, win, scsc, targetSc, lastoffset)
				scsc = targetSc
			}

			if (matchLenCur == oldscore && matchLenCur != 0) || matchLenCur > oldscore+8 {
				break
			}

			stride := 1
			if matchLenCur >= 64 {
				// Both lastoffset and pos-scan match heavily across [scan..targetSc); skip ahead linearly.
				stride = min(256, max(8, matchLenCur/4))
			} else if level == LevelFast && matchLenCur < 4 {
				stride = 4
			} else if missRun := scan - missStart; missRun > 512 && matchLenCur < 4 {
				// Use odd strides coprime to idx.step (2, 4, 8) so all alignment phases are visited.
				if level == LevelDefault && missRun > 8192 {
					stride = 7
				} else if missRun > 2048 {
					stride = 5
				} else {
					stride = 3
				}
			}
			stride = min(stride, wLen-scan)
			if scan < scsc {
				endSub := min(scan+stride, scsc)
				for p := scan; p < endSub; p++ {
					if off := p + lastoffset; off >= 0 && off < len(oldFilt) && oldFilt[off] == win[p] {
						oldscore--
					}
				}
			}
			scan += stride
			if scsc < scan {
				scsc = scan
			}
		}

		if resumedLast {
			continue
		}

		shouldEmit := matchLenCur != oldscore || scan == wLen
		if !shouldEmit && scan > resyncStart {
			gapLen := scan - resyncStart
			if gapLen > 12 || curDip < 0 {
				gapEq := countMatchesAtOffset(oldFilt, win, resyncStart, scan, lastoffset)
				curDip += 2*gapEq - gapLen
				if curDip <= -14 {
					shouldEmit = true
				}
			}
		}

		if shouldEmit {
			curDip = 0
			maxSpan := scan - lastscan
			lenf := extendForward(oldFilt, win, lastpos, lastscan, maxSpan)
			lenb := 0
			if scan < wLen {
				maxBack := maxSpan
				if reanchoredAt == lastscan {
					maxBack = max(0, maxSpan-max(1, lenf))
				}
				lenb = extendBackward(oldFilt, win, pos, scan, maxBack)
			}
			if lastscan+lenf > scan-lenb {
				overlap := (lastscan + lenf) - (scan - lenb)
				s, bestS, lens := 0, 0, 0
				for i := range overlap {
					if win[lastscan+lenf-overlap+i] == oldFilt[lastpos+lenf-overlap+i] {
						s++
					}
					if win[scan-lenb+i] == oldFilt[pos-lenb+i] {
						s--
					}
					if s >= bestS {
						bestS = s
						lens = i + 1
					}
				}
				lenf += lens - overlap
				lenb -= lens
			}
			extraLen := (scan - lenb) - (lastscan + lenf)
			if lenf > 0 || extraLen > 0 {
				emitStep(lastpos, lastscan, lenf, extraLen)
			}

			newLastScan := scan - lenb
			if newLastScan == lastscan {
				if reanchoredAt == lastscan {
					// Guarantee strict forward progress even on degenerate ties.
					emitStep(lastpos, lastscan, 0, 1)
					newLastScan = lastscan + 1
					pos++
					if scan < newLastScan {
						scan = newLastScan
					}
				} else {
					reanchoredAt = lastscan
				}
			}
			lastscan = newLastScan
			lastpos = pos - lenb
			lastoffset = lastpos - lastscan
		}
	}
	if lastscan < wLen {
		lenf := extendForward(oldFilt, win, lastpos, lastscan, wLen-lastscan)
		extraLen := (wLen - lastscan) - lenf
		emitStep(lastpos, lastscan, lenf, extraLen)
	}
	return nil
}

// Diff computes a compact, executable-aware ZDP1 binary patch transforming old into new
// and appends the encoded patch bytes to dst (safe even if dst aliases old or new).
func Diff(dst, old, new []byte, opts ...Option) ([]byte, error) {
	cfg := applyOptions(opts)
	if err := cfg.ctxErr(); err != nil {
		return nil, err
	}
	oldLen := len(old)
	newLen := len(new)
	if int64(oldLen) > cfg.maxMemory || int64(newLen) > cfg.maxMemory {
		return nil, ErrLimitExceeded
	}
	if slicesOverlap(dst, old) || slicesOverlap(dst, new) {
		dst = bytes.Clone(dst)
	}

	oldCRC := crc32c(old)
	newCRC := crc32c(new)

	if newLen == 0 {
		out := append(dst, patchMagic...)
		out = append(out, pFlagEmptyNew)
		out = putUvar(out, uint64(oldLen))
		out = putUvar(out, 0)
		var crcBuf [8]byte
		binary.LittleEndian.PutUint32(crcBuf[0:4], oldCRC)
		binary.LittleEndian.PutUint32(crcBuf[4:8], newCRC)
		return append(out, crcBuf[:]...), nil
	}

	if oldLen == newLen && oldCRC == newCRC && bytes.Equal(old, new) {
		out := append(dst, patchMagic...)
		out = append(out, pFlagIdentical)
		out = putUvar(out, uint64(oldLen))
		out = putUvar(out, uint64(newLen))
		var crcBuf [8]byte
		binary.LittleEndian.PutUint32(crcBuf[0:4], oldCRC)
		binary.LittleEndian.PutUint32(crcBuf[4:8], newCRC)
		return append(out, crcBuf[:]...), nil
	}

	var oldSpans, newSpans []exe.CodeSpan
	oldFilt := old
	newFilt := new

	if oldLen >= 64 && newLen >= 64 {
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			if !isTextLike(old) {
				oldSpans = exe.DetectSpans(old)
			}
		}()
		go func() {
			defer wg.Done()
			if !isTextLike(new) {
				newSpans = exe.DetectSpans(new)
			}
		}()
		wg.Wait()

		if len(oldSpans) > 0 && len(newSpans) > 0 {
			armOK, armUse := probeARM64Filter(old, new, oldSpans, newSpans)
			if armOK && !armUse {
				oldSpans = nil
				newSpans = nil
			} else {
				var ob, nb []byte
				wg.Add(2)
				go func() {
					defer wg.Done()
					ob = make([]byte, oldLen)
					copy(ob, old)
					exe.FilterForward(ob, oldSpans)
				}()
				go func() {
					defer wg.Done()
					nb = make([]byte, newLen)
					copy(nb, new)
					exe.FilterForward(nb, newSpans)
				}()
				wg.Wait()

				if armOK || probeFilterWin(old, new, ob, nb, newSpans) {
					oldFilt = ob
					newFilt = nb
				} else {
					oldSpans = nil
					newSpans = nil
				}
			}
		} else {
			oldSpans = nil
			newSpans = nil
		}
	}

	if err := cfg.ctxErr(); err != nil {
		return nil, err
	}

	idx := buildOldIndex(oldFilt, cfg.level, cfg.workers)

	winSize := winSizeHigh
	if cfg.level == LevelFast {
		winSize = winSizeFast
	}
	nWins := (len(newFilt) + winSize - 1) / winSize
	winLens := make([][5]int, nWins)

	var ctrlBuf, gapsBuf, lensBuf, valsBuf, extraBuf []byte
	var singleAWS *alignWS
	var donatedU32 []uint32

	if nWins == 1 {
		if err := cfg.ctxErr(); err != nil {
			return nil, err
		}
		singleAWS = acquireAlignWS()
		defer func() {
			if singleAWS != nil {
				releaseAlignWS(singleAWS)
			}
		}()
		if err := alignWindowWithWSCtx(cfg.ctx, oldFilt, idx, newFilt, 0, cfg.level, singleAWS); err != nil {
			return nil, err
		}
		winLens[0] = [5]int{len(singleAWS.ctrl), len(singleAWS.gaps), len(singleAWS.lens), len(singleAWS.vals), len(singleAWS.ext)}
		ctrlBuf = singleAWS.ctrl
		gapsBuf = singleAWS.gaps
		lensBuf = singleAWS.lens
		valsBuf = singleAWS.vals
		extraBuf = singleAWS.ext
		donatedU32 = idx.table
		idx = nil
		oldFilt = nil
		newFilt = nil
	} else {
		slabs := make([][]byte, nWins)
		packSlab := func(w int, aws *alignWS) error {
			aws.reset()
			s := w * winSize
			e := min(len(newFilt), s+winSize)
			if err := alignWindowWithWSCtx(cfg.ctx, oldFilt, idx, newFilt[s:e], s, cfg.level, aws); err != nil {
				return err
			}
			cL, gL, lL, vL, eL := len(aws.ctrl), len(aws.gaps), len(aws.lens), len(aws.vals), len(aws.ext)
			winLens[w] = [5]int{cL, gL, lL, vL, eL}
			tot := cL + gL + lL + vL + eL
			if tot > 0 {
				sb := make([]byte, tot)
				o := copy(sb, aws.ctrl)
				o += copy(sb[o:], aws.gaps)
				o += copy(sb[o:], aws.lens)
				o += copy(sb[o:], aws.vals)
				copy(sb[o:], aws.ext)
				slabs[w] = sb
			}
			return nil
		}

		var fe firstErr
		if cfg.workers <= 1 {
			aws := acquireAlignWS()
			for w := range nWins {
				if err := cfg.ctxErr(); err != nil {
					releaseAlignWS(aws)
					return nil, err
				}
				if err := packSlab(w, aws); err != nil {
					releaseAlignWS(aws)
					return nil, err
				}
			}
			releaseAlignWS(aws)
		} else {
			nW := min(cfg.workers, nWins)
			var nextW atomic.Uint32
			var wg sync.WaitGroup
			wg.Add(nW)
			for range nW {
				go func() {
					defer wg.Done()
					aws := acquireAlignWS()
					defer releaseAlignWS(aws)
					for {
						if fe.Failed() {
							return
						}
						if err := cfg.ctxErr(); err != nil {
							fe.Set(err)
							return
						}
						w := int(nextW.Add(1) - 1)
						if w >= nWins {
							return
						}
						if err := packSlab(w, aws); err != nil {
							fe.Set(err)
							return
						}
					}
				}()
			}
			wg.Wait()
			if err := fe.Err(); err != nil {
				return nil, err
			}
		}

		// Recycle idx.table as a u32Arena for stream compression and free filtered buffers immediately.
		donatedU32 = idx.table
		idx = nil
		oldFilt = nil
		newFilt = nil

		var totCtrl, totGaps, totLens, totVals, totExtra int
		for i := range nWins {
			wl := winLens[i]
			totCtrl += wl[0]
			totGaps += wl[1]
			totLens += wl[2]
			totVals += wl[3]
			totExtra += wl[4]
		}
		ctrlBuf = make([]byte, 0, totCtrl)
		gapsBuf = make([]byte, 0, totGaps)
		lensBuf = make([]byte, 0, totLens)
		valsBuf = make([]byte, 0, totVals)
		extraBuf = make([]byte, 0, totExtra)
		for i := range nWins {
			sb := slabs[i]
			slabs[i] = nil
			if len(sb) == 0 {
				continue
			}
			wl := winLens[i]
			o0 := wl[0]
			o1 := o0 + wl[1]
			o2 := o1 + wl[2]
			o3 := o2 + wl[3]
			ctrlBuf = append(ctrlBuf, sb[:o0]...)
			gapsBuf = append(gapsBuf, sb[o0:o1]...)
			lensBuf = append(lensBuf, sb[o1:o2]...)
			valsBuf = append(valsBuf, sb[o2:o3]...)
			extraBuf = append(extraBuf, sb[o3:]...)
		}
		slabs = nil
	}

	if err := cfg.ctxErr(); err != nil {
		return nil, err
	}

	// Compress the 5 streams via a single shared LPT worker pool, recycling donatedU32.
	specs := []rawStreamSpec{
		{data: ctrlBuf, allowBWT: true, allowFilter: false},
		{data: gapsBuf, allowBWT: true, allowFilter: false},
		{data: lensBuf, allowBWT: true, allowFilter: false},
		{data: valsBuf, allowBWT: true, allowFilter: false},
		{data: extraBuf, allowBWT: true, allowFilter: true},
	}
	ctrlBuf, gapsBuf, lensBuf, valsBuf, extraBuf = nil, nil, nil, nil, nil
	comp5, err := compressStreams(specs, cfg.level, cfg.workers, donatedU32, cfg.ctx)
	donatedU32 = nil
	if singleAWS != nil {
		releaseAlignWS(singleAWS)
		singleAWS = nil
	}
	if err != nil {
		return nil, err
	}
	compCtrl, compGaps, compLens, compVals, compExtra := comp5[0], comp5[1], comp5[2], comp5[3], comp5[4]

	var pFlags uint8
	if len(oldSpans) > 0 {
		pFlags |= pFlagOldExe
	}
	if len(newSpans) > 0 {
		pFlags |= pFlagNewExe
	}

	estOut := len(dst) + 64 + nWins*16 + len(compCtrl) + len(compGaps) + len(compLens) + len(compVals) + len(compExtra)
	if cap(dst) < estOut {
		grown := make([]byte, len(dst), estOut)
		copy(grown, dst)
		dst = grown
	}
	out := append(dst, patchMagic...)
	out = append(out, pFlags)
	out = putUvar(out, uint64(oldLen))
	out = putUvar(out, uint64(newLen))
	var crcBuf [8]byte
	binary.LittleEndian.PutUint32(crcBuf[0:4], oldCRC)
	binary.LittleEndian.PutUint32(crcBuf[4:8], newCRC)
	out = append(out, crcBuf[:]...)

	if len(oldSpans) > 0 {
		out = encodeSpans(out, oldSpans)
	}
	if len(newSpans) > 0 {
		out = encodeSpans(out, newSpans)
	}

	out = putUvar(out, uint64(nWins))
	out = putUvar(out, uint64(winSize))
	for i := range nWins {
		wl := winLens[i]
		out = putUvar(out, uint64(wl[0]))
		out = putUvar(out, uint64(wl[1]))
		out = putUvar(out, uint64(wl[2]))
		out = putUvar(out, uint64(wl[3]))
		out = putUvar(out, uint64(wl[4]))
	}
	out = putUvar(out, uint64(len(compCtrl)))
	out = putUvar(out, uint64(len(compGaps)))
	out = putUvar(out, uint64(len(compLens)))
	out = putUvar(out, uint64(len(compVals)))
	out = putUvar(out, uint64(len(compExtra)))
	out = append(out, compCtrl...)
	out = append(out, compGaps...)
	out = append(out, compLens...)
	out = append(out, compVals...)
	out = append(out, compExtra...)
	return out, nil
}

// Patch reconstructs the bit-exact target buffer from old and a ZDP1 patch, verifying both
// old and new Castagnoli CRC-32C digests and appending the result to dst (safe even if dst aliases old or patch).
func Patch(dst, old, patch []byte, opts ...Option) ([]byte, error) {
	cfg := applyOptions(opts)
	if err := cfg.ctxErr(); err != nil {
		return nil, err
	}
	if len(patch) < len(patchMagic)+1+2+8 || string(patch[:len(patchMagic)]) != patchMagic {
		return nil, ErrCorrupt
	}
	if slicesOverlap(dst, old) || slicesOverlap(dst, patch) {
		dst = bytes.Clone(dst)
	}
	pos := len(patchMagic)
	pFlags := patch[pos]
	pos++
	if (pFlags & ^(pFlagIdentical | pFlagEmptyNew | pFlagOldExe | pFlagNewExe)) != 0 {
		return nil, ErrCorrupt
	}

	oldLenU, pos, ok1 := readUvar(patch, pos)
	newLenU, pos, ok2 := readUvar(patch, pos)
	if !ok1 || !ok2 || pos+8 > len(patch) {
		return nil, ErrCorrupt
	}
	if newLenU > uint64(cfg.maxMemory) || oldLenU > uint64(cfg.maxMemory) {
		return nil, ErrLimitExceeded
	}
	if uint64(len(old)) != oldLenU {
		return nil, ErrBaseMismatch
	}
	expOldCRC := binary.LittleEndian.Uint32(patch[pos : pos+4])
	expNewCRC := binary.LittleEndian.Uint32(patch[pos+4 : pos+8])
	pos += 8

	if crc32c(old) != expOldCRC {
		return nil, ErrBaseMismatch
	}

	if (pFlags & pFlagEmptyNew) != 0 {
		if newLenU != 0 || pos != len(patch) {
			return nil, ErrCorrupt
		}
		if dst == nil {
			return []byte{}, nil
		}
		return dst, nil
	}
	if (pFlags & pFlagIdentical) != 0 {
		if newLenU != oldLenU || pos != len(patch) || expNewCRC != expOldCRC {
			return nil, ErrCorrupt
		}
		if dst == nil && len(old) == 0 {
			return []byte{}, nil
		}
		return append(dst, old...), nil
	}

	var oldSpans, newSpans []exe.CodeSpan
	if (pFlags & pFlagOldExe) != 0 {
		var okS bool
		oldSpans, pos, okS = decodeSpans(patch, pos, oldLenU)
		if !okS {
			return nil, ErrCorrupt
		}
	}
	if (pFlags & pFlagNewExe) != 0 {
		var okS bool
		newSpans, pos, okS = decodeSpans(patch, pos, newLenU)
		if !okS {
			return nil, ErrCorrupt
		}
	}

	nWinsU, pos, ok1 := readUvar(patch, pos)
	winSizeU, pos, ok2 := readUvar(patch, pos)
	if !ok1 || !ok2 || nWinsU == 0 || nWinsU > 1<<18 || winSizeU == 0 || winSizeU > 64<<20 {
		return nil, ErrCorrupt
	}
	if (newLenU+winSizeU-1)/winSizeU != nWinsU {
		return nil, ErrCorrupt
	}
	nWins := int(nWinsU)
	winSize := int(winSizeU)
	newLen := int(newLenU)

	type winBounds struct {
		cOff, cLen int
		gOff, gLen int
		lOff, lLen int
		vOff, vLen int
		eOff, eLen int
	}
	wb := make([]winBounds, nWins)
	var totCtrl, totGaps, totLens, totVals, totExtra uint64
	maxStreamBudget := uint64(cfg.maxMemory) * 2
	for i := range nWins {
		cL, p1, okC := readUvar(patch, pos)
		gL, p2, okG := readUvar(patch, p1)
		lL, p3, okL := readUvar(patch, p2)
		vL, p4, okV := readUvar(patch, p3)
		eL, p5, okE := readUvar(patch, p4)
		if !okC || !okG || !okL || !okV || !okE {
			return nil, ErrCorrupt
		}
		wSpan := uint64(min(newLen, (i+1)*winSize) - i*winSize)
		maxCtrlWin := wSpan*12 + 64
		if cL > uint64(cfg.maxMemory) || cL > maxCtrlWin ||
			gL > uint64(cfg.maxMemory) || gL > wSpan*5+32 ||
			lL > uint64(cfg.maxMemory) || lL > wSpan*5+32 ||
			vL > wSpan || eL > wSpan {
			return nil, ErrLimitExceeded
		}
		pos = p5
		wb[i] = winBounds{
			cOff: int(totCtrl), cLen: int(cL),
			gOff: int(totGaps), gLen: int(gL),
			lOff: int(totLens), lLen: int(lL),
			vOff: int(totVals), vLen: int(vL),
			eOff: int(totExtra), eLen: int(eL),
		}
		totCtrl += cL
		totGaps += gL
		totLens += lL
		totVals += vL
		totExtra += eL
		if totCtrl > maxStreamBudget || totGaps > maxStreamBudget-totCtrl ||
			totLens > maxStreamBudget-totCtrl-totGaps ||
			totVals > maxStreamBudget-totCtrl-totGaps-totLens ||
			totExtra > maxStreamBudget-totCtrl-totGaps-totLens-totVals {
			return nil, ErrLimitExceeded
		}
	}

	cCompL, p1, ok1 := readUvar(patch, pos)
	gCompL, p2, ok2 := readUvar(patch, p1)
	lCompL, p3, ok3 := readUvar(patch, p2)
	vCompL, p4, ok4 := readUvar(patch, p3)
	eCompL, p5, ok5 := readUvar(patch, p4)
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 {
		return nil, ErrCorrupt
	}
	pos = p5
	remPatch := uint64(len(patch) - pos)
	if cCompL > remPatch || gCompL > remPatch-cCompL || lCompL > remPatch-cCompL-gCompL ||
		vCompL > remPatch-cCompL-gCompL-lCompL || eCompL != remPatch-cCompL-gCompL-lCompL-vCompL {
		return nil, ErrCorrupt
	}
	cSlice := patch[pos : pos+int(cCompL)]
	pos += int(cCompL)
	gSlice := patch[pos : pos+int(gCompL)]
	pos += int(gCompL)
	lSlice := patch[pos : pos+int(lCompL)]
	pos += int(lCompL)
	vSlice := patch[pos : pos+int(vCompL)]
	pos += int(vCompL)
	eSlice := patch[pos : pos+int(eCompL)]

	if err := cfg.ctxErr(); err != nil {
		return nil, err
	}

	decSpecs := []compStreamSpec{
		{src: cSlice, expectedTotal: int(totCtrl)},
		{src: gSlice, expectedTotal: int(totGaps)},
		{src: lSlice, expectedTotal: int(totLens)},
		{src: vSlice, expectedTotal: int(totVals)},
		{src: eSlice, expectedTotal: int(totExtra)},
	}
	var ctrlBuf, gapsBuf, lensBuf, valsBuf, extraBuf []byte
	oldFilt := old
	if cfg.workers <= 1 || len(oldSpans) == 0 {
		dec5, err := decompressStreams(decSpecs, cfg.maxMemory, cfg.workers, cfg.ctx)
		if err != nil {
			return nil, err
		}
		ctrlBuf, gapsBuf, lensBuf, valsBuf, extraBuf = dec5[0], dec5[1], dec5[2], dec5[3], dec5[4]
		if len(oldSpans) > 0 {
			oldFilt = make([]byte, len(old))
			copy(oldFilt, old)
			exe.FilterForward(oldFilt, oldSpans)
		}
	} else {
		var dec5 [][]byte
		var decErr error
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			dec5, decErr = decompressStreams(decSpecs, cfg.maxMemory, cfg.workers, cfg.ctx)
		}()
		go func() {
			defer wg.Done()
			buf := make([]byte, len(old))
			copy(buf, old)
			exe.FilterForward(buf, oldSpans)
			oldFilt = buf
		}()
		wg.Wait()
		if decErr != nil {
			return nil, decErr
		}
		ctrlBuf, gapsBuf, lensBuf, valsBuf, extraBuf = dec5[0], dec5[1], dec5[2], dec5[3], dec5[4]
	}

	baseOff := len(dst)
	var out []byte
	if cap(dst)-baseOff >= newLen {
		out = dst[:baseOff+newLen]
	} else {
		out = make([]byte, baseOff+newLen)
		copy(out, dst)
	}
	newBuf := out[baseOff : baseOff+newLen]

	var fe firstErr

	applyWin := func(w int) {
		b := wb[w]
		wStart := w * winSize
		wEnd := min(newLen, wStart+winSize)
		wSlice := newBuf[wStart:wEnd]
		wLen := len(wSlice)

		ctrl := ctrlBuf[b.cOff : b.cOff+b.cLen]
		gapsSlice := gapsBuf[b.gOff : b.gOff+b.gLen]
		lensSlice := lensBuf[b.lOff : b.lOff+b.lLen]
		vals := valsBuf[b.vOff : b.vOff+b.vLen]
		extra := extraBuf[b.eOff : b.eOff+b.eLen]
		gp, lp, cp, vp, ep := 0, 0, 0, 0, 0
		newCur := 0
		oldCur := 0

		for cp < len(ctrl) {
			var addLenU, extLenU, numResU, seekU uint64
			if cp+4 <= len(ctrl) && (ctrl[cp]|ctrl[cp+1]|ctrl[cp+2]|ctrl[cp+3]) < 0x80 {
				addLenU = uint64(ctrl[cp])
				extLenU = uint64(ctrl[cp+1])
				numResU = uint64(ctrl[cp+2])
				seekU = uint64(ctrl[cp+3])
				cp += 4
			} else {
				var cp1, cp2, cp3, cp4 int
				var ok1, ok2, ok3, ok4 bool
				addLenU, cp1, ok1 = readUvar(ctrl, cp)
				extLenU, cp2, ok2 = readUvar(ctrl, cp1)
				numResU, cp3, ok3 = readUvar(ctrl, cp2)
				seekU, cp4, ok4 = readUvar(ctrl, cp3)
				if !ok1 || !ok2 || !ok3 || !ok4 {
					fe.Set(ErrCorrupt)
					return
				}
				cp = cp4
			}
			if addLenU > uint64(wLen-newCur) || extLenU > uint64(wLen-newCur-int(addLenU)) {
				fe.Set(ErrCorrupt)
				return
			}
			addLen := int(addLenU)
			extLen := int(extLenU)
			seekDelta := zigZagDecode(seekU)

			if addLen == 0 {
				if extLen == 0 || numResU != 0 || seekDelta != 0 {
					fe.Set(ErrCorrupt)
					return
				}
			} else {
				if numResU > uint64(addLen) || addLen > len(oldFilt) {
					fe.Set(ErrCorrupt)
					return
				}
				// Overflow-free bounds check on oldCur + seekDelta in [0, len(oldFilt) - addLen].
				maxStart := int64(len(oldFilt) - addLen)
				if seekDelta < -int64(oldCur) || seekDelta > maxStart-int64(oldCur) {
					fe.Set(ErrCorrupt)
					return
				}
				numRes := int(numResU)
				oldPos := int(int64(oldCur) + seekDelta)
				dstSpan := wSlice[newCur : newCur+addLen]
				copy(dstSpan, oldFilt[oldPos:oldPos+addLen])
				resCur := 0
				for range numRes {
					var gapU, rLenU uint64
					if gp < len(gapsSlice) && gapsSlice[gp] < 0x80 {
						gapU = uint64(gapsSlice[gp])
						gp++
					} else {
						var okG bool
						gapU, gp, okG = readUvar(gapsSlice, gp)
						if !okG {
							fe.Set(ErrCorrupt)
							return
						}
					}
					if lp < len(lensSlice) && lensSlice[lp] < 0x80 {
						rLenU = uint64(lensSlice[lp])
						lp++
					} else {
						var okR bool
						rLenU, lp, okR = readUvar(lensSlice, lp)
						if !okR {
							fe.Set(ErrCorrupt)
							return
						}
					}
					if gapU > uint64(addLen-resCur) || rLenU == 0 || rLenU > uint64(addLen-resCur-int(gapU)) {
						fe.Set(ErrCorrupt)
						return
					}
					resCur += int(gapU)
					rLen := int(rLenU)
					if rLen > len(vals)-vp {
						fe.Set(ErrCorrupt)
						return
					}
					dSub := dstSpan[resCur : resCur+rLen]
					vSub := vals[vp : vp+rLen]
					k := 0
					for ; k+8 <= rLen; k += 8 {
						dv := binary.LittleEndian.Uint64(dSub[k:])
						vv := binary.LittleEndian.Uint64(vSub[k:])
						binary.LittleEndian.PutUint64(dSub[k:], addBytesSWAR64(dv, vv))
					}
					for ; k < rLen; k++ {
						dSub[k] += vSub[k]
					}
					resCur += rLen
					vp += rLen
				}
				oldCur = oldPos + addLen
				newCur += addLen
			}

			if extLen > 0 {
				if extLen > len(extra)-ep {
					fe.Set(ErrCorrupt)
					return
				}
				copy(wSlice[newCur:newCur+extLen], extra[ep:ep+extLen])
				ep += extLen
				newCur += extLen
			}
		}

		if newCur != wLen || gp != len(gapsSlice) || lp != len(lensSlice) || vp != len(vals) || ep != len(extra) {
			fe.Set(ErrCorrupt)
			return
		}
	}

	if nWins == 1 || cfg.workers <= 1 {
		for w := range nWins {
			if err := cfg.ctxErr(); err != nil {
				return nil, err
			}
			applyWin(w)
			if err := fe.Err(); err != nil {
				return nil, err
			}
		}
	} else {
		nW := min(cfg.workers, nWins)
		var nextW atomic.Uint32
		var wg sync.WaitGroup
		wg.Add(nW)
		for range nW {
			go func() {
				defer wg.Done()
				for {
					if fe.Failed() {
						return
					}
					if err := cfg.ctxErr(); err != nil {
						fe.Set(err)
						return
					}
					w := int(nextW.Add(1) - 1)
					if w >= nWins {
						return
					}
					applyWin(w)
				}
			}()
		}
		wg.Wait()
		if err := fe.Err(); err != nil {
			return nil, err
		}
	}

	ctrlBuf, gapsBuf, lensBuf, valsBuf, extraBuf = nil, nil, nil, nil, nil
	oldFilt = nil

	if len(newSpans) > 0 {
		exe.FilterInverse(newBuf, newSpans)
	}
	if crc32c(newBuf) != expNewCRC {
		return nil, ErrChecksum
	}
	return out, nil
}
