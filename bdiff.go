// Single-file binary delta engine (ZDP1):
//   - Sampled bijective ARM64 (B/BL/ADRP) and x86-64 (E8/E9) branch target filtering
//   - 8-partition parallel 12-byte open-addressed hash anchor index + +-32 KiB 2-way 6-byte L2 table
//   - Percival-style SWAR 8-byte zero-count scoring (equalBytes64) across shifted pointer tables
//   - Multi-core 5-stream sparse residual decomposition (ctrl, gaps, lens, vals, extra)
package zd

import (
	"bytes"
	"encoding/binary"
	"math/bits"
	"sync"

	"github.com/townsendmerino/zd/internal/exe"
)

const (
	patchMagic = "ZDP1\x00\x01"

	pFlagIdentical uint8 = 1 << 0
	pFlagEmptyNew  uint8 = 1 << 1
	pFlagOldExe    uint8 = 1 << 2
	pFlagNewExe    uint8 = 1 << 3
	pFlagDenseDiff uint8 = 1 << 4 // Dense bytewise residual stream raced at -3 when tighter than sparse

	winSizeFast = 1 << 20
	winSizeHigh = 2 << 20
)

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
	table    []uint32 // numBuckets * slots entries; each entry = 1-based sample index (pos/step + 1)
	cnts     []uint8
	bBits    uint
	shift    uint
	slotMask uint32
	slotBits uint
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

	samples := (n - 12) / step
	if samples < 16 {
		samples = 16
	}
	slots := 1 << slotBits
	targetBuckets := max(256, samples/slots)
	bBits := uint(min(23, max(8, bits.Len(uint(targetBuckets)))))
	numBuckets := 1 << bBits
	shift := 64 - bBits

	idx := &oldIndex{
		table:    make([]uint32, numBuckets<<slotBits),
		cnts:     make([]uint8, numBuckets),
		bBits:    bBits,
		shift:    shift,
		slotMask: uint32(slots - 1),
		slotBits: slotBits,
		step:     step,
	}

	limit := n - 12
	const shardBytes = 2 << 20
	numShards := (limit + shardBytes) / shardBytes
	if numShards <= 1 || workers <= 1 || n < 512<<10 {
		slotMask := uint8(slots - 1)
		for pos := 0; pos <= limit; pos += step {
			u8 := binary.LittleEndian.Uint64(old[pos:])
			u4 := binary.LittleEndian.Uint32(old[pos+8:])
			bkt := uint32(hash12(u8, u4) >> shift)
			c := idx.cnts[bkt]
			idx.table[(bkt<<slotBits)|uint32(c&slotMask)] = uint32(pos/step + 1)
			idx.cnts[bkt] = c + 1
		}
		return idx
	}

	const numParts = 8
	const partBits = 3
	localBits := bBits - partBits
	localMask := uint32((1 << localBits) - 1)

	type shardPart struct {
		entries [numParts][]uint64
	}
	shards := make([]shardPart, numShards)

	scanShard := func(s int) {
		a := ((s * shardBytes) + step - 1) / step * step
		b := min(limit+1, (s+1)*shardBytes)
		est := ((b - a) / (step * numParts)) + 16
		sp := &shards[s]
		for p := range numParts {
			sp.entries[p] = make([]uint64, 0, est)
		}
		for pos := a; pos < b; pos += step {
			u8 := binary.LittleEndian.Uint64(old[pos:])
			u4 := binary.LittleEndian.Uint32(old[pos+8:])
			bkt := uint32(hash12(u8, u4) >> shift)
			part := bkt >> localBits
			val := (uint64(bkt&localMask) << 32) | uint64(pos/step+1)
			sp.entries[part] = append(sp.entries[part], val)
		}
	}

	nW := min(workers, numShards)
	ch := make(chan int, numShards)
	for s := range numShards {
		ch <- s
	}
	close(ch)
	var wg sync.WaitGroup
	wg.Add(nW)
	for range nW {
		go func() {
			defer wg.Done()
			for s := range ch {
				scanShard(s)
			}
		}()
	}
	wg.Wait()

	scatterPart := func(p int) {
		bBase := uint32(p) << localBits
		slotMask := uint8(slots - 1)
		for s := range numShards {
			for _, v := range shards[s].entries[p] {
				bkt := bBase + uint32(v>>32)
				c := idx.cnts[bkt]
				idx.table[(bkt<<slotBits)|uint32(c&slotMask)] = uint32(v)
				idx.cnts[bkt] = c + 1
			}
		}
	}

	nWP := min(workers, numParts)
	pCh := make(chan int, numParts)
	for p := range numParts {
		pCh <- p
	}
	close(pCh)
	wg.Add(nWP)
	for range nWP {
		go func() {
			defer wg.Done()
			for p := range pCh {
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
	tab       [localH6Buckets][2]int32
	winCenter int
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
	lh.inited = true
	lh.winCenter = center
	for i := range lh.tab {
		lh.tab[i] = [2]int32{-1, -1}
	}
	lo := max(0, center-32768)
	hi := min(len(old)-8, center+32768)
	for p := lo; p <= hi; p++ {
		h := hash6Local(binary.LittleEndian.Uint64(old[p:])) & localH6Mask
		lh.tab[h][1] = lh.tab[h][0]
		lh.tab[h][0] = int32(p)
	}
}

func (idx *oldIndex) findSeed(old, win []byte, scan int, expectedOld int, level int, lh *localHash4) (bestPos int, bestLen int) {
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

	// 2. Global 12-byte anchor lookup across entire old buffer.
	if rem >= 12 && len(idx.table) > 0 {
		u8 := binary.LittleEndian.Uint64(win[scan:])
		u4 := binary.LittleEndian.Uint32(win[scan+8:])
		bkt := uint32(hash12(u8, u4) >> idx.shift)
		cnt := int(idx.cnts[bkt])
		slots := int(idx.slotMask + 1)
		if cnt > slots {
			cnt = slots
		}
		base := bkt << idx.slotBits
		for i := range cnt {
			s1 := idx.table[base+uint32(i)]
			if s1 == 0 {
				continue
			}
			cand := int(s1-1) * idx.step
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
	if bestLen < 12 && level >= LevelDefault && rem >= 8 && len(old) >= 8 {
		lh.ensureAround(old, expectedOld)
		u8 := binary.LittleEndian.Uint64(win[scan:])
		u6 := u8 & 0xFFFFFFFFFFFF
		pair := lh.tab[hash6Local(u8)&localH6Mask]
		for _, c32 := range pair {
			cand := int(c32)
			if cand >= 0 && cand+8 <= len(old) && (binary.LittleEndian.Uint64(old[cand:])&0xFFFFFFFFFFFF) == u6 {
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

// probeFilterWin samples up to 4 executable windows across newSpans, aligns each window to old
// via a fast 12-byte anchor index on non-branch instructions, and returns true iff FilterForward
// yields strictly more matching bytes than raw PC-relative instructions.
func probeFilterWin(oldRaw, newRaw, oldFilt, newFilt []byte, newSpans []exe.CodeSpan) bool {
	// Find largest executable span in newSpans.
	bestSp := newSpans[0]
	for _, sp := range newSpans[1:] {
		if sp.Size > bestSp.Size {
			bestSp = sp
		}
	}
	if bestSp.Size < 16384 || len(oldRaw) < 16384 {
		return true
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
		return true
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
	resGaps []byte
	resLens []byte
	resMeta []byte // used by tree.go single-file mode
	resVals []byte
	dense   []byte
	extra   []byte
}

// extractSparseResiduals compares oldSlice and newSlice, encoding homogeneous gap and length
// streams (all zeroGaps followed by all runLens within the block) so BWT/runs compresses stride patterns tightly.
func extractSparseResiduals(oldSlice, newSlice []byte, resGaps, resLens, resVals []byte) ([]byte, []byte, []byte, uint32) {
	n := len(newSlice)
	var runs uint32
	pos := 0
	lastEnd := 0

	for pos < n {
		for pos+8 <= n && binary.LittleEndian.Uint64(oldSlice[pos:]) == binary.LittleEndian.Uint64(newSlice[pos:]) {
			pos += 8
		}
		for pos < n && oldSlice[pos] == newSlice[pos] {
			pos++
		}
		if pos >= n {
			break
		}
		runStart := pos
		pos++
		for pos < n {
			if oldSlice[pos] != newSlice[pos] {
				pos++
				continue
			}
			zStart := pos
			for pos < n && pos-zStart < 3 && oldSlice[pos] == newSlice[pos] {
				pos++
			}
			if pos-zStart >= 3 || pos == n {
				pos = zStart
				break
			}
		}
		runLen := pos - runStart
		zeroGap := runStart - lastEnd
		resGaps = putUvar(resGaps, uint64(zeroGap))
		resLens = putUvar(resLens, uint64(runLen))
		for k := range runLen {
			resVals = append(resVals, newSlice[runStart+k]-oldSlice[runStart+k])
		}
		runs++
		lastEnd = pos
	}
	return resGaps, resLens, resVals, runs
}

func alignWindow(oldFilt []byte, idx *oldIndex, win []byte, wStart int, level int) winResult {
	wLen := len(win)
	var out winResult
	if wLen == 0 {
		return out
	}
	if len(oldFilt) == 0 {
		out.ctrl = putUvar(out.ctrl, 0)
		out.ctrl = putUvar(out.ctrl, uint64(wLen))
		out.ctrl = putUvar(out.ctrl, 0)
		out.ctrl = putUvar(out.ctrl, 0)
		out.extra = append(out.extra, win...)
		return out
	}

	var lh localHash4
	lastscan := 0
	lastpos := min(wStart, len(oldFilt)-1)
	if p0, ml0 := idx.findSeed(oldFilt, win, 0, lastpos, level, &lh); ml0 >= 8 {
		lastpos = p0
	}
	lastoffset := lastpos
	curOldCursor := 0
	var gapsTmp, lensTmp []byte

	emitStep := func(addOldPos, addNewPos, addLen, extraLen int) {
		var seekDelta int64
		var numRes uint32
		if addLen > 0 {
			seekDelta = int64(addOldPos - curOldCursor)
			gapsTmp, lensTmp, out.resVals, numRes = extractSparseResiduals(
				oldFilt[addOldPos:addOldPos+addLen],
				win[addNewPos:addNewPos+addLen],
				gapsTmp, lensTmp, out.resVals,
			)
			curOldCursor = addOldPos + addLen
		}
		out.ctrl = putUvar(out.ctrl, uint64(addLen))
		out.ctrl = putUvar(out.ctrl, uint64(extraLen))
		out.ctrl = putUvar(out.ctrl, uint64(numRes))
		out.ctrl = putUvar(out.ctrl, zigZagEncode(seekDelta))
		if extraLen > 0 {
			eStart := addNewPos + addLen
			out.extra = append(out.extra, win[eStart:eStart+extraLen]...)
		}
	}

	scan := 0
	pos := lastpos
	matchLenCur := 0

	for scan < wLen {
		oldscore := 0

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
		if scan >= wLen {
			lenf := extendForward(oldFilt, win, lastpos, lastscan, wLen-lastscan)
			extraLen := (wLen - lastscan) - lenf
			emitStep(lastpos, lastscan, lenf, extraLen)
			break
		}

		scsc := scan
		missStart := scan
		for scan < wLen {
			pos, matchLenCur = idx.findSeed(oldFilt, win, scan, scan+lastoffset, level, &lh)

			// At LevelFast (-1), scan advances by 4 bytes, so check phase offsets 1..3 if needed.
			// At -2/-3, scan advances by 1 byte on misses and visits all phases mod step naturally.
			if level == LevelFast && matchLenCur < 12 && idx.step > 1 {
				maxPhase := min(3, wLen-scan-12)
				for r := 1; r <= maxPhase; r++ {
					p2, ml2 := idx.findSeed(oldFilt, win, scan+r, scan+r+lastoffset, level, &lh)
					if ml2 >= 12 {
						back := backMatchBytes(oldFilt, win, p2, scan+r, r)
						if back == r {
							pos = p2 - r
							matchLenCur = ml2 + r
							break
						}
						oldscore += countMatchesAtOffset(oldFilt, win, scsc, scan+r, lastoffset)
						for k := range r {
							if off := scan + k + lastoffset; off >= 0 && off < len(oldFilt) && oldFilt[off] == win[scan+k] {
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
			if level == LevelFast && matchLenCur < 4 {
				stride = 4
			} else if scan-missStart > 256 && matchLenCur < 4 {
				// Adaptive stride across large completely-new unmatchable regions.
				stride = min(idx.step, 1+((scan-missStart)>>9))
			}
			stride = min(stride, wLen-scan)
			for range stride {
				if off := scan + lastoffset; off >= 0 && off < len(oldFilt) && oldFilt[off] == win[scan] {
					oldscore--
				}
				scan++
			}
		}

		if matchLenCur != oldscore || scan == wLen {
			maxSpan := scan - lastscan
			lenf := extendForward(oldFilt, win, lastpos, lastscan, maxSpan)
			lenb := 0
			if scan < wLen {
				lenb = extendBackward(oldFilt, win, pos, scan, maxSpan)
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
					if s > bestS {
						bestS = s
						lens = i + 1
					}
				}
				lenf += lens - overlap
				lenb -= lens
			}
			extraLen := (scan - lenb) - (lastscan + lenf)
			emitStep(lastpos, lastscan, lenf, extraLen)

			lastscan = scan - lenb
			lastpos = pos - lenb
			lastoffset = lastpos - lastscan
		}
	}

	// Pack homogeneous [gapsLen uvarint][gapsTmp...][lensTmp...] into out.resMeta, and expose separate slices for global pooling.
	out.resGaps = gapsTmp
	out.resLens = lensTmp
	if len(gapsTmp) > 0 || len(lensTmp) > 0 {
		out.resMeta = make([]byte, 0, 10+len(gapsTmp)+len(lensTmp))
		out.resMeta = putUvar(out.resMeta, uint64(len(gapsTmp)))
		out.resMeta = append(out.resMeta, gapsTmp...)
		out.resMeta = append(out.resMeta, lensTmp...)
	}
	return out
}

// Diff computes a compact, executable-aware binary patch transforming old into new,
// appending the encoded patch to dst.
func Diff(dst, old, new []byte, opts ...Option) ([]byte, error) {
	cfg := applyOptions(opts)
	if int64(len(old))+int64(len(new)) > cfg.maxMemory*2 {
		return nil, ErrLimitExceeded
	}
	if err := cfg.ctxErr(); err != nil {
		return nil, err
	}

	oldCRC := crc32c(old)
	newCRC := crc32c(new)

	if len(new) == 0 {
		out := append(dst, patchMagic...)
		out = append(out, pFlagEmptyNew)
		out = putUvar(out, uint64(len(old)))
		out = putUvar(out, 0)
		var crcBuf [8]byte
		binary.LittleEndian.PutUint32(crcBuf[0:4], oldCRC)
		binary.LittleEndian.PutUint32(crcBuf[4:8], newCRC)
		return append(out, crcBuf[:]...), nil
	}

	if len(old) == len(new) && oldCRC == newCRC && bytes.Equal(old, new) {
		out := append(dst, patchMagic...)
		out = append(out, pFlagIdentical)
		out = putUvar(out, uint64(len(old)))
		out = putUvar(out, uint64(len(new)))
		var crcBuf [8]byte
		binary.LittleEndian.PutUint32(crcBuf[0:4], oldCRC)
		binary.LittleEndian.PutUint32(crcBuf[4:8], newCRC)
		return append(out, crcBuf[:]...), nil
	}

	// Detect & apply bijective ARM64 / x86-64 branch target filtering in parallel when applicable.
	var oldSpans, newSpans []exe.CodeSpan
	oldFilt := old
	newFilt := new

	if len(old) >= 64 && len(new) >= 64 {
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
			var ob, nb []byte
			wg.Add(2)
			go func() {
				defer wg.Done()
				ob = make([]byte, len(old))
				copy(ob, old)
				exe.FilterForward(ob, oldSpans)
			}()
			go func() {
				defer wg.Done()
				nb = make([]byte, len(new))
				copy(nb, new)
				exe.FilterForward(nb, newSpans)
			}()
			wg.Wait()

			// Keep EXE branch filtering only when it reduces residual byte differences vs raw PC-relative code
			// (rigid section shifts preserve intra-module PC-relative calls in raw form!).
			if probeFilterWin(old, new, ob, nb, newSpans) {
				oldFilt = ob
				newFilt = nb
			} else {
				oldSpans = nil
				newSpans = nil
			}
		} else {
			oldSpans = nil
			newSpans = nil
		}
	}

	idx := buildOldIndex(oldFilt, cfg.level, cfg.workers)

	winSize := winSizeHigh
	if cfg.level == LevelFast {
		winSize = winSizeFast
	}
	nWins := (len(newFilt) + winSize - 1) / winSize
	wins := make([]winResult, nWins)

	if nWins == 1 || cfg.workers <= 1 {
		for w := range nWins {
			if err := cfg.ctxErr(); err != nil {
				return nil, err
			}
			s := w * winSize
			e := min(len(newFilt), s+winSize)
			wins[w] = alignWindow(oldFilt, idx, newFilt[s:e], s, cfg.level)
		}
	} else {
		nW := min(cfg.workers, nWins)
		ch := make(chan int, nWins)
		for w := range nWins {
			ch <- w
		}
		close(ch)
		var wg sync.WaitGroup
		wg.Add(nW)
		for range nW {
			go func() {
				defer wg.Done()
				for w := range ch {
					if cfg.ctxErr() != nil {
						return
					}
					s := w * winSize
					e := min(len(newFilt), s+winSize)
					wins[w] = alignWindow(oldFilt, idx, newFilt[s:e], s, cfg.level)
				}
			}()
		}
		wg.Wait()
		if err := cfg.ctxErr(); err != nil {
			return nil, err
		}
	}

	// Concatenate the 5 typed delta streams globally across windows so entropy models share global statistics.
	var totCtrl, totGaps, totLens, totVals, totExtra int
	for i := range wins {
		totCtrl += len(wins[i].ctrl)
		totGaps += len(wins[i].resGaps)
		totLens += len(wins[i].resLens)
		totVals += len(wins[i].resVals)
		totExtra += len(wins[i].extra)
	}
	ctrlBuf := make([]byte, 0, totCtrl)
	gapsBuf := make([]byte, 0, totGaps)
	lensBuf := make([]byte, 0, totLens)
	valsBuf := make([]byte, 0, totVals)
	extraBuf := make([]byte, 0, totExtra)
	for i := range wins {
		ctrlBuf = append(ctrlBuf, wins[i].ctrl...)
		gapsBuf = append(gapsBuf, wins[i].resGaps...)
		lensBuf = append(lensBuf, wins[i].resLens...)
		valsBuf = append(valsBuf, wins[i].resVals...)
		extraBuf = append(extraBuf, wins[i].extra...)
	}

	// Compress the 5 streams concurrently across workers.
	var compCtrl, compGaps, compLens, compVals, compExtra []byte
	subWorkers := max(1, cfg.workers/2)
	if cfg.workers <= 1 {
		compCtrl = compressStream(ctrlBuf, cfg.level, true, false, 1)
		compGaps = compressStream(gapsBuf, cfg.level, true, false, 1)
		compLens = compressStream(lensBuf, cfg.level, true, false, 1)
		compVals = compressStream(valsBuf, cfg.level, true, false, 1)
		compExtra = compressStream(extraBuf, cfg.level, true, true, 1)
	} else {
		var wg sync.WaitGroup
		wg.Add(5)
		go func() { defer wg.Done(); compCtrl = compressStream(ctrlBuf, cfg.level, true, false, subWorkers) }()
		go func() { defer wg.Done(); compGaps = compressStream(gapsBuf, cfg.level, true, false, subWorkers) }()
		go func() { defer wg.Done(); compLens = compressStream(lensBuf, cfg.level, true, false, subWorkers) }()
		go func() { defer wg.Done(); compVals = compressStream(valsBuf, cfg.level, true, false, subWorkers) }()
		go func() { defer wg.Done(); compExtra = compressStream(extraBuf, cfg.level, true, true, subWorkers) }()
		wg.Wait()
	}

	var pFlags uint8
	if len(oldSpans) > 0 {
		pFlags |= pFlagOldExe
	}
	if len(newSpans) > 0 {
		pFlags |= pFlagNewExe
	}

	out := append(dst, patchMagic...)
	out = append(out, pFlags)
	out = putUvar(out, uint64(len(old)))
	out = putUvar(out, uint64(len(new)))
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
	for i := range wins {
		out = putUvar(out, uint64(len(wins[i].ctrl)))
		out = putUvar(out, uint64(len(wins[i].resGaps)))
		out = putUvar(out, uint64(len(wins[i].resLens)))
		out = putUvar(out, uint64(len(wins[i].resVals)))
		out = putUvar(out, uint64(len(wins[i].extra)))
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

// Patch reconstructs the bit-exact target buffer from old and patch, verifying both
// old and new Castagnoli CRC-32C digests and appending the result to dst.
func Patch(dst, old, patch []byte, opts ...Option) ([]byte, error) {
	cfg := applyOptions(opts)
	if len(patch) < len(patchMagic)+1+2+8 || string(patch[:len(patchMagic)]) != patchMagic {
		return nil, ErrCorrupt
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
	if newLenU > uint64(cfg.maxMemory) || oldLenU > uint64(cfg.maxMemory)*2 {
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
		if cL > uint64(cfg.maxMemory) || gL > uint64(cfg.maxMemory) || lL > uint64(cfg.maxMemory) ||
			vL > uint64(newLen) || eL > uint64(newLen) {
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

	var ctrlBuf, gapsBuf, lensBuf, valsBuf, extraBuf []byte
	oldFilt := old
	if cfg.workers <= 1 {
		var err error
		if ctrlBuf, _, err = decompressStream(cSlice, 0, int(totCtrl), cfg.maxMemory, 1); err != nil {
			return nil, err
		}
		if gapsBuf, _, err = decompressStream(gSlice, 0, int(totGaps), cfg.maxMemory, 1); err != nil {
			return nil, err
		}
		if lensBuf, _, err = decompressStream(lSlice, 0, int(totLens), cfg.maxMemory, 1); err != nil {
			return nil, err
		}
		if valsBuf, _, err = decompressStream(vSlice, 0, int(totVals), cfg.maxMemory, 1); err != nil {
			return nil, err
		}
		if extraBuf, _, err = decompressStream(eSlice, 0, int(totExtra), cfg.maxMemory, 1); err != nil {
			return nil, err
		}
		if len(oldSpans) > 0 {
			oldFilt = make([]byte, len(old))
			copy(oldFilt, old)
			exe.FilterForward(oldFilt, oldSpans)
		}
	} else {
		subW := max(1, cfg.workers/2)
		var errs [5]error
		var wg sync.WaitGroup
		wg.Add(6)
		go func() {
			defer wg.Done()
			ctrlBuf, _, errs[0] = decompressStream(cSlice, 0, int(totCtrl), cfg.maxMemory, subW)
		}()
		go func() {
			defer wg.Done()
			gapsBuf, _, errs[1] = decompressStream(gSlice, 0, int(totGaps), cfg.maxMemory, subW)
		}()
		go func() {
			defer wg.Done()
			lensBuf, _, errs[2] = decompressStream(lSlice, 0, int(totLens), cfg.maxMemory, subW)
		}()
		go func() {
			defer wg.Done()
			valsBuf, _, errs[3] = decompressStream(vSlice, 0, int(totVals), cfg.maxMemory, subW)
		}()
		go func() {
			defer wg.Done()
			extraBuf, _, errs[4] = decompressStream(eSlice, 0, int(totExtra), cfg.maxMemory, subW)
		}()
		go func() {
			defer wg.Done()
			if len(oldSpans) > 0 {
				buf := make([]byte, len(old))
				copy(buf, old)
				exe.FilterForward(buf, oldSpans)
				oldFilt = buf
			}
		}()
		wg.Wait()
		for _, e := range errs {
			if e != nil {
				return nil, e
			}
		}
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
			addLenU, cp1, ok1 := readUvar(ctrl, cp)
			extLenU, cp2, ok2 := readUvar(ctrl, cp1)
			numResU, cp3, ok3 := readUvar(ctrl, cp2)
			seekU, cp4, ok4 := readUvar(ctrl, cp3)
			if !ok1 || !ok2 || !ok3 || !ok4 {
				fe.Set(ErrCorrupt)
				return
			}
			cp = cp4
			if addLenU > uint64(wLen-newCur) || extLenU > uint64(wLen-newCur-int(addLenU)) {
				fe.Set(ErrCorrupt)
				return
			}
			addLen := int(addLenU)
			extLen := int(extLenU)
			seekDelta := zigZagDecode(seekU)

			if addLen == 0 {
				if numResU != 0 || seekDelta != 0 {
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
					gapU, gp1, okG := readUvar(gapsSlice, gp)
					rLenU, lp1, okR := readUvar(lensSlice, lp)
					if !okG || !okR {
						fe.Set(ErrCorrupt)
						return
					}
					gp = gp1
					lp = lp1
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
					for k := range rLen {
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
			applyWin(w)
			if err := fe.Err(); err != nil {
				return nil, err
			}
		}
	} else {
		nW := min(cfg.workers, nWins)
		ch := make(chan int, nWins)
		for w := range nWins {
			ch <- w
		}
		close(ch)
		var wg sync.WaitGroup
		wg.Add(nW)
		for range nW {
			go func() {
				defer wg.Done()
				for w := range ch {
					if fe.Failed() {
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

	if len(newSpans) > 0 {
		exe.FilterInverse(newBuf, newSpans)
	}
	if crc32c(newBuf) != expNewCRC {
		return nil, ErrChecksum
	}
	return out, nil
}
