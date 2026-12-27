// Solid multi-file directory delta bundles (ZDD1):
//   - Sorted path/metadata manifest with SHA-256-128 base-tree verification and 0-byte cross-tree cloning
//   - FastCDC chunk-overlap similarity auto-pairing for relocated + modified files
//   - Solid tree-wide sparse binary residuals and separated text/binary literal streams
package zd

import (
	"crypto/sha256"
	"encoding/binary"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/townsendmerino/zd/internal/exe"
)

const (
	dirPatchMagic = "ZDD1\x00\x01"

	dEntryDir     uint8 = 0
	dEntryEmpty   uint8 = 1
	dEntrySameIdx uint8 = 2
	dEntryClone   uint8 = 3
	dEntryDelta   uint8 = 4
	dEntryNewT    uint8 = 5
	dEntryNewB    uint8 = 6

	dDeltaOldExe uint8 = 1 << 0
	dDeltaNewExe uint8 = 1 << 1
	dDeltaTextEx uint8 = 1 << 2
)

type fileDigestKey struct {
	size   uint64
	crc    uint32
	digest [16]byte
}

func computeBaseTreeDigest(entries []treeEntry) [16]byte {
	h := sha256.New()
	var buf [16]byte
	for i := range entries {
		e := &entries[i]
		binary.LittleEndian.PutUint32(buf[0:4], uint32(len(e.Path)))
		binary.LittleEndian.PutUint32(buf[4:8], uint32(e.Mode))
		binary.LittleEndian.PutUint64(buf[8:16], e.Size)
		_, _ = h.Write(buf[:])
		_, _ = h.Write([]byte(e.Path))
	}
	var out [16]byte
	copy(out[:], h.Sum(nil)[:16])
	return out
}

func computeReferencedBaseDigest(referenced []bool, crcs []uint32) [16]byte {
	h := sha256.New()
	var buf [8]byte
	for oi, used := range referenced {
		if !used {
			continue
		}
		binary.LittleEndian.PutUint32(buf[0:4], uint32(oi))
		binary.LittleEndian.PutUint32(buf[4:8], crcs[oi])
		_, _ = h.Write(buf[:])
	}
	var out [16]byte
	copy(out[:], h.Sum(nil)[:16])
	return out
}

// DiffDir computes a solid ZDD1 directory delta bundle transforming oldDir into newDir,
// automatically pairing renamed, copied, and relocated+edited files across the directory tree.
func DiffDir(oldDir, newDir string, opts ...Option) ([]byte, error) {
	cfg := applyOptions(opts)
	if err := cfg.ctxErr(); err != nil {
		return nil, err
	}

	var oldEntries, newEntries []treeEntry
	var oldCDC11 [][][16]byte
	var errOld, errNew error
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); oldEntries, oldCDC11, errOld = scanTreeOpt(oldDir, false, 11, cfg) }()
	go func() { defer wg.Done(); newEntries, errNew = scanTree(newDir, false, cfg) }()
	wg.Wait()
	if errOld != nil {
		return nil, errOld
	}
	if errNew != nil {
		return nil, errNew
	}
	if err := cfg.ctxErr(); err != nil {
		return nil, err
	}

	var totOld, totNew uint64
	for i := range oldEntries {
		if !oldEntries[i].Mode.IsDir() {
			if oldEntries[i].Size > uint64(cfg.maxMemory) || totOld > uint64(cfg.maxMemory)-oldEntries[i].Size {
				return nil, ErrLimitExceeded
			}
			totOld += oldEntries[i].Size
		}
	}
	for i := range newEntries {
		if !newEntries[i].Mode.IsDir() {
			if newEntries[i].Size > uint64(cfg.maxMemory) || totNew > uint64(cfg.maxMemory)-newEntries[i].Size {
				return nil, ErrLimitExceeded
			}
			totNew += newEntries[i].Size
		}
	}

	oldRoot, err := os.OpenRoot(oldDir)
	if err != nil {
		return nil, err
	}
	defer oldRoot.Close()

	newRoot, err := os.OpenRoot(newDir)
	if err != nil {
		return nil, err
	}
	defer newRoot.Close()

	byDigest := make(map[fileDigestKey]int, len(oldEntries))
	byPath := make(map[string]int, len(oldEntries))
	byAllPath := make(map[string]int, len(oldEntries))
	for i := range oldEntries {
		e := &oldEntries[i]
		byAllPath[e.Path] = i
		if e.Mode.IsDir() {
			continue
		}
		byPath[e.Path] = i
		if e.Size > 0 {
			k := fileDigestKey{size: e.Size, crc: e.CRC32, digest: e.Digest}
			if _, exists := byDigest[k]; !exists {
				byDigest[k] = i
			}
		}
	}

	needChunkIdx := false
	for i := range newEntries {
		ne := &newEntries[i]
		if ne.Mode.IsDir() || ne.Size < 512 {
			continue
		}
		k := fileDigestKey{size: ne.Size, crc: ne.CRC32, digest: ne.Digest}
		if _, cloned := byDigest[k]; cloned {
			continue
		}
		if _, samePath := byPath[ne.Path]; !samePath {
			needChunkIdx = true
			break
		}
	}

	var chunkToOld map[[16]byte]int
	if needChunkIdx {
		chunkToOld = make(map[[16]byte]int, len(oldEntries)*4)
		for i, dgs := range oldCDC11 {
			for _, dg := range dgs {
				if _, exists := chunkToOld[dg]; !exists {
					chunkToOld[dg] = i
				}
			}
			oldCDC11[i] = nil
		}
	}
	oldCDC11 = nil

	type perEntryResult struct {
		kind     uint8
		baseIdx  int
		dFlags   uint8
		oldSpans []exe.CodeSpan
		newSpans []exe.CodeSpan
		win      winResult
		rawNew   []byte
	}
	results := make([]perEntryResult, len(newEntries))
	var diffFE firstErr
	var activeMem atomic.Int64

	processEntry := func(idx int) {
		if err := cfg.ctxErr(); err != nil {
			diffFE.Set(err)
			return
		}
		ne := &newEntries[idx]
		if ne.Mode.IsDir() {
			if oi, ok := byAllPath[ne.Path]; ok && oldEntries[oi].Mode.IsDir() &&
				oldEntries[oi].Mode == ne.Mode && oldEntries[oi].ModTime == ne.ModTime {
				results[idx] = perEntryResult{kind: dEntrySameIdx, baseIdx: oi}
			} else {
				results[idx] = perEntryResult{kind: dEntryDir}
			}
			return
		}
		if ne.Size == 0 {
			if oi, ok := byAllPath[ne.Path]; ok && !oldEntries[oi].Mode.IsDir() &&
				oldEntries[oi].Size == 0 && oldEntries[oi].Mode == ne.Mode && oldEntries[oi].ModTime == ne.ModTime {
				results[idx] = perEntryResult{kind: dEntrySameIdx, baseIdx: oi}
			} else {
				results[idx] = perEntryResult{kind: dEntryEmpty}
			}
			return
		}
		k := fileDigestKey{size: ne.Size, crc: ne.CRC32, digest: ne.Digest}
		if sameI, okP := byPath[ne.Path]; okP && oldEntries[sameI].Size == ne.Size &&
			oldEntries[sameI].CRC32 == ne.CRC32 && oldEntries[sameI].Digest == ne.Digest &&
			oldEntries[sameI].Mode == ne.Mode && oldEntries[sameI].ModTime == ne.ModTime {
			results[idx] = perEntryResult{kind: dEntrySameIdx, baseIdx: sameI}
			return
		}
		if oldIdx, ok := byDigest[k]; ok {
			results[idx] = perEntryResult{kind: dEntryClone, baseIdx: oldIdx}
			return
		}

		if activeMem.Add(int64(ne.Size)) > cfg.maxMemory*2 {
			activeMem.Add(-int64(ne.Size))
			diffFE.Set(ErrLimitExceeded)
			return
		}
		neData, err := readFileInRoot(newRoot, ne.Path, ne.Size)
		if err != nil {
			activeMem.Add(-int64(ne.Size))
			diffFE.Set(err)
			return
		}

		baseIdx := -1
		if oi, ok := byPath[ne.Path]; ok && oldEntries[oi].Size > 0 {
			baseIdx = oi
		} else if chunkToOld != nil && ne.Size >= 512 {
			hits := make(map[int]int)
			bestOld, bestBytes := -1, 0
			for _, sp := range splitFastCDC(neData, 11) {
				if oi, ok := chunkToOld[sp.digest]; ok {
					hits[oi] += sp.len
					if hits[oi] > bestBytes {
						bestBytes = hits[oi]
						bestOld = oi
					}
				}
			}
			if bestOld >= 0 && uint64(bestBytes)*10 >= ne.Size {
				baseIdx = bestOld
			}
		}

		isTxt := isTextLike(neData)
		if baseIdx >= 0 {
			oe := &oldEntries[baseIdx]
			if activeMem.Add(int64(oe.Size)) > cfg.maxMemory*2 {
				activeMem.Add(-int64(oe.Size))
				activeMem.Add(-int64(ne.Size))
				diffFE.Set(ErrLimitExceeded)
				return
			}
			oeData, rErr := readFileInRoot(oldRoot, oe.Path, oe.Size)
			if rErr != nil {
				activeMem.Add(-int64(oe.Size))
				activeMem.Add(-int64(ne.Size))
				diffFE.Set(rErr)
				return
			}

			oldFilt := oeData
			newFilt := neData
			var oSpans, nSpans []exe.CodeSpan
			if !isTxt && len(oeData) >= 64 && len(neData) >= 64 && !isTextLike(oeData) {
				oSpans = exe.DetectSpans(oeData)
				nSpans = exe.DetectSpans(neData)
				if len(oSpans) > 0 && len(nSpans) > 0 {
					ob := make([]byte, len(oeData))
					copy(ob, oeData)
					exe.FilterForward(ob, oSpans)

					nb := make([]byte, len(neData))
					copy(nb, neData)
					exe.FilterForward(nb, nSpans)
					if probeFilterWin(oeData, neData, ob, nb, nSpans) {
						oldFilt = ob
						newFilt = nb
					} else {
						oSpans, nSpans = nil, nil
					}
				} else {
					oSpans, nSpans = nil, nil
				}
			}
			oIdx := buildOldIndex(oldFilt, cfg.level, 1)
			wr := alignWindow(oldFilt, oIdx, newFilt, 0, cfg.level)
			activeMem.Add(-int64(oe.Size))

			if len(wr.ctrl)+len(wr.resMeta)+len(wr.resVals)+len(wr.extra) < len(neData)*95/100 {
				activeMem.Add(-int64(ne.Size))
				var df uint8
				if len(oSpans) > 0 {
					df |= dDeltaOldExe
				}
				if len(nSpans) > 0 {
					df |= dDeltaNewExe
				}
				if isTxt {
					df |= dDeltaTextEx
				}
				results[idx] = perEntryResult{
					kind:     dEntryDelta,
					baseIdx:  baseIdx,
					dFlags:   df,
					oldSpans: oSpans,
					newSpans: nSpans,
					win:      wr,
				}
				return
			}
		}

		if isTxt {
			results[idx] = perEntryResult{kind: dEntryNewT, rawNew: neData}
		} else {
			results[idx] = perEntryResult{kind: dEntryNewB, rawNew: neData}
		}
		activeMem.Add(-int64(ne.Size))
	}

	if len(newEntries) <= 1 || cfg.workers <= 1 {
		for i := range newEntries {
			processEntry(i)
			if err := diffFE.Err(); err != nil {
				return nil, err
			}
		}
	} else {
		nW := min(cfg.workers, len(newEntries))
		ch := make(chan int, len(newEntries))
		for i := range newEntries {
			ch <- i
		}
		close(ch)
		wg.Add(nW)
		for range nW {
			go func() {
				defer wg.Done()
				for i := range ch {
					if !diffFE.Failed() {
						processEntry(i)
					}
				}
			}()
		}
		wg.Wait()
		if err := diffFE.Err(); err != nil {
			return nil, err
		}
	}
	if err := cfg.ctxErr(); err != nil {
		return nil, err
	}

	referencedOld := make([]bool, len(oldEntries))
	oldCRCs := make([]uint32, len(oldEntries))
	for i := range oldEntries {
		oldCRCs[i] = oldEntries[i].CRC32
	}
	for i := range newEntries {
		ne := &newEntries[i]
		r := &results[i]
		switch r.kind {
		case dEntrySameIdx, dEntryClone:
			if !ne.Mode.IsDir() && ne.Size > 0 {
				referencedOld[r.baseIdx] = true
			}
		case dEntryDelta:
			if oldEntries[r.baseIdx].Size > 0 {
				referencedOld[r.baseIdx] = true
			}
		}
	}
	baseTreeDigest := computeBaseTreeDigest(oldEntries)
	refBaseDigest := computeReferencedBaseDigest(referencedOld, oldCRCs)

	var metaStream, ctrlStream, resMetaStream, resValsStream, textStream, binStream []byte
	metaStream = putUvar(metaStream, uint64(len(oldEntries)))
	metaStream = append(metaStream, baseTreeDigest[:]...)
	metaStream = append(metaStream, refBaseDigest[:]...)
	metaStream = putUvar(metaStream, uint64(len(newEntries)))
	prevSameIdx := 0
	for i := range newEntries {
		ne := &newEntries[i]
		r := &results[i]
		metaStream = append(metaStream, r.kind)
		if r.kind == dEntrySameIdx {
			metaStream = putUvar(metaStream, zigZagEncode(int64(r.baseIdx-prevSameIdx)))
			prevSameIdx = r.baseIdx + 1
			continue
		}
		metaStream = putUvar(metaStream, uint64(len(ne.Path)))
		metaStream = append(metaStream, ne.Path...)
		metaStream = putUvar(metaStream, uint64(ne.Mode))
		metaStream = putUvar(metaStream, zigZagEncode(ne.ModTime))
		if r.kind == dEntryDir || r.kind == dEntryEmpty {
			continue
		}
		if r.kind == dEntryClone {
			metaStream = putUvar(metaStream, uint64(r.baseIdx))
			continue
		}
		metaStream = putUvar(metaStream, ne.Size)
		var c4 [4]byte
		binary.LittleEndian.PutUint32(c4[:], ne.CRC32)
		metaStream = append(metaStream, c4[:]...)

		switch r.kind {
		case dEntryDelta:
			metaStream = putUvar(metaStream, uint64(r.baseIdx))
			var baseCRC [4]byte
			binary.LittleEndian.PutUint32(baseCRC[:], oldEntries[r.baseIdx].CRC32)
			metaStream = append(metaStream, baseCRC[:]...)
			metaStream = append(metaStream, r.dFlags)
			if (r.dFlags & dDeltaOldExe) != 0 {
				metaStream = encodeSpans(metaStream, r.oldSpans)
			}
			if (r.dFlags & dDeltaNewExe) != 0 {
				metaStream = encodeSpans(metaStream, r.newSpans)
			}
			metaStream = putUvar(metaStream, uint64(len(r.win.ctrl)))
			metaStream = putUvar(metaStream, uint64(len(r.win.resMeta)))
			metaStream = putUvar(metaStream, uint64(len(r.win.resVals)))
			metaStream = putUvar(metaStream, uint64(len(r.win.extra)))
			ctrlStream = append(ctrlStream, r.win.ctrl...)
			resMetaStream = append(resMetaStream, r.win.resMeta...)
			resValsStream = append(resValsStream, r.win.resVals...)
			if (r.dFlags & dDeltaTextEx) != 0 {
				textStream = append(textStream, r.win.extra...)
			} else {
				binStream = append(binStream, r.win.extra...)
			}
			r.win = winResult{}
		case dEntryNewT:
			textStream = append(textStream, r.rawNew...)
			r.rawNew = nil
		case dEntryNewB:
			binStream = append(binStream, r.rawNew...)
			r.rawNew = nil
		}
	}

	// Release tree metadata and per-entry intermediate slices before solid stream compression.
	results = nil
	oldEntries = nil
	newEntries = nil
	chunkToOld = nil
	byDigest = nil
	byPath = nil
	byAllPath = nil

	specs6 := []rawStreamSpec{
		{data: metaStream, allowBWT: true, allowFilter: false},
		{data: ctrlStream, allowBWT: true, allowFilter: false},
		{data: resMetaStream, allowBWT: true, allowFilter: false},
		{data: resValsStream, allowBWT: true, allowFilter: false},
		{data: textStream, allowBWT: true, allowFilter: false},
		{data: binStream, allowBWT: false, allowFilter: true},
	}
	var rawLens [6]int
	for k := range 6 {
		rawLens[k] = len(specs6[k].data)
	}
	metaStream, ctrlStream, resMetaStream, resValsStream, textStream, binStream = nil, nil, nil, nil, nil, nil

	compStreams, err := compressStreams(specs6, cfg.level, cfg.workers, nil, cfg.ctx)
	if err != nil {
		return nil, err
	}

	out := make([]byte, 0, 64+len(compStreams[0])+len(compStreams[1])+len(compStreams[2])+len(compStreams[3])+len(compStreams[4])+len(compStreams[5]))
	out = append(out, dirPatchMagic...)
	for k := range 6 {
		out = putUvar(out, uint64(rawLens[k]))
		out = putUvar(out, uint64(len(compStreams[k])))
	}
	for k := range 6 {
		out = append(out, compStreams[k]...)
	}
	return out, nil
}

// PatchDir reconstructs a target directory tree in outDir from oldDir and a ZDD1 bundle,
// verifying base directory structure and per-file Castagnoli CRC-32C digests (supports in-place outDir == oldDir).
func PatchDir(oldDir, outDir string, patch []byte, opts ...Option) error {
	cfg := applyOptions(opts)
	if err := cfg.ctxErr(); err != nil {
		return err
	}
	if len(patch) < len(dirPatchMagic)+12 || string(patch[:len(dirPatchMagic)]) != dirPatchMagic {
		return ErrCorrupt
	}
	pos := len(dirPatchMagic)
	var rawLens, compLens [6]int
	var slices6 [6][]byte
	var totalRaw uint64
	maxRawBudget := uint64(cfg.maxMemory) * 2

	for k := range 6 {
		rL, p1, ok1 := readUvar(patch, pos)
		cL, p2, ok2 := readUvar(patch, p1)
		if !ok1 || !ok2 {
			return ErrCorrupt
		}
		if rL > uint64(cfg.maxMemory) || totalRaw > maxRawBudget-rL {
			return ErrLimitExceeded
		}
		if cL > uint64(len(patch)) {
			return ErrCorrupt
		}
		rawLens[k] = int(rL)
		compLens[k] = int(cL)
		totalRaw += rL
		pos = p2
	}
	for k := range 6 {
		if compLens[k] > len(patch)-pos {
			return ErrCorrupt
		}
		slices6[k] = patch[pos : pos+compLens[k]]
		pos += compLens[k]
	}
	if pos != len(patch) {
		return ErrCorrupt
	}

	decSpecs := make([]compStreamSpec, 6)
	for k := range 6 {
		decSpecs[k] = compStreamSpec{src: slices6[k], expectedTotal: rawLens[k]}
	}
	decStreams, err := decompressStreams(decSpecs, cfg.maxMemory, cfg.workers, cfg.ctx)
	if err != nil {
		return err
	}

	meta := decStreams[0]
	ctrlAll := decStreams[1]
	resMetaAll := decStreams[2]
	resValsAll := decStreams[3]
	textAll := decStreams[4]
	binAll := decStreams[5]

	oldEntries, err := walkTreeMeta(oldDir, cfg)
	if err != nil {
		return err
	}

	mp := 0
	nExpectedOldU, mp, ok := readUvar(meta, mp)
	if !ok || mp+32 > len(meta) {
		return ErrCorrupt
	}
	if nExpectedOldU != uint64(len(oldEntries)) {
		return ErrBaseMismatch
	}
	var expBaseDigest, expRefDigest [16]byte
	copy(expBaseDigest[:], meta[mp:mp+16])
	copy(expRefDigest[:], meta[mp+16:mp+32])
	mp += 32
	if computeBaseTreeDigest(oldEntries) != expBaseDigest {
		return ErrBaseMismatch
	}
	nNewU, mp, ok := readUvar(meta, mp)
	if !ok || nNewU > 1<<20 || nNewU > uint64(len(meta)-mp) {
		return ErrCorrupt
	}
	if int64(nNewU)*128 > cfg.maxMemory {
		return ErrLimitExceeded
	}

	type targetJob struct {
		kind             uint8
		path             string
		dirSlash         string
		mode             fs.FileMode
		modTime          int64
		size             int
		crc              uint32
		hasCRC           bool
		oldIdx           int
		baseCRC          uint32
		checkBaseCRC     bool
		dFlags           uint8
		oldSpans         []exe.CodeSpan
		newSpans         []exe.CodeSpan
		cOff, cLen       int
		mOff, mLen       int
		vOff, vLen       int
		eOff, eLen       int
		extraFromTextBuf bool
	}
	jobs := make([]targetJob, int(nNewU))
	cCur, mCur, vCur, tCur, bCur := 0, 0, 0, 0, 0
	prevSameIdx := 0

	inPlace := false
	if stOld, err1 := os.Stat(oldDir); err1 == nil {
		if stOut, err2 := os.Stat(outDir); err2 == nil && os.SameFile(stOld, stOut) {
			inPlace = true
		}
	}
	pathValidator := newPathOrderValidator(int(nNewU))

	oldRefCount := make(map[int]int)
	oldSoleJob := make(map[int]int)
	referencedOld := make([]bool, len(oldEntries))
	recordedOldCRC := make([]atomic.Uint32, len(oldEntries))
	var inPlaceVerifyOIs []int
	seenInPlaceVerify := make([]bool, len(oldEntries))

	for i := range jobs {
		if i&255 == 0 {
			if err := cfg.ctxErr(); err != nil {
				return err
			}
		}
		if mp >= len(meta) {
			return ErrCorrupt
		}
		kind := meta[mp]
		mp++
		if kind == dEntrySameIdx {
			dZ, mp2, okD := readUvar(meta, mp)
			if !okD {
				return ErrCorrupt
			}
			mp = mp2
			sd := zigZagDecode(dZ)
			if sd < -int64(prevSameIdx) || sd >= int64(len(oldEntries)-prevSameIdx) {
				return ErrCorrupt
			}
			oi := prevSameIdx + int(sd)
			prevSameIdx = oi + 1
			oe := &oldEntries[oi]
			if !pathValidator.Add(oe.Path, oe.Mode.IsDir()) {
				return ErrCorrupt
			}
			if oe.Size > uint64(cfg.maxMemory) {
				return ErrLimitExceeded
			}
			if oe.Mode.IsDir() {
				jobs[i] = targetJob{kind: dEntryDir, path: oe.Path, mode: oe.Mode, modTime: oe.ModTime}
			} else if oe.Size == 0 {
				jobs[i] = targetJob{kind: dEntryEmpty, path: oe.Path, dirSlash: path.Dir(oe.Path), mode: oe.Mode, modTime: oe.ModTime}
			} else {
				referencedOld[oi] = true
				jobs[i] = targetJob{
					kind:     dEntrySameIdx,
					path:     oe.Path,
					dirSlash: path.Dir(oe.Path),
					mode:     oe.Mode,
					modTime:  oe.ModTime,
					size:     int(oe.Size),
					oldIdx:   oi,
				}
				if inPlace {
					if !seenInPlaceVerify[oi] {
						seenInPlaceVerify[oi] = true
						inPlaceVerifyOIs = append(inPlaceVerifyOIs, oi)
					}
				} else {
					oldRefCount[oi]++
					oldSoleJob[oi] = i
				}
			}
			continue
		}

		pLenU, mp2, okP := readUvar(meta, mp)
		if !okP || pLenU == 0 || pLenU > 4096 || pLenU > uint64(len(meta)-mp2) {
			return ErrCorrupt
		}
		relP := string(meta[mp2 : mp2+int(pLenU)])
		if !pathValidator.Add(relP, kind == dEntryDir) {
			return ErrCorrupt
		}
		mp = mp2 + int(pLenU)
		modeU, mp3, okM := readUvar(meta, mp)
		modZ, mp4, okT := readUvar(meta, mp3)
		if !okM || !okT {
			return ErrCorrupt
		}
		mp = mp4
		jb := targetJob{
			kind:    kind,
			path:    relP,
			mode:    fs.FileMode(modeU),
			modTime: zigZagDecode(modZ),
		}
		if kind != dEntryDir {
			jb.dirSlash = path.Dir(relP)
		}
		if kind == dEntryDir || kind == dEntryEmpty {
			jobs[i] = jb
			continue
		}
		if kind == dEntryClone {
			rU, mp5, okR := readUvar(meta, mp)
			if !okR || rU >= uint64(len(oldEntries)) || oldEntries[int(rU)].Mode.IsDir() {
				return ErrCorrupt
			}
			mp = mp5
			oi := int(rU)
			if oldEntries[oi].Size > uint64(cfg.maxMemory) {
				return ErrLimitExceeded
			}
			if oldEntries[oi].Size > 0 {
				referencedOld[oi] = true
			}
			jb.oldIdx = oi
			jb.size = int(oldEntries[oi].Size)
			oldRefCount[oi]++
			oldSoleJob[oi] = i
			jobs[i] = jb
			continue
		}

		szU, mp5, okS := readUvar(meta, mp)
		if !okS || mp5+4 > len(meta) {
			return ErrCorrupt
		}
		if szU > uint64(cfg.maxMemory) {
			return ErrLimitExceeded
		}
		jb.size = int(szU)
		jb.crc = binary.LittleEndian.Uint32(meta[mp5 : mp5+4])
		jb.hasCRC = true
		mp = mp5 + 4

		switch kind {
		case dEntryDelta:
			rU, mp6, okR := readUvar(meta, mp)
			if !okR || rU >= uint64(len(oldEntries)) || oldEntries[int(rU)].Mode.IsDir() || mp6+5 > len(meta) {
				return ErrCorrupt
			}
			oi := int(rU)
			if oldEntries[oi].Size > uint64(cfg.maxMemory) {
				return ErrLimitExceeded
			}
			if oldEntries[oi].Size > 0 {
				referencedOld[oi] = true
			}
			jb.oldIdx = oi
			jb.baseCRC = binary.LittleEndian.Uint32(meta[mp6 : mp6+4])
			jb.checkBaseCRC = true
			jb.dFlags = meta[mp6+4]
			if (jb.dFlags & ^(dDeltaOldExe | dDeltaNewExe | dDeltaTextEx)) != 0 {
				return ErrCorrupt
			}
			mp = mp6 + 5
			oldRefCount[oi]++
			oldSoleJob[oi] = i
			if (jb.dFlags & dDeltaOldExe) != 0 {
				var okO bool
				jb.oldSpans, mp, okO = decodeSpans(meta, mp, oldEntries[oi].Size)
				if !okO {
					return ErrCorrupt
				}
			}
			if (jb.dFlags & dDeltaNewExe) != 0 {
				var okN bool
				jb.newSpans, mp, okN = decodeSpans(meta, mp, szU)
				if !okN {
					return ErrCorrupt
				}
			}
			cL, p1, ok1 := readUvar(meta, mp)
			mL, p2, ok2 := readUvar(meta, p1)
			vL, p3, ok3 := readUvar(meta, p2)
			eL, p4, ok4 := readUvar(meta, p3)
			if !ok1 || !ok2 || !ok3 || !ok4 {
				return ErrCorrupt
			}
			if cL > uint64(len(ctrlAll)-cCur) || mL > uint64(len(resMetaAll)-mCur) || vL > uint64(len(resValsAll)-vCur) {
				return ErrCorrupt
			}
			mp = p4
			jb.cOff, jb.cLen = cCur, int(cL)
			jb.mOff, jb.mLen = mCur, int(mL)
			jb.vOff, jb.vLen = vCur, int(vL)
			cCur += int(cL)
			mCur += int(mL)
			vCur += int(vL)
			if (jb.dFlags & dDeltaTextEx) != 0 {
				if eL > uint64(len(textAll)-tCur) {
					return ErrCorrupt
				}
				jb.extraFromTextBuf = true
				jb.eOff, jb.eLen = tCur, int(eL)
				tCur += int(eL)
			} else {
				if eL > uint64(len(binAll)-bCur) {
					return ErrCorrupt
				}
				jb.eOff, jb.eLen = bCur, int(eL)
				bCur += int(eL)
			}
		case dEntryNewT:
			if jb.size > len(textAll)-tCur {
				return ErrCorrupt
			}
			jb.extraFromTextBuf = true
			jb.eOff, jb.eLen = tCur, jb.size
			tCur += jb.size
		case dEntryNewB:
			if jb.size > len(binAll)-bCur {
				return ErrCorrupt
			}
			jb.eOff, jb.eLen = bCur, jb.size
			bCur += jb.size
		default:
			return ErrCorrupt
		}
		jobs[i] = jb
	}
	if mp != len(meta) || cCur != len(ctrlAll) || mCur != len(resMetaAll) || vCur != len(resValsAll) || tCur != len(textAll) || bCur != len(binAll) {
		return ErrCorrupt
	}
	meta = nil
	decStreams[0] = nil

	var totalReferencedOld uint64
	for oi := range oldRefCount {
		sz := oldEntries[oi].Size
		if sz > uint64(cfg.maxMemory) || totalReferencedOld > uint64(cfg.maxMemory)-sz {
			return ErrLimitExceeded
		}
		totalReferencedOld += sz
	}

	wantDirs := make(map[string]bool, len(jobs))
	wantFiles := make(map[string]bool, len(jobs))
	writerJobAtPath := make(map[string]int)
	for i := range jobs {
		if jobs[i].kind == dEntryDir {
			wantDirs[jobs[i].path] = true
		} else {
			wantFiles[jobs[i].path] = true
			if !(inPlace && jobs[i].kind == dEntrySameIdx) {
				writerJobAtPath[jobs[i].path] = i
			}
		}
	}

	oldRoot, err := os.OpenRoot(oldDir)
	if err != nil {
		return err
	}
	defer oldRoot.Close()

	var wg sync.WaitGroup
	// When patching inPlace, verify CRC-32C of all referenced base files (except those preloaded below)
	// before pruning or modifying outDir so any corrupted base tree aborts cleanly without partial writes.
	var preloadList []int
	if inPlace {
		for oi, rc := range oldRefCount {
			p := oldEntries[oi].Path
			wJob, overwritten := writerJobAtPath[p]
			if !wantFiles[p] || (overwritten && (rc > 1 || oldSoleJob[oi] != wJob)) {
				preloadList = append(preloadList, oi)
			} else if oldEntries[oi].Size > 0 && !seenInPlaceVerify[oi] {
				seenInPlaceVerify[oi] = true
				inPlaceVerifyOIs = append(inPlaceVerifyOIs, oi)
			}
		}
	}
	if len(inPlaceVerifyOIs) > 0 {
		var verFE firstErr
		verifyOne := func(oi int) {
			if err := cfg.ctxErr(); err != nil {
				verFE.Set(err)
				return
			}
			crc, err := computeFileCRCInRoot(oldRoot, oldEntries[oi].Path, oldEntries[oi].Size)
			if err != nil {
				verFE.Set(err)
				return
			}
			recordedOldCRC[oi].Store(crc)
		}
		if len(inPlaceVerifyOIs) == 1 || cfg.workers <= 1 {
			for _, oi := range inPlaceVerifyOIs {
				verifyOne(oi)
				if err := verFE.Err(); err != nil {
					return err
				}
			}
		} else {
			nW := min(cfg.workers, len(inPlaceVerifyOIs))
			var nextV atomic.Uint32
			wg.Add(nW)
			for range nW {
				go func() {
					defer wg.Done()
					for !verFE.Failed() {
						vIdx := int(nextV.Add(1) - 1)
						if vIdx >= len(inPlaceVerifyOIs) {
							return
						}
						verifyOne(inPlaceVerifyOIs[vIdx])
					}
				}()
			}
			wg.Wait()
			if err := verFE.Err(); err != nil {
				return err
			}
		}
	}
	if len(preloadList) > 0 {
		var loadFE firstErr
		loadOne := func(oi int) {
			if err := cfg.ctxErr(); err != nil {
				loadFE.Set(err)
				return
			}
			b, err := readFileInRoot(oldRoot, oldEntries[oi].Path, oldEntries[oi].Size)
			if err != nil {
				loadFE.Set(err)
				return
			}
			recordedOldCRC[oi].Store(crc32c(b))
			oldEntries[oi].Data = b
		}
		nW := min(cfg.workers, len(preloadList))
		ch := make(chan int, len(preloadList))
		for _, oi := range preloadList {
			ch <- oi
		}
		close(ch)
		wg.Add(nW)
		for range nW {
			go func() {
				defer wg.Done()
				for oi := range ch {
					if !loadFE.Failed() {
						loadOne(oi)
					}
				}
			}()
		}
		wg.Wait()
		if err := loadFE.Err(); err != nil {
			return err
		}
	}
	if inPlace {
		plainCRCs := make([]uint32, len(oldEntries))
		for oi := range oldEntries {
			plainCRCs[oi] = recordedOldCRC[oi].Load()
		}
		if computeReferencedBaseDigest(referencedOld, plainCRCs) != expRefDigest {
			return ErrBaseMismatch
		}
	}

	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	outRoot, err := os.OpenRoot(outDir)
	if err != nil {
		return err
	}
	defer outRoot.Close()

	if err := pathValidator.CheckRoot(outRoot); err != nil {
		return err
	}

	if err := pruneDestinationRoot(outRoot, wantDirs, wantFiles, cfg.deleteDst); err != nil {
		return err
	}

	var dirJobs []targetJob
	var fileIdxs []int
	var dirsToPrepare []string
	seenPrepDir := make(map[string]struct{}, len(jobs)/4+8)
	addPrepDir := func(d string) {
		if d == "" || d == "." {
			return
		}
		if _, ok := seenPrepDir[d]; !ok {
			seenPrepDir[d] = struct{}{}
			dirsToPrepare = append(dirsToPrepare, d)
		}
	}

	for i := range jobs {
		if jobs[i].kind == dEntryDir {
			addPrepDir(jobs[i].path)
			dirJobs = append(dirJobs, jobs[i])
		} else if !(inPlace && jobs[i].kind == dEntrySameIdx) {
			addPrepDir(jobs[i].dirSlash)
			fileIdxs = append(fileIdxs, i)
		}
	}
	if err := prepareDirsInRoot(outRoot, dirsToPrepare); err != nil {
		return err
	}

	var writeFE firstErr
	var activeOutBytes atomic.Int64

	execFileJob := func(jIdx int) {
		if err := cfg.ctxErr(); err != nil {
			writeFE.Set(err)
			return
		}
		jb := &jobs[jIdx]
		var outBytes []byte
		var allocBytes int64

		switch jb.kind {
		case dEntryEmpty:
			if err := writeFileInPreparedDir(outRoot, jb.dirSlash, jb.path, nil, jb.mode, jb.modTime); err != nil {
				writeFE.Set(err)
			}
			return

		case dEntrySameIdx, dEntryClone:
			if pre := oldEntries[jb.oldIdx].Data; pre != nil {
				if err := writeFileInPreparedDir(outRoot, jb.dirSlash, jb.path, pre, jb.mode, jb.modTime); err != nil {
					writeFE.Set(err)
				}
				return
			}
			crc, err := copyFileInPreparedDir(oldRoot, oldEntries[jb.oldIdx].Path, uint64(jb.size), outRoot, jb.dirSlash, jb.path, jb.mode, jb.modTime, cfg.maxMemory, &activeOutBytes)
			if err != nil {
				writeFE.Set(err)
				return
			}
			recordedOldCRC[jb.oldIdx].Store(crc)
			return

		case dEntryNewT:
			outBytes = textAll[jb.eOff : jb.eOff+jb.eLen]
		case dEntryNewB:
			outBytes = binAll[jb.eOff : jb.eOff+jb.eLen]

		case dEntryDelta:
			allocBytes = int64(jb.size)
			if activeOutBytes.Add(allocBytes) > cfg.maxMemory {
				activeOutBytes.Add(-allocBytes)
				writeFE.Set(ErrLimitExceeded)
				return
			}

			oldData := oldEntries[jb.oldIdx].Data
			ownedOld := false
			if oldData == nil {
				var rErr error
				oldData, rErr = readFileInRoot(oldRoot, oldEntries[jb.oldIdx].Path, oldEntries[jb.oldIdx].Size)
				if rErr != nil {
					activeOutBytes.Add(-allocBytes)
					writeFE.Set(rErr)
					return
				}
				ownedOld = true
			}
			oldCRC := crc32c(oldData)
			recordedOldCRC[jb.oldIdx].Store(oldCRC)
			if jb.checkBaseCRC && oldCRC != jb.baseCRC {
				activeOutBytes.Add(-allocBytes)
				writeFE.Set(ErrBaseMismatch)
				return
			}
			if len(jb.oldSpans) > 0 {
				if ownedOld {
					exe.FilterForward(oldData, jb.oldSpans)
				} else {
					ob := make([]byte, len(oldData))
					copy(ob, oldData)
					exe.FilterForward(ob, jb.oldSpans)
					oldData = ob
				}
			}
			var extSrc []byte
			if jb.extraFromTextBuf {
				extSrc = textAll[jb.eOff : jb.eOff+jb.eLen]
			} else {
				extSrc = binAll[jb.eOff : jb.eOff+jb.eLen]
			}
			rebuilt, okA := applySingleWindowDelta(
				oldData,
				jb.size,
				ctrlAll[jb.cOff:jb.cOff+jb.cLen],
				resMetaAll[jb.mOff:jb.mOff+jb.mLen],
				resValsAll[jb.vOff:jb.vOff+jb.vLen],
				extSrc,
			)
			oldData = nil
			if !okA {
				activeOutBytes.Add(-allocBytes)
				writeFE.Set(ErrCorrupt)
				return
			}
			if len(jb.newSpans) > 0 {
				exe.FilterInverse(rebuilt, jb.newSpans)
			}
			outBytes = rebuilt
		}
		if allocBytes > 0 {
			defer activeOutBytes.Add(-allocBytes)
		}
		if jb.hasCRC && crc32c(outBytes) != jb.crc {
			writeFE.Set(ErrChecksum)
			return
		}
		if err := writeFileInPreparedDir(outRoot, jb.dirSlash, jb.path, outBytes, jb.mode, jb.modTime); err != nil {
			writeFE.Set(err)
			return
		}
	}

	if len(fileIdxs) <= 1 || cfg.workers <= 1 {
		for _, jIdx := range fileIdxs {
			execFileJob(jIdx)
			if err := writeFE.Err(); err != nil {
				return err
			}
		}
	} else {
		nW := min(cfg.workers, len(fileIdxs))
		ch := make(chan int, len(fileIdxs))
		for _, jIdx := range fileIdxs {
			ch <- jIdx
		}
		close(ch)
		wg.Add(nW)
		for range nW {
			go func() {
				defer wg.Done()
				for jIdx := range ch {
					if !writeFE.Failed() {
						execFileJob(jIdx)
					}
				}
			}()
		}
		wg.Wait()
		if err := writeFE.Err(); err != nil {
			return err
		}
	}

	if !inPlace {
		plainCRCs := make([]uint32, len(oldEntries))
		for oi := range oldEntries {
			plainCRCs[oi] = recordedOldCRC[oi].Load()
		}
		if computeReferencedBaseDigest(referencedOld, plainCRCs) != expRefDigest {
			return ErrBaseMismatch
		}
	}

	for i := len(dirJobs) - 1; i >= 0; i-- {
		nativeDir := filepath.FromSlash(dirJobs[i].path)
		if perm := dirJobs[i].mode.Perm(); perm != 0 {
			_ = outRoot.Chmod(nativeDir, perm)
		}
		mt := time.Unix(dirJobs[i].modTime, 0).UTC()
		_ = outRoot.Chtimes(nativeDir, mt, mt)
	}
	return cfg.ctxErr()
}

func applySingleWindowDelta(oldFilt []byte, targetLen int, ctrl, meta, vals, extra []byte) ([]byte, bool) {
	if targetLen < 0 {
		return nil, false
	}
	out := make([]byte, targetLen)
	var gapsSlice, lensSlice []byte
	if len(meta) > 0 {
		gLenU, mOff, okG := readUvar(meta, 0)
		if !okG || gLenU > uint64(len(meta)-mOff) {
			return nil, false
		}
		gapsSlice = meta[mOff : mOff+int(gLenU)]
		lensSlice = meta[mOff+int(gLenU):]
	}
	gp, lp, cp, vp, ep := 0, 0, 0, 0, 0
	newCur := 0
	oldCur := 0
	for cp < len(ctrl) {
		addLenU, cp1, ok1 := readUvar(ctrl, cp)
		extLenU, cp2, ok2 := readUvar(ctrl, cp1)
		numResU, cp3, ok3 := readUvar(ctrl, cp2)
		seekU, cp4, ok4 := readUvar(ctrl, cp3)
		if !ok1 || !ok2 || !ok3 || !ok4 {
			return nil, false
		}
		cp = cp4
		if addLenU > uint64(targetLen-newCur) || extLenU > uint64(targetLen-newCur-int(addLenU)) {
			return nil, false
		}
		addLen := int(addLenU)
		extLen := int(extLenU)
		seekDelta := zigZagDecode(seekU)
		if addLen == 0 {
			if numResU != 0 || seekDelta != 0 {
				return nil, false
			}
		} else {
			if numResU > uint64(addLen) || addLen > len(oldFilt) {
				return nil, false
			}
			maxStart := int64(len(oldFilt) - addLen)
			if seekDelta < -int64(oldCur) || seekDelta > maxStart-int64(oldCur) {
				return nil, false
			}
			numRes := int(numResU)
			oldPos := int(int64(oldCur) + seekDelta)
			dstSpan := out[newCur : newCur+addLen]
			copy(dstSpan, oldFilt[oldPos:oldPos+addLen])
			resCur := 0
			for range numRes {
				gapU, gp1, okG := readUvar(gapsSlice, gp)
				rLenU, lp1, okR := readUvar(lensSlice, lp)
				if !okG || !okR {
					return nil, false
				}
				gp = gp1
				lp = lp1
				if gapU > uint64(addLen-resCur) || rLenU == 0 || rLenU > uint64(addLen-resCur-int(gapU)) {
					return nil, false
				}
				resCur += int(gapU)
				rLen := int(rLenU)
				if rLen > len(vals)-vp {
					return nil, false
				}
				for k := range rLen {
					dstSpan[resCur+k] += vals[vp+k]
				}
				resCur += rLen
				vp += rLen
			}
			oldCur = oldPos + addLen
			newCur += addLen
		}
		if extLen > 0 {
			if extLen > len(extra)-ep {
				return nil, false
			}
			copy(out[newCur:newCur+extLen], extra[ep:ep+extLen])
			ep += extLen
			newCur += extLen
		}
	}
	if newCur != targetLen || gp != len(gapsSlice) || lp != len(lensSlice) || vp != len(vals) || ep != len(extra) {
		return nil, false
	}
	return out, true
}
