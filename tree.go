// Solid multi-file directory delta bundles (ZDD1):
//   - Prefix-compressed sorted path/metadata delta coding and 0-byte cross-tree move/copy cloning
//   - FastCDC chunk-overlap similarity auto-pairing for relocated + modified files
//   - Solid tree-wide sparse binary residuals and separated text/binary literal streams
package zd

import (
	"encoding/binary"
	"io/fs"
	"os"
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

func DiffDir(oldDir, newDir string, opts ...Option) ([]byte, error) {
	cfg := applyOptions(opts)
	var oldEntries, newEntries []TreeEntry
	var errOld, errNew error
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); oldEntries, errOld = scanTree(oldDir, true, cfg) }()
	go func() { defer wg.Done(); newEntries, errNew = scanTree(newDir, true, cfg) }()
	wg.Wait()
	if errOld != nil {
		return nil, errOld
	}
	if errNew != nil {
		return nil, errNew
	}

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
		for i := range oldEntries {
			oe := &oldEntries[i]
			if oe.Mode.IsDir() || oe.Size < 512 {
				continue
			}
			for _, sp := range splitFastCDC(oe.Data, 11) {
				if _, exists := chunkToOld[sp.digest]; !exists {
					chunkToOld[sp.digest] = i
				}
			}
		}
	}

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

	processEntry := func(idx int) {
		ne := &newEntries[idx]
		if ne.Mode.IsDir() {
			if oi, ok := byAllPath[ne.Path]; ok && oldEntries[oi].Mode.IsDir() && oldEntries[oi].Mode == ne.Mode {
				results[idx] = perEntryResult{kind: dEntrySameIdx, baseIdx: oi}
			} else {
				results[idx] = perEntryResult{kind: dEntryDir}
			}
			return
		}
		if ne.Size == 0 {
			if oi, ok := byAllPath[ne.Path]; ok && !oldEntries[oi].Mode.IsDir() && oldEntries[oi].Size == 0 && oldEntries[oi].Mode == ne.Mode {
				results[idx] = perEntryResult{kind: dEntrySameIdx, baseIdx: oi}
			} else {
				results[idx] = perEntryResult{kind: dEntryEmpty}
			}
			return
		}
		k := fileDigestKey{size: ne.Size, crc: ne.CRC32, digest: ne.Digest}
		if sameI, okP := byPath[ne.Path]; okP && oldEntries[sameI].Size == ne.Size &&
			oldEntries[sameI].CRC32 == ne.CRC32 && oldEntries[sameI].Digest == ne.Digest &&
			oldEntries[sameI].Mode == ne.Mode {
			results[idx] = perEntryResult{kind: dEntrySameIdx, baseIdx: sameI}
			return
		}
		if oldIdx, ok := byDigest[k]; ok {
			results[idx] = perEntryResult{kind: dEntryClone, baseIdx: oldIdx}
			return
		}

		baseIdx := -1
		if oi, ok := byPath[ne.Path]; ok && oldEntries[oi].Size > 0 {
			baseIdx = oi
		} else if chunkToOld != nil && ne.Size >= 512 {
			hits := make(map[int]int)
			bestOld, bestBytes := -1, 0
			for _, sp := range splitFastCDC(ne.Data, 11) {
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

		isTxt := isTextLike(ne.Data)
		if baseIdx >= 0 {
			oe := &oldEntries[baseIdx]
			oldFilt := oe.Data
			newFilt := ne.Data
			var oSpans, nSpans []exe.CodeSpan
			if !isTxt && len(oe.Data) >= 64 && len(ne.Data) >= 64 && !isTextLike(oe.Data) {
				oSpans = exe.DetectSpans(oe.Data)
				nSpans = exe.DetectSpans(ne.Data)
				if len(oSpans) > 0 && len(nSpans) > 0 {
					ob := make([]byte, len(oe.Data))
					copy(ob, oe.Data)
					exe.FilterForward(ob, oSpans)

					nb := make([]byte, len(ne.Data))
					copy(nb, ne.Data)
					exe.FilterForward(nb, nSpans)
					if probeFilterWin(oe.Data, ne.Data, ob, nb, nSpans) {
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
			if len(wr.ctrl)+len(wr.resMeta)+len(wr.resVals)+len(wr.extra) < len(ne.Data)*95/100 {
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
			results[idx] = perEntryResult{kind: dEntryNewT, rawNew: ne.Data}
		} else {
			results[idx] = perEntryResult{kind: dEntryNewB, rawNew: ne.Data}
		}
	}

	if len(newEntries) <= 1 || cfg.workers <= 1 {
		for i := range newEntries {
			processEntry(i)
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
					processEntry(i)
				}
			}()
		}
		wg.Wait()
	}

	var metaStream, ctrlStream, resMetaStream, resValsStream, textStream, binStream []byte
	metaStream = putUvar(metaStream, uint64(len(oldEntries)))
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
		case dEntryNewT:
			textStream = append(textStream, r.rawNew...)
		case dEntryNewB:
			binStream = append(binStream, r.rawNew...)
		}
	}

	rawStreams := [6][]byte{metaStream, ctrlStream, resMetaStream, resValsStream, textStream, binStream}
	allowBWT := [6]bool{true, true, true, true, true, false}
	allowFilt := [6]bool{false, false, false, false, false, true}
	var compStreams [6][]byte

	subW := max(1, cfg.workers/2)
	wg.Add(6)
	for sIdx := range 6 {
		go func(k int) {
			defer wg.Done()
			compStreams[k] = compressStream(rawStreams[k], cfg.level, allowBWT[k], allowFilt[k], subW)
		}(sIdx)
	}
	wg.Wait()

	out := make([]byte, 0, 64+len(compStreams[0])+len(compStreams[1])+len(compStreams[2])+len(compStreams[3])+len(compStreams[4])+len(compStreams[5]))
	out = append(out, dirPatchMagic...)
	for k := range 6 {
		out = putUvar(out, uint64(len(rawStreams[k])))
		out = putUvar(out, uint64(len(compStreams[k])))
	}
	for k := range 6 {
		out = append(out, compStreams[k]...)
	}
	return out, nil
}

func PatchDir(oldDir, outDir string, patch []byte, opts ...Option) error {
	cfg := applyOptions(opts)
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

	var decStreams [6][]byte
	var decErrs [6]error
	subW := max(1, cfg.workers/2)
	var wg sync.WaitGroup
	wg.Add(6)
	for k := range 6 {
		go func(idx int) {
			defer wg.Done()
			decStreams[idx], _, decErrs[idx] = decompressStream(slices6[idx], 0, rawLens[idx], cfg.maxMemory, subW)
		}(k)
	}
	wg.Wait()
	for _, err := range decErrs {
		if err != nil {
			return err
		}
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
	if !ok {
		return ErrCorrupt
	}
	if nExpectedOldU != uint64(len(oldEntries)) {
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
	needOldRead := make(map[int]bool)

	absOld, err1 := filepath.Abs(oldDir)
	absOut, err2 := filepath.Abs(outDir)
	inPlace := (err1 == nil && err2 == nil && absOld == absOut)
	pathValidator := newPathOrderValidator(int(nNewU))

	for i := range jobs {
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
				jobs[i] = targetJob{kind: dEntryEmpty, path: oe.Path, mode: oe.Mode, modTime: oe.ModTime}
			} else {
				jobs[i] = targetJob{
					kind:    dEntrySameIdx,
					path:    oe.Path,
					mode:    oe.Mode,
					modTime: oe.ModTime,
					size:    int(oe.Size),
					oldIdx:  oi,
				}
				if !inPlace {
					needOldRead[oi] = true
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
			jb.oldIdx = oi
			jb.size = int(oldEntries[oi].Size)
			needOldRead[oi] = true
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
			jb.oldIdx = oi
			jb.baseCRC = binary.LittleEndian.Uint32(meta[mp6 : mp6+4])
			jb.checkBaseCRC = true
			jb.dFlags = meta[mp6+4]
			if (jb.dFlags & ^(dDeltaOldExe | dDeltaNewExe | dDeltaTextEx)) != 0 {
				return ErrCorrupt
			}
			mp = mp6 + 5
			needOldRead[oi] = true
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

	oldRoot, err := os.OpenRoot(oldDir)
	if err != nil {
		return err
	}
	defer oldRoot.Close()

	// Pre-load referenced old files under cfg.maxMemory budget before modifying outDir!
	if len(needOldRead) > 0 {
		loadList := make([]int, 0, len(needOldRead))
		var totalLoad uint64
		for oi := range needOldRead {
			sz := oldEntries[oi].Size
			if sz > uint64(cfg.maxMemory) || totalLoad > uint64(cfg.maxMemory)-sz {
				return ErrLimitExceeded
			}
			totalLoad += sz
			loadList = append(loadList, oi)
		}
		var loadFE firstErr
		loadOne := func(oi int) {
			b, err := fs.ReadFile(oldRoot.FS(), oldEntries[oi].Path)
			if err != nil {
				loadFE.Set(err)
				return
			}
			if uint64(len(b)) != oldEntries[oi].Size {
				loadFE.Set(ErrBaseMismatch)
				return
			}
			oldEntries[oi].Data = b
		}
		nW := min(cfg.workers, len(loadList))
		ch := make(chan int, len(loadList))
		for _, oi := range loadList {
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

	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	outRoot, err := os.OpenRoot(outDir)
	if err != nil {
		return err
	}
	defer outRoot.Close()

	wantDirs := make(map[string]bool, len(jobs))
	wantFiles := make(map[string]bool, len(jobs))
	for i := range jobs {
		if jobs[i].kind == dEntryDir {
			wantDirs[jobs[i].path] = true
		} else {
			wantFiles[jobs[i].path] = true
		}
	}
	// Prune extraneous entries and type conflicts BEFORE creating directories/files.
	if err := pruneDestinationRoot(outRoot, wantDirs, wantFiles, cfg.deleteDst); err != nil {
		return err
	}

	// Create directories with 0o755 initially; apply restrictive permissions bottom-up after writing files.
	var dirJobs []targetJob
	var fileIdxs []int
	for i := range jobs {
		if jobs[i].kind == dEntryDir {
			if err := mkdirAllInRoot(outRoot, jobs[i].path); err != nil {
				return err
			}
			dirJobs = append(dirJobs, jobs[i])
		} else if !(inPlace && jobs[i].kind == dEntrySameIdx) {
			fileIdxs = append(fileIdxs, i)
		}
	}

	var writeFE firstErr
	var activeOutBytes atomic.Int64

	execFileJob := func(jIdx int) {
		jb := &jobs[jIdx]
		var outBytes []byte
		allocated := false
		switch jb.kind {
		case dEntryEmpty:
			outBytes = nil
		case dEntrySameIdx, dEntryClone:
			outBytes = oldEntries[jb.oldIdx].Data
		case dEntryNewT:
			outBytes = textAll[jb.eOff : jb.eOff+jb.eLen]
		case dEntryNewB:
			outBytes = binAll[jb.eOff : jb.eOff+jb.eLen]
		case dEntryDelta:
			if activeOutBytes.Add(int64(jb.size)) > cfg.maxMemory {
				activeOutBytes.Add(-int64(jb.size))
				writeFE.Set(ErrLimitExceeded)
				return
			}
			allocated = true
			oldData := oldEntries[jb.oldIdx].Data
			if jb.checkBaseCRC && crc32c(oldData) != jb.baseCRC {
				activeOutBytes.Add(-int64(jb.size))
				writeFE.Set(ErrBaseMismatch)
				return
			}
			if len(jb.oldSpans) > 0 {
				ob := make([]byte, len(oldData))
				copy(ob, oldData)
				exe.FilterForward(ob, jb.oldSpans)
				oldData = ob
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
			if !okA {
				activeOutBytes.Add(-int64(jb.size))
				writeFE.Set(ErrCorrupt)
				return
			}
			if len(jb.newSpans) > 0 {
				exe.FilterInverse(rebuilt, jb.newSpans)
			}
			outBytes = rebuilt
		}
		if allocated {
			defer activeOutBytes.Add(-int64(jb.size))
		}
		if jb.hasCRC && crc32c(outBytes) != jb.crc {
			writeFE.Set(ErrChecksum)
			return
		}
		if err := writeFileInRoot(outRoot, jb.path, outBytes, jb.mode, jb.modTime); err != nil {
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

	// Restore directory permissions (including restrictive 0o555) and timestamps bottom-up!
	for i := len(dirJobs) - 1; i >= 0; i-- {
		nativeDir := filepath.FromSlash(dirJobs[i].path)
		if perm := dirJobs[i].mode.Perm(); perm != 0 {
			_ = outRoot.Chmod(nativeDir, perm)
		}
		mt := time.Unix(dirJobs[i].modTime, 0).UTC()
		_ = outRoot.Chtimes(nativeDir, mt, mt)
	}
	return nil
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
