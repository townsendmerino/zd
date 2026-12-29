// Solid multi-file directory delta bundles (ZDD1):
//   - Sorted path/metadata manifest with SHA-256-128 base-tree verification and 0-byte cross-tree cloning
//   - FastCDC chunk-overlap similarity auto-pairing for relocated + modified files
//   - Solid tree-wide sparse binary residuals and separated text/binary literal streams
package zd

import (
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/townsendmerino/zd/internal/exe"
)

const (
	dirPatchMagicV1 = "ZDD1\x00\x01"
	dirPatchMagic   = "ZDD1\x00\x02"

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

func doubleMemBudget(m int64) int64 {
	if m > math.MaxInt64/2 {
		return math.MaxInt64
	}
	return m * 2
}

// DiffDir computes a solid ZDD1 directory delta bundle transforming oldDir into newDir,
// automatically pairing renamed, copied, and relocated+edited files across the directory tree.
// Unchanged entries whose path, mode, size, and content match oldDir are encoded compactly by
// base index without re-storing mtime, so PatchDir preserves oldDir's mtimes for unchanged entries.
func DiffDir(oldDir, newDir string, opts ...Option) ([]byte, error) {
	cfg := applyOptions(opts)
	if err := cfg.ctxErr(); err != nil {
		return nil, err
	}

	var oldEntries, newEntries []treeEntry
	var errOld, errNew error
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); oldEntries, errOld = scanTree(oldDir, false, cfg) }()
	go func() { defer wg.Done(); newEntries, errNew = scanTree(newDir, false, cfg) }()
	wg.Wait()
	if errOld != nil {
		return nil, errOld
	}
	if errNew != nil {
		return nil, errNew
	}
	if len(oldEntries) > 1<<20 || len(newEntries) > 1<<20 {
		return nil, ErrLimitExceeded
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
		var candOIs []int
		for i := range oldEntries {
			if !oldEntries[i].Mode.IsDir() && oldEntries[i].Size >= 512 {
				candOIs = append(candOIs, i)
			}
		}
		if len(candOIs) > 0 {
			oldCDC11 := make([][][16]byte, len(candOIs))
			var cdcFE firstErr
			chunkCand := func(pos int) {
				if err := cfg.ctxErr(); err != nil {
					cdcFE.Set(err)
					return
				}
				oi := candOIs[pos]
				var dgs [][16]byte
				gotCRC, err := streamFastCDCFileCRC(oldRoot, oldEntries[oi].Path, oldEntries[oi].Size, 11, func(_, _ int, dg [16]byte) {
					dgs = append(dgs, dg)
				})
				if err != nil {
					cdcFE.Set(err)
					return
				}
				if gotCRC != oldEntries[oi].CRC32 {
					cdcFE.Set(fmt.Errorf("zd: concurrent file modification on %q", oldEntries[oi].Path))
					return
				}
				oldCDC11[pos] = dgs
			}
			nW := min(cfg.workers, len(candOIs))
			if nW <= 1 {
				for pos := range candOIs {
					chunkCand(pos)
					if err := cdcFE.Err(); err != nil {
						return nil, err
					}
				}
			} else {
				ch := make(chan int, len(candOIs))
				for pos := range candOIs {
					ch <- pos
				}
				close(ch)
				wg.Add(nW)
				for range nW {
					go func() {
						defer wg.Done()
						for pos := range ch {
							if !cdcFE.Failed() {
								chunkCand(pos)
							}
						}
					}()
				}
				wg.Wait()
				if err := cdcFE.Err(); err != nil {
					return nil, err
				}
			}
			chunkToOld = make(map[[16]byte]int, len(candOIs)*4)
			for pos, oi := range candOIs {
				for _, dg := range oldCDC11[pos] {
					if _, exists := chunkToOld[dg]; !exists {
						chunkToOld[dg] = oi
					}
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
	var diffFE firstErr
	memSem := newMemLimiter(doubleMemBudget(cfg.maxMemory))
	setDiffErr := func(err error) {
		if err != nil {
			diffFE.Set(err)
			memSem.Abort()
		}
	}

	var heavyCount int
	for i := range newEntries {
		if !newEntries[i].Mode.IsDir() && newEntries[i].Size >= 4<<20 {
			heavyCount++
		}
	}

	processEntry := func(idx int) {
		if err := cfg.ctxErr(); err != nil {
			setDiffErr(err)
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

		relNew, aErr := memSem.Acquire(cfg.ctx, int64(ne.Size))
		if aErr != nil {
			setDiffErr(aErr)
			return
		}
		neData, err := readFileInRoot(newRoot, ne.Path, ne.Size)
		if err != nil {
			relNew()
			setDiffErr(err)
			return
		}
		if crc32c(neData) != ne.CRC32 {
			relNew()
			setDiffErr(fmt.Errorf("zd: concurrent file modification on %q", ne.Path))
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
			relOld, oAErr := memSem.Acquire(cfg.ctx, int64(oe.Size))
			if oAErr != nil {
				relNew()
				setDiffErr(oAErr)
				return
			}
			oeData, rErr := readFileInRoot(oldRoot, oe.Path, oe.Size)
			if rErr != nil {
				relOld()
				relNew()
				setDiffErr(rErr)
				return
			}
			if crc32c(oeData) != oe.CRC32 {
				relOld()
				relNew()
				setDiffErr(fmt.Errorf("zd: concurrent file modification on %q", oe.Path))
				return
			}

			oldFilt := oeData
			newFilt := neData
			var oSpans, nSpans []exe.CodeSpan
			if !isTxt && len(oeData) >= 64 && len(neData) >= 64 && !isTextLike(oeData) {
				oSpans = exe.DetectSpans(oeData)
				nSpans = exe.DetectSpans(neData)
				if len(oSpans) > 0 && len(nSpans) > 0 {
					armOK, armUse := probeARM64Filter(oeData, neData, oSpans, nSpans)
					if armOK && !armUse {
						oSpans, nSpans = nil, nil
					} else {
						ob := make([]byte, len(oeData))
						copy(ob, oeData)
						exe.FilterForward(ob, oSpans)

						nb := make([]byte, len(neData))
						copy(nb, neData)
						exe.FilterForward(nb, nSpans)
						if armOK || probeFilterWin(oeData, neData, ob, nb, nSpans) {
							oldFilt = ob
							newFilt = nb
						} else {
							oSpans, nSpans = nil, nil
						}
					}
				} else {
					oSpans, nSpans = nil, nil
				}
			}

			subW := 1
			if ne.Size >= 4<<20 && cfg.workers > 1 {
				subW = max(1, cfg.workers/max(1, heavyCount))
			}
			oIdx := buildOldIndex(oldFilt, cfg.level, subW)
			wr, aWinErr := alignMultiWindowForTree(cfg.ctx, oldFilt, oIdx, newFilt, cfg.level, subW)
			relOld()
			if aWinErr != nil {
				relNew()
				setDiffErr(aWinErr)
				return
			}

			if int64(len(wr.ctrl))+int64(len(wr.resMeta))+int64(len(wr.resVals))+int64(len(wr.extra)) < int64(len(neData))*95/100 {
				relNew()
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
		// Keep relNew() semantic honest: rawNew remains live until stream assembly, bounded by totNew <= cfg.maxMemory.
		relNew()
	}

	jobOrder := make([]int, len(newEntries))
	for i := range jobOrder {
		jobOrder[i] = i
	}
	slices.SortStableFunc(jobOrder, func(a, b int) int {
		return cmp.Compare(newEntries[b].Size, newEntries[a].Size)
	})

	if len(jobOrder) <= 1 || cfg.workers <= 1 {
		for _, i := range jobOrder {
			processEntry(i)
			if err := diffFE.Err(); err != nil {
				return nil, err
			}
		}
	} else {
		nW := min(cfg.workers, len(jobOrder))
		ch := make(chan int, len(jobOrder))
		for _, i := range jobOrder {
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

	var capCtrl, capResMeta, capResVals, capText, capBin int
	for i := range results {
		r := &results[i]
		switch r.kind {
		case dEntryDelta:
			capCtrl += len(r.win.ctrl)
			capResMeta += len(r.win.resMeta)
			capResVals += len(r.win.resVals)
			if (r.dFlags & dDeltaTextEx) != 0 {
				capText += len(r.win.extra)
			} else {
				capBin += len(r.win.extra)
			}
		case dEntryNewT:
			capText += len(r.rawNew)
		case dEntryNewB:
			capBin += len(r.rawNew)
		}
	}
	metaStream := make([]byte, 0, len(newEntries)*32+64)
	ctrlStream := make([]byte, 0, capCtrl)
	resMetaStream := make([]byte, 0, capResMeta)
	resValsStream := make([]byte, 0, capResVals)
	textStream := make([]byte, 0, capText)
	binStream := make([]byte, 0, capBin)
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

	out := make([]byte, 0, 96+len(compStreams[0])+len(compStreams[1])+len(compStreams[2])+len(compStreams[3])+len(compStreams[4])+len(compStreams[5]))
	out = append(out, dirPatchMagic...)
	for k := range 6 {
		out = putUvar(out, uint64(rawLens[k]))
		out = putUvar(out, uint64(len(compStreams[k])))
	}
	for k := range 6 {
		out = append(out, compStreams[k]...)
	}
	bundleSum := sha256.Sum256(out)
	out = append(out, bundleSum[:]...)
	return out, nil
}

func resolveCanonicalDirPath(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	cur := abs
	var tail []string
	for {
		if resolved, rErr := filepath.EvalSymlinks(cur); rErr == nil {
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			return filepath.Clean(resolved), nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return filepath.Clean(abs), nil
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

func hasSameFileAncestor(childPath string, targetInfo os.FileInfo) bool {
	if targetInfo == nil {
		return false
	}
	abs, err := filepath.Abs(childPath)
	if err != nil {
		return false
	}
	cur := filepath.Dir(abs)
	for {
		if st, sErr := os.Stat(cur); sErr == nil && os.SameFile(st, targetInfo) {
			return true
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return false
		}
		cur = parent
	}
}

func checkPatchDirContainment(oldDir, outDir string) (inPlace bool, err error) {
	stOld, errOld := os.Stat(oldDir)
	stOut, errOut := os.Stat(outDir)
	if errOld == nil && errOut == nil && os.SameFile(stOld, stOut) {
		return true, nil
	}
	if errOld == nil && hasSameFileAncestor(outDir, stOld) {
		return false, fmt.Errorf("zd: oldDir %q and outDir %q must not contain each other", oldDir, outDir)
	}
	if errOut == nil && hasSameFileAncestor(oldDir, stOut) {
		return false, fmt.Errorf("zd: oldDir %q and outDir %q must not contain each other", oldDir, outDir)
	}
	cOld, err1 := resolveCanonicalDirPath(oldDir)
	cOut, err2 := resolveCanonicalDirPath(outDir)
	if err1 != nil || err2 != nil {
		return false, nil
	}
	if runtime.GOOS == "windows" {
		cOld = strings.ToLower(cOld)
		cOut = strings.ToLower(cOut)
	}
	if cOld == cOut {
		return true, nil
	}
	sep := string(filepath.Separator)
	oldWithSep := cOld
	if !strings.HasSuffix(oldWithSep, sep) {
		oldWithSep += sep
	}
	outWithSep := cOut
	if !strings.HasSuffix(outWithSep, sep) {
		outWithSep += sep
	}
	if strings.HasPrefix(cOut, oldWithSep) || strings.HasPrefix(cOld, outWithSep) {
		return false, fmt.Errorf("zd: oldDir %q and outDir %q must not contain each other", oldDir, outDir)
	}
	return false, nil
}

func checkSyncDirContainment(srcDir, dstDir string) error {
	inPlace, err := checkPatchDirContainment(srcDir, dstDir)
	if err != nil {
		return fmt.Errorf("zd: source %q and destination %q must not contain each other", srcDir, dstDir)
	}
	if inPlace {
		return fmt.Errorf("zd: source %q and destination %q refer to the same directory", srcDir, dstDir)
	}
	return nil
}

// PatchDir reconstructs a target directory tree in outDir from oldDir and a ZDD1 bundle,
// verifying base directory structure and per-file Castagnoli CRC-32C digests (supports in-place outDir == oldDir).
// Base-tree verification intentionally ignores mtimes so patches apply cleanly against fresh copies
// of oldDir; unchanged entries inherit their mtime from oldDir.
func PatchDir(oldDir, outDir string, patch []byte, opts ...Option) error {
	cfg := applyOptions(opts)
	if err := cfg.ctxErr(); err != nil {
		return err
	}
	if len(patch) < len(dirPatchMagic)+12 {
		return ErrCorrupt
	}
	hasV2Sum := false
	var wantSum [32]byte
	switch string(patch[:len(dirPatchMagic)]) {
	case dirPatchMagic:
		if len(patch) < len(dirPatchMagic)+12+32 {
			return ErrCorrupt
		}
		copy(wantSum[:], patch[len(patch)-32:])
		patch = patch[:len(patch)-32]
		hasV2Sum = true
	case dirPatchMagicV1:
		// Backward-compatible support for ZDD1\x00\x01 bundles written by zd v0.1.0..v0.1.3.
	default:
		return ErrCorrupt
	}
	inPlace, err := checkPatchDirContainment(oldDir, outDir)
	if err != nil {
		return err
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
	if hasV2Sum && sha256.Sum256(patch) != wantSum {
		return ErrChecksum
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

	diskEntries, err := walkTreeMeta(oldDir, cfg)
	if err != nil {
		return err
	}

	mp := 0
	nExpectedOldU, mp, ok := readUvar(meta, mp)
	if !ok || mp+32 > len(meta) || nExpectedOldU > 1<<20 {
		return ErrCorrupt
	}
	if int64(nExpectedOldU)*96 > cfg.maxMemory {
		return ErrLimitExceeded
	}
	var expBaseDigest, expRefDigest [16]byte
	copy(expBaseDigest[:], meta[mp:mp+16])
	copy(expRefDigest[:], meta[mp+16:mp+32])
	mp += 32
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

	rawJobs := make([]targetJob, int(nNewU))
	cCur, mCur, vCur, tCur, bCur := 0, 0, 0, 0, 0
	prevSameIdx := 0

	for i := range rawJobs {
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
			if sd < -int64(prevSameIdx) || sd >= int64(int(nExpectedOldU)-prevSameIdx) {
				return ErrCorrupt
			}
			oi := prevSameIdx + int(sd)
			prevSameIdx = oi + 1
			rawJobs[i] = targetJob{
				kind:   dEntrySameIdx,
				oldIdx: oi,
			}
			continue
		}

		pLenU, mp2, okP := readUvar(meta, mp)
		if !okP || pLenU == 0 || pLenU > 4096 || pLenU > uint64(len(meta)-mp2) {
			return ErrCorrupt
		}
		relP := string(meta[mp2 : mp2+int(pLenU)])
		if !validateRelPath(relP) {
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
			rawJobs[i] = jb
			continue
		}
		if kind == dEntryClone {
			rU, mp5, okR := readUvar(meta, mp)
			if !okR || rU >= nExpectedOldU {
				return ErrCorrupt
			}
			mp = mp5
			jb.oldIdx = int(rU)
			rawJobs[i] = jb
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
			if !okR || rU >= nExpectedOldU || mp6+5 > len(meta) {
				return ErrCorrupt
			}
			jb.oldIdx = int(rU)
			jb.baseCRC = binary.LittleEndian.Uint32(meta[mp6 : mp6+4])
			jb.checkBaseCRC = true
			jb.dFlags = meta[mp6+4]
			if (jb.dFlags & ^(dDeltaOldExe | dDeltaNewExe | dDeltaTextEx)) != 0 {
				return ErrCorrupt
			}
			mp = mp6 + 5
			if (jb.dFlags & dDeltaOldExe) != 0 {
				var okO bool
				jb.oldSpans, mp, okO = decodeSpans(meta, mp, uint64(cfg.maxMemory))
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
		rawJobs[i] = jb
	}
	if mp != len(meta) || cCur != len(ctrlAll) || mCur != len(resMetaAll) || vCur != len(resValsAll) || tCur != len(textAll) || bCur != len(binAll) {
		return ErrCorrupt
	}
	meta = nil
	decStreams[0] = nil

	oldRoot, err := os.OpenRoot(oldDir)
	if err != nil {
		return err
	}
	defer oldRoot.Close()

	maxOut := cfg.effectiveMaxOutput()

	bindJobsToOld := func(base []treeEntry, strictSpans bool) ([]targetJob, pathOrderValidator, error) {
		bound := make([]targetJob, len(rawJobs))
		pv := newPathOrderValidator(len(rawJobs), cfg.maxMemory)
		var totalWritten uint64
		for i := range rawJobs {
			jb := rawJobs[i]
			switch jb.kind {
			case dEntrySameIdx:
				oe := &base[jb.oldIdx]
				if !pv.Add(oe.Path, oe.Mode.IsDir()) {
					return nil, pv, pv.Err()
				}
				if oe.Size > uint64(cfg.maxMemory) {
					return nil, pv, ErrLimitExceeded
				}
				if oe.Mode.IsDir() {
					bound[i] = targetJob{kind: dEntryDir, path: oe.Path, mode: oe.Mode, modTime: oe.ModTime}
				} else if oe.Size == 0 {
					bound[i] = targetJob{kind: dEntryEmpty, path: oe.Path, dirSlash: path.Dir(oe.Path), mode: oe.Mode, modTime: oe.ModTime}
				} else {
					if !inPlace {
						if oe.Size > maxOut-totalWritten {
							return nil, pv, ErrLimitExceeded
						}
						totalWritten += oe.Size
					}
					bound[i] = targetJob{
						kind:     dEntrySameIdx,
						path:     oe.Path,
						dirSlash: path.Dir(oe.Path),
						mode:     oe.Mode,
						modTime:  oe.ModTime,
						size:     int(oe.Size),
						oldIdx:   jb.oldIdx,
					}
				}
			case dEntryDir, dEntryEmpty:
				if !pv.Add(jb.path, jb.kind == dEntryDir) {
					return nil, pv, pv.Err()
				}
				bound[i] = jb
			case dEntryClone:
				if !pv.Add(jb.path, false) {
					return nil, pv, pv.Err()
				}
				oe := &base[jb.oldIdx]
				if oe.Mode.IsDir() {
					if strictSpans {
						return nil, pv, ErrCorrupt
					}
					return nil, pv, ErrBaseMismatch
				}
				if oe.Size > uint64(cfg.maxMemory) || oe.Size > maxOut-totalWritten {
					return nil, pv, ErrLimitExceeded
				}
				totalWritten += oe.Size
				jb.size = int(oe.Size)
				bound[i] = jb
			case dEntryDelta:
				if !pv.Add(jb.path, false) {
					return nil, pv, pv.Err()
				}
				oe := &base[jb.oldIdx]
				if oe.Mode.IsDir() {
					if strictSpans {
						return nil, pv, ErrCorrupt
					}
					return nil, pv, ErrBaseMismatch
				}
				if uint64(jb.size) > maxOut-totalWritten {
					return nil, pv, ErrLimitExceeded
				}
				totalWritten += uint64(jb.size)
				if strictSpans {
					if oe.Size > uint64(cfg.maxMemory) {
						return nil, pv, ErrLimitExceeded
					}
					if len(jb.oldSpans) > 0 && !exe.ValidateSpans(jb.oldSpans, oe.Size) {
						return nil, pv, ErrCorrupt
					}
				}
				bound[i] = jb
			default: // dEntryNewT, dEntryNewB
				if !pv.Add(jb.path, false) {
					return nil, pv, pv.Err()
				}
				if uint64(jb.size) > maxOut-totalWritten {
					return nil, pv, ErrLimitExceeded
				}
				totalWritten += uint64(jb.size)
				bound[i] = jb
			}
		}
		return bound, pv, nil
	}

	var oldEntries []treeEntry
	var jobs []targetJob
	var pathValidator pathOrderValidator
	var jobAlreadyDone []bool
	var recordedOldCRC []atomic.Uint32
	oldRefCount := make(map[int]int)
	deltaRefCount := make(map[int]int)
	oldSoleJob := make(map[int]int)
	var referencedOld []bool
	var preloadList []int
	var preloadedBytes int64
	var wg sync.WaitGroup

	pristineTree := uint64(len(diskEntries)) == nExpectedOldU && computeBaseTreeDigest(diskEntries) == expBaseDigest
	if !pristineTree && !inPlace {
		return ErrBaseMismatch
	}

	wantDirs := make(map[string]bool, len(rawJobs))
	wantFiles := make(map[string]bool, len(rawJobs))

	usedResume := false
	if pristineTree {
		oldEntries = diskEntries
		var bErr error
		jobs, pathValidator, bErr = bindJobsToOld(oldEntries, true)
		if bErr != nil {
			return bErr
		}
		jobAlreadyDone = make([]bool, len(jobs))
		referencedOld = make([]bool, len(oldEntries))
		recordedOldCRC = make([]atomic.Uint32, len(oldEntries))

		writerJobAtPath := make(map[string]int)
		for i := range jobs {
			jb := &jobs[i]
			if jb.kind == dEntryDir {
				wantDirs[jb.path] = true
				continue
			}
			wantFiles[jb.path] = true
			if !(inPlace && jb.kind == dEntrySameIdx) {
				writerJobAtPath[jb.path] = i
			}
			switch jb.kind {
			case dEntrySameIdx:
				if jb.size > 0 {
					referencedOld[jb.oldIdx] = true
					if !inPlace {
						oldRefCount[jb.oldIdx]++
						oldSoleJob[jb.oldIdx] = i
					}
				}
			case dEntryClone:
				if jb.size > 0 {
					referencedOld[jb.oldIdx] = true
				}
				oldRefCount[jb.oldIdx]++
				oldSoleJob[jb.oldIdx] = i
			case dEntryDelta:
				if oldEntries[jb.oldIdx].Size > 0 {
					referencedOld[jb.oldIdx] = true
				}
				oldRefCount[jb.oldIdx]++
				deltaRefCount[jb.oldIdx]++
				oldSoleJob[jb.oldIdx] = i
			}
		}

		var totalReferencedOld uint64
		for oi := range oldRefCount {
			sz := oldEntries[oi].Size
			if sz > uint64(cfg.maxMemory) || totalReferencedOld > uint64(cfg.maxMemory)-sz {
				return ErrLimitExceeded
			}
			totalReferencedOld += sz
		}

		keepDirs := buildKeepDirs(wantDirs, wantFiles)
		hasInPlaceObstruction := func(rel string) bool {
			if keepDirs[rel] {
				return true
			}
			for idx := 0; ; {
				slash := strings.IndexByte(rel[idx:], '/')
				if slash < 0 {
					return false
				}
				if wantFiles[rel[:idx+slash]] {
					return true
				}
				idx += slash + 1
			}
		}

		var verifyOIs []int
		if inPlace {
			var writePaths []string
			for p := range writerJobAtPath {
				writePaths = append(writePaths, p)
			}
			aliasedOverwrites := detectAliasedOverwrites(oldRoot, oldEntries, writePaths)
			typeConflicts := detectTypeConflictOldEntries(oldRoot, oldEntries, wantDirs, wantFiles)
			for oi, used := range referencedOld {
				if !used {
					continue
				}
				p := oldEntries[oi].Path
				rc := oldRefCount[oi]
				wJob, exactOver := writerJobAtPath[p]
				threatened := (cfg.deleteDst && !wantFiles[p]) ||
					hasInPlaceObstruction(p) ||
					typeConflicts[oi] ||
					(exactOver && (rc > 1 || oldSoleJob[oi] != wJob)) ||
					(!exactOver && aliasedOverwrites[oi])
				if threatened && rc > 0 {
					preloadList = append(preloadList, oi)
				} else {
					verifyOIs = append(verifyOIs, oi)
				}
			}
		} else {
			for oi, used := range referencedOld {
				if used {
					verifyOIs = append(verifyOIs, oi)
				}
			}
		}

		if len(verifyOIs) > 0 {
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
			if len(verifyOIs) == 1 || cfg.workers <= 1 {
				for _, oi := range verifyOIs {
					verifyOne(oi)
					if err := verFE.Err(); err != nil {
						return err
					}
				}
			} else {
				nW := min(cfg.workers, len(verifyOIs))
				var nextV atomic.Uint32
				wg.Add(nW)
				for range nW {
					go func() {
						defer wg.Done()
						for !verFE.Failed() {
							vIdx := int(nextV.Add(1) - 1)
							if vIdx >= len(verifyOIs) {
								return
							}
							verifyOne(verifyOIs[vIdx])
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
			for _, oi := range preloadList {
				preloadedBytes += int64(oldEntries[oi].Size)
			}
			if preloadedBytes > cfg.maxMemory {
				return ErrLimitExceeded
			}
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

		plainCRCs := make([]uint32, len(oldEntries))
		for oi := range oldEntries {
			plainCRCs[oi] = recordedOldCRC[oi].Load()
		}
		if computeReferencedBaseDigest(referencedOld, plainCRCs) != expRefDigest {
			if !inPlace {
				return ErrBaseMismatch
			}
			// An earlier interrupted in-place run may have rewritten files without changing their sizes.
			usedResume = true
		}
	} else {
		usedResume = true
	}

	if usedResume {
		// Reconcile an interrupted in-place PatchDir run: every altered file on disk must already
		// match its target job's exact size and CRC-32C, and every remaining delta job's base donor
		// must still match its expected base CRC-32C.
		for i := range diskEntries {
			diskEntries[i].Data = nil
		}
		oldRefCount = make(map[int]int)
		deltaRefCount = make(map[int]int)
		oldSoleJob = make(map[int]int)
		preloadList = nil
		preloadedBytes = 0
		clear(wantDirs)
		clear(wantFiles)

		diskByPath := make(map[string]int, len(diskEntries))
		for k := range diskEntries {
			diskByPath[diskEntries[k].Path] = k
		}
		crcMemo := make([]uint32, len(diskEntries))
		crcDone := make([]bool, len(diskEntries))
		getDiskCRC := func(k int) (uint32, error) {
			if crcDone[k] {
				return crcMemo[k], nil
			}
			crc, cErr := computeFileCRCInRoot(oldRoot, diskEntries[k].Path, diskEntries[k].Size)
			if cErr != nil {
				return 0, cErr
			}
			crcMemo[k] = crc
			crcDone[k] = true
			return crc, nil
		}

		nExp := int(nExpectedOldU)
		if len(diskEntries) < nExp {
			return ErrBaseMismatch
		}
		if len(diskEntries) == nExp {
			oldEntries = diskEntries
		} else {
			extra := len(diskEntries) - nExp
			explicitByPath := make(map[string]int, len(rawJobs))
			explicitDirs := make(map[string]bool)
			explicitFiles := make(map[string]bool)
			deltaPaths := make(map[string]bool)
			for i := range rawJobs {
				rj := &rawJobs[i]
				if rj.kind == dEntrySameIdx {
					continue
				}
				explicitByPath[rj.path] = i
				if rj.kind == dEntryDir {
					explicitDirs[rj.path] = true
				} else {
					explicitFiles[rj.path] = true
					if rj.kind == dEntryDelta {
						deltaPaths[rj.path] = true
					}
				}
			}
			candKeepDirs := buildKeepDirs(explicitDirs, explicitFiles)
			drop := make([]bool, len(diskEntries))
			dropped := 0
			// Pass 1: newly created regular files (dEntryNewT, dEntryNewB, dEntryEmpty) already matching target CRC.
			for k := range diskEntries {
				if dropped == extra {
					break
				}
				de := &diskEntries[k]
				if de.Mode.IsDir() || deltaPaths[de.Path] {
					continue
				}
				jIdx, okJ := explicitByPath[de.Path]
				if !okJ {
					continue
				}
				rj := &rawJobs[jIdx]
				if (rj.kind == dEntryNewT || rj.kind == dEntryNewB) && de.Size == uint64(rj.size) {
					if c, cErr := getDiskCRC(k); cErr == nil && c == rj.crc {
						drop[k] = true
						dropped++
					}
				} else if rj.kind == dEntryEmpty && de.Size == 0 {
					drop[k] = true
					dropped++
				}
			}
			// Pass 2: newly created target directories if needed to account for remaining extra entries.
			for k := len(diskEntries) - 1; k >= 0 && dropped < extra; k-- {
				de := &diskEntries[k]
				if !drop[k] && de.Mode.IsDir() && candKeepDirs[de.Path] {
					drop[k] = true
					dropped++
				}
			}
			if dropped != extra {
				return ErrBaseMismatch
			}
			oldEntries = make([]treeEntry, 0, nExp)
			for k := range diskEntries {
				if !drop[k] {
					oldEntries = append(oldEntries, diskEntries[k])
				}
			}
		}

		var bErr error
		jobs, pathValidator, bErr = bindJobsToOld(oldEntries, false)
		if bErr != nil {
			return bErr
		}
		jobAlreadyDone = make([]bool, len(jobs))
		referencedOld = make([]bool, len(oldEntries))
		recordedOldCRC = make([]atomic.Uint32, len(oldEntries))

		madeProgress := len(diskEntries) > nExp
		for i := range jobs {
			if err := cfg.ctxErr(); err != nil {
				return err
			}
			jb := &jobs[i]
			if jb.kind == dEntryDir {
				wantDirs[jb.path] = true
				continue
			}
			wantFiles[jb.path] = true

			switch jb.kind {
			case dEntrySameIdx:
				dk, okD := diskByPath[jb.path]
				if !okD || diskEntries[dk].Mode.IsDir() || diskEntries[dk].Size != uint64(jb.size) {
					return ErrBaseMismatch
				}
				jobAlreadyDone[i] = true

			case dEntryEmpty:
				if dk, okD := diskByPath[jb.path]; okD && !diskEntries[dk].Mode.IsDir() && diskEntries[dk].Size == 0 {
					jobAlreadyDone[i] = true
				}

			case dEntryNewT, dEntryNewB:
				if dk, okD := diskByPath[jb.path]; okD && !diskEntries[dk].Mode.IsDir() && diskEntries[dk].Size == uint64(jb.size) {
					if c, cErr := getDiskCRC(dk); cErr == nil && c == jb.crc {
						jobAlreadyDone[i] = true
						madeProgress = true
					}
				}

			case dEntryDelta:
				oe := &oldEntries[jb.oldIdx]
				baseValid := false
				if bk, okB := diskByPath[oe.Path]; okB && !diskEntries[bk].Mode.IsDir() && diskEntries[bk].Size == oe.Size &&
					oe.Size <= uint64(cfg.maxMemory) && (len(jb.oldSpans) == 0 || exe.ValidateSpans(jb.oldSpans, oe.Size)) {
					if bCRC, cErr := getDiskCRC(bk); cErr == nil && bCRC == jb.baseCRC {
						baseValid = true
						recordedOldCRC[jb.oldIdx].Store(bCRC)
					}
				}
				targetDone := false
				if dk, okD := diskByPath[jb.path]; okD && !diskEntries[dk].Mode.IsDir() && diskEntries[dk].Size == uint64(jb.size) {
					if tCRC, cErr := getDiskCRC(dk); cErr == nil && tCRC == jb.crc {
						targetDone = true
					}
				}
				switch {
				case targetDone && (!baseValid || jb.crc != jb.baseCRC):
					jobAlreadyDone[i] = true
					madeProgress = true
				case baseValid:
					if oe.Size > 0 {
						referencedOld[jb.oldIdx] = true
					}
					oldRefCount[jb.oldIdx]++
					deltaRefCount[jb.oldIdx]++
					oldSoleJob[jb.oldIdx] = i
				default:
					return ErrBaseMismatch
				}

			case dEntryClone:
				oe := &oldEntries[jb.oldIdx]
				bk, okB := diskByPath[oe.Path]
				if !okB || diskEntries[bk].Mode.IsDir() || diskEntries[bk].Size != oe.Size {
					return ErrBaseMismatch
				}
				bCRC, cErr := getDiskCRC(bk)
				if cErr != nil {
					return ErrBaseMismatch
				}
				recordedOldCRC[jb.oldIdx].Store(bCRC)
				if oe.Size > 0 {
					referencedOld[jb.oldIdx] = true
				}
				oldRefCount[jb.oldIdx]++
				oldSoleJob[jb.oldIdx] = i
			}
		}

		if !madeProgress {
			return ErrBaseMismatch
		}

		var totalReferencedOld uint64
		for oi := range oldRefCount {
			sz := oldEntries[oi].Size
			if sz > uint64(cfg.maxMemory) || totalReferencedOld > uint64(cfg.maxMemory)-sz {
				return ErrLimitExceeded
			}
			totalReferencedOld += sz
		}

		writerJobAtPath := make(map[string]int)
		for i := range jobs {
			if jobs[i].kind != dEntryDir && !jobAlreadyDone[i] {
				writerJobAtPath[jobs[i].path] = i
			}
		}
		keepDirs := buildKeepDirs(wantDirs, wantFiles)
		hasInPlaceObstruction := func(rel string) bool {
			if keepDirs[rel] {
				return true
			}
			for idx := 0; ; {
				slash := strings.IndexByte(rel[idx:], '/')
				if slash < 0 {
					return false
				}
				if wantFiles[rel[:idx+slash]] {
					return true
				}
				idx += slash + 1
			}
		}
		var writePaths []string
		for p := range writerJobAtPath {
			writePaths = append(writePaths, p)
		}
		aliasedOverwrites := detectAliasedOverwrites(oldRoot, oldEntries, writePaths)
		typeConflicts := detectTypeConflictOldEntries(oldRoot, oldEntries, wantDirs, wantFiles)
		for oi, used := range referencedOld {
			if !used {
				continue
			}
			p := oldEntries[oi].Path
			rc := oldRefCount[oi]
			wJob, exactOver := writerJobAtPath[p]
			threatened := (cfg.deleteDst && !wantFiles[p]) ||
				hasInPlaceObstruction(p) ||
				typeConflicts[oi] ||
				(exactOver && (rc > 1 || oldSoleJob[oi] != wJob)) ||
				(!exactOver && aliasedOverwrites[oi])
			if threatened && rc > 0 {
				preloadList = append(preloadList, oi)
			}
		}
		if len(preloadList) > 0 {
			for _, oi := range preloadList {
				preloadedBytes += int64(oldEntries[oi].Size)
			}
			if preloadedBytes > cfg.maxMemory {
				return ErrLimitExceeded
			}
			for _, oi := range preloadList {
				b, rErr := readFileInRoot(oldRoot, oldEntries[oi].Path, oldEntries[oi].Size)
				if rErr != nil {
					return rErr
				}
				recordedOldCRC[oi].Store(crc32c(b))
				oldEntries[oi].Data = b
			}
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

	if !cfg.deleteDst {
		if err := preflightOccupiedDirsInRoot(outRoot, wantFiles); err != nil {
			return err
		}
	}
	if err := clearTypeConflictsInRoot(outRoot, wantDirs, wantFiles, cfg.deleteDst); err != nil {
		return err
	}
	aliasTracker, err := canonicalizeAliasesInRoot(outRoot, wantDirs, wantFiles)
	if err != nil {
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
		} else if jobAlreadyDone[i] {
			if jobs[i].kind != dEntrySameIdx {
				nat := filepath.FromSlash(jobs[i].path)
				mt := time.Unix(jobs[i].modTime, 0).UTC()
				_ = outRoot.Chtimes(nat, mt, mt)
				_ = outRoot.Chmod(nat, effectiveApplyMode(jobs[i].mode))
			}
		} else if !(inPlace && jobs[i].kind == dEntrySameIdx) {
			addPrepDir(jobs[i].dirSlash)
			fileIdxs = append(fileIdxs, i)
		}
	}
	if err := prepareDirsInRoot(outRoot, dirsToPrepare, aliasTracker); err != nil {
		return err
	}

	var writeFE firstErr
	// Two budgets, always taken in the order base -> work, so no worker ever waits on memory
	// that it is holding itself:
	//   - memSem (maxMemory) covers base files: preloaded, shared, and per-job reads. Their sum
	//     is bounded by totalReferencedOld <= maxMemory above, so these grants do not wait.
	//   - workSem (2 * maxMemory, the same headroom DiffDir uses) covers what one job builds:
	//     the output plus, when needed, a filtered copy of its base, taken as a single grant.
	//     Each is <= maxMemory, so a lone job always fits and holders never ask for more.
	memSem := newMemLimiter(cfg.maxMemory)
	if preloadedBytes > 0 && !memSem.Reserve(preloadedBytes) {
		return ErrLimitExceeded
	}
	workSem := newMemLimiter(doubleMemBudget(cfg.maxMemory))
	setWriteErr := func(err error) {
		if err != nil {
			writeFE.Set(err)
			memSem.Abort()
			workSem.Abort()
		}
	}

	// Reference-counted shared base cache for base files referenced by multiple dEntryDelta jobs,
	// avoiding duplicate concurrent 60 MiB+ base reads across workers.
	type sharedBaseSlot struct {
		mu      sync.Mutex
		data    []byte
		release func()
		rem     int
	}
	sharedBases := make(map[int]*sharedBaseSlot)
	for oi, drc := range deltaRefCount {
		if drc > 1 && oldEntries[oi].Data == nil {
			sharedBases[oi] = &sharedBaseSlot{rem: drc}
		}
	}

	acquireDeltaBase := func(oi int) (data []byte, owned bool, done func(), err error) {
		if pre := oldEntries[oi].Data; pre != nil {
			return pre, false, func() {}, nil
		}
		sz := oldEntries[oi].Size
		slot, shared := sharedBases[oi]
		if !shared {
			rel, aErr := memSem.Acquire(cfg.ctx, int64(sz))
			if aErr != nil {
				return nil, false, nil, aErr
			}
			b, rErr := readFileInRoot(oldRoot, oldEntries[oi].Path, sz)
			if rErr != nil {
				rel()
				return nil, false, nil, rErr
			}
			return b, true, rel, nil
		}

		slot.mu.Lock()
		if slot.data == nil {
			rel, aErr := memSem.Acquire(cfg.ctx, int64(sz))
			if aErr != nil {
				slot.mu.Unlock()
				return nil, false, nil, aErr
			}
			b, rErr := readFileInRoot(oldRoot, oldEntries[oi].Path, sz)
			if rErr != nil {
				rel()
				slot.mu.Unlock()
				return nil, false, nil, rErr
			}
			slot.data = b
			slot.release = rel
		}
		b := slot.data
		slot.mu.Unlock()

		var once sync.Once
		return b, false, func() {
			once.Do(func() {
				slot.mu.Lock()
				slot.rem--
				if slot.rem <= 0 {
					slot.data = nil
					if slot.release != nil {
						slot.release()
						slot.release = nil
					}
				}
				slot.mu.Unlock()
			})
		}, nil
	}

	execFileJob := func(jIdx int) {
		if err := cfg.ctxErr(); err != nil {
			setWriteErr(err)
			return
		}
		jb := &jobs[jIdx]
		var outBytes []byte
		var releaseOut func()

		switch jb.kind {
		case dEntryEmpty:
			if err := writeFileInPreparedDir(outRoot, jb.dirSlash, jb.path, nil, jb.mode, jb.modTime, aliasTracker); err != nil {
				setWriteErr(err)
			}
			return

		case dEntrySameIdx, dEntryClone:
			if pre := oldEntries[jb.oldIdx].Data; pre != nil {
				if err := writeFileInPreparedDir(outRoot, jb.dirSlash, jb.path, pre, jb.mode, jb.modTime, aliasTracker); err != nil {
					setWriteErr(err)
				}
				return
			}
			err := copyFileInPreparedDir(oldRoot, oldEntries[jb.oldIdx].Path, uint64(jb.size), recordedOldCRC[jb.oldIdx].Load(), ErrBaseMismatch, outRoot, jb.dirSlash, jb.path, jb.mode, jb.modTime, aliasTracker)
			if err != nil {
				setWriteErr(err)
				return
			}
			return

		case dEntryNewT:
			outBytes = textAll[jb.eOff : jb.eOff+jb.eLen]
		case dEntryNewB:
			outBytes = binAll[jb.eOff : jb.eOff+jb.eLen]

		case dEntryDelta:
			oldData, ownedOld, doneBase, bErr := acquireDeltaBase(jb.oldIdx)
			if bErr != nil {
				setWriteErr(bErr)
				return
			}
			oldCRC := crc32c(oldData)
			if jb.checkBaseCRC && oldCRC != jb.baseCRC {
				doneBase()
				setWriteErr(ErrBaseMismatch)
				return
			}

			// One grant for everything this job allocates: asking for the filtered copy
			// separately while holding the output grant could wait forever.
			workNeed := int64(jb.size)
			needFiltCopy := len(jb.oldSpans) > 0 && !ownedOld
			if needFiltCopy {
				workNeed += int64(len(oldData))
			}
			var aErr error
			releaseOut, aErr = workSem.Acquire(cfg.ctx, workNeed)
			if aErr != nil {
				doneBase()
				setWriteErr(aErr)
				return
			}

			workOld := oldData
			if len(jb.oldSpans) > 0 {
				if ownedOld {
					exe.FilterForward(workOld, jb.oldSpans)
				} else {
					ob := make([]byte, len(oldData))
					copy(ob, oldData)
					exe.FilterForward(ob, jb.oldSpans)
					workOld = ob
				}
			}
			var extSrc []byte
			if jb.extraFromTextBuf {
				extSrc = textAll[jb.eOff : jb.eOff+jb.eLen]
			} else {
				extSrc = binAll[jb.eOff : jb.eOff+jb.eLen]
			}
			rebuilt, okA := applySingleWindowDelta(
				workOld,
				jb.size,
				ctrlAll[jb.cOff:jb.cOff+jb.cLen],
				resMetaAll[jb.mOff:jb.mOff+jb.mLen],
				resValsAll[jb.vOff:jb.vOff+jb.vLen],
				extSrc,
			)
			workOld = nil
			oldData = nil
			doneBase()
			if !okA {
				releaseOut()
				setWriteErr(ErrCorrupt)
				return
			}
			if len(jb.newSpans) > 0 {
				exe.FilterInverse(rebuilt, jb.newSpans)
			}
			outBytes = rebuilt
		}
		if releaseOut != nil {
			defer releaseOut()
		}
		if jb.hasCRC && crc32c(outBytes) != jb.crc {
			setWriteErr(ErrChecksum)
			return
		}
		if err := writeFileInPreparedDir(outRoot, jb.dirSlash, jb.path, outBytes, jb.mode, jb.modTime, aliasTracker); err != nil {
			setWriteErr(err)
			return
		}
	}

	runWave := func(wave []int) error {
		if len(wave) == 0 {
			return nil
		}
		if len(wave) == 1 || cfg.workers <= 1 {
			for _, jIdx := range wave {
				execFileJob(jIdx)
				if err := writeFE.Err(); err != nil {
					return err
				}
			}
			return nil
		}
		nW := min(cfg.workers, len(wave))
		ch := make(chan int, len(wave))
		for _, jIdx := range wave {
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
		return writeFE.Err()
	}

	if inPlace && len(preloadList) > 0 {
		sharedDonorPath := make(map[string]bool, len(preloadList))
		for _, oi := range preloadList {
			sharedDonorPath[oldEntries[oi].Path] = true
		}
		firstWave := make([]int, 0, len(fileIdxs))
		secondWave := make([]int, 0, len(preloadList))
		for _, jIdx := range fileIdxs {
			if sharedDonorPath[jobs[jIdx].path] {
				secondWave = append(secondWave, jIdx)
			} else {
				firstWave = append(firstWave, jIdx)
			}
		}
		if err := runWave(firstWave); err != nil {
			return err
		}
		if err := runWave(secondWave); err != nil {
			return err
		}
	} else if err := runWave(fileIdxs); err != nil {
		return err
	}

	if cfg.deleteDst {
		if err := pruneDestinationRoot(outRoot, wantDirs, wantFiles, true); err != nil {
			return err
		}
	}
	sweepStaleInternalTemps(outRoot)

	for i := len(dirJobs) - 1; i >= 0; i-- {
		nativeDir := filepath.FromSlash(dirJobs[i].path)
		mt := time.Unix(dirJobs[i].modTime, 0).UTC()
		_ = outRoot.Chtimes(nativeDir, mt, mt)
		_ = outRoot.Chmod(nativeDir, effectiveApplyMode(dirJobs[i].mode))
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
			if extLen == 0 || numResU != 0 || seekDelta != 0 {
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
