// Blind 2-party 2-RTT wire directory synchronization (ZDS1):
//   - Parallel SHA-256-128 receiver manifest and 0-byte cross-tree move/swap cloning
//   - Selective adaptive FastCDC (1..8 KiB) block signatures only for modified files
//   - Solid multi-lane literal delta framing with per-file CRC-32C verification
package zd

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	syncWireMagic = "ZDS1\x00\x01"

	wOpDir       uint8 = 0
	wOpEmpty     uint8 = 1
	wOpUnchanged uint8 = 2
	wOpClone     uint8 = 3
	wOpRecipe    uint8 = 4
)

// WireStats summarizes wire byte counts and file operation totals for 2-party sync operations.
type WireStats struct {
	RxBytes        int64
	TxBytes        int64
	TotalWireBytes int64
	FilesUnchanged int
	FilesCloned    int
	FilesPatched   int
	FilesNew       int
}

func writeFrame(ctx context.Context, w io.Writer, raw []byte, level int, allowBWT, allowFilt bool, workers int) error {
	comp, err := compressStreamCtx(ctx, raw, level, allowBWT, allowFilt, workers)
	if err != nil {
		return err
	}
	return writePrecompressedFrame(w, len(raw), comp)
}

func writePrecompressedFrame(w io.Writer, rawLen int, comp []byte) error {
	if uint64(rawLen) > math.MaxUint32 || uint64(len(comp)) > math.MaxUint32 {
		return ErrLimitExceeded
	}
	var hdr [8]byte
	binary.LittleEndian.PutUint32(hdr[0:4], uint32(rawLen))
	binary.LittleEndian.PutUint32(hdr[4:8], uint32(len(comp)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(comp)
	return err
}

func readFrame(ctx context.Context, r io.Reader, maxMem int64, workers int) ([]byte, error) {
	var hdr [8]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	rawLenU := uint64(binary.LittleEndian.Uint32(hdr[0:4]))
	compLenU := uint64(binary.LittleEndian.Uint32(hdr[4:8]))
	maxComp := uint64(maxMem) + (uint64(maxMem) >> 16) + 1024
	if rawLenU > uint64(maxMem) || compLenU > maxComp {
		return nil, ErrLimitExceeded
	}
	compLen := int(compLenU)
	rawLen := int(rawLenU)

	var comp []byte
	if compLen <= 4<<20 {
		comp = make([]byte, compLen)
		if _, err := io.ReadFull(r, comp); err != nil {
			return nil, err
		}
	} else {
		var buf bytes.Buffer
		buf.Grow(4 << 20)
		n, err := io.CopyN(&buf, r, int64(compLen))
		if err != nil || n != int64(compLen) {
			if err != nil {
				return nil, err
			}
			return nil, io.ErrUnexpectedEOF
		}
		comp = buf.Bytes()
	}

	raw, endPos, err := decompressStreamCtx(ctx, comp, 0, rawLen, maxMem, workers)
	if err != nil {
		return nil, err
	}
	if endPos != compLen {
		return nil, ErrCorrupt
	}
	return raw, nil
}

// RunReceiver executes the destination receiver side of the ZDS1 2-RTT sync protocol over r and w,
// applying updates safely inside dstDir.
func RunReceiver(dstDir string, r io.Reader, w io.Writer, opts ...Option) error {
	cfg := applyOptions(opts)
	return runReceiver(dstDir, r, w, nil, cfg)
}

func runReceiver(dstDir string, r io.Reader, w io.Writer, stats *WireStats, cfg config) error {
	if err := cfg.ctxErr(); err != nil {
		return err
	}
	rxCount := &countingReader{r: r}
	txCount := &countingWriter{w: w}
	r = rxCount
	w = txCount

	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return err
	}

	oldEntries, err := scanTree(dstDir, false, cfg)
	if err != nil {
		return err
	}
	if len(oldEntries) > 1<<20 {
		return ErrLimitExceeded
	}

	man := make([]byte, 0, len(oldEntries)*40+16)
	man = append(man, syncWireMagic...)
	man = putUvar(man, uint64(len(oldEntries)))
	for i := range oldEntries {
		e := &oldEntries[i]
		man = putUvar(man, uint64(len(e.Path)))
		man = append(man, e.Path...)
		man = putUvar(man, uint64(e.Mode))
		man = putUvar(man, zigZagEncode(e.ModTime))
		if !e.Mode.IsDir() {
			man = putUvar(man, e.Size)
			man = append(man, e.Digest[:]...)
		}
	}
	if err := writeFrame(cfg.ctx, w, man, cfg.level, true, false, cfg.workers); err != nil {
		return err
	}
	man = nil
	if err := cfg.ctxErr(); err != nil {
		return err
	}

	reqBuf, err := readFrame(cfg.ctx, r, cfg.maxMemory, cfg.workers)
	if err != nil {
		return err
	}
	rp := 0
	nReqU, rp, ok := readUvar(reqBuf, rp)
	if !ok || nReqU > uint64(len(oldEntries)) {
		return ErrCorrupt
	}
	reqOldIdxs := make([]int, int(nReqU))
	seenReq := make(map[int]bool, int(nReqU))
	var cacheBudget uint64

	for i := range reqOldIdxs {
		idxU, rp2, okI := readUvar(reqBuf, rp)
		if !okI || idxU >= uint64(len(oldEntries)) {
			return ErrCorrupt
		}
		oi := int(idxU)
		if oldEntries[oi].Mode.IsDir() || seenReq[oi] {
			return ErrCorrupt
		}
		seenReq[oi] = true
		sz := oldEntries[oi].Size
		if sz > uint64(cfg.maxMemory) || cacheBudget > uint64(cfg.maxMemory)-sz {
			return ErrLimitExceeded
		}
		cacheBudget += sz
		reqOldIdxs[i] = oi
		rp = rp2
	}
	if rp != len(reqBuf) {
		return ErrCorrupt
	}
	reqBuf = nil

	dstRoot, err := os.OpenRoot(dstDir)
	if err != nil {
		return err
	}
	defer dstRoot.Close()

	type oldChunkLoc struct {
		oldFileIdx int
		off        int
		len        int
	}
	fileChunks := make([][]cdcSpan, len(reqOldIdxs))

	if len(reqOldIdxs) > 0 {
		var sigFE firstErr
		chunkOne := func(k int) {
			if err := cfg.ctxErr(); err != nil {
				sigFE.Set(err)
				return
			}
			oi := reqOldIdxs[k]
			sz := oldEntries[oi].Size
			bits := targetCDCBitsForSize(sz)
			avg := 1 << bits
			spans := make([]cdcSpan, 0, int(sz)/avg+4)
			if err := streamFastCDCFile(dstRoot, oldEntries[oi].Path, sz, bits, func(off, length int, dg [16]byte) {
				spans = append(spans, cdcSpan{off: off, len: length, digest: dg})
			}); err != nil {
				sigFE.Set(err)
				return
			}
			fileChunks[k] = spans
		}
		nW := min(cfg.workers, len(reqOldIdxs))
		ch := make(chan int, len(reqOldIdxs))
		for k := range reqOldIdxs {
			ch <- k
		}
		close(ch)
		var wg sync.WaitGroup
		wg.Add(nW)
		for range nW {
			go func() {
				defer wg.Done()
				for k := range ch {
					if !sigFE.Failed() {
						chunkOne(k)
					}
				}
			}()
		}
		wg.Wait()
		if err := sigFE.Err(); err != nil {
			return err
		}
	}

	var allChunks []oldChunkLoc
	var sigStream []byte
	sigStream = putUvar(sigStream, uint64(len(reqOldIdxs)))
	for k, oi := range reqOldIdxs {
		spans := fileChunks[k]
		sigStream = putUvar(sigStream, uint64(len(spans)))
		for _, sp := range spans {
			allChunks = append(allChunks, oldChunkLoc{oldFileIdx: oi, off: sp.off, len: sp.len})
			sigStream = putUvar(sigStream, uint64(sp.len))
			sigStream = append(sigStream, sp.digest[:]...)
		}
	}
	fileChunks = nil
	if err := writeFrame(cfg.ctx, w, sigStream, cfg.level, false, false, cfg.workers); err != nil {
		return err
	}
	sigStream = nil
	if err := cfg.ctxErr(); err != nil {
		return err
	}

	recipeBuf, err := readFrame(cfg.ctx, r, cfg.maxMemory, cfg.workers)
	if err != nil {
		return err
	}
	textLits, err := readFrame(cfg.ctx, r, cfg.maxMemory, cfg.workers)
	if err != nil {
		return err
	}
	binLits, err := readFrame(cfg.ctx, r, cfg.maxMemory, cfg.workers)
	if err != nil {
		return err
	}
	if err := cfg.ctxErr(); err != nil {
		return err
	}

	dp := 0
	nTgtU, dp, ok := readUvar(recipeBuf, dp)
	if !ok || nTgtU > 1<<20 || nTgtU > uint64(len(recipeBuf)-dp) {
		return ErrCorrupt
	}
	if int64(nTgtU)*128 > cfg.maxMemory {
		return ErrLimitExceeded
	}

	type pieceSpec struct {
		isOld    bool
		chunkID  int
		fromText bool
		litOff   int
		litLen   int
	}
	type applyTask struct {
		op       uint8
		path     string
		dirSlash string
		mode     fs.FileMode
		modTime  int64
		size     int
		crc      uint32
		oldIdx   int
		pieces   []pieceSpec
	}
	tasks := make([]applyTask, int(nTgtU))
	tCur, bCur := 0, 0
	var totalPiecesMem int64
	var totalOutputBytes uint64
	maxOut := cfg.effectiveMaxOutput()
	pathValidator := newPathOrderValidator(int(nTgtU), cfg.maxMemory)

	oldExistFile := make(map[string]int, len(oldEntries))
	for oi := range oldEntries {
		if !oldEntries[oi].Mode.IsDir() {
			oldExistFile[oldEntries[oi].Path] = oi
		}
	}

	for i := range tasks {
		if i&255 == 0 {
			if err := cfg.ctxErr(); err != nil {
				return err
			}
		}
		if dp >= len(recipeBuf) {
			return ErrCorrupt
		}
		op := recipeBuf[dp]
		dp++
		pLenU, dp2, okP := readUvar(recipeBuf, dp)
		if !okP || pLenU == 0 || pLenU > 4096 || pLenU > uint64(len(recipeBuf)-dp2) {
			return ErrCorrupt
		}
		relP := string(recipeBuf[dp2 : dp2+int(pLenU)])
		if !pathValidator.Add(relP, op == wOpDir) {
			return pathValidator.Err()
		}
		dp = dp2 + int(pLenU)
		modeU, dp3, okM := readUvar(recipeBuf, dp)
		modZ, dp4, okT := readUvar(recipeBuf, dp3)
		if !okM || !okT {
			return ErrCorrupt
		}
		dp = dp4
		tk := applyTask{
			op:      op,
			path:    relP,
			mode:    fs.FileMode(modeU),
			modTime: zigZagDecode(modZ),
		}
		if op != wOpDir {
			tk.dirSlash = path.Dir(relP)
		}
		switch op {
		case wOpDir:
		case wOpEmpty:
			if stats != nil {
				stats.FilesNew++
			}
		case wOpUnchanged:
			if _, exists := oldExistFile[relP]; !exists {
				return ErrCorrupt
			}
			if stats != nil {
				stats.FilesUnchanged++
			}
		case wOpClone:
			if stats != nil {
				stats.FilesCloned++
			}
			szU, dp5, okS := readUvar(recipeBuf, dp)
			if !okS || dp5+4 > len(recipeBuf) {
				return ErrCorrupt
			}
			if szU > uint64(cfg.maxMemory) || szU > maxOut-totalOutputBytes {
				return ErrLimitExceeded
			}
			totalOutputBytes += szU
			tk.size = int(szU)
			tk.crc = binary.LittleEndian.Uint32(recipeBuf[dp5 : dp5+4])
			dp = dp5 + 4
			oiU, dp6, okO := readUvar(recipeBuf, dp)
			if !okO || oiU >= uint64(len(oldEntries)) || oldEntries[int(oiU)].Mode.IsDir() || oldEntries[int(oiU)].Size != szU {
				return ErrCorrupt
			}
			tk.oldIdx = int(oiU)
			dp = dp6
		case wOpRecipe:
			szU, dp5, okS := readUvar(recipeBuf, dp)
			if !okS || dp5+4 > len(recipeBuf) {
				return ErrCorrupt
			}
			if szU > uint64(cfg.maxMemory) || szU > maxOut-totalOutputBytes {
				return ErrLimitExceeded
			}
			totalOutputBytes += szU
			tk.size = int(szU)
			tk.crc = binary.LittleEndian.Uint32(recipeBuf[dp5 : dp5+4])
			dp = dp5 + 4
			nPiecesU, dp6, okN := readUvar(recipeBuf, dp)
			if !okN || nPiecesU > 1<<20 || nPiecesU > uint64((len(recipeBuf)-dp6)/2+1) {
				return ErrCorrupt
			}
			totalPiecesMem += int64(nPiecesU) * 40
			if int64(nTgtU)*160+totalPiecesMem > cfg.maxMemory {
				return ErrLimitExceeded
			}
			dp = dp6
			pieces := make([]pieceSpec, int(nPiecesU))
			sumLen := 0
			hadOldPiece := false
			for pIdx := range pieces {
				if dp >= len(recipeBuf) {
					return ErrCorrupt
				}
				tag := recipeBuf[dp]
				dp++
				switch tag {
				case 0:
					cidU, dp7, okC := readUvar(recipeBuf, dp)
					if !okC || cidU >= uint64(len(allChunks)) {
						return ErrCorrupt
					}
					dp = dp7
					cl := allChunks[int(cidU)]
					if cl.len <= 0 || cl.len > tk.size-sumLen {
						return ErrCorrupt
					}
					pieces[pIdx] = pieceSpec{isOld: true, chunkID: int(cidU), litLen: cl.len}
					sumLen += cl.len
					hadOldPiece = true
				case 1:
					lU, dp7, okL := readUvar(recipeBuf, dp)
					if !okL || lU == 0 || lU > uint64(len(textLits)-tCur) || int(lU) > tk.size-sumLen {
						return ErrCorrupt
					}
					dp = dp7
					pieces[pIdx] = pieceSpec{fromText: true, litOff: tCur, litLen: int(lU)}
					tCur += int(lU)
					sumLen += int(lU)
				case 2:
					lU, dp7, okL := readUvar(recipeBuf, dp)
					if !okL || lU == 0 || lU > uint64(len(binLits)-bCur) || int(lU) > tk.size-sumLen {
						return ErrCorrupt
					}
					dp = dp7
					pieces[pIdx] = pieceSpec{fromText: false, litOff: bCur, litLen: int(lU)}
					bCur += int(lU)
					sumLen += int(lU)
				default:
					return ErrCorrupt
				}
			}
			if sumLen != tk.size {
				return ErrCorrupt
			}
			if stats != nil {
				if hadOldPiece {
					stats.FilesPatched++
				} else {
					stats.FilesNew++
				}
			}
			tk.pieces = pieces
		default:
			return ErrCorrupt
		}
		tasks[i] = tk
	}
	if dp != len(recipeBuf) || tCur != len(textLits) || bCur != len(binLits) {
		return ErrCorrupt
	}
	recipeBuf = nil

	if err := pathValidator.CheckRoot(dstRoot); err != nil {
		return err
	}

	oldByPath := make(map[string]int, len(oldEntries))
	for i := range oldEntries {
		if !oldEntries[i].Mode.IsDir() {
			oldByPath[oldEntries[i].Path] = i
		}
	}

	wantDirs := make(map[string]bool, len(tasks))
	wantFiles := make(map[string]bool, len(tasks))
	var dirTasks []applyTask
	var fileTaskIdxs []int
	var writeTargetPaths []string
	var dirsToPrepare []string
	seenPrepDir := make(map[string]struct{}, len(tasks)/4+8)
	addPrepDir := func(d string) {
		if d == "" || d == "." {
			return
		}
		if _, ok := seenPrepDir[d]; !ok {
			seenPrepDir[d] = struct{}{}
			dirsToPrepare = append(dirsToPrepare, d)
		}
	}

	for i := range tasks {
		if tasks[i].op == wOpDir {
			wantDirs[tasks[i].path] = true
			addPrepDir(tasks[i].path)
			dirTasks = append(dirTasks, tasks[i])
		} else {
			wantFiles[tasks[i].path] = true
			if tasks[i].op != wOpUnchanged {
				addPrepDir(tasks[i].dirSlash)
				fileTaskIdxs = append(fileTaskIdxs, i)
				writeTargetPaths = append(writeTargetPaths, tasks[i].path)
			} else if oi, okP := oldByPath[tasks[i].path]; okP && oldEntries[oi].ModTime != tasks[i].modTime {
				mt := time.Unix(tasks[i].modTime, 0).UTC()
				_ = dstRoot.Chtimes(filepath.FromSlash(tasks[i].path), mt, mt)
			}
		}
	}
	overwrittenOld := detectAliasedOverwrites(dstRoot, oldEntries, writeTargetPaths)

	hasFileConflict := func(rel string) bool {
		if wantDirs[rel] {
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

	preloadOld := make(map[int]bool)
	for _, tIdx := range fileTaskIdxs {
		tk := &tasks[tIdx]
		switch tk.op {
		case wOpClone:
			oi := tk.oldIdx
			if hasFileConflict(oldEntries[oi].Path) || (overwrittenOld[oi] && oldEntries[oi].Path != tk.path) {
				preloadOld[oi] = true
			}
		case wOpRecipe:
			for _, pc := range tk.pieces {
				if pc.isOld {
					oi := allChunks[pc.chunkID].oldFileIdx
					if hasFileConflict(oldEntries[oi].Path) || (overwrittenOld[oi] && oldEntries[oi].Path != tk.path) {
						preloadOld[oi] = true
					}
				}
			}
		}
	}

	baseBytesCache := make(map[int][]byte, len(preloadOld))
	var preloadedBudget uint64
	for oi := range preloadOld {
		sz := oldEntries[oi].Size
		if sz > uint64(cfg.maxMemory) || preloadedBudget > uint64(cfg.maxMemory)-sz {
			return ErrLimitExceeded
		}
		preloadedBudget += sz
		b, err := readFileInRoot(dstRoot, oldEntries[oi].Path, sz)
		if err != nil {
			return err
		}
		baseBytesCache[oi] = b
	}

	if err := clearTypeConflictsInRoot(dstRoot, wantDirs, wantFiles, cfg.deleteDst); err != nil {
		return err
	}
	aliasTracker, err := canonicalizeAliasesInRoot(dstRoot, wantDirs, wantFiles)
	if err != nil {
		return err
	}
	if err := prepareDirsInRoot(dstRoot, dirsToPrepare, aliasTracker); err != nil {
		return err
	}

	var applyFE firstErr
	memSem := newMemLimiter(cfg.maxMemory)
	if preloadedBudget > 0 && !memSem.Reserve(int64(preloadedBudget)) {
		return ErrLimitExceeded
	}
	setApplyErr := func(err error) {
		if err != nil {
			applyFE.Set(err)
			memSem.Abort()
		}
	}

	runTask := func(tIdx int) {
		if err := cfg.ctxErr(); err != nil {
			setApplyErr(err)
			return
		}
		tk := &tasks[tIdx]
		var out []byte
		var releaseMem func()
		switch tk.op {
		case wOpEmpty:
			if err := writeFileInPreparedDir(dstRoot, tk.dirSlash, tk.path, nil, tk.mode, tk.modTime, aliasTracker); err != nil {
				setApplyErr(err)
			}
			return
		case wOpClone:
			if pre, okC := baseBytesCache[tk.oldIdx]; okC {
				if len(pre) != tk.size || crc32c(pre) != tk.crc {
					setApplyErr(ErrChecksum)
					return
				}
				if err := writeFileInPreparedDir(dstRoot, tk.dirSlash, tk.path, pre, tk.mode, tk.modTime, aliasTracker); err != nil {
					setApplyErr(err)
				}
				return
			}
			crc, cErr := copyFileInPreparedDir(dstRoot, oldEntries[tk.oldIdx].Path, uint64(tk.size), dstRoot, tk.dirSlash, tk.path, tk.mode, tk.modTime, aliasTracker)
			if cErr != nil {
				setApplyErr(cErr)
				return
			}
			if crc != tk.crc {
				_ = dstRoot.Remove(filepath.FromSlash(tk.path))
				setApplyErr(ErrChecksum)
				return
			}
			return
		case wOpRecipe:
			var aErr error
			releaseMem, aErr = memSem.Acquire(cfg.ctx, int64(tk.size))
			if aErr != nil {
				setApplyErr(aErr)
				return
			}
			out = make([]byte, tk.size)

			type diskSpan struct {
				dstOff int
				srcOff int
				length int
			}
			var diskSpans map[int][]diskSpan

			cur := 0
			for _, pc := range tk.pieces {
				if pc.isOld {
					loc := allChunks[pc.chunkID]
					if pre, okC := baseBytesCache[loc.oldFileIdx]; okC {
						copy(out[cur:cur+loc.len], pre[loc.off:loc.off+loc.len])
					} else {
						if diskSpans == nil {
							diskSpans = make(map[int][]diskSpan, 2)
						}
						diskSpans[loc.oldFileIdx] = append(diskSpans[loc.oldFileIdx], diskSpan{
							dstOff: cur,
							srcOff: loc.off,
							length: loc.len,
						})
					}
					cur += loc.len
				} else if pc.fromText {
					copy(out[cur:cur+pc.litLen], textLits[pc.litOff:pc.litOff+pc.litLen])
					cur += pc.litLen
				} else {
					copy(out[cur:cur+pc.litLen], binLits[pc.litOff:pc.litOff+pc.litLen])
					cur += pc.litLen
				}
			}
			for oi, spans := range diskSpans {
				f, oErr := dstRoot.Open(filepath.FromSlash(oldEntries[oi].Path))
				if oErr != nil {
					releaseMem()
					setApplyErr(oErr)
					return
				}
				for _, sp := range spans {
					if _, rErr := f.ReadAt(out[sp.dstOff:sp.dstOff+sp.length], int64(sp.srcOff)); rErr != nil {
						_ = f.Close()
						releaseMem()
						setApplyErr(rErr)
						return
					}
				}
				_ = f.Close()
			}
			if crc32c(out) != tk.crc {
				releaseMem()
				setApplyErr(ErrChecksum)
				return
			}
		}
		if releaseMem != nil {
			defer releaseMem()
		}
		if err := writeFileInPreparedDir(dstRoot, tk.dirSlash, tk.path, out, tk.mode, tk.modTime, aliasTracker); err != nil {
			setApplyErr(err)
			return
		}
	}

	if len(fileTaskIdxs) <= 1 || cfg.workers <= 1 {
		for _, tIdx := range fileTaskIdxs {
			runTask(tIdx)
			if err := applyFE.Err(); err != nil {
				return err
			}
		}
	} else {
		nW := min(cfg.workers, len(fileTaskIdxs))
		ch := make(chan int, len(fileTaskIdxs))
		for _, tIdx := range fileTaskIdxs {
			ch <- tIdx
		}
		close(ch)
		var wg sync.WaitGroup
		wg.Add(nW)
		for range nW {
			go func() {
				defer wg.Done()
				for tIdx := range ch {
					if !applyFE.Failed() {
						runTask(tIdx)
					}
				}
			}()
		}
		wg.Wait()
		if err := applyFE.Err(); err != nil {
			return err
		}
	}

	if cfg.deleteDst {
		if err := pruneDestinationRoot(dstRoot, wantDirs, wantFiles, true); err != nil {
			return err
		}
	}

	for i := len(dirTasks) - 1; i >= 0; i-- {
		nativeDir := filepath.FromSlash(dirTasks[i].path)
		if perm := dirTasks[i].mode.Perm(); perm != 0 {
			_ = dstRoot.Chmod(nativeDir, perm)
		}
		mt := time.Unix(dirTasks[i].modTime, 0).UTC()
		_ = dstRoot.Chtimes(nativeDir, mt, mt)
	}
	if err := cfg.ctxErr(); err != nil {
		return err
	}
	if stats != nil {
		stats.RxBytes = rxCount.n.Load()
		stats.TxBytes = txCount.n.Load()
		stats.TotalWireBytes = stats.RxBytes + stats.TxBytes
	}
	return nil
}

// RunSender executes the source sender side of the ZDS1 2-RTT sync protocol over r and w,
// optionally recording transfer and file operation statistics in stats.
func RunSender(srcDir string, r io.Reader, w io.Writer, stats *WireStats, opts ...Option) error {
	cfg := applyOptions(opts)
	if err := cfg.ctxErr(); err != nil {
		return err
	}
	rxCount := &countingReader{r: r}
	txCount := &countingWriter{w: w}
	r = rxCount
	w = txCount

	var newEntries []treeEntry
	var scanErr error
	var scanWG sync.WaitGroup
	scanWG.Add(1)
	go func() {
		defer scanWG.Done()
		newEntries, scanErr = scanTree(srcDir, false, cfg)
	}()

	manBuf, err := readFrame(cfg.ctx, r, cfg.maxMemory, cfg.workers)
	scanWG.Wait()
	if err != nil {
		return err
	}
	if scanErr != nil {
		return scanErr
	}
	if len(newEntries) > 1<<20 {
		return ErrLimitExceeded
	}
	if err := cfg.ctxErr(); err != nil {
		return err
	}

	if len(manBuf) < len(syncWireMagic) || string(manBuf[:len(syncWireMagic)]) != syncWireMagic {
		return ErrCorrupt
	}
	mp := len(syncWireMagic)
	nOldU, mp, ok := readUvar(manBuf, mp)
	if !ok || nOldU > 1<<20 || nOldU > uint64(len(manBuf)-mp) {
		return ErrCorrupt
	}
	if int64(nOldU)*128 > cfg.maxMemory {
		return ErrLimitExceeded
	}
	oldEntries := make([]treeEntry, int(nOldU))
	byDigest := make(map[fileDigestKey]int, int(nOldU))
	byPath := make(map[string]int, int(nOldU))
	byBase := make(map[string][]int)

	for i := range oldEntries {
		pLenU, mp2, okP := readUvar(manBuf, mp)
		if !okP || pLenU == 0 || pLenU > 4096 || pLenU > uint64(len(manBuf)-mp2) {
			return ErrCorrupt
		}
		relP := string(manBuf[mp2 : mp2+int(pLenU)])
		if !validateRelPath(relP) {
			return ErrCorrupt
		}
		mp = mp2 + int(pLenU)
		modeU, mp3, okM := readUvar(manBuf, mp)
		modZ, mp4, okT := readUvar(manBuf, mp3)
		if !okM || !okT {
			return ErrCorrupt
		}
		mp = mp4
		e := treeEntry{
			Path:    relP,
			Mode:    fs.FileMode(modeU),
			ModTime: zigZagDecode(modZ),
		}
		if !e.Mode.IsDir() {
			szU, mp5, okS := readUvar(manBuf, mp)
			if !okS || mp5+16 > len(manBuf) {
				return ErrCorrupt
			}
			e.Size = szU
			copy(e.Digest[:], manBuf[mp5:mp5+16])
			mp = mp5 + 16

			byPath[e.Path] = i
			if e.Size > 0 {
				k := fileDigestKey{size: e.Size, digest: e.Digest}
				if _, exists := byDigest[k]; !exists {
					byDigest[k] = i
				}
				baseName := path.Base(e.Path)
				if len(byBase[baseName]) < 4 {
					byBase[baseName] = append(byBase[baseName], i)
				}
			}
		}
		oldEntries[i] = e
	}
	if mp != len(manBuf) {
		return ErrCorrupt
	}
	manBuf = nil

	reqSet := make(map[int]bool)
	var reqList []int
	addReq := func(oi int) {
		if !reqSet[oi] && oldEntries[oi].Size >= 256 {
			reqSet[oi] = true
			reqList = append(reqList, oi)
		}
	}

	var recipeIdxs []int
	var recipeTotalBytes uint64
	for i := range newEntries {
		ne := &newEntries[i]
		if ne.Mode.IsDir() || ne.Size == 0 {
			continue
		}
		if sameI, okP := byPath[ne.Path]; okP && !oldEntries[sameI].Mode.IsDir() &&
			oldEntries[sameI].Size == ne.Size && oldEntries[sameI].Digest == ne.Digest &&
			oldEntries[sameI].Mode.Perm() == ne.Mode.Perm() && oldEntries[sameI].ModTime == ne.ModTime {
			continue
		}
		k := fileDigestKey{size: ne.Size, digest: ne.Digest}
		if _, exact := byDigest[k]; exact {
			continue
		}
		if ne.Size > uint64(cfg.maxMemory) || recipeTotalBytes > uint64(cfg.maxMemory)-ne.Size {
			return ErrLimitExceeded
		}
		recipeTotalBytes += ne.Size
		recipeIdxs = append(recipeIdxs, i)
		if oi, samePath := byPath[ne.Path]; samePath {
			addReq(oi)
		} else {
			for _, oi := range byBase[path.Base(ne.Path)] {
				addReq(oi)
			}
		}
	}

	var reqBuf []byte
	reqBuf = putUvar(reqBuf, uint64(len(reqList)))
	for _, oi := range reqList {
		reqBuf = putUvar(reqBuf, uint64(oi))
	}
	if err := writeFrame(cfg.ctx, w, reqBuf, cfg.level, false, false, cfg.workers); err != nil {
		return err
	}
	reqBuf = nil

	srcRoot, err := os.OpenRoot(srcDir)
	if err != nil {
		return err
	}
	defer srcRoot.Close()

	// Load only wOpRecipe files from srcRoot in parallel while waiting for receiver sigBuf.
	var loadFE firstErr
	var loadWG sync.WaitGroup
	if len(recipeIdxs) > 0 {
		nW := min(cfg.workers, len(recipeIdxs))
		ch := make(chan int, len(recipeIdxs))
		for _, idx := range recipeIdxs {
			ch <- idx
		}
		close(ch)
		loadWG.Add(nW)
		for range nW {
			go func() {
				defer loadWG.Done()
				for idx := range ch {
					if loadFE.Failed() {
						return
					}
					if err := cfg.ctxErr(); err != nil {
						loadFE.Set(err)
						return
					}
					b, rErr := readFileInRoot(srcRoot, newEntries[idx].Path, newEntries[idx].Size)
					if rErr != nil {
						loadFE.Set(rErr)
						return
					}
					newEntries[idx].Data = b
				}
			}()
		}
	}

	sigBuf, err := readFrame(cfg.ctx, r, cfg.maxMemory, cfg.workers)
	loadWG.Wait()
	if err != nil {
		return err
	}
	if err := loadFE.Err(); err != nil {
		return err
	}
	if err := cfg.ctxErr(); err != nil {
		return err
	}

	sp := 0
	nRetFilesU, sp, ok := readUvar(sigBuf, sp)
	if !ok || nRetFilesU != uint64(len(reqList)) {
		return ErrCorrupt
	}
	type chunkSigKey struct {
		len    uint32
		digest [16]byte
	}
	chunkMap := make(map[chunkSigKey]int, len(reqList)*16)
	nextChunkID := 0
	for range int(nRetFilesU) {
		nSpansU, sp2, okN := readUvar(sigBuf, sp)
		if !okN || nSpansU > 1<<20 || nSpansU > uint64((len(sigBuf)-sp2)/17+1) {
			return ErrCorrupt
		}
		sp = sp2
		for range int(nSpansU) {
			if int64(nextChunkID+1)*64 > cfg.maxMemory {
				return ErrLimitExceeded
			}
			cLenU, sp3, okL := readUvar(sigBuf, sp)
			if !okL || cLenU == 0 || cLenU > math.MaxUint32 || sp3+16 > len(sigBuf) {
				return ErrCorrupt
			}
			var dg [16]byte
			copy(dg[:], sigBuf[sp3:sp3+16])
			sp = sp3 + 16
			ck := chunkSigKey{len: uint32(cLenU), digest: dg}
			if _, exists := chunkMap[ck]; !exists {
				chunkMap[ck] = nextChunkID
			}
			nextChunkID++
		}
	}
	if sp != len(sigBuf) {
		return ErrCorrupt
	}
	sigBuf = nil

	type senderPiece struct {
		isOld    bool
		chunkID  int
		fromText bool
		data     []byte
	}
	type senderPlan struct {
		op     uint8
		oldIdx int
		hadHit bool
		pieces []senderPiece
	}
	plans := make([]senderPlan, len(newEntries))
	var planFE firstErr

	planOne := func(idx int) {
		if err := cfg.ctxErr(); err != nil {
			planFE.Set(err)
			return
		}
		ne := &newEntries[idx]
		if ne.Mode.IsDir() {
			plans[idx] = senderPlan{op: wOpDir}
			return
		}
		if ne.Size == 0 {
			if oi, okP := byPath[ne.Path]; okP && !oldEntries[oi].Mode.IsDir() && oldEntries[oi].Size == 0 &&
				oldEntries[oi].Mode.Perm() == ne.Mode.Perm() && oldEntries[oi].ModTime == ne.ModTime {
				plans[idx] = senderPlan{op: wOpUnchanged}
			} else {
				plans[idx] = senderPlan{op: wOpEmpty}
			}
			return
		}

		if sameI, okP := byPath[ne.Path]; okP && !oldEntries[sameI].Mode.IsDir() &&
			oldEntries[sameI].Size == ne.Size && oldEntries[sameI].Digest == ne.Digest &&
			oldEntries[sameI].Mode.Perm() == ne.Mode.Perm() && oldEntries[sameI].ModTime == ne.ModTime {
			plans[idx] = senderPlan{op: wOpUnchanged}
			return
		}
		k := fileDigestKey{size: ne.Size, digest: ne.Digest}
		if oi, okD := byDigest[k]; okD {
			plans[idx] = senderPlan{op: wOpClone, oldIdx: oi}
			return
		}

		isTxt := isTextLike(ne.Data)
		if len(chunkMap) == 0 || ne.Size < 256 {
			plans[idx] = senderPlan{
				op:     wOpRecipe,
				pieces: []senderPiece{{isOld: false, fromText: isTxt, data: ne.Data}},
			}
			return
		}

		bits := targetCDCBitsForSize(ne.Size)
		if oi, samePath := byPath[ne.Path]; samePath && oldEntries[oi].Size >= 256 {
			bits = targetCDCBitsForSize(oldEntries[oi].Size)
		}
		spans := splitFastCDC(ne.Data, bits)
		var pieces []senderPiece
		litRunStart := -1
		litRunEnd := 0
		hadHit := false

		flushLit := func() {
			if litRunStart >= 0 && litRunEnd > litRunStart {
				pieces = append(pieces, senderPiece{
					isOld:    false,
					fromText: isTxt,
					data:     ne.Data[litRunStart:litRunEnd],
				})
				litRunStart = -1
			}
		}

		for _, cs := range spans {
			ck := chunkSigKey{len: uint32(cs.len), digest: cs.digest}
			if cid, hit := chunkMap[ck]; hit {
				flushLit()
				pieces = append(pieces, senderPiece{isOld: true, chunkID: cid})
				hadHit = true
			} else {
				if litRunStart < 0 {
					litRunStart = cs.off
				}
				litRunEnd = cs.off + cs.len
			}
		}
		flushLit()
		plans[idx] = senderPlan{op: wOpRecipe, hadHit: hadHit, pieces: pieces}
	}

	if len(newEntries) <= 1 || cfg.workers <= 1 {
		for i := range newEntries {
			planOne(i)
			if err := planFE.Err(); err != nil {
				return err
			}
		}
	} else {
		nW := min(cfg.workers, len(newEntries))
		ch := make(chan int, len(newEntries))
		for i := range newEntries {
			ch <- i
		}
		close(ch)
		var wg sync.WaitGroup
		wg.Add(nW)
		for range nW {
			go func() {
				defer wg.Done()
				for i := range ch {
					if !planFE.Failed() {
						planOne(i)
					}
				}
			}()
		}
		wg.Wait()
		if err := planFE.Err(); err != nil {
			return err
		}
	}

	var totalTextLit, totalBinLit int
	for i := range plans {
		for _, pc := range plans[i].pieces {
			if !pc.isOld {
				if pc.fromText {
					totalTextLit += len(pc.data)
				} else {
					totalBinLit += len(pc.data)
				}
			}
		}
	}
	recipeBuf := make([]byte, 0, len(newEntries)*32+16)
	textLits := make([]byte, 0, totalTextLit)
	binLits := make([]byte, 0, totalBinLit)
	recipeBuf = putUvar(recipeBuf, uint64(len(newEntries)))
	for i := range newEntries {
		ne := &newEntries[i]
		pl := &plans[i]
		recipeBuf = append(recipeBuf, pl.op)
		recipeBuf = putUvar(recipeBuf, uint64(len(ne.Path)))
		recipeBuf = append(recipeBuf, ne.Path...)
		recipeBuf = putUvar(recipeBuf, uint64(ne.Mode))
		recipeBuf = putUvar(recipeBuf, zigZagEncode(ne.ModTime))

		switch pl.op {
		case wOpUnchanged:
			if stats != nil {
				stats.FilesUnchanged++
			}
		case wOpEmpty:
			if stats != nil {
				stats.FilesNew++
			}
		case wOpClone:
			if stats != nil {
				stats.FilesCloned++
			}
			recipeBuf = putUvar(recipeBuf, ne.Size)
			var c4 [4]byte
			binary.LittleEndian.PutUint32(c4[:], ne.CRC32)
			recipeBuf = append(recipeBuf, c4[:]...)
			recipeBuf = putUvar(recipeBuf, uint64(pl.oldIdx))
		case wOpRecipe:
			if stats != nil {
				if pl.hadHit {
					stats.FilesPatched++
				} else {
					stats.FilesNew++
				}
			}
			recipeBuf = putUvar(recipeBuf, ne.Size)
			var c4 [4]byte
			binary.LittleEndian.PutUint32(c4[:], ne.CRC32)
			recipeBuf = append(recipeBuf, c4[:]...)
			recipeBuf = putUvar(recipeBuf, uint64(len(pl.pieces)))
			for _, pc := range pl.pieces {
				if pc.isOld {
					recipeBuf = append(recipeBuf, 0)
					recipeBuf = putUvar(recipeBuf, uint64(pc.chunkID))
				} else if pc.fromText {
					recipeBuf = append(recipeBuf, 1)
					recipeBuf = putUvar(recipeBuf, uint64(len(pc.data)))
					textLits = append(textLits, pc.data...)
				} else {
					recipeBuf = append(recipeBuf, 2)
					recipeBuf = putUvar(recipeBuf, uint64(len(pc.data)))
					binLits = append(binLits, pc.data...)
				}
			}
			pl.pieces = nil
			ne.Data = nil
		}
	}

	plans = nil
	newEntries = nil
	oldEntries = nil
	chunkMap = nil

	recipeLen, textLen, binLen := len(recipeBuf), len(textLits), len(binLits)
	specs3 := []rawStreamSpec{
		{data: recipeBuf, allowBWT: true, allowFilter: false},
		{data: textLits, allowBWT: true, allowFilter: false},
		{data: binLits, allowBWT: false, allowFilter: true},
	}
	recipeBuf, textLits, binLits = nil, nil, nil
	comp3, err := compressStreams(specs3, cfg.level, cfg.workers, nil, cfg.ctx)
	if err != nil {
		return err
	}

	if err := writePrecompressedFrame(w, recipeLen, comp3[0]); err != nil {
		return err
	}
	if err := writePrecompressedFrame(w, textLen, comp3[1]); err != nil {
		return err
	}
	if err := writePrecompressedFrame(w, binLen, comp3[2]); err != nil {
		return err
	}
	if stats != nil {
		stats.RxBytes = rxCount.n.Load()
		stats.TxBytes = txCount.n.Load()
		stats.TotalWireBytes = stats.RxBytes + stats.TxBytes
	}
	return nil
}

type countingWriter struct {
	w io.Writer
	n atomic.Int64
}

func (cw *countingWriter) Write(p []byte) (int, error) {
	n, err := cw.w.Write(p)
	cw.n.Add(int64(n))
	return n, err
}

// SyncWire synchronizes srcDir into dstDir in-process over bidirectional pipes using the ZDS1 2-RTT protocol.
func SyncWire(srcDir, dstDir string, opts ...Option) (WireStats, error) {
	cfg := applyOptions(opts)
	if err := cfg.ctxErr(); err != nil {
		return WireStats{}, err
	}
	stSrc, err := os.Stat(srcDir)
	if err != nil {
		return WireStats{}, err
	}
	if !stSrc.IsDir() {
		return WireStats{}, fmt.Errorf("zd: source %q is not a directory", srcDir)
	}

	r2sR, r2sW := io.Pipe()
	s2rR, s2rW := io.Pipe()

	done := make(chan struct{})
	defer close(done)
	if cfg.ctx != nil {
		go func() {
			select {
			case <-cfg.ctx.Done():
				cErr := cfg.ctx.Err()
				_ = r2sW.CloseWithError(cErr)
				_ = r2sR.CloseWithError(cErr)
				_ = s2rW.CloseWithError(cErr)
				_ = s2rR.CloseWithError(cErr)
			case <-done:
			}
		}()
	}

	var stats WireStats
	var sendErr, recvErr error
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		recvErr = runReceiver(dstDir, s2rR, r2sW, nil, cfg)
		if recvErr != nil {
			_ = r2sW.CloseWithError(recvErr)
			_ = s2rR.CloseWithError(recvErr)
		} else {
			_ = r2sW.Close()
		}
	}()
	go func() {
		defer wg.Done()
		sendErr = RunSender(srcDir, r2sR, s2rW, &stats, opts...)
		if sendErr != nil {
			_ = s2rW.CloseWithError(sendErr)
			_ = r2sR.CloseWithError(sendErr)
		} else {
			_ = s2rW.Close()
		}
	}()
	wg.Wait()
	if cErr := cfg.ctxErr(); cErr != nil {
		return stats, cErr
	}
	if recvErr != nil {
		return stats, recvErr
	}
	if sendErr != nil {
		return stats, sendErr
	}
	return stats, nil
}
