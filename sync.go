// Blind 2-party 2-RTT wire directory synchronization (ZDS1):
//   - Parallel SHA-256-128 + CRC-32C receiver manifest and cross-tree move/swap cloning
//   - Selective adaptive FastCDC (1..8 KiB) block signatures only for modified files
//   - Solid multi-lane literal delta framing across io.Reader / io.Writer pipes
package zd

import (
	"bytes"
	"encoding/binary"
	"io"
	"io/fs"
	"math"
	"os"
	"path"
	"path/filepath"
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

type WireStats struct {
	RxBytes        int64
	TxBytes        int64
	TotalWireBytes int64
	FilesUnchanged int
	FilesCloned    int
	FilesPatched   int
	FilesNew       int
}

func writeFrame(w io.Writer, raw []byte, level int, allowBWT, allowFilt bool, workers int) error {
	comp := compressStream(raw, level, allowBWT, allowFilt, workers)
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

func readFrame(r io.Reader, maxMem int64, workers int) ([]byte, error) {
	var hdr [8]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	rawLenU := uint64(binary.LittleEndian.Uint32(hdr[0:4]))
	compLenU := uint64(binary.LittleEndian.Uint32(hdr[4:8]))
	if rawLenU > uint64(maxMem) || compLenU > uint64(maxMem)+1024 {
		return nil, ErrLimitExceeded
	}
	compLen := int(compLenU)
	rawLen := int(rawLenU)

	// Progressive read when compLen > 4 MiB so an 8-byte header cannot immediately allocate 2 GiB.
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

	raw, endPos, err := decompressStream(comp, 0, rawLen, maxMem, workers)
	if err != nil {
		return nil, err
	}
	if endPos != compLen {
		return nil, ErrCorrupt
	}
	return raw, nil
}

func RunReceiver(dstDir string, r io.Reader, w io.Writer, opts ...Option) error {
	cfg := applyOptions(opts)
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return err
	}

	oldEntries, err := scanTree(dstDir, false, cfg)
	if err != nil {
		return err
	}

	var man []byte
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
	if err := writeFrame(w, man, cfg.level, true, false, cfg.workers); err != nil {
		return err
	}

	reqBuf, err := readFrame(r, cfg.maxMemory, cfg.workers)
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
	baseBytesCache := make(map[int][]byte, len(reqOldIdxs))
	var cacheMu sync.Mutex

	if len(reqOldIdxs) > 0 {
		var sigFE firstErr
		chunkOne := func(k int) {
			oi := reqOldIdxs[k]
			data, err := fs.ReadFile(dstRoot.FS(), oldEntries[oi].Path)
			if err != nil {
				sigFE.Set(err)
				return
			}
			if uint64(len(data)) != oldEntries[oi].Size {
				sigFE.Set(ErrBaseMismatch)
				return
			}
			cacheMu.Lock()
			baseBytesCache[oi] = data
			cacheMu.Unlock()
			bits := targetCDCBitsForSize(uint64(len(data)))
			fileChunks[k] = splitFastCDC(data, bits)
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
	if err := writeFrame(w, sigStream, cfg.level, false, false, cfg.workers); err != nil {
		return err
	}

	recipeBuf, err := readFrame(r, cfg.maxMemory, cfg.workers)
	if err != nil {
		return err
	}
	textLits, err := readFrame(r, cfg.maxMemory, cfg.workers)
	if err != nil {
		return err
	}
	binLits, err := readFrame(r, cfg.maxMemory, cfg.workers)
	if err != nil {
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
		op      uint8
		path    string
		mode    fs.FileMode
		modTime int64
		size    int
		crc     uint32
		oldIdx  int
		pieces  []pieceSpec
	}
	tasks := make([]applyTask, int(nTgtU))
	tCur, bCur := 0, 0
	needCloneLoad := make(map[int]bool)
	pathValidator := newPathOrderValidator(int(nTgtU))

	for i := range tasks {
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
			return ErrCorrupt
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
		switch op {
		case wOpDir, wOpEmpty, wOpUnchanged:
		case wOpClone:
			szU, dp5, okS := readUvar(recipeBuf, dp)
			if !okS || dp5+4 > len(recipeBuf) {
				return ErrCorrupt
			}
			if szU > uint64(cfg.maxMemory) {
				return ErrLimitExceeded
			}
			tk.size = int(szU)
			tk.crc = binary.LittleEndian.Uint32(recipeBuf[dp5 : dp5+4])
			dp = dp5 + 4
			oiU, dp6, okO := readUvar(recipeBuf, dp)
			if !okO || oiU >= uint64(len(oldEntries)) || oldEntries[int(oiU)].Mode.IsDir() || oldEntries[int(oiU)].Size != szU {
				return ErrCorrupt
			}
			tk.oldIdx = int(oiU)
			dp = dp6
			if _, cached := baseBytesCache[tk.oldIdx]; !cached {
				needCloneLoad[tk.oldIdx] = true
			}
		case wOpRecipe:
			szU, dp5, okS := readUvar(recipeBuf, dp)
			if !okS || dp5+4 > len(recipeBuf) {
				return ErrCorrupt
			}
			if szU > uint64(cfg.maxMemory) {
				return ErrLimitExceeded
			}
			tk.size = int(szU)
			tk.crc = binary.LittleEndian.Uint32(recipeBuf[dp5 : dp5+4])
			dp = dp5 + 4
			nPiecesU, dp6, okN := readUvar(recipeBuf, dp)
			if !okN || nPiecesU > 1<<20 || nPiecesU > uint64((len(recipeBuf)-dp6)/2+1) {
				return ErrCorrupt
			}
			dp = dp6
			pieces := make([]pieceSpec, int(nPiecesU))
			sumLen := 0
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
					if cl.len > tk.size-sumLen {
						return ErrCorrupt
					}
					pieces[pIdx] = pieceSpec{isOld: true, chunkID: int(cidU), litLen: cl.len}
					sumLen += cl.len
				case 1:
					lU, dp7, okL := readUvar(recipeBuf, dp)
					if !okL || lU > uint64(len(textLits)-tCur) || int(lU) > tk.size-sumLen {
						return ErrCorrupt
					}
					dp = dp7
					pieces[pIdx] = pieceSpec{fromText: true, litOff: tCur, litLen: int(lU)}
					tCur += int(lU)
					sumLen += int(lU)
				case 2:
					lU, dp7, okL := readUvar(recipeBuf, dp)
					if !okL || lU > uint64(len(binLits)-bCur) || int(lU) > tk.size-sumLen {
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
			tk.pieces = pieces
		default:
			return ErrCorrupt
		}
		tasks[i] = tk
	}
	if dp != len(recipeBuf) || tCur != len(textLits) || bCur != len(binLits) {
		return ErrCorrupt
	}

	for oi := range needCloneLoad {
		sz := oldEntries[oi].Size
		if sz > uint64(cfg.maxMemory) || cacheBudget > uint64(cfg.maxMemory)-sz {
			return ErrLimitExceeded
		}
		cacheBudget += sz
		b, err := fs.ReadFile(dstRoot.FS(), oldEntries[oi].Path)
		if err != nil {
			return err
		}
		if uint64(len(b)) != sz {
			return ErrBaseMismatch
		}
		baseBytesCache[oi] = b
	}

	wantDirs := make(map[string]bool, len(tasks))
	wantFiles := make(map[string]bool, len(tasks))
	for i := range tasks {
		if tasks[i].op == wOpDir {
			wantDirs[tasks[i].path] = true
		} else {
			wantFiles[tasks[i].path] = true
		}
	}
	if err := pruneDestinationRoot(dstRoot, wantDirs, wantFiles, cfg.deleteDst); err != nil {
		return err
	}

	var dirTasks []applyTask
	var fileTaskIdxs []int
	for i := range tasks {
		if tasks[i].op == wOpDir {
			if err := mkdirAllInRoot(dstRoot, tasks[i].path); err != nil {
				return err
			}
			dirTasks = append(dirTasks, tasks[i])
		} else if tasks[i].op != wOpUnchanged {
			fileTaskIdxs = append(fileTaskIdxs, i)
		}
	}

	var applyFE firstErr
	var activeBytes atomic.Int64

	runTask := func(tIdx int) {
		tk := &tasks[tIdx]
		var out []byte
		allocated := false
		switch tk.op {
		case wOpEmpty:
			out = nil
		case wOpClone:
			out = baseBytesCache[tk.oldIdx]
			if len(out) != tk.size || crc32c(out) != tk.crc {
				applyFE.Set(ErrChecksum)
				return
			}
		case wOpRecipe:
			if activeBytes.Add(int64(tk.size)) > cfg.maxMemory {
				activeBytes.Add(-int64(tk.size))
				applyFE.Set(ErrLimitExceeded)
				return
			}
			allocated = true
			out = make([]byte, tk.size)
			cur := 0
			for _, pc := range tk.pieces {
				if pc.isOld {
					loc := allChunks[pc.chunkID]
					src := baseBytesCache[loc.oldFileIdx][loc.off : loc.off+loc.len]
					copy(out[cur:cur+loc.len], src)
					cur += loc.len
				} else if pc.fromText {
					copy(out[cur:cur+pc.litLen], textLits[pc.litOff:pc.litOff+pc.litLen])
					cur += pc.litLen
				} else {
					copy(out[cur:cur+pc.litLen], binLits[pc.litOff:pc.litOff+pc.litLen])
					cur += pc.litLen
				}
			}
			if crc32c(out) != tk.crc {
				activeBytes.Add(-int64(tk.size))
				applyFE.Set(ErrChecksum)
				return
			}
		}
		if allocated {
			defer activeBytes.Add(-int64(tk.size))
		}
		if err := writeFileInRoot(dstRoot, tk.path, out, tk.mode, tk.modTime); err != nil {
			applyFE.Set(err)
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

	for i := len(dirTasks) - 1; i >= 0; i-- {
		nativeDir := filepath.FromSlash(dirTasks[i].path)
		if perm := dirTasks[i].mode.Perm(); perm != 0 {
			_ = dstRoot.Chmod(nativeDir, perm)
		}
		mt := time.Unix(dirTasks[i].modTime, 0).UTC()
		_ = dstRoot.Chtimes(nativeDir, mt, mt)
	}
	return nil
}

func RunSender(srcDir string, r io.Reader, w io.Writer, stats *WireStats, opts ...Option) error {
	cfg := applyOptions(opts)

	var newEntries []TreeEntry
	var scanErr error
	var scanWG sync.WaitGroup
	scanWG.Add(1)
	go func() {
		defer scanWG.Done()
		newEntries, scanErr = scanTree(srcDir, true, cfg)
	}()

	manBuf, err := readFrame(r, cfg.maxMemory, cfg.workers)
	scanWG.Wait()
	if err != nil {
		return err
	}
	if scanErr != nil {
		return scanErr
	}

	if len(manBuf) < len(syncWireMagic) || string(manBuf[:len(syncWireMagic)]) != syncWireMagic {
		return ErrCorrupt
	}
	mp := len(syncWireMagic)
	nOldU, mp, ok := readUvar(manBuf, mp)
	if !ok || nOldU > 1<<20 || nOldU > uint64(len(manBuf)-mp) {
		return ErrCorrupt
	}
	oldEntries := make([]TreeEntry, int(nOldU))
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
		e := TreeEntry{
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

	reqSet := make(map[int]bool)
	var reqList []int
	addReq := func(oi int) {
		if !reqSet[oi] && oldEntries[oi].Size >= 256 {
			reqSet[oi] = true
			reqList = append(reqList, oi)
		}
	}

	for i := range newEntries {
		ne := &newEntries[i]
		if ne.Mode.IsDir() || ne.Size == 0 {
			continue
		}
		k := fileDigestKey{size: ne.Size, digest: ne.Digest}
		if _, exact := byDigest[k]; exact {
			continue
		}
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
	if err := writeFrame(w, reqBuf, cfg.level, false, false, cfg.workers); err != nil {
		return err
	}

	sigBuf, err := readFrame(r, cfg.maxMemory, cfg.workers)
	if err != nil {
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

	planOne := func(idx int) {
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

		k := fileDigestKey{size: ne.Size, digest: ne.Digest}
		if oi, okD := byDigest[k]; okD {
			if sameI, okP := byPath[ne.Path]; okP && sameI == oi &&
				oldEntries[oi].Mode.Perm() == ne.Mode.Perm() && oldEntries[oi].ModTime == ne.ModTime {
				plans[idx] = senderPlan{op: wOpUnchanged}
				return
			}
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
					planOne(i)
				}
			}()
		}
		wg.Wait()
	}

	var recipeBuf, textLits, binLits []byte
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
		}
	}

	var cRecipe, cText, cBin []byte
	subW := max(1, cfg.workers/2)
	var wg sync.WaitGroup
	wg.Add(3)
	go func() { defer wg.Done(); cRecipe = compressStream(recipeBuf, cfg.level, true, false, subW) }()
	go func() { defer wg.Done(); cText = compressStream(textLits, cfg.level, true, false, subW) }()
	go func() { defer wg.Done(); cBin = compressStream(binLits, cfg.level, false, true, subW) }()
	wg.Wait()

	if err := writePrecompressedFrame(w, len(recipeBuf), cRecipe); err != nil {
		return err
	}
	if err := writePrecompressedFrame(w, len(textLits), cText); err != nil {
		return err
	}
	return writePrecompressedFrame(w, len(binLits), cBin)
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

func SyncWire(srcDir, dstDir string, opts ...Option) (WireStats, error) {
	r2sR, r2sW := io.Pipe()
	s2rR, s2rW := io.Pipe()
	rxCount := &countingWriter{w: r2sW}
	txCount := &countingWriter{w: s2rW}

	var stats WireStats
	var sendErr, recvErr error
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		recvErr = RunReceiver(dstDir, s2rR, rxCount, opts...)
		if recvErr != nil {
			_ = r2sW.CloseWithError(recvErr)
			_ = s2rR.CloseWithError(recvErr)
		} else {
			_ = r2sW.Close()
		}
	}()
	go func() {
		defer wg.Done()
		sendErr = RunSender(srcDir, r2sR, txCount, &stats, opts...)
		if sendErr != nil {
			_ = s2rW.CloseWithError(sendErr)
			_ = r2sR.CloseWithError(sendErr)
		} else {
			_ = s2rW.Close()
		}
	}()
	wg.Wait()
	if recvErr != nil {
		return stats, recvErr
	}
	if sendErr != nil {
		return stats, sendErr
	}
	stats.RxBytes = rxCount.n.Load()
	stats.TxBytes = txCount.n.Load()
	stats.TotalWireBytes = stats.RxBytes + stats.TxBytes
	return stats, nil
}
