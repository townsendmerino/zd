// Blind 2-party wire directory synchronization (ZDS1 / ZDS2 streaming extension):
//   - Parallel SHA-256-128 receiver manifest with 0-byte cross-tree and intra-transfer duplicate cloning
//   - Selective adaptive FastCDC (1..128 KiB) block signatures only for modified files
//   - Bounded 16 MiB streaming multi-lane literal batches supporting arbitrarily large multi-GiB files & trees
package zd

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

const (
	syncWireMagic   = "ZDS1\x00\x01"
	syncPlanV2Magic = "ZDS2\x00\x01"
	syncAckPayload  = "OK"

	wOpDir       uint8 = 0
	wOpEmpty     uint8 = 1
	wOpUnchanged uint8 = 2
	wOpClone     uint8 = 3
	wOpRecipe    uint8 = 4
	wOpSelfClone uint8 = 5

	syncBatchFlagSkipped uint8 = 2

	syncWindowBytes   = 16 << 20
	syncMaxBatchFiles = 2048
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

type oldChunkLoc struct {
	oldFileIdx int
	off        int64
	len        int
}

type syncPieceSpec struct {
	isOld    bool
	chunkID  int
	fromText bool
	litOff   int
	litLen   int
}

func bindStreamContextDeadlines(ctx context.Context, r io.Reader, w io.Writer) func() {
	if ctx == nil {
		return func() {}
	}
	type readDeadliner interface{ SetReadDeadline(time.Time) error }
	type writeDeadliner interface{ SetWriteDeadline(time.Time) error }
	type errCloser interface{ CloseWithError(error) error }
	rd, okR := r.(readDeadliner)
	wd, okW := w.(writeDeadliner)
	rc, okRC := r.(errCloser)
	wc, okWC := w.(errCloser)
	if !okR && !okW && !okRC && !okWC {
		return func() {}
	}
	stop := context.AfterFunc(ctx, func() {
		now := time.Now()
		if okR {
			_ = rd.SetReadDeadline(now)
		}
		if okW {
			_ = wd.SetWriteDeadline(now)
		}
		cErr := ctx.Err()
		if cErr == nil {
			cErr = context.Canceled
		}
		if okRC {
			_ = rc.CloseWithError(cErr)
		}
		if okWC {
			_ = wc.CloseWithError(cErr)
		}
	})
	return func() {
		if !stop() {
			if okR {
				_ = rd.SetReadDeadline(time.Time{})
			}
			if okW {
				_ = wd.SetWriteDeadline(time.Time{})
			}
		}
	}
}

type idleActivityTracker struct {
	timer *time.Timer
	d     time.Duration
}

func (t *idleActivityTracker) touch() {
	if t != nil && t.timer != nil {
		t.timer.Reset(t.d)
	}
}

type idleTrackingReader struct {
	r  io.Reader
	tr *idleActivityTracker
}

func (ir *idleTrackingReader) Read(p []byte) (int, error) {
	ir.tr.touch()
	n, err := ir.r.Read(p)
	if n > 0 {
		ir.tr.touch()
	}
	return n, err
}

type idleTrackingWriter struct {
	w  io.Writer
	tr *idleActivityTracker
}

func (iw *idleTrackingWriter) Write(p []byte) (int, error) {
	iw.tr.touch()
	n, err := iw.w.Write(p)
	if n > 0 {
		iw.tr.touch()
	}
	return n, err
}

func withStreamIdleWatchdog(parent context.Context, r io.Reader, w io.Writer, d time.Duration) (context.Context, io.Reader, io.Writer, func()) {
	if parent == nil {
		parent = context.Background()
	}
	if d <= 0 {
		unbind := bindStreamContextDeadlines(parent, r, w)
		return parent, r, w, unbind
	}
	ctx, cancel := context.WithCancelCause(parent)
	unbind := bindStreamContextDeadlines(ctx, r, w)
	tr := &idleActivityTracker{d: d}
	tr.timer = time.AfterFunc(d, func() {
		cancel(os.ErrDeadlineExceeded)
	})
	cleanup := func() {
		tr.timer.Stop()
		unbind()
		cancel(nil)
	}
	return ctx, &idleTrackingReader{r: r, tr: tr}, &idleTrackingWriter{w: w, tr: tr}, cleanup
}

func ctxOrIOErr(ctx context.Context, err error) error {
	if err != nil && ctx != nil {
		if cause := context.Cause(ctx); errors.Is(cause, os.ErrDeadlineExceeded) {
			return cause
		}
		if cErr := ctx.Err(); cErr != nil {
			return cErr
		}
	}
	return err
}

func writeFrame(ctx context.Context, w io.Writer, raw []byte, level int, allowBWT, allowFilt bool, workers int) error {
	comp, err := compressStreamCtx(ctx, raw, level, allowBWT, allowFilt, workers)
	if err != nil {
		return err
	}
	return ctxOrIOErr(ctx, writePrecompressedFrame(w, len(raw), comp))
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
		return nil, ctxOrIOErr(ctx, err)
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
			return nil, ctxOrIOErr(ctx, err)
		}
	} else {
		var buf bytes.Buffer
		buf.Grow(4 << 20)
		n, err := io.CopyN(&buf, r, int64(compLen))
		if err != nil || n != int64(compLen) {
			if err != nil {
				return nil, ctxOrIOErr(ctx, err)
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

// RunReceiver executes the destination receiver side of the ZDS1/ZDS2 sync protocol over r and w,
// applying updates safely inside dstDir.
func RunReceiver(dstDir string, r io.Reader, w io.Writer, opts ...Option) error {
	cfg := applyOptions(opts)
	return runReceiver(dstDir, r, w, nil, cfg)
}

func runReceiver(dstDir string, r io.Reader, w io.Writer, stats *WireStats, cfg config) error {
	if err := cfg.ctxErr(); err != nil {
		return err
	}
	var stopWatchdog func()
	cfg.ctx, r, w, stopWatchdog = withStreamIdleWatchdog(cfg.ctx, r, w, cfg.effectiveIOTimeout())
	defer stopWatchdog()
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
	var sigSpanMemBudget uint64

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
		bits := targetCDCBitsForSize(sz)
		estSpans := (sz >> bits) + 4
		if estSpans > uint64(cfg.maxMemory)/48 {
			return ErrLimitExceeded
		}
		needMem := estSpans * 48
		if sigSpanMemBudget > uint64(cfg.maxMemory)-needMem {
			return ErrLimitExceeded
		}
		sigSpanMemBudget += needMem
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

	type fileCDCSpan64 struct {
		off    int64
		len    int
		digest [16]byte
	}
	fileChunks := make([][]fileCDCSpan64, len(reqOldIdxs))
	var actualSpanMem atomic.Int64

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
			avg := uint64(1) << bits
			capHint := int(min(sz/avg+4, 1<<16))
			spans := make([]fileCDCSpan64, 0, capHint)
			var limitHit bool
			if err := streamFastCDCFile64(dstRoot, oldEntries[oi].Path, sz, bits, func(off int64, length int, dg [16]byte) {
				if actualSpanMem.Add(48) > cfg.maxMemory {
					limitHit = true
					return
				}
				spans = append(spans, fileCDCSpan64{off: off, len: length, digest: dg})
			}); err != nil {
				sigFE.Set(err)
				return
			}
			if limitHit {
				sigFE.Set(ErrLimitExceeded)
				return
			}
			fileChunks[k] = spans
		}
		nW := min(cfg.workers, len(reqOldIdxs))
		var nextK atomic.Int64
		var wg sync.WaitGroup
		wg.Add(nW)
		for range nW {
			go func() {
				defer wg.Done()
				for {
					k := int(nextK.Add(1) - 1)
					if k >= len(reqOldIdxs) || sigFE.Failed() {
						return
					}
					chunkOne(k)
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

	if bytes.HasPrefix(recipeBuf, []byte(syncPlanV2Magic)) {
		if err := runReceiverV2(dstRoot, oldEntries, reqOldIdxs, allChunks, recipeBuf, r, w, stats, cfg); err != nil {
			return err
		}
		if stats != nil {
			stats.RxBytes = rxCount.n.Load()
			stats.TxBytes = txCount.n.Load()
			stats.TotalWireBytes = stats.RxBytes + stats.TxBytes
		}
		return nil
	}
	if bytes.HasPrefix(recipeBuf, []byte("ZDS")) || !looksLikeValidLegacyV1Recipe(recipeBuf, len(oldEntries), len(allChunks)) {
		return ErrCorrupt
	}

	if err := runReceiverLegacyV1(dstRoot, oldEntries, allChunks, recipeBuf, r, stats, cfg); err != nil {
		return err
	}
	if stats != nil {
		stats.RxBytes = rxCount.n.Load()
		stats.TxBytes = txCount.n.Load()
		stats.TotalWireBytes = stats.RxBytes + stats.TxBytes
	}
	return nil
}

func runReceiverV2(
	dstRoot *os.Root,
	oldEntries []treeEntry,
	reqOldIdxs []int,
	allChunks []oldChunkLoc,
	manifestBuf []byte,
	r io.Reader,
	w io.Writer,
	stats *WireStats,
	cfg config,
) error {
	dp := len(syncPlanV2Magic)
	nTgtU, dp, ok := readUvar(manifestBuf, dp)
	if !ok || nTgtU > 1<<20 || nTgtU > uint64(len(manifestBuf)-dp) {
		return ErrCorrupt
	}
	if int64(nTgtU)*112 > cfg.maxMemory {
		return ErrLimitExceeded
	}

	type v2Task struct {
		op       uint8
		path     string
		dirSlash string
		mode     fs.FileMode
		modTime  int64
		size     uint64
		crc      uint32
		refIdx   int // oldIdx for wOpClone, donorTargetIdx for wOpSelfClone
	}

	tasks := make([]v2Task, int(nTgtU))
	var totalOutputBytes uint64
	maxOut := cfg.effectiveMaxOutput()
	pathValidator := newPathOrderValidator(int(nTgtU), cfg.maxMemory)

	oldByPath := make(map[string]int, len(oldEntries))
	for oi := range oldEntries {
		if !oldEntries[oi].Mode.IsDir() {
			oldByPath[oldEntries[oi].Path] = oi
		}
	}

	isDonorOld := make(map[int]bool, len(reqOldIdxs))
	for _, oi := range reqOldIdxs {
		isDonorOld[oi] = true
	}

	for i := range tasks {
		if i&255 == 0 {
			if err := cfg.ctxErr(); err != nil {
				return err
			}
		}
		if dp >= len(manifestBuf) {
			return ErrCorrupt
		}
		op := manifestBuf[dp]
		dp++
		pLenU, dp2, okP := readUvar(manifestBuf, dp)
		if !okP || pLenU == 0 || pLenU > 4096 || pLenU > uint64(len(manifestBuf)-dp2) {
			return ErrCorrupt
		}
		relP := string(manifestBuf[dp2 : dp2+int(pLenU)])
		if !pathValidator.Add(relP, op == wOpDir) {
			return pathValidator.Err()
		}
		dp = dp2 + int(pLenU)
		modeU, dp3, okM := readUvar(manifestBuf, dp)
		modZ, dp4, okT := readUvar(manifestBuf, dp3)
		if !okM || !okT {
			return ErrCorrupt
		}
		dp = dp4
		tk := v2Task{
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
			if _, exists := oldByPath[relP]; !exists {
				return ErrCorrupt
			}
			if stats != nil {
				stats.FilesUnchanged++
			}
		case wOpClone:
			if stats != nil {
				stats.FilesCloned++
			}
			szU, dp5, okS := readUvar(manifestBuf, dp)
			if !okS || dp5+4 > len(manifestBuf) {
				return ErrCorrupt
			}
			if szU > maxOut-totalOutputBytes {
				return ErrLimitExceeded
			}
			totalOutputBytes += szU
			tk.size = szU
			tk.crc = binary.LittleEndian.Uint32(manifestBuf[dp5 : dp5+4])
			dp = dp5 + 4
			oiU, dp6, okO := readUvar(manifestBuf, dp)
			if !okO || oiU >= uint64(len(oldEntries)) || oldEntries[int(oiU)].Mode.IsDir() || oldEntries[int(oiU)].Size != szU {
				return ErrCorrupt
			}
			tk.refIdx = int(oiU)
			isDonorOld[tk.refIdx] = true
			dp = dp6
		case wOpRecipe:
			szU, dp5, okS := readUvar(manifestBuf, dp)
			if !okS || szU == 0 || dp5+4 > len(manifestBuf) {
				return ErrCorrupt
			}
			if szU > maxOut-totalOutputBytes {
				return ErrLimitExceeded
			}
			totalOutputBytes += szU
			tk.size = szU
			tk.crc = binary.LittleEndian.Uint32(manifestBuf[dp5 : dp5+4])
			dp = dp5 + 4
		case wOpSelfClone:
			if stats != nil {
				stats.FilesCloned++
			}
			szU, dp5, okS := readUvar(manifestBuf, dp)
			if !okS || szU == 0 || dp5+4 > len(manifestBuf) {
				return ErrCorrupt
			}
			if szU > maxOut-totalOutputBytes {
				return ErrLimitExceeded
			}
			totalOutputBytes += szU
			tk.size = szU
			tk.crc = binary.LittleEndian.Uint32(manifestBuf[dp5 : dp5+4])
			dp = dp5 + 4
			diU, dp6, okD := readUvar(manifestBuf, dp)
			if !okD || diU >= uint64(i) {
				return ErrCorrupt
			}
			donorTk := &tasks[int(diU)]
			if donorTk.op == wOpDir || donorTk.op == wOpSelfClone || donorTk.size != szU || donorTk.crc != tk.crc {
				return ErrCorrupt
			}
			tk.refIdx = int(diU)
			dp = dp6
		default:
			return ErrCorrupt
		}
		tasks[i] = tk
	}
	if dp != len(manifestBuf) {
		return ErrCorrupt
	}
	manifestBuf = nil

	if err := pathValidator.CheckRoot(dstRoot); err != nil {
		return err
	}

	wantDirs := make(map[string]bool, len(tasks)/8+8)
	wantFiles := make(map[string]bool, len(tasks))
	var dirTasks []v2Task
	var initialIdxs []int   // wOpEmpty and wOpClone
	var selfCloneIdxs []int // wOpSelfClone (run after all wOpRecipe stream targets complete)
	var writeTargetPaths []string
	var dirsToPrepare []string
	seenPrepDir := make(map[string]struct{}, len(tasks)/8+8)
	addPrepDir := func(d string) {
		if d == "" || d == "." {
			return
		}
		if _, ok := seenPrepDir[d]; !ok {
			seenPrepDir[d] = struct{}{}
			dirsToPrepare = append(dirsToPrepare, d)
		}
	}

	selfCloneHeldMode := make(map[int]fs.FileMode)
	for i := range tasks {
		if tasks[i].op == wOpSelfClone {
			donorIdx := tasks[i].refIdx
			wantDonorMode := effectiveApplyMode(tasks[donorIdx].mode)
			if (wantDonorMode & 0o400) == 0 {
				selfCloneHeldMode[donorIdx] = wantDonorMode
			}
		}
	}
	taskWriteMode := func(tIdx int) fs.FileMode {
		m := tasks[tIdx].mode
		if _, hold := selfCloneHeldMode[tIdx]; hold {
			m |= 0o400
		}
		return m
	}

	streamExpected := 0
	for i := range tasks {
		tk := &tasks[i]
		if tk.op == wOpDir {
			wantDirs[tk.path] = true
			addPrepDir(tk.path)
			dirTasks = append(dirTasks, *tk)
			continue
		}
		wantFiles[tk.path] = true
		if tk.op == wOpUnchanged {
			if oi, okP := oldByPath[tk.path]; okP {
				nat := filepath.FromSlash(tk.path)
				if oldEntries[oi].ModTime != tk.modTime {
					mt := time.Unix(tk.modTime, 0).UTC()
					_ = dstRoot.Chtimes(nat, mt, mt)
				}
				wantMode := effectiveApplyMode(taskWriteMode(i))
				if effectiveApplyMode(oldEntries[oi].Mode) != wantMode ||
					(isEffectiveRoot() && carriedFileModeBits(oldEntries[oi].Mode) != carriedFileModeBits(taskWriteMode(i))) {
					_ = dstRoot.Chmod(nat, wantMode)
				}
			}
			continue
		}
		addPrepDir(tk.dirSlash)
		writeTargetPaths = append(writeTargetPaths, tk.path)
		switch tk.op {
		case wOpEmpty, wOpClone:
			initialIdxs = append(initialIdxs, i)
		case wOpRecipe:
			streamExpected++
		case wOpSelfClone:
			selfCloneIdxs = append(selfCloneIdxs, i)
		}
	}

	overwrittenOld := detectAliasedOverwrites(dstRoot, oldEntries, writeTargetPaths)
	typeConflicts := detectTypeConflictOldEntries(dstRoot, oldEntries, wantDirs, wantFiles)
	// Unchanged files are never overwritten or unlinked at their own path; clearing an aliased
	// symlink or atomically renaming over a hardlink/case sibling never mutates their target inode,
	// so they must never be moved aside into temporary .zd.donor.* staging.
	for i := range tasks {
		if tasks[i].op == wOpUnchanged {
			if oi, okP := oldByPath[tasks[i].path]; okP {
				overwrittenOld[oi] = false
				typeConflicts[oi] = false
			}
		}
	}

	var committedMu sync.Mutex
	committedTargets := make(map[string]bool, len(writeTargetPaths))
	markCommitted := func(rel string) {
		committedMu.Lock()
		committedTargets[rel] = true
		committedMu.Unlock()
	}

	// Protect any donor file in oldEntries that will be overwritten or removed by type-conflict clearing:
	// small donors (<= 2 MiB within maxMemory/8) are cached in RAM; large multi-GiB donors stay linked at
	// their original path while a root-level hardlink (.zd.donor.<oi>.<rand>.tmp) preserves the old inode,
	// falling back to rename-staging only when a directory type conflict requires clearing the path first.
	baseBytesCache := make(map[int][]byte)
	donorRelPath := make(map[int]string, len(isDonorOld))
	type stagedDonor struct {
		origRel string
		tmpRel  string
		renamed bool
	}
	var stagedDonors []stagedDonor
	donorsFinished := false
	defer func() {
		for _, sd := range stagedDonors {
			tmpNat := filepath.FromSlash(sd.tmpRel)
			if !sd.renamed {
				_ = dstRoot.Remove(tmpNat)
				continue
			}
			committedMu.Lock()
			wasCommitted := committedTargets[sd.origRel]
			committedMu.Unlock()
			if donorsFinished || wasCommitted {
				_ = dstRoot.Remove(tmpNat)
				continue
			}
			origNat := filepath.FromSlash(sd.origRel)
			if st, lErr := dstRoot.Lstat(origNat); lErr == nil && st.IsDir() {
				_ = dstRoot.Remove(origNat)
			}
			st, lErr := dstRoot.Lstat(origNat)
			switch {
			case os.IsNotExist(lErr):
				if par := path.Dir(sd.origRel); par != "." && par != "" {
					_ = mkdirAllInRoot(dstRoot, par)
					ensureDirOwnerRWX(dstRoot, par, nil)
				}
				_ = dstRoot.Rename(tmpNat, origNat)
			case lErr == nil && st.Mode().IsRegular():
				// An uncommitted file sits where the donor came from: the complete old file
				// is the better thing to leave behind.
				_ = dstRoot.Rename(tmpNat, origNat)
			}
			// The donor's path may now hold a directory with new content, so it cannot go
			// back. No later run looks at staged donors, so leaving it would strand a full
			// copy of the old file in the destination root for good.
			_ = dstRoot.Remove(tmpNat)
		}
	}()

	if !cfg.deleteDst {
		if err := preflightOccupiedDirsInRoot(dstRoot, wantFiles); err != nil {
			return err
		}
	}

	var preloadedBudget uint64
	maxPreload := uint64(cfg.maxMemory) / 8
	for oi := range isDonorOld {
		origRel := oldEntries[oi].Path
		donorRelPath[oi] = origRel
		if !typeConflicts[oi] && !overwrittenOld[oi] {
			continue
		}
		sz := oldEntries[oi].Size
		if sz <= 2<<20 && sz <= maxPreload-preloadedBudget {
			b, err := readFileInRoot(dstRoot, origRel, sz)
			if err != nil {
				return err
			}
			baseBytesCache[oi] = b
			preloadedBudget += sz
			continue
		}
		var rnd [8]byte
		_, _ = rand.Read(rnd[:])
		tmpRel := ".zd.donor." + strconv.Itoa(oi) + "." + hex.EncodeToString(rnd[:]) + ".tmp"
		origNat := filepath.FromSlash(origRel)
		tmpNat := filepath.FromSlash(tmpRel)
		if !typeConflicts[oi] {
			if lErr := dstRoot.Link(origNat, tmpNat); lErr == nil {
				donorRelPath[oi] = tmpRel
				stagedDonors = append(stagedDonors, stagedDonor{origRel: origRel, tmpRel: tmpRel, renamed: false})
				continue
			}
		}
		if par := path.Dir(origRel); par != "." && par != "" {
			ensureDirOwnerRWX(dstRoot, par, nil)
		}
		if err := dstRoot.Rename(origNat, tmpNat); err != nil {
			return err
		}
		donorRelPath[oi] = tmpRel
		stagedDonors = append(stagedDonors, stagedDonor{origRel: origRel, tmpRel: tmpRel, renamed: true})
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

	memSem := newMemLimiter(cfg.maxMemory)
	if preloadedBudget > 0 && !memSem.Reserve(int64(preloadedBudget)) {
		return ErrLimitExceeded
	}

	// Phase A1: Execute wOpEmpty and wOpClone (from oldEntries) in parallel.
	if len(initialIdxs) > 0 {
		var initFE firstErr
		runInit := func(tIdx int) {
			if err := cfg.ctxErr(); err != nil {
				initFE.Set(err)
				return
			}
			tk := &tasks[tIdx]
			wMode := taskWriteMode(tIdx)
			if tk.op == wOpEmpty {
				if err := writeFileInPreparedDir(dstRoot, tk.dirSlash, tk.path, nil, wMode, tk.modTime, aliasTracker); err != nil {
					initFE.Set(err)
					return
				}
				markCommitted(tk.path)
				return
			}
			if pre, okC := baseBytesCache[tk.refIdx]; okC {
				if uint64(len(pre)) != tk.size || crc32c(pre) != tk.crc {
					initFE.Set(ErrChecksum)
					return
				}
				if err := writeFileInPreparedDir(dstRoot, tk.dirSlash, tk.path, pre, wMode, tk.modTime, aliasTracker); err != nil {
					initFE.Set(err)
					return
				}
				markCommitted(tk.path)
				return
			}
			cErr := copyFileInPreparedDir(dstRoot, donorRelPath[tk.refIdx], tk.size, tk.crc, ErrChecksum, dstRoot, tk.dirSlash, tk.path, wMode, tk.modTime, aliasTracker)
			if cErr != nil {
				initFE.Set(cErr)
				return
			}
			markCommitted(tk.path)
		}
		if len(initialIdxs) == 1 || cfg.workers <= 1 {
			for _, tIdx := range initialIdxs {
				runInit(tIdx)
				if err := initFE.Err(); err != nil {
					return err
				}
			}
		} else {
			nW := min(cfg.workers, len(initialIdxs))
			var nextI atomic.Int64
			var wg sync.WaitGroup
			wg.Add(nW)
			for range nW {
				go func() {
					defer wg.Done()
					for {
						pos := int(nextI.Add(1) - 1)
						if pos >= len(initialIdxs) || initFE.Failed() {
							return
						}
						runInit(initialIdxs[pos])
					}
				}()
			}
			wg.Wait()
			if err := initFE.Err(); err != nil {
				return err
			}
		}
	}

	// Phase A2: Receive and reconstruct streaming batches (Frames 5..K) until EOF batch (NumRecords == 0).
	streamCompleted := make([]bool, len(tasks))
	skippedTargets := make([]bool, len(tasks))
	expectedWinOff := make([]uint64, len(tasks))
	activeMultiTarget := -1
	streamDoneCount := 0

	type activeStreamFile struct {
		targetIdx int
		tmpNative string
		f         *os.File
		written   uint64
		crc       uint32
		hadHit    bool
	}
	var openLarge *activeStreamFile
	defer func() {
		if openLarge != nil {
			_ = openLarge.f.Close()
			_ = dstRoot.Remove(openLarge.tmpNative)
		}
	}()

	var largeWinScratch []byte

	type batchRec struct {
		targetIdx int
		winOff    uint64
		winLen    int
		isFinal   bool
		skipped   bool
		hadOld    bool
		pieces    []syncPieceSpec
	}

	assembleBuffer := func(dst []byte, pieces []syncPieceSpec, textLits, binLits []byte) error {
		type diskSpan struct {
			dstOff int
			srcOff int64
			length int
		}
		var diskSpans map[int][]diskSpan
		cur := 0
		for _, pc := range pieces {
			if pc.isOld {
				loc := allChunks[pc.chunkID]
				if pre, okC := baseBytesCache[loc.oldFileIdx]; okC {
					copy(dst[cur:cur+loc.len], pre[int(loc.off):int(loc.off)+loc.len])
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
				copy(dst[cur:cur+pc.litLen], textLits[pc.litOff:pc.litOff+pc.litLen])
				cur += pc.litLen
			} else {
				copy(dst[cur:cur+pc.litLen], binLits[pc.litOff:pc.litOff+pc.litLen])
				cur += pc.litLen
			}
		}
		for oi, spans := range diskSpans {
			f, oErr := dstRoot.Open(filepath.FromSlash(donorRelPath[oi]))
			if oErr != nil {
				return oErr
			}
			for _, sp := range spans {
				if _, rErr := f.ReadAt(dst[sp.dstOff:sp.dstOff+sp.length], sp.srcOff); rErr != nil {
					_ = f.Close()
					return rErr
				}
			}
			_ = f.Close()
		}
		return nil
	}

	for {
		if err := cfg.ctxErr(); err != nil {
			return err
		}
		batchCtrl, err := readFrame(cfg.ctx, r, cfg.maxMemory, cfg.workers)
		if err != nil {
			return err
		}
		cp := 0
		nRecU, cp, ok := readUvar(batchCtrl, cp)
		if !ok {
			return ErrCorrupt
		}
		if nRecU == 0 {
			if cp != len(batchCtrl) {
				return ErrCorrupt
			}
			break
		}
		if nRecU > 1<<20 || nRecU > uint64(len(batchCtrl)-cp) {
			return ErrCorrupt
		}

		batchText, err := readFrame(cfg.ctx, r, cfg.maxMemory, cfg.workers)
		if err != nil {
			return err
		}
		batchBin, err := readFrame(cfg.ctx, r, cfg.maxMemory, cfg.workers)
		if err != nil {
			return err
		}

		recs := make([]batchRec, int(nRecU))
		tCur, bCur := 0, 0
		var batchPiecesMem int64
		var singleIdxs []int
		var multiIdxs []int

		for rIdx := range recs {
			tIdxU, cp2, okT := readUvar(batchCtrl, cp)
			winOffU, cp3, okO := readUvar(batchCtrl, cp2)
			winLenU, cp4, okL := readUvar(batchCtrl, cp3)
			if !okT || !okO || !okL || tIdxU >= uint64(len(tasks)) || cp4 >= len(batchCtrl) {
				return ErrCorrupt
			}
			isFinalByte := batchCtrl[cp4]
			if isFinalByte > syncBatchFlagSkipped {
				return ErrCorrupt
			}
			cp = cp4 + 1
			tIdx := int(tIdxU)
			tk := &tasks[tIdx]
			if isFinalByte == syncBatchFlagSkipped {
				if tk.op != wOpRecipe || streamCompleted[tIdx] || winOffU != 0 || winLenU != 0 {
					return ErrCorrupt
				}
				if activeMultiTarget >= 0 && activeMultiTarget != tIdx {
					return ErrCorrupt
				}
				nPiecesU, cp5, okN := readUvar(batchCtrl, cp)
				if !okN || nPiecesU != 0 {
					return ErrCorrupt
				}
				cp = cp5
				if activeMultiTarget == tIdx {
					activeMultiTarget = -1
				}
				recs[rIdx] = batchRec{
					targetIdx: tIdx,
					skipped:   true,
				}
				multiIdxs = append(multiIdxs, rIdx)
				continue
			}
			if tk.op != wOpRecipe || streamCompleted[tIdx] || expectedWinOff[tIdx] >= tk.size || winOffU != expectedWinOff[tIdx] {
				return ErrCorrupt
			}
			if winLenU == 0 || winOffU > tk.size || winLenU > tk.size-winOffU {
				return ErrCorrupt
			}
			if winLenU > uint64(cfg.maxMemory) {
				return ErrLimitExceeded
			}
			isFinal := isFinalByte == 1
			if isFinal != (winOffU+winLenU == tk.size) {
				return ErrCorrupt
			}
			if activeMultiTarget >= 0 && activeMultiTarget != tIdx && !(winOffU == 0 && isFinal) {
				return ErrCorrupt
			}
			expectedWinOff[tIdx] += winLenU
			if !isFinal {
				activeMultiTarget = tIdx
			} else if activeMultiTarget == tIdx {
				activeMultiTarget = -1
			}

			nPiecesU, cp5, okN := readUvar(batchCtrl, cp)
			if !okN || nPiecesU == 0 || nPiecesU > 1<<20 || nPiecesU > uint64((len(batchCtrl)-cp5)/2+1) {
				return ErrCorrupt
			}
			batchPiecesMem += int64(nPiecesU) * 40
			if batchPiecesMem > cfg.maxMemory {
				return ErrLimitExceeded
			}
			cp = cp5

			winLen := int(winLenU)
			pieces := make([]syncPieceSpec, int(nPiecesU))
			sumLen := 0
			hadOld := false
			for pIdx := range pieces {
				if cp >= len(batchCtrl) {
					return ErrCorrupt
				}
				tag := batchCtrl[cp]
				cp++
				switch tag {
				case 0:
					cidU, cp6, okC := readUvar(batchCtrl, cp)
					if !okC || cidU >= uint64(len(allChunks)) {
						return ErrCorrupt
					}
					cp = cp6
					cl := allChunks[int(cidU)]
					if cl.len <= 0 || cl.len > winLen-sumLen {
						return ErrCorrupt
					}
					pieces[pIdx] = syncPieceSpec{isOld: true, chunkID: int(cidU), litLen: cl.len}
					sumLen += cl.len
					hadOld = true
				case 1:
					lU, cp6, okS := readUvar(batchCtrl, cp)
					if !okS || lU == 0 || lU > uint64(len(batchText)-tCur) || int(lU) > winLen-sumLen {
						return ErrCorrupt
					}
					cp = cp6
					pieces[pIdx] = syncPieceSpec{fromText: true, litOff: tCur, litLen: int(lU)}
					tCur += int(lU)
					sumLen += int(lU)
				case 2:
					lU, cp6, okS := readUvar(batchCtrl, cp)
					if !okS || lU == 0 || lU > uint64(len(batchBin)-bCur) || int(lU) > winLen-sumLen {
						return ErrCorrupt
					}
					cp = cp6
					pieces[pIdx] = syncPieceSpec{fromText: false, litOff: bCur, litLen: int(lU)}
					bCur += int(lU)
					sumLen += int(lU)
				default:
					return ErrCorrupt
				}
			}
			if sumLen != winLen {
				return ErrCorrupt
			}

			recs[rIdx] = batchRec{
				targetIdx: tIdx,
				winOff:    winOffU,
				winLen:    winLen,
				isFinal:   isFinal,
				hadOld:    hadOld,
				pieces:    pieces,
			}
			if winOffU == 0 && isFinal {
				singleIdxs = append(singleIdxs, rIdx)
			} else {
				multiIdxs = append(multiIdxs, rIdx)
			}
		}
		if cp != len(batchCtrl) || tCur != len(batchText) || bCur != len(batchBin) {
			return ErrCorrupt
		}
		batchCtrl = nil

		// Reconstruct complete single-window files in parallel across workers.
		if len(singleIdxs) > 0 {
			for _, rIdx := range singleIdxs {
				tIdx := recs[rIdx].targetIdx
				if openLarge != nil && openLarge.targetIdx == tIdx {
					return ErrCorrupt
				}
				if streamCompleted[tIdx] {
					return ErrCorrupt
				}
				streamCompleted[tIdx] = true
				streamDoneCount++
				if stats != nil {
					if recs[rIdx].hadOld {
						stats.FilesPatched++
					} else {
						stats.FilesNew++
					}
				}
			}

			var batchFE firstErr
			setBatchErr := func(e error) {
				if e != nil {
					batchFE.Set(e)
					memSem.Abort()
				}
			}
			runSingle := func(rIdx int) {
				if err := cfg.ctxErr(); err != nil {
					setBatchErr(err)
					return
				}
				rec := &recs[rIdx]
				tk := &tasks[rec.targetIdx]
				relMem, aErr := memSem.Acquire(cfg.ctx, int64(rec.winLen))
				if aErr != nil {
					setBatchErr(aErr)
					return
				}
				defer relMem()

				out := make([]byte, rec.winLen)
				if err := assembleBuffer(out, rec.pieces, batchText, batchBin); err != nil {
					setBatchErr(err)
					return
				}
				if crc32c(out) != tk.crc {
					setBatchErr(ErrChecksum)
					return
				}
				if err := writeFileInPreparedDir(dstRoot, tk.dirSlash, tk.path, out, taskWriteMode(rec.targetIdx), tk.modTime, aliasTracker); err != nil {
					setBatchErr(err)
					return
				}
				markCommitted(tk.path)
			}

			if len(singleIdxs) == 1 || cfg.workers <= 1 {
				for _, rIdx := range singleIdxs {
					runSingle(rIdx)
					if err := batchFE.Err(); err != nil {
						return err
					}
				}
			} else {
				nW := min(cfg.workers, len(singleIdxs))
				var nextS atomic.Int64
				var wg sync.WaitGroup
				wg.Add(nW)
				for range nW {
					go func() {
						defer wg.Done()
						for {
							pos := int(nextS.Add(1) - 1)
							if pos >= len(singleIdxs) || batchFE.Failed() {
								return
							}
							runSingle(singleIdxs[pos])
						}
					}()
				}
				wg.Wait()
				if err := batchFE.Err(); err != nil {
					return err
				}
			}
		}

		// Stream multi-window large files sequentially into a sibling temporary file with bounded window RAM.
		for _, rIdx := range multiIdxs {
			rec := &recs[rIdx]
			if streamCompleted[rec.targetIdx] {
				return ErrCorrupt
			}
			if rec.skipped {
				if openLarge != nil && openLarge.targetIdx == rec.targetIdx {
					_ = openLarge.f.Close()
					_ = dstRoot.Remove(openLarge.tmpNative)
					openLarge = nil
				}
				streamCompleted[rec.targetIdx] = true
				skippedTargets[rec.targetIdx] = true
				streamDoneCount++
				continue
			}
			tk := &tasks[rec.targetIdx]
			maxMultiWin := max(syncWindowBytes*2, 32<<20)
			if int64(maxMultiWin) > cfg.maxMemory {
				maxMultiWin = int(cfg.maxMemory)
			}
			if rec.winLen > maxMultiWin {
				return ErrLimitExceeded
			}

			if rec.winOff == 0 {
				if openLarge != nil {
					return ErrCorrupt
				}
				tmpNative := filepath.FromSlash(randomTempName(tk.dirSlash))
				f, oErr := dstRoot.OpenFile(tmpNative, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
				if oErr != nil && os.IsPermission(oErr) && tk.dirSlash != "." && tk.dirSlash != "" {
					ensureDirOwnerRWX(dstRoot, tk.dirSlash, nil)
					f, oErr = dstRoot.OpenFile(tmpNative, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
				}
				if oErr != nil {
					return oErr
				}
				openLarge = &activeStreamFile{
					targetIdx: rec.targetIdx,
					tmpNative: tmpNative,
					f:         f,
				}
			} else if openLarge == nil || openLarge.targetIdx != rec.targetIdx || openLarge.written != rec.winOff {
				return ErrCorrupt
			}

			if rec.hadOld {
				openLarge.hadHit = true
			}
			if cap(largeWinScratch) < rec.winLen {
				largeWinScratch = make([]byte, rec.winLen)
			}
			winBuf := largeWinScratch[:rec.winLen]
			if err := assembleBuffer(winBuf, rec.pieces, batchText, batchBin); err != nil {
				return err
			}
			openLarge.crc = updateCRC32C(openLarge.crc, winBuf)
			if _, wErr := openLarge.f.Write(winBuf); wErr != nil {
				return wErr
			}
			openLarge.written += uint64(rec.winLen)

			if rec.isFinal {
				curLarge := openLarge
				openLarge = nil
				if curLarge.written != tk.size || curLarge.crc != tk.crc {
					_ = curLarge.f.Close()
					_ = dstRoot.Remove(curLarge.tmpNative)
					return ErrChecksum
				}
				if cErr := curLarge.f.Close(); cErr != nil {
					_ = dstRoot.Remove(curLarge.tmpNative)
					return cErr
				}
				mt := time.Unix(tk.modTime, 0).UTC()
				_ = dstRoot.Chtimes(curLarge.tmpNative, mt, mt)
				_ = dstRoot.Chmod(curLarge.tmpNative, effectiveApplyMode(taskWriteMode(rec.targetIdx)))

				dstNative := filepath.FromSlash(tk.path)
				claimKnown := aliasTracker.claimKnownFile(tk.path)
				if err := commitStagedTempInRoot(dstRoot, curLarge.tmpNative, dstNative, claimKnown, aliasTracker); err != nil {
					return err
				}
				markCommitted(tk.path)
				streamCompleted[rec.targetIdx] = true
				streamDoneCount++
				if stats != nil {
					if curLarge.hadHit {
						stats.FilesPatched++
					} else {
						stats.FilesNew++
					}
				}
			}
		}
	}

	if openLarge != nil || activeMultiTarget != -1 || streamDoneCount != streamExpected {
		return ErrCorrupt
	}
	for i := range tasks {
		if tasks[i].op == wOpRecipe && !streamCompleted[i] {
			return ErrCorrupt
		}
	}
	largeWinScratch = nil
	baseBytesCache = nil

	// Remove staged overwritten old donor files now that all old-donor reads are complete.
	donorsFinished = true
	for _, sd := range stagedDonors {
		_ = dstRoot.Remove(filepath.FromSlash(sd.tmpRel))
	}
	stagedDonors = nil

	// Phase B: Execute intra-sync duplicate clones (wOpSelfClone) in parallel from completed targets.
	if len(selfCloneIdxs) > 0 {
		var scFE firstErr
		runSelfClone := func(tIdx int) {
			if err := cfg.ctxErr(); err != nil {
				scFE.Set(err)
				return
			}
			tk := &tasks[tIdx]
			if skippedTargets[tk.refIdx] {
				if stats != nil {
					stats.FilesCloned--
				}
				return
			}
			donorPath := tasks[tk.refIdx].path
			cErr := copyFileInPreparedDir(dstRoot, donorPath, tk.size, tk.crc, ErrChecksum, dstRoot, tk.dirSlash, tk.path, tk.mode, tk.modTime, aliasTracker)
			if cErr != nil {
				scFE.Set(cErr)
				return
			}
		}
		if len(selfCloneIdxs) == 1 || cfg.workers <= 1 {
			for _, tIdx := range selfCloneIdxs {
				runSelfClone(tIdx)
				if err := scFE.Err(); err != nil {
					return err
				}
			}
		} else {
			nW := min(cfg.workers, len(selfCloneIdxs))
			var nextSC atomic.Int64
			var wg sync.WaitGroup
			wg.Add(nW)
			for range nW {
				go func() {
					defer wg.Done()
					for {
						pos := int(nextSC.Add(1) - 1)
						if pos >= len(selfCloneIdxs) || scFE.Failed() {
							return
						}
						runSelfClone(selfCloneIdxs[pos])
					}
				}()
			}
			wg.Wait()
			if err := scFE.Err(); err != nil {
				return err
			}
		}
	}

	for donorIdx, finalMode := range selfCloneHeldMode {
		if !skippedTargets[donorIdx] {
			_ = dstRoot.Chmod(filepath.FromSlash(tasks[donorIdx].path), finalMode)
		}
	}

	if cfg.deleteDst {
		if err := pruneDestinationRoot(dstRoot, wantDirs, wantFiles, true); err != nil {
			return err
		}
	}
	sweepStaleInternalTemps(dstRoot)

	for i := len(dirTasks) - 1; i >= 0; i-- {
		nativeDir := filepath.FromSlash(dirTasks[i].path)
		mt := time.Unix(dirTasks[i].modTime, 0).UTC()
		_ = dstRoot.Chtimes(nativeDir, mt, mt)
		_ = dstRoot.Chmod(nativeDir, effectiveApplyMode(dirTasks[i].mode))
	}
	if err := cfg.ctxErr(); err != nil {
		return err
	}

	// Send final completion ACK after all disk writes, clones, prunes, and metadata updates succeed.
	return writeFrame(cfg.ctx, w, []byte(syncAckPayload), LevelFast, false, false, 1)
}

func looksLikeValidLegacyV1Recipe(recipeBuf []byte, numOld, numChunks int) bool {
	nTgtU, dp, ok := readUvar(recipeBuf, 0)
	if !ok || nTgtU > 1<<20 || nTgtU > uint64(len(recipeBuf)-dp) {
		return false
	}
	for range int(nTgtU) {
		if dp >= len(recipeBuf) {
			return false
		}
		op := recipeBuf[dp]
		dp++
		if op > wOpRecipe {
			return false
		}
		pLenU, dp2, okP := readUvar(recipeBuf, dp)
		if !okP || pLenU == 0 || pLenU > 4096 || pLenU > uint64(len(recipeBuf)-dp2) {
			return false
		}
		relP := string(recipeBuf[dp2 : dp2+int(pLenU)])
		if !validateRelPath(relP) {
			return false
		}
		dp = dp2 + int(pLenU)
		_, dp3, okM := readUvar(recipeBuf, dp)
		_, dp4, okT := readUvar(recipeBuf, dp3)
		if !okM || !okT {
			return false
		}
		dp = dp4
		switch op {
		case wOpClone:
			_, dp5, okS := readUvar(recipeBuf, dp)
			if !okS || dp5+4 > len(recipeBuf) {
				return false
			}
			oiU, dp6, okO := readUvar(recipeBuf, dp5+4)
			if !okO || oiU >= uint64(numOld) {
				return false
			}
			dp = dp6
		case wOpRecipe:
			_, dp5, okS := readUvar(recipeBuf, dp)
			if !okS || dp5+4 > len(recipeBuf) {
				return false
			}
			nPiecesU, dp6, okN := readUvar(recipeBuf, dp5+4)
			if !okN || nPiecesU > 1<<20 || nPiecesU > uint64((len(recipeBuf)-dp6)/2+1) {
				return false
			}
			dp = dp6
			for range int(nPiecesU) {
				if dp >= len(recipeBuf) {
					return false
				}
				tag := recipeBuf[dp]
				dp++
				if tag > 2 {
					return false
				}
				argU, dp7, okA := readUvar(recipeBuf, dp)
				if !okA {
					return false
				}
				if tag == 0 && argU >= uint64(numChunks) {
					return false
				}
				if tag > 0 && argU == 0 {
					return false
				}
				dp = dp7
			}
		}
	}
	return dp == len(recipeBuf)
}

func runReceiverLegacyV1(
	dstRoot *os.Root,
	oldEntries []treeEntry,
	allChunks []oldChunkLoc,
	recipeBuf []byte,
	r io.Reader,
	stats *WireStats,
	cfg config,
) error {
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

	type applyTask struct {
		op       uint8
		path     string
		dirSlash string
		mode     fs.FileMode
		modTime  int64
		size     int
		crc      uint32
		oldIdx   int
		pieces   []syncPieceSpec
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
			pieces := make([]syncPieceSpec, int(nPiecesU))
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
					pieces[pIdx] = syncPieceSpec{isOld: true, chunkID: int(cidU), litLen: cl.len}
					sumLen += cl.len
					hadOldPiece = true
				case 1:
					lU, dp7, okL := readUvar(recipeBuf, dp)
					if !okL || lU == 0 || lU > uint64(len(textLits)-tCur) || int(lU) > tk.size-sumLen {
						return ErrCorrupt
					}
					dp = dp7
					pieces[pIdx] = syncPieceSpec{fromText: true, litOff: tCur, litLen: int(lU)}
					tCur += int(lU)
					sumLen += int(lU)
				case 2:
					lU, dp7, okL := readUvar(recipeBuf, dp)
					if !okL || lU == 0 || lU > uint64(len(binLits)-bCur) || int(lU) > tk.size-sumLen {
						return ErrCorrupt
					}
					dp = dp7
					pieces[pIdx] = syncPieceSpec{fromText: false, litOff: bCur, litLen: int(lU)}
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
			} else if oi, okP := oldByPath[tasks[i].path]; okP {
				nat := filepath.FromSlash(tasks[i].path)
				if oldEntries[oi].ModTime != tasks[i].modTime {
					mt := time.Unix(tasks[i].modTime, 0).UTC()
					_ = dstRoot.Chtimes(nat, mt, mt)
				}
				wantMode := effectiveApplyMode(tasks[i].mode)
				if effectiveApplyMode(oldEntries[oi].Mode) != wantMode ||
					(isEffectiveRoot() && carriedFileModeBits(oldEntries[oi].Mode) != carriedFileModeBits(tasks[i].mode)) {
					_ = dstRoot.Chmod(nat, wantMode)
				}
			}
		}
	}
	overwrittenOld := detectAliasedOverwrites(dstRoot, oldEntries, writeTargetPaths)
	typeConflicts := detectTypeConflictOldEntries(dstRoot, oldEntries, wantDirs, wantFiles)
	// Unchanged files are never overwritten or unlinked at their own path; clearing an aliased
	// symlink or atomically renaming over a hardlink/case sibling never mutates their target inode,
	// so they must never be moved aside into temporary .zd.donor.* staging.
	for i := range tasks {
		if tasks[i].op == wOpUnchanged {
			if oi, okP := oldByPath[tasks[i].path]; okP {
				overwrittenOld[oi] = false
				typeConflicts[oi] = false
			}
		}
	}

	preloadOld := make(map[int]bool)
	for _, tIdx := range fileTaskIdxs {
		tk := &tasks[tIdx]
		switch tk.op {
		case wOpClone:
			oi := tk.oldIdx
			if typeConflicts[oi] || (overwrittenOld[oi] && oldEntries[oi].Path != tk.path) {
				preloadOld[oi] = true
			}
		case wOpRecipe:
			for _, pc := range tk.pieces {
				if pc.isOld {
					oi := allChunks[pc.chunkID].oldFileIdx
					if typeConflicts[oi] || (overwrittenOld[oi] && oldEntries[oi].Path != tk.path) {
						preloadOld[oi] = true
					}
				}
			}
		}
	}

	baseBytesCache := make(map[int][]byte, len(preloadOld))
	if !cfg.deleteDst {
		if err := preflightOccupiedDirsInRoot(dstRoot, wantFiles); err != nil {
			return err
		}
	}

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
			cErr := copyFileInPreparedDir(dstRoot, oldEntries[tk.oldIdx].Path, uint64(tk.size), tk.crc, ErrChecksum, dstRoot, tk.dirSlash, tk.path, tk.mode, tk.modTime, aliasTracker)
			if cErr != nil {
				setApplyErr(cErr)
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
				srcOff int64
				length int
			}
			var diskSpans map[int][]diskSpan

			cur := 0
			for _, pc := range tk.pieces {
				if pc.isOld {
					loc := allChunks[pc.chunkID]
					if pre, okC := baseBytesCache[loc.oldFileIdx]; okC {
						copy(out[cur:cur+loc.len], pre[int(loc.off):int(loc.off)+loc.len])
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
					if _, rErr := f.ReadAt(out[sp.dstOff:sp.dstOff+sp.length], sp.srcOff); rErr != nil {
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
		var nextT atomic.Int64
		var wg sync.WaitGroup
		wg.Add(nW)
		for range nW {
			go func() {
				defer wg.Done()
				for {
					pos := int(nextT.Add(1) - 1)
					if pos >= len(fileTaskIdxs) || applyFE.Failed() {
						return
					}
					runTask(fileTaskIdxs[pos])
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
	sweepStaleInternalTemps(dstRoot)

	for i := len(dirTasks) - 1; i >= 0; i-- {
		nativeDir := filepath.FromSlash(dirTasks[i].path)
		mt := time.Unix(dirTasks[i].modTime, 0).UTC()
		_ = dstRoot.Chtimes(nativeDir, mt, mt)
		_ = dstRoot.Chmod(nativeDir, effectiveApplyMode(dirTasks[i].mode))
	}
	return cfg.ctxErr()
}

// RunSender executes the source sender side of the ZDS1/ZDS2 sync protocol over r and w,
// streaming modified and new content in bounded 16 MiB multi-core compressed batches.
func RunSender(srcDir string, r io.Reader, w io.Writer, stats *WireStats, opts ...Option) error {
	cfg := applyOptions(opts)
	if err := cfg.ctxErr(); err != nil {
		return err
	}
	var stopWatchdog func()
	cfg.ctx, r, w, stopWatchdog = withStreamIdleWatchdog(cfg.ctx, r, w, cfg.effectiveIOTimeout())
	defer stopWatchdog()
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

	type targetHeaderPlan struct {
		op     uint8
		refIdx int
	}
	hdrPlans := make([]targetHeaderPlan, len(newEntries))
	preferredBits := make([]uint8, len(newEntries))
	byNewDigest := make(map[fileDigestKey]int)

	reqSet := make(map[int]bool)
	var reqList []int
	var reqSpanMem uint64
	addReq := func(oi int) {
		if reqSet[oi] || oldEntries[oi].Size < 256 {
			return
		}
		sz := oldEntries[oi].Size
		bits := targetCDCBitsForSize(sz)
		needMem := ((sz >> bits) + 4) * 48
		if reqSpanMem+needMem > uint64(cfg.maxMemory)/2 {
			return
		}
		reqSpanMem += needMem
		reqSet[oi] = true
		reqList = append(reqList, oi)
	}

	var streamTargetIdxs []int
	for i := range newEntries {
		ne := &newEntries[i]
		if ne.Mode.IsDir() {
			hdrPlans[i] = targetHeaderPlan{op: wOpDir}
			continue
		}
		if ne.Size == 0 {
			if sameI, okP := byPath[ne.Path]; okP && !oldEntries[sameI].Mode.IsDir() &&
				oldEntries[sameI].Size == 0 {
				hdrPlans[i] = targetHeaderPlan{op: wOpUnchanged}
				if stats != nil {
					stats.FilesUnchanged++
				}
			} else {
				hdrPlans[i] = targetHeaderPlan{op: wOpEmpty}
				if stats != nil {
					stats.FilesNew++
				}
			}
			continue
		}
		if sameI, okP := byPath[ne.Path]; okP && !oldEntries[sameI].Mode.IsDir() &&
			oldEntries[sameI].Size == ne.Size && oldEntries[sameI].Digest == ne.Digest {
			hdrPlans[i] = targetHeaderPlan{op: wOpUnchanged}
			if stats != nil {
				stats.FilesUnchanged++
			}
			continue
		}
		if oi, exact := byDigest[fileDigestKey{size: ne.Size, digest: ne.Digest}]; exact {
			hdrPlans[i] = targetHeaderPlan{op: wOpClone, refIdx: oi}
			if stats != nil {
				stats.FilesCloned++
			}
			continue
		}
		newKey := fileDigestKey{size: ne.Size, crc: ne.CRC32, digest: ne.Digest}
		if donorIdx, dup := byNewDigest[newKey]; dup {
			hdrPlans[i] = targetHeaderPlan{op: wOpSelfClone, refIdx: donorIdx}
			if stats != nil {
				stats.FilesCloned++
			}
			continue
		}
		byNewDigest[newKey] = i
		hdrPlans[i] = targetHeaderPlan{op: wOpRecipe}
		streamTargetIdxs = append(streamTargetIdxs, i)
		if oi, samePath := byPath[ne.Path]; samePath {
			addReq(oi)
			if oldEntries[oi].Size >= 256 {
				preferredBits[i] = uint8(targetCDCBitsForSize(oldEntries[oi].Size))
			}
		} else {
			for _, oi := range byBase[path.Base(ne.Path)] {
				addReq(oi)
				if preferredBits[i] == 0 && oldEntries[oi].Size >= 256 {
					preferredBits[i] = uint8(targetCDCBitsForSize(oldEntries[oi].Size))
				}
			}
		}
	}

	byDigest = nil
	byNewDigest = nil
	byBase = nil

	var reqBuf []byte
	reqBuf = putUvar(reqBuf, uint64(len(reqList)))
	for _, oi := range reqList {
		reqBuf = putUvar(reqBuf, uint64(oi))
	}
	if err := writeFrame(cfg.ctx, w, reqBuf, cfg.level, false, false, cfg.workers); err != nil {
		return err
	}
	reqBuf = nil

	sigBuf, err := readFrame(cfg.ctx, r, cfg.maxMemory, cfg.workers)
	if err != nil {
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

	// Emit Frame 4: ZDS2 lightweight target manifest header (0 literal payload bytes).
	manifestBuf := make([]byte, 0, len(newEntries)*36+16)
	manifestBuf = append(manifestBuf, syncPlanV2Magic...)
	manifestBuf = putUvar(manifestBuf, uint64(len(newEntries)))
	for i := range newEntries {
		ne := &newEntries[i]
		hp := &hdrPlans[i]
		manifestBuf = append(manifestBuf, hp.op)
		manifestBuf = putUvar(manifestBuf, uint64(len(ne.Path)))
		manifestBuf = append(manifestBuf, ne.Path...)
		manifestBuf = putUvar(manifestBuf, uint64(ne.Mode))
		manifestBuf = putUvar(manifestBuf, zigZagEncode(ne.ModTime))

		switch hp.op {
		case wOpClone, wOpSelfClone:
			manifestBuf = putUvar(manifestBuf, ne.Size)
			var c4 [4]byte
			binary.LittleEndian.PutUint32(c4[:], ne.CRC32)
			manifestBuf = append(manifestBuf, c4[:]...)
			manifestBuf = putUvar(manifestBuf, uint64(hp.refIdx))
		case wOpRecipe:
			manifestBuf = putUvar(manifestBuf, ne.Size)
			var c4 [4]byte
			binary.LittleEndian.PutUint32(c4[:], ne.CRC32)
			manifestBuf = append(manifestBuf, c4[:]...)
		}
	}
	hdrPlans = nil
	if err := writeFrame(cfg.ctx, w, manifestBuf, cfg.level, true, false, cfg.workers); err != nil {
		return err
	}
	manifestBuf = nil

	srcRoot, err := os.OpenRoot(srcDir)
	if err != nil {
		return err
	}
	defer srcRoot.Close()

	type senderPiece struct {
		isOld    bool
		chunkID  int
		fromText bool
		data     []byte
	}

	buildPiecesFromSpans := func(windowData []byte, spans []cdcSpan, isTxt bool) ([]senderPiece, bool) {
		var pieces []senderPiece
		litRunStart := -1
		litRunEnd := 0
		hadHit := false

		flushLit := func() {
			if litRunStart >= 0 && litRunEnd > litRunStart {
				pieces = append(pieces, senderPiece{
					isOld:    false,
					fromText: isTxt,
					data:     windowData[litRunStart:litRunEnd],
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
		return pieces, hadHit
	}

	flushBatch := func(ctrl, textLits, binLits []byte) error {
		if err := cfg.ctxErr(); err != nil {
			return err
		}
		specs3 := []rawStreamSpec{
			{data: ctrl, allowBWT: true, allowFilter: false},
			{data: textLits, allowBWT: true, allowFilter: false},
			{data: binLits, allowBWT: false, allowFilter: true},
		}
		comp3, cErr := compressStreams(specs3, cfg.level, cfg.workers, nil, cfg.ctx)
		if cErr != nil {
			return cErr
		}
		if err := writePrecompressedFrame(w, len(ctrl), comp3[0]); err != nil {
			return err
		}
		if err := writePrecompressedFrame(w, len(textLits), comp3[1]); err != nil {
			return err
		}
		return writePrecompressedFrame(w, len(binLits), comp3[2])
	}

	appendRecord := func(ctrl, textLits, binLits []byte, targetIdx int, winOff uint64, winLen int, isFinal bool, pieces []senderPiece) ([]byte, []byte, []byte) {
		ctrl = putUvar(ctrl, uint64(targetIdx))
		ctrl = putUvar(ctrl, winOff)
		ctrl = putUvar(ctrl, uint64(winLen))
		if isFinal {
			ctrl = append(ctrl, 1)
		} else {
			ctrl = append(ctrl, 0)
		}
		ctrl = putUvar(ctrl, uint64(len(pieces)))
		for _, pc := range pieces {
			if pc.isOld {
				ctrl = append(ctrl, 0)
				ctrl = putUvar(ctrl, uint64(pc.chunkID))
			} else if pc.fromText {
				ctrl = append(ctrl, 1)
				ctrl = putUvar(ctrl, uint64(len(pc.data)))
				textLits = append(textLits, pc.data...)
			} else {
				ctrl = append(ctrl, 2)
				ctrl = putUvar(ctrl, uint64(len(pc.data)))
				binLits = append(binLits, pc.data...)
			}
		}
		return ctrl, textLits, binLits
	}

	appendSkippedRecord := func(ctrl []byte, targetIdx int) []byte {
		ctrl = putUvar(ctrl, uint64(targetIdx))
		ctrl = putUvar(ctrl, 0)
		ctrl = putUvar(ctrl, 0)
		ctrl = append(ctrl, syncBatchFlagSkipped)
		ctrl = putUvar(ctrl, 0)
		return ctrl
	}

	isConcurrentSourceChange := func(err error) bool {
		return os.IsNotExist(err) || errors.Is(err, ErrBaseMismatch) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
	}

	batchLimit := uint64(syncWindowBytes)
	if uint64(cfg.maxMemory)/4 < batchLimit {
		batchLimit = max(256<<10, uint64(cfg.maxMemory)/4)
	}
	if maxBatch := max(uint64(1), uint64(cfg.maxMemory)/2); batchLimit > maxBatch {
		batchLimit = maxBatch
	}

	var largeSlideBuf []byte

	for pos := 0; pos < len(streamTargetIdxs); {
		if err := cfg.ctxErr(); err != nil {
			return err
		}
		firstIdx := streamTargetIdxs[pos]
		firstEntry := &newEntries[firstIdx]

		// Case 1: Group consecutive small/medium files (each <= batchLimit) up to batchLimit total bytes.
		if firstEntry.Size <= batchLimit {
			endPos := pos + 1
			groupBytes := firstEntry.Size
			for endPos < len(streamTargetIdxs) && (endPos-pos) < syncMaxBatchFiles {
				nxtSz := newEntries[streamTargetIdxs[endPos]].Size
				if nxtSz > batchLimit || groupBytes+nxtSz > batchLimit {
					break
				}
				groupBytes += nxtSz
				endPos++
			}
			group := streamTargetIdxs[pos:endPos]

			type smallFilePlan struct {
				skipped   bool
				hadHit    bool
				pieces    []senderPiece
				textBytes int
				binBytes  int
			}
			gPlans := make([]smallFilePlan, len(group))
			var gFE firstErr

			planSmall := func(g int) {
				if err := cfg.ctxErr(); err != nil {
					gFE.Set(err)
					return
				}
				tIdx := group[g]
				ne := &newEntries[tIdx]
				data, rErr := readFileInRoot(srcRoot, ne.Path, ne.Size)
				if rErr != nil {
					if cfg.ctxErr() == nil && isConcurrentSourceChange(rErr) {
						cfg.warnf("zd: skipping %q: source file changed during sync", ne.Path)
						gPlans[g] = smallFilePlan{skipped: true}
						return
					}
					gFE.Set(rErr)
					return
				}
				if crc32c(data) != ne.CRC32 {
					cfg.warnf("zd: skipping %q: source file changed during sync", ne.Path)
					gPlans[g] = smallFilePlan{skipped: true}
					return
				}
				isTxt := isTextLike(data)
				var pieces []senderPiece
				var hadHit bool
				if len(chunkMap) == 0 || ne.Size < 256 {
					pieces = []senderPiece{{isOld: false, fromText: isTxt, data: data}}
				} else {
					bits := targetCDCBitsForSize(ne.Size)
					if preferredBits[tIdx] > 0 {
						bits = uint(preferredBits[tIdx])
					}
					spans := splitFastCDC(data, bits)
					pieces, hadHit = buildPiecesFromSpans(data, spans, isTxt)
				}
				var tBytes, bBytes int
				for _, pc := range pieces {
					if !pc.isOld {
						if pc.fromText {
							tBytes += len(pc.data)
						} else {
							bBytes += len(pc.data)
						}
					}
				}
				gPlans[g] = smallFilePlan{hadHit: hadHit, pieces: pieces, textBytes: tBytes, binBytes: bBytes}
			}

			if len(group) == 1 || cfg.workers <= 1 {
				for g := range group {
					planSmall(g)
					if err := gFE.Err(); err != nil {
						return err
					}
				}
			} else {
				nW := min(cfg.workers, len(group))
				var nextG atomic.Int64
				var wg sync.WaitGroup
				wg.Add(nW)
				for range nW {
					go func() {
						defer wg.Done()
						for {
							g := int(nextG.Add(1) - 1)
							if g >= len(group) || gFE.Failed() {
								return
							}
							planSmall(g)
						}
					}()
				}
				wg.Wait()
				if err := gFE.Err(); err != nil {
					return err
				}
			}

			var totT, totB int
			for g := range gPlans {
				if gPlans[g].skipped {
					continue
				}
				totT += gPlans[g].textBytes
				totB += gPlans[g].binBytes
				if stats != nil {
					if gPlans[g].hadHit {
						stats.FilesPatched++
					} else {
						stats.FilesNew++
					}
				}
			}

			ctrl := putUvar(make([]byte, 0, len(group)*24+8), uint64(len(group)))
			textLits := make([]byte, 0, totT)
			binLits := make([]byte, 0, totB)
			for g, tIdx := range group {
				if gPlans[g].skipped {
					ctrl = appendSkippedRecord(ctrl, tIdx)
					continue
				}
				ctrl, textLits, binLits = appendRecord(ctrl, textLits, binLits, tIdx, 0, int(newEntries[tIdx].Size), true, gPlans[g].pieces)
				gPlans[g].pieces = nil
			}
			gPlans = nil

			if err := flushBatch(ctrl, textLits, binLits); err != nil {
				return err
			}
			pos = endPos
			continue
		}

		// Case 2: Stream large / multi-GiB file in bounded windows without loading the file into memory.
		skipLarge := func() error {
			cfg.warnf("zd: skipping %q: source file changed during sync", firstEntry.Path)
			ctrl := appendSkippedRecord(putUvar(make([]byte, 0, 24), 1), firstIdx)
			return flushBatch(ctrl, nil, nil)
		}

		f, oErr := srcRoot.Open(filepath.FromSlash(firstEntry.Path))
		if oErr != nil {
			if cfg.ctxErr() == nil && os.IsNotExist(oErr) {
				if err := skipLarge(); err != nil {
					return err
				}
				pos++
				continue
			}
			return oErr
		}
		st, sErr := f.Stat()
		if sErr != nil {
			_ = f.Close()
			return sErr
		}
		if !st.Mode().IsRegular() || uint64(st.Size()) != firstEntry.Size {
			_ = f.Close()
			if err := skipLarge(); err != nil {
				return err
			}
			pos++
			continue
		}

		bits := targetCDCBitsForSize(firstEntry.Size)
		if preferredBits[firstIdx] > 0 {
			bits = uint(preferredBits[firstIdx])
		}
		maxC := (1 << bits) << 2
		maxEmitWin := int(min(uint64(cfg.maxMemory), syncWindowBytes))
		winCap := max(int(batchLimit)+maxC, maxEmitWin)
		if cap(largeSlideBuf) < winCap {
			largeSlideBuf = make([]byte, winCap)
		}
		buf := largeSlideBuf[:winCap]

		var totalRead uint64
		var winOff uint64
		var runningCRC uint32
		valid := 0
		eof := false
		decidedText := false
		isTxt := false
		hadAnyHit := false

		largeSkipped := false
		for winOff < firstEntry.Size {
			for valid < int(batchLimit)+maxC && !eof {
				n, rErr := f.Read(buf[valid:])
				if n > 0 {
					runningCRC = updateCRC32C(runningCRC, buf[valid:valid+n])
					valid += n
					totalRead += uint64(n)
					if totalRead > firstEntry.Size {
						_ = f.Close()
						if err := skipLarge(); err != nil {
							return err
						}
						largeSkipped = true
						break
					}
				}
				if rErr == io.EOF {
					eof = true
					break
				}
				if rErr != nil {
					_ = f.Close()
					return rErr
				}
			}
			if largeSkipped {
				break
			}
			if eof && totalRead != firstEntry.Size {
				_ = f.Close()
				if err := skipLarge(); err != nil {
					return err
				}
				largeSkipped = true
				break
			}
			if valid == 0 {
				break
			}
			if !decidedText {
				isTxt = isTextLike(buf[:min(valid, 8192)])
				decidedText = true
			}

			var pieces []senderPiece
			var consumeLen int
			if len(chunkMap) == 0 {
				consumeLen = min(valid, min(int(batchLimit), maxEmitWin))
				if eof && valid <= min(int(batchLimit)+maxC, maxEmitWin) {
					consumeLen = valid
				}
				pieces = []senderPiece{{isOld: false, fromText: isTxt, data: buf[:consumeLen]}}
			} else {
				spans, consumed := splitFastCDCStream(buf[:valid], bits, eof)
				if consumed == 0 || consumed > maxEmitWin {
					if consumed == 0 {
						consumeLen = min(valid, maxEmitWin)
						pieces = []senderPiece{{isOld: false, fromText: isTxt, data: buf[:consumeLen]}}
					} else {
						// Trim spans prefix to fit strictly inside maxEmitWin (cfg.maxMemory).
						fitSpans := 0
						fitBytes := 0
						for _, sp := range spans {
							if fitBytes+sp.len > maxEmitWin {
								break
							}
							fitBytes += sp.len
							fitSpans++
						}
						if fitSpans == 0 {
							consumeLen = min(valid, maxEmitWin)
							pieces = []senderPiece{{isOld: false, fromText: isTxt, data: buf[:consumeLen]}}
						} else {
							var hit bool
							pieces, hit = buildPiecesFromSpans(buf[:fitBytes], spans[:fitSpans], isTxt)
							if hit {
								hadAnyHit = true
							}
							consumeLen = fitBytes
						}
					}
				} else {
					var hit bool
					pieces, hit = buildPiecesFromSpans(buf[:consumed], spans, isTxt)
					if hit {
						hadAnyHit = true
					}
					consumeLen = consumed
				}
			}

			isFinal := (winOff + uint64(consumeLen)) == firstEntry.Size
			if isFinal && (totalRead != firstEntry.Size || runningCRC != firstEntry.CRC32) {
				_ = f.Close()
				if err := skipLarge(); err != nil {
					return err
				}
				largeSkipped = true
				break
			}

			var totT, totB int
			for _, pc := range pieces {
				if !pc.isOld {
					if pc.fromText {
						totT += len(pc.data)
					} else {
						totB += len(pc.data)
					}
				}
			}
			ctrl := putUvar(make([]byte, 0, len(pieces)*8+24), 1)
			textLits := make([]byte, 0, totT)
			binLits := make([]byte, 0, totB)
			ctrl, textLits, binLits = appendRecord(ctrl, textLits, binLits, firstIdx, winOff, consumeLen, isFinal, pieces)

			if err := flushBatch(ctrl, textLits, binLits); err != nil {
				_ = f.Close()
				return err
			}

			if consumeLen < valid {
				copy(buf, buf[consumeLen:valid])
			}
			valid -= consumeLen
			winOff += uint64(consumeLen)
		}
		_ = f.Close()
		if !largeSkipped && stats != nil {
			if hadAnyHit {
				stats.FilesPatched++
			} else {
				stats.FilesNew++
			}
		}
		pos++
	}
	largeSlideBuf = nil

	// Send 1-byte EOF batch terminator (NumRecords = 0) and wait for receiver completion ACK.
	if err := writeFrame(cfg.ctx, w, []byte{0}, LevelFast, false, false, 1); err != nil {
		return err
	}
	ackBuf, err := readFrame(cfg.ctx, r, 1024, 1)
	if err != nil {
		return err
	}
	if string(ackBuf) != syncAckPayload {
		return ErrCorrupt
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

// SyncWire synchronizes srcDir into dstDir in-process over bidirectional pipes using the ZDS1/ZDS2 protocol.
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
	if err := checkSyncDirContainment(srcDir, dstDir); err != nil {
		return WireStats{}, err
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
		defer func() {
			if recvErr != nil {
				_ = r2sW.CloseWithError(recvErr)
				_ = s2rR.CloseWithError(recvErr)
			} else {
				_ = r2sW.Close()
				_ = s2rR.Close()
			}
		}()
		recvErr = runReceiver(dstDir, s2rR, r2sW, nil, cfg)
	}()
	go func() {
		defer wg.Done()
		defer func() {
			if sendErr != nil {
				_ = s2rW.CloseWithError(sendErr)
				_ = r2sR.CloseWithError(sendErr)
			} else {
				_ = s2rW.Close()
				_ = r2sR.Close()
			}
		}()
		sendErr = RunSender(srcDir, r2sR, s2rW, &stats, opts...)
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
