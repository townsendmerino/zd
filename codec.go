// Package zd implements content- and executable-aware binary delta patching,
// directory delta bundles, and multi-core FastCDC directory synchronization
// over pipes, SSH, and stateless HTTP Range requests in pure Go (zero dependencies).
package zd

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"math"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/townsendmerino/zd/internal/cdf"
	"github.com/townsendmerino/zd/internal/delta"
	"github.com/townsendmerino/zd/internal/exe"
	"github.com/townsendmerino/zd/internal/lz"
	"github.com/townsendmerino/zd/internal/quick"
	"github.com/townsendmerino/zd/internal/runs"
	"github.com/townsendmerino/zd/internal/text"
)

const (
	LevelFast    = 1
	LevelDefault = 2
	LevelBest    = 3

	defaultMaxMemory = 2 << 30
	maxAllowedMemory = int64(uint(math.MaxInt) >> 2) // Safe on both 32-bit (<=512 MiB) and 64-bit, and maxMemory*2 never overflows
	maxPoolRetain    = 8 << 20
)

var (
	ErrCorrupt       = errors.New("zd: corrupt or malformed patch/sync stream")
	ErrChecksum      = errors.New("zd: CRC-32C checksum mismatch")
	ErrBaseMismatch  = errors.New("zd: base file size or CRC-32C does not match patch")
	ErrLimitExceeded = errors.New("zd: size or memory limit exceeded")
)

var crcTab = crc32.MakeTable(crc32.Castagnoli)

func crc32c(b []byte) uint32 {
	return crc32.Checksum(b, crcTab)
}

func updateCRC32C(crc uint32, p []byte) uint32 {
	return crc32.Update(crc, crcTab, p)
}

// SIMDEnabled reports whether Go hardware SIMD (ARM64 NEON or AMD64 AVX2) is active.
func SIMDEnabled() bool {
	return cdf.SIMDEnabled()
}

// firstErr records the first error across concurrent worker goroutines without data races.
type firstErr struct {
	failed atomic.Bool
	once   sync.Once
	err    error
}

func (e *firstErr) Set(err error) {
	if err == nil {
		return
	}
	e.once.Do(func() {
		e.err = err
		e.failed.Store(true)
	})
}

func (e *firstErr) Failed() bool {
	return e.failed.Load()
}

func (e *firstErr) Err() error {
	if !e.failed.Load() {
		return nil
	}
	return e.err
}

// pathOrderValidator enforces strictly increasing lexicographical paths and rejects
// file/directory ancestor collisions in untrusted manifests before any disk writes occur.
type pathOrderValidator struct {
	prev     string
	hasPrev  bool
	nonDirs  map[string]struct{}
	allPaths map[string]struct{}
}

func newPathOrderValidator(capHint int) pathOrderValidator {
	return pathOrderValidator{
		nonDirs:  make(map[string]struct{}, capHint),
		allPaths: make(map[string]struct{}, capHint),
	}
}

func (v *pathOrderValidator) Add(relPath string, isDir bool) bool {
	if !validateRelPath(relPath) {
		return false
	}
	if v.hasPrev && relPath <= v.prev {
		return false
	}
	v.prev = relPath
	v.hasPrev = true

	// Ensure no ancestor prefix was previously declared as a non-directory file.
	for idx := 0; ; {
		slash := strings.IndexByte(relPath[idx:], '/')
		if slash < 0 {
			break
		}
		prefix := relPath[:idx+slash]
		if _, isFile := v.nonDirs[prefix]; isFile {
			return false
		}
		idx += slash + 1
	}
	if isDir {
		if _, exists := v.allPaths[relPath]; exists {
			return false
		}
	} else {
		v.nonDirs[relPath] = struct{}{}
	}
	v.allPaths[relPath] = struct{}{}
	return true
}

type config struct {
	level       int
	workers     int
	maxMemory   int64
	deleteDst   bool
	remoteShell string
	remoteBin   string
	httpClient  *http.Client
	ctx         context.Context
}

func defaultConfig() config {
	defMem := int64(defaultMaxMemory)
	if defMem > maxAllowedMemory {
		defMem = maxAllowedMemory
	}
	return config{
		level:     LevelDefault,
		workers:   runtime.NumCPU(),
		maxMemory: defMem,
	}
}

func applyOptions(opts []Option) config {
	cfg := defaultConfig()
	for _, fn := range opts {
		if fn != nil {
			fn(&cfg)
		}
	}
	if cfg.level < LevelFast {
		cfg.level = LevelFast
	} else if cfg.level > LevelBest {
		cfg.level = LevelBest
	}
	if cfg.workers <= 0 {
		cfg.workers = runtime.NumCPU()
	}
	if cfg.workers > 256 {
		cfg.workers = 256
	}
	if cfg.maxMemory <= 0 {
		cfg.maxMemory = min(int64(defaultMaxMemory), maxAllowedMemory)
	} else if cfg.maxMemory > maxAllowedMemory {
		cfg.maxMemory = maxAllowedMemory
	}
	return cfg
}

func (c *config) ctxErr() error {
	if c.ctx == nil {
		return nil
	}
	return c.ctx.Err()
}

// Option configures Diff, Patch, DiffDir, PatchDir, and Sync operations.
type Option func(*config)

func WithLevel(level int) Option             { return func(c *config) { c.level = level } }
func WithWorkers(n int) Option               { return func(c *config) { c.workers = n } }
func WithMaxMemory(bytes int64) Option       { return func(c *config) { c.maxMemory = bytes } }
func WithDelete(enable bool) Option          { return func(c *config) { c.deleteDst = enable } }
func WithRemoteShell(rsh string) Option      { return func(c *config) { c.remoteShell = rsh } }
func WithRemoteBinary(binPath string) Option { return func(c *config) { c.remoteBin = binPath } }
func WithHTTPClient(hc *http.Client) Option  { return func(c *config) { c.httpClient = hc } }
func WithContext(ctx context.Context) Option {
	return func(c *config) { c.ctx = ctx }
}

type codecWS struct {
	quickWS quick.Workspace
	lzWS    lz.Workspace
	runWS   runs.Workspace
	bwtWS   text.BWTWorkspace
	lzpWS   text.LZPWorkspace
	filtBuf []byte
}

var codecWSPool = sync.Pool{
	New: func() any { return &codecWS{} },
}

func acquireCodecWS() *codecWS {
	return codecWSPool.Get().(*codecWS)
}

func releaseCodecWS(ws *codecWS) {
	if ws == nil {
		return
	}
	ws.quickWS.Trim(maxPoolRetain)
	ws.lzWS.Trim(maxPoolRetain)
	ws.runWS.Trim(maxPoolRetain)
	ws.bwtWS.Trim(maxPoolRetain)
	if cap(ws.filtBuf) > maxPoolRetain {
		ws.filtBuf = nil
	}
	codecWSPool.Put(ws)
}

const (
	subCodecStored uint8 = 0
	subCodecQuick  uint8 = 1
	subCodecLZ     uint8 = 2
	subCodecBWT    uint8 = 3

	subFlagExe      uint8 = 1 << 3
	subFlagDelta    uint8 = 1 << 4
	subFlagWordDict uint8 = 1 << 5
	subFlagLZP      uint8 = 1 << 6

	subChunkSizeFast = 1 << 20
	subChunkSizeHigh = 4 << 20
)

func putUvar(dst []byte, v uint64) []byte {
	var tmp [10]byte
	n := binary.PutUvarint(tmp[:], v)
	return append(dst, tmp[:n]...)
}

func readUvar(src []byte, pos int) (uint64, int, bool) {
	if pos < 0 || pos >= len(src) {
		return 0, pos, false
	}
	v, n := binary.Uvarint(src[pos:])
	if n <= 0 {
		return 0, pos, false
	}
	return v, pos + n, true
}

func zigZagEncode(v int64) uint64 {
	return uint64((v << 1) ^ (v >> 63))
}

func zigZagDecode(u uint64) int64 {
	return int64(u>>1) ^ -int64(u&1)
}

func compressStream(src []byte, level int, allowBWT bool, allowFilter bool, workers int) []byte {
	if len(src) == 0 {
		return []byte{0}
	}
	cSize := subChunkSizeHigh
	if level == LevelFast {
		cSize = subChunkSizeFast
	}
	nChunks := (len(src) + cSize - 1) / cSize
	chunks := make([][]byte, nChunks)

	encodeOne := func(idx int, ws *codecWS) {
		s := idx * cSize
		e := min(len(src), s+cSize)
		chunks[idx] = encodeSubChunk(src[s:e], level, allowBWT, allowFilter, ws)
	}

	if nChunks == 1 || workers <= 1 {
		ws := acquireCodecWS()
		for i := range nChunks {
			encodeOne(i, ws)
		}
		releaseCodecWS(ws)
	} else {
		nW := min(workers, nChunks)
		ch := make(chan int, nChunks)
		for i := range nChunks {
			ch <- i
		}
		close(ch)
		var wg sync.WaitGroup
		wg.Add(nW)
		for range nW {
			go func() {
				defer wg.Done()
				ws := acquireCodecWS()
				defer releaseCodecWS(ws)
				for idx := range ch {
					encodeOne(idx, ws)
				}
			}()
		}
		wg.Wait()
	}

	total := 10
	for _, c := range chunks {
		total += len(c)
	}
	out := make([]byte, 0, total)
	out = putUvar(out, uint64(nChunks))
	for _, c := range chunks {
		out = append(out, c...)
	}
	return out
}

func encodeSubChunk(chunk []byte, level int, allowBWT bool, allowFilter bool, ws *codecWS) []byte {
	rawLen := len(chunk)
	emitStored := func() []byte {
		out := make([]byte, 0, 12+rawLen)
		out = putUvar(out, uint64(rawLen))
		out = append(out, subCodecStored)
		out = append(out, chunk...)
		return out
	}
	if rawLen < 24 {
		return emitStored()
	}

	work := chunk
	var spans []exe.CodeSpan
	var dStride uint8
	if allowFilter {
		spans = exe.DetectSpans(chunk)
		if len(spans) > 0 {
			ws.filtBuf = append(ws.filtBuf[:0], chunk...)
			exe.FilterForward(ws.filtBuf, spans)
			work = ws.filtBuf
		} else if ds := delta.DetectStride(chunk); ds != 0 {
			ws.filtBuf = delta.Encode(chunk, ws.filtBuf[:0], ds)
			work = ws.filtBuf
			dStride = ds
		}
	}

	if level == LevelFast {
		if len(work) <= quick.MaxBlock {
			comp := quick.Encode(work, &ws.quickWS)
			if len(comp) > 0 && len(comp)+16 < rawLen {
				return packSubHeader(rawLen, subCodecQuick, spans, dStride, nil, 0, 0, comp)
			}
		}
		return emitStored()
	}

	var best []byte
	lzComp := lz.Encode(work, &ws.lzWS, level)
	if len(lzComp) > 0 && len(lzComp)+16 < rawLen {
		best = packSubHeader(rawLen, subCodecLZ, spans, dStride, nil, 0, 0, lzComp)
	}

	if allowBWT && len(spans) == 0 && dStride == 0 && len(chunk) <= (4<<20) {
		isTxt := isTextLike(chunk)
		bwtWork := chunk
		var dictBytes []byte
		if isTxt && len(chunk) >= 2048 && len(chunk) < 256*1024 {
			if wd, db := text.BuildWordDict(chunk); wd != nil {
				enc := wd.Encode(chunk, nil)
				if len(enc)+len(db)+32 < len(chunk) {
					bwtWork = enc
					dictBytes = db
				}
			}
		}
		bwtOut := text.BWTEncode(bwtWork, nil, &ws.bwtWS)
		runComp := runs.Encode(bwtOut[20:], &ws.runWS)
		payload := make([]byte, 20+len(runComp))
		copy(payload[:20], bwtOut[:20])
		copy(payload[20:], runComp)
		cand := packSubHeader(rawLen, subCodecBWT, nil, 0, dictBytes, uint32(len(bwtWork)), 0, payload)
		if len(cand) < rawLen && (best == nil || len(cand) < len(best)) {
			best = cand
		}

		if isTxt {
			if lzpOut, ok := text.LZPEncode(bwtWork, 48, nil, &ws.lzpWS); ok && len(lzpOut) < (1<<24) {
				bwtOut2 := text.BWTEncode(lzpOut, nil, &ws.bwtWS)
				runComp2 := runs.Encode(bwtOut2[20:], &ws.runWS)
				payload2 := make([]byte, 20+len(runComp2))
				copy(payload2[:20], bwtOut2[:20])
				copy(payload2[20:], runComp2)
				cand2 := packSubHeader(rawLen, subCodecBWT, nil, 0, dictBytes, uint32(len(bwtWork)), uint32(len(lzpOut)), payload2)
				if len(cand2) < rawLen && (best == nil || len(cand2) < len(best)) {
					best = cand2
				}
			}
		}
	}

	if best == nil || len(best) >= rawLen+2 {
		return emitStored()
	}
	return best
}

func packSubHeader(rawLen int, codec uint8, spans []exe.CodeSpan, dStride uint8, dictBytes []byte, midLen, lzpLen uint32, payload []byte) []byte {
	flags := codec
	if len(spans) > 0 {
		flags |= subFlagExe
	}
	if dStride != 0 {
		flags |= subFlagDelta
	}
	if len(dictBytes) > 0 {
		flags |= subFlagWordDict
	}
	if lzpLen > 0 {
		flags |= subFlagLZP
	}
	out := make([]byte, 0, 24+len(dictBytes)+len(spans)*10+len(payload))
	out = putUvar(out, uint64(rawLen))
	out = append(out, flags)
	out = putUvar(out, uint64(len(payload)))
	if len(spans) > 0 {
		out = encodeSpans(out, spans)
	}
	if dStride != 0 {
		out = append(out, dStride)
	}
	if len(dictBytes) > 0 {
		out = putUvar(out, uint64(len(dictBytes)))
		out = append(out, dictBytes...)
		out = putUvar(out, uint64(midLen))
	}
	if lzpLen > 0 {
		out = putUvar(out, uint64(lzpLen))
	}
	out = append(out, payload...)
	return out
}

func encodeSpans(dst []byte, spans []exe.CodeSpan) []byte {
	dst = putUvar(dst, uint64(len(spans)))
	for _, sp := range spans {
		dst = append(dst, sp.Arch)
		dst = putUvar(dst, uint64(sp.Offset))
		dst = putUvar(dst, uint64(sp.Size))
	}
	return dst
}

func decodeSpans(src []byte, pos int, rawLen uint64) ([]exe.CodeSpan, int, bool) {
	cnt, p, ok := readUvar(src, pos)
	if !ok || cnt > exe.MaxSpans {
		return nil, pos, false
	}
	if cnt == 0 {
		return nil, p, true
	}
	spans := make([]exe.CodeSpan, int(cnt))
	for i := range int(cnt) {
		if p >= len(src) {
			return nil, pos, false
		}
		arch := src[p]
		p++
		off, p2, ok1 := readUvar(src, p)
		sz, p3, ok2 := readUvar(src, p2)
		if !ok1 || !ok2 || off > (1<<31) || sz > (1<<31) {
			return nil, pos, false
		}
		spans[i] = exe.CodeSpan{Arch: arch, Offset: uint32(off), Size: uint32(sz)}
		p = p3
	}
	if !exe.ValidateSpans(spans, rawLen) {
		return nil, pos, false
	}
	return spans, p, true
}

func decompressStream(src []byte, pos int, expectedTotal int, maxMem int64, workers int) ([]byte, int, error) {
	if expectedTotal < 0 || int64(expectedTotal) > maxMem {
		return nil, pos, ErrLimitExceeded
	}
	nChunksU, p, ok := readUvar(src, pos)
	if !ok {
		return nil, pos, ErrCorrupt
	}
	if nChunksU == 0 {
		if expectedTotal != 0 {
			return nil, pos, ErrCorrupt
		}
		return nil, p, nil
	}
	if expectedTotal == 0 {
		return nil, pos, ErrCorrupt
	}
	// Each sub-chunk has >= 1 raw byte and >= 3 encoded header/payload bytes: prevents chunkSlice metadata bombs.
	if nChunksU > 1<<20 || nChunksU > uint64(expectedTotal) || nChunksU > uint64((len(src)-p)/3) {
		return nil, pos, ErrCorrupt
	}
	nChunks := int(nChunksU)
	if int64(nChunks)*128 > maxMem {
		return nil, pos, ErrLimitExceeded
	}

	type chunkSlice struct {
		rawOff  int
		rawLen  int
		flags   uint8
		spans   []exe.CodeSpan
		dStride uint8
		dict    []byte
		midLen  int
		lzpLen  int
		payload []byte
	}
	metas := make([]chunkSlice, nChunks)
	accRaw := 0

	for i := range nChunks {
		rLenU, p2, ok := readUvar(src, p)
		if !ok || rLenU == 0 || rLenU > 16<<20 || rLenU > uint64(expectedTotal-accRaw) {
			return nil, pos, ErrCorrupt
		}
		rLen := int(rLenU)
		if p2 >= len(src) {
			return nil, pos, ErrCorrupt
		}
		flags := src[p2]
		p = p2 + 1
		if (flags & 0x80) != 0 {
			return nil, pos, ErrCorrupt
		}
		codec := flags & 0x07
		if codec > subCodecBWT {
			return nil, pos, ErrCorrupt
		}
		var m chunkSlice
		m.rawOff = accRaw
		m.rawLen = rLen
		m.flags = flags

		if codec == subCodecStored {
			if flags != subCodecStored || rLen > len(src)-p {
				return nil, pos, ErrCorrupt
			}
			m.payload = src[p : p+rLen]
			p += rLen
		} else {
			cLenU, p3, ok := readUvar(src, p)
			if !ok || cLenU == 0 || cLenU > uint64(len(src)-p3) {
				return nil, pos, ErrCorrupt
			}
			p = p3
			if (flags & subFlagExe) != 0 {
				sp, p4, okS := decodeSpans(src, p, uint64(rLen))
				if !okS {
					return nil, pos, ErrCorrupt
				}
				m.spans = sp
				p = p4
			}
			if (flags & subFlagDelta) != 0 {
				if p >= len(src) {
					return nil, pos, ErrCorrupt
				}
				m.dStride = src[p]
				p++
			}
			if (flags & subFlagWordDict) != 0 {
				dLenU, p4, okD := readUvar(src, p)
				if !okD || dLenU == 0 || dLenU > 1<<20 || dLenU > uint64(len(src)-p4) {
					return nil, pos, ErrCorrupt
				}
				m.dict = src[p4 : p4+int(dLenU)]
				p = p4 + int(dLenU)
				midU, p5, okM := readUvar(src, p)
				if !okM || midU == 0 || midU > uint64(rLen) {
					return nil, pos, ErrCorrupt
				}
				m.midLen = int(midU)
				p = p5
			}
			if (flags & subFlagLZP) != 0 {
				if codec != subCodecBWT {
					return nil, pos, ErrCorrupt
				}
				maxLZP := uint64(rLen)
				if len(m.dict) > 0 {
					maxLZP = uint64(m.midLen)
				}
				lzpU, p4, okL := readUvar(src, p)
				// LZP output is strictly smaller than its input (midLen or rLen), blocking BWT workspace amplification.
				if !okL || lzpU == 0 || lzpU >= maxLZP || lzpU >= 1<<24 {
					return nil, pos, ErrCorrupt
				}
				m.lzpLen = int(lzpU)
				p = p4
			}
			cLen := int(cLenU)
			if cLen > len(src)-p {
				return nil, pos, ErrCorrupt
			}
			m.payload = src[p : p+cLen]
			p += cLen
		}
		metas[i] = m
		accRaw += rLen
	}
	if accRaw != expectedTotal {
		return nil, pos, ErrCorrupt
	}

	out := make([]byte, expectedTotal)
	var fe firstErr

	decodeOne := func(idx int, ws *codecWS) {
		m := &metas[idx]
		dst := out[m.rawOff : m.rawOff+m.rawLen]
		codec := m.flags & 0x07
		switch codec {
		case subCodecStored:
			copy(dst, m.payload)
			return
		case subCodecQuick:
			if m.rawLen > quick.MaxBlock {
				fe.Set(ErrCorrupt)
				return
			}
			dec, ok := quick.Decode(m.payload, m.rawLen, dst, &ws.quickWS)
			if !ok || len(dec) != m.rawLen {
				fe.Set(ErrCorrupt)
				return
			}
		case subCodecLZ:
			dec, ok := lz.Decode(m.payload, m.rawLen, dst, &ws.lzWS)
			if !ok || len(dec) != m.rawLen {
				fe.Set(ErrCorrupt)
				return
			}
		case subCodecBWT:
			if len(m.payload) < 20 {
				fe.Set(ErrCorrupt)
				return
			}
			targetBWT := m.rawLen
			if len(m.dict) > 0 {
				targetBWT = m.midLen
			}
			if m.lzpLen > 0 {
				targetBWT = m.lzpLen
			}
			if targetBWT <= 0 || targetBWT >= 1<<24 {
				fe.Set(ErrCorrupt)
				return
			}
			runRaw, ok := runs.Decode(m.payload[20:], targetBWT, nil, &ws.runWS)
			if !ok || len(runRaw) != targetBWT {
				fe.Set(ErrCorrupt)
				return
			}
			bwtIn := make([]byte, 20+len(runRaw))
			copy(bwtIn[:20], m.payload[:20])
			copy(bwtIn[20:], runRaw)
			bwtDec, ok := text.BWTDecode(bwtIn, nil, &ws.bwtWS)
			if !ok {
				fe.Set(ErrCorrupt)
				return
			}
			cur := bwtDec
			if m.lzpLen > 0 {
				afterLZP := m.rawLen
				if len(m.dict) > 0 {
					afterLZP = m.midLen
				}
				var okL bool
				cur, okL = text.LZPDecode(cur, afterLZP, nil, &ws.lzpWS)
				if !okL || len(cur) != afterLZP {
					fe.Set(ErrCorrupt)
					return
				}
			}
			if len(m.dict) > 0 {
				wd, okD := text.ParseWordDict(m.dict)
				if !okD {
					fe.Set(ErrCorrupt)
					return
				}
				var okW bool
				cur, okW = wd.Decode(cur, dst[:0:m.rawLen], m.rawLen)
				if !okW || len(cur) != m.rawLen {
					fe.Set(ErrCorrupt)
					return
				}
			}
			if len(cur) != m.rawLen {
				fe.Set(ErrCorrupt)
				return
			}
			copy(dst, cur)
		default:
			fe.Set(ErrCorrupt)
			return
		}

		if m.dStride != 0 {
			if !delta.DecodeInPlace(dst, m.dStride) {
				fe.Set(ErrCorrupt)
				return
			}
		}
		if len(m.spans) > 0 {
			exe.FilterInverse(dst, m.spans)
		}
	}

	if nChunks == 1 || workers <= 1 {
		ws := acquireCodecWS()
		for i := range nChunks {
			decodeOne(i, ws)
			if fe.Failed() {
				break
			}
		}
		releaseCodecWS(ws)
	} else {
		nW := min(workers, nChunks)
		ch := make(chan int, nChunks)
		for i := range nChunks {
			ch <- i
		}
		close(ch)
		var wg sync.WaitGroup
		wg.Add(nW)
		for range nW {
			go func() {
				defer wg.Done()
				ws := acquireCodecWS()
				defer releaseCodecWS(ws)
				for idx := range ch {
					if fe.Failed() {
						return
					}
					decodeOne(idx, ws)
				}
			}()
		}
		wg.Wait()
	}

	if err := fe.Err(); err != nil {
		return nil, pos, err
	}
	return out, p, nil
}

func isTextLike(sample []byte) bool {
	if len(sample) == 0 {
		return false
	}
	n := min(len(sample), 8192)
	s := sample[:n]
	if bytes.IndexByte(s, 0) >= 0 {
		return false
	}
	printable := 0
	for _, b := range s {
		if (b >= 32 && b < 127) || b == '\n' || b == '\r' || b == '\t' || b >= 128 {
			printable++
		}
	}
	return printable*100 >= n*90
}
