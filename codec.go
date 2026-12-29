// Package zd implements content- and executable-aware binary delta patching,
// directory delta bundles, and multi-core FastCDC directory synchronization
// over pipes, SSH, and stateless HTTP Range requests in pure Go (zero dependencies).
package zd

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"math"
	"math/bits"
	"net/http"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/townsendmerino/zd/internal/cdf"
	"github.com/townsendmerino/zd/internal/delta"
	"github.com/townsendmerino/zd/internal/exe"
	"github.com/townsendmerino/zd/internal/lz"
	"github.com/townsendmerino/zd/internal/quick"
	"github.com/townsendmerino/zd/internal/runs"
	"github.com/townsendmerino/zd/internal/text"
)

const (
	// LevelFast (-1) selects fast table-Huffman LZ77 compression and 1 MiB delta windows.
	LevelFast = 1
	// LevelDefault (-2) selects balanced multi-context rANS LZ / SA-IS BWT compression and 2 MiB delta windows.
	LevelDefault = 2
	// LevelBest (-3) selects maximum-density optimal-parse rANS LZ / SA-IS BWT compression and 2 MiB delta windows.
	LevelBest = 3

	defaultMaxMemory = 2 << 30
	maxAllowedMemory = int64(uint(math.MaxInt) >> 2) // Safe on both 32-bit (<=512 MiB) and 64-bit, and maxMemory*2 never overflows
	maxPoolRetain    = 8 << 20
)

var (
	// ErrCorrupt indicates a malformed, truncated, or structurally invalid patch, index, or sync stream.
	ErrCorrupt = errors.New("zd: corrupt or malformed patch/sync stream")
	// ErrChecksum indicates a reconstructed target buffer failed CRC-32C or SHA-256 verification.
	ErrChecksum = errors.New("zd: CRC-32C checksum mismatch")
	// ErrBaseMismatch indicates the base file or base directory does not match the patch's expected size, structure, or CRC-32C.
	ErrBaseMismatch = errors.New("zd: base file size or CRC-32C does not match patch")
	// ErrLimitExceeded indicates an input, output, or stream metadata table exceeds the configured WithMaxMemory budget.
	ErrLimitExceeded = errors.New("zd: size or memory limit exceeded")
	// ErrDirNotEmpty is returned, before the destination is modified, when a file must take
	// the place of a destination directory that still has contents and WithDelete is off.
	ErrDirNotEmpty = errors.New("zd: destination directory is not empty and must become a file (retry with WithDelete)")
	// ErrInvalidPath indicates a relative path outside zd's portable path rules when strict path validation is enabled.
	ErrInvalidPath = errors.New("zd: unsupported relative path")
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

// memLimiter coordinates concurrent worker memory allocations under a shared WithMaxMemory budget,
// blocking workers when sibling tasks temporarily hold memory and failing with ErrLimitExceeded
// when a single item can never fit in the budget left over after permanent reservations.
//
// A goroutine must not call Acquire while it still holds an earlier grant from the same limiter:
// the wait can only be ended by another holder releasing, so nested grants can wait forever.
// Callers that need several buffers at once either sum them into one grant or draw them from
// separate limiters in a fixed order.
type memLimiter struct {
	mu       sync.Mutex
	cond     *sync.Cond
	limit    int64
	used     int64
	reserved int64 // part of used taken by Reserve; never released
	aborted  bool
}

func newMemLimiter(limit int64) *memLimiter {
	if limit <= 0 {
		limit = defaultMaxMemory
	}
	l := &memLimiter{limit: limit}
	l.cond = sync.NewCond(&l.mu)
	return l
}

func (l *memLimiter) Reserve(n int64) bool {
	if n <= 0 {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if n > l.limit || l.used > l.limit-n {
		return false
	}
	l.used += n
	l.reserved += n
	return true
}

func (l *memLimiter) Abort() {
	l.mu.Lock()
	l.aborted = true
	l.cond.Broadcast()
	l.mu.Unlock()
}

func (l *memLimiter) Acquire(ctx context.Context, n int64) (func(), error) {
	if n <= 0 {
		return func() {}, nil
	}
	l.mu.Lock()
	// Reserved bytes are never released, so a request larger than what they leave over
	// would wait forever rather than merely until a sibling finishes.
	if n > l.limit-l.reserved {
		l.mu.Unlock()
		return nil, ErrLimitExceeded
	}
	var stop func() bool
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			l.mu.Unlock()
			return nil, err
		}
		stop = context.AfterFunc(ctx, func() {
			l.mu.Lock()
			l.cond.Broadcast()
			l.mu.Unlock()
		})
	}
	for !l.aborted && n > l.limit-l.used {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				l.mu.Unlock()
				if stop != nil {
					stop()
				}
				return nil, err
			}
		}
		l.cond.Wait()
	}
	if stop != nil {
		stop()
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			l.mu.Unlock()
			return nil, err
		}
	}
	if l.aborted {
		l.mu.Unlock()
		return nil, context.Canceled
	}
	l.used += n
	l.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			l.used -= n
			l.cond.Broadcast()
			l.mu.Unlock()
		})
	}, nil
}

// pathOrderValidator enforces strictly increasing lexicographical paths and rejects
// file/directory ancestor collisions (including case-folded collisions on case-insensitive
// destination roots) in untrusted manifests before any disk writes occur.
type pathOrderValidator struct {
	prev             string
	hasPrev          bool
	hasCaseCollision bool
	exceeded         bool
	memUsed          int64
	memLimit         int64
	nonDirs          map[string]struct{}
	allPaths         map[string]struct{}
	lowerNonDirs     map[string]struct{}
	lowerAll         map[string]struct{}
	canonDir         map[string]string
}

func newPathOrderValidator(capHint int, maxMem ...int64) pathOrderValidator {
	limit := int64(defaultMaxMemory)
	if len(maxMem) > 0 && maxMem[0] > 0 {
		limit = maxMem[0]
	}
	if capHint > 4096 {
		capHint = 4096
	}
	return pathOrderValidator{
		memLimit:     limit,
		nonDirs:      make(map[string]struct{}, capHint),
		allPaths:     make(map[string]struct{}, capHint),
		lowerNonDirs: make(map[string]struct{}, capHint),
		lowerAll:     make(map[string]struct{}, capHint),
		canonDir:     make(map[string]string, capHint/2+4),
	}
}

func (v *pathOrderValidator) charge(bytes int64) bool {
	if bytes > v.memLimit-v.memUsed {
		v.exceeded = true
		return false
	}
	v.memUsed += bytes
	return true
}

func (v *pathOrderValidator) Err() error {
	if v.exceeded {
		return ErrLimitExceeded
	}
	return ErrCorrupt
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

	var lowRel string
	if !v.hasCaseCollision {
		lowRel = strings.ToLower(relPath)
		if !v.charge(int64(len(lowRel))*2 + 128) {
			return false
		}
	} else if !v.charge(int64(len(relPath)) + 64) {
		return false
	}

	// Ensure no ancestor prefix was previously declared as a non-directory file.
	for idx := 0; ; {
		slash := strings.IndexByte(relPath[idx:], '/')
		if slash < 0 {
			break
		}
		end := idx + slash
		prefix := relPath[:end]
		if _, isFile := v.nonDirs[prefix]; isFile {
			return false
		}
		if !v.hasCaseCollision {
			lowPref := lowRel[:end]
			if _, isLowFile := v.lowerNonDirs[lowPref]; isLowFile {
				v.hasCaseCollision = true
			} else if prevExact, ok := v.canonDir[lowPref]; ok {
				if prevExact != prefix {
					v.hasCaseCollision = true
				}
			} else {
				if !v.charge(64) {
					return false
				}
				v.canonDir[lowPref] = prefix
			}
		}
		idx = end + 1
	}
	if isDir {
		if _, exists := v.allPaths[relPath]; exists {
			return false
		}
	} else {
		v.nonDirs[relPath] = struct{}{}
	}
	v.allPaths[relPath] = struct{}{}

	if !v.hasCaseCollision {
		if _, exists := v.lowerAll[lowRel]; exists {
			v.hasCaseCollision = true
		} else if isDir {
			if prevExact, ok := v.canonDir[lowRel]; ok && prevExact != relPath {
				v.hasCaseCollision = true
			} else if !ok {
				v.canonDir[lowRel] = relPath
			}
		} else {
			if _, wasDir := v.canonDir[lowRel]; wasDir {
				v.hasCaseCollision = true
			}
			v.lowerNonDirs[lowRel] = struct{}{}
		}
		v.lowerAll[lowRel] = struct{}{}
	}
	return true
}

// CheckRoot rejects case-colliding manifests when extracting onto a case-insensitive filesystem.
func (v *pathOrderValidator) CheckRoot(root *os.Root) error {
	if !v.hasCaseCollision {
		return nil
	}
	isCI, err := isRootCaseInsensitive(root)
	if err != nil {
		return err
	}
	if isCI {
		return ErrCorrupt
	}
	return nil
}

const defaultWireIOTimeout = 5 * time.Minute

type config struct {
	level        int
	workers      int
	maxMemory    int64
	maxOutput    int64
	deleteDst    bool
	strictPaths  bool
	warnFn       func(string)
	ioTimeout    time.Duration
	ioTimeoutSet bool
	remoteShell  string
	remoteBin    string
	httpClient   *http.Client
	ctx          context.Context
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

func (c *config) effectiveMaxOutput() uint64 {
	if c.maxOutput > 0 {
		return uint64(c.maxOutput)
	}
	if uint64(c.maxMemory) > math.MaxUint64/128 {
		return math.MaxUint64
	}
	return uint64(c.maxMemory) * 128
}

func (c *config) ctxErr() error {
	if c.ctx == nil {
		return nil
	}
	return c.ctx.Err()
}

func (c *config) warnf(format string, args ...any) {
	if c.warnFn != nil {
		c.warnFn(fmt.Sprintf(format, args...))
	}
}

func (c *config) effectiveIOTimeout() time.Duration {
	if c.ioTimeoutSet {
		return c.ioTimeout
	}
	return defaultWireIOTimeout
}

// Option configures Diff, Patch, DiffDir, PatchDir, and Sync operations.
type Option func(*config)

// WithLevel sets the compression and delta search level (LevelFast, LevelDefault, or LevelBest).
func WithLevel(level int) Option { return func(c *config) { c.level = level } }

// WithWorkers sets the maximum number of concurrent worker goroutines (defaults to runtime.NumCPU()).
func WithWorkers(n int) Option { return func(c *config) { c.workers = n } }

// WithMaxMemory bounds the maximum single-buffer / tree payload budget in bytes (defaults to 2 GiB on 64-bit).
func WithMaxMemory(bytes int64) Option { return func(c *config) { c.maxMemory = bytes } }

// WithMaxOutput bounds the total cumulative bytes written to disk by PatchDir, RunReceiver, or SyncHTTPDir
// (defaults to 128 * WithMaxMemory when unset or <= 0).
func WithMaxOutput(bytes int64) Option { return func(c *config) { c.maxOutput = bytes } }

// WithDelete removes extraneous destination files and directories during PatchDir, RunReceiver, SyncWire, SyncSSH, and SyncHTTPDir.
// Symlinks and other non-regular entries are never transferred, so they are not treated as extraneous: they are
// left in place, along with the directories that hold them, unless they sit on or under a path the target needs.
func WithDelete(enable bool) Option { return func(c *config) { c.deleteDst = enable } }

// WithRemoteShell specifies the remote shell command (e.g. "ssh -p 2222") used by SyncSSH.
func WithRemoteShell(rsh string) Option { return func(c *config) { c.remoteShell = rsh } }

// WithRemoteBinary specifies the zd executable path invoked on the remote host by SyncSSH.
func WithRemoteBinary(binPath string) Option { return func(c *config) { c.remoteBin = binPath } }

// WithHTTPClient provides a custom *http.Client for SyncHTTPFile and SyncHTTPDir.
func WithHTTPClient(hc *http.Client) Option { return func(c *config) { c.httpClient = hc } }

// WithContext binds cancellation and deadlines across local, SSH, and HTTP operations.
func WithContext(ctx context.Context) Option {
	return func(c *config) { c.ctx = ctx }
}

// WithStrictPaths makes directory scans fail with ErrInvalidPath on non-portable relative paths
// (such as colons, backslashes, control characters, or invalid UTF-8) instead of skipping them.
func WithStrictPaths(enable bool) Option {
	return func(c *config) { c.strictPaths = enable }
}

// WithWarningHandler registers an optional callback receiving human-readable warnings for non-fatal
// conditions such as skipped non-portable paths or source files modified concurrently during sync.
func WithWarningHandler(fn func(string)) Option {
	return func(c *config) { c.warnFn = fn }
}

// WithIOTimeout sets the per-operation idle I/O timeout for 2-party wire sync streams
// (defaults to 5 minutes when unset; pass 0 to disable the idle watchdog).
func WithIOTimeout(d time.Duration) Option {
	return func(c *config) {
		c.ioTimeout = d
		c.ioTimeoutSet = true
	}
}

type codecWS struct {
	quickWS  quick.Workspace
	lzWS     lz.Workspace
	runWS    runs.Workspace
	bwtWS    text.BWTWorkspace
	lzpWS    text.LZPWorkspace
	u32Arena []uint32
	filtBuf  []byte
	auxBuf   []byte
}

var codecWSPool = sync.Pool{
	New: func() any { return &codecWS{} },
}

func acquireCodecWS() *codecWS {
	ws := codecWSPool.Get().(*codecWS)
	ws.lzWS.SharedU32 = &ws.u32Arena
	ws.bwtWS.SharedU32 = &ws.u32Arena
	return ws
}

func releaseCodecWS(ws *codecWS) {
	if ws == nil {
		return
	}
	ws.quickWS.Trim(maxPoolRetain)
	ws.lzWS.Trim(maxPoolRetain)
	ws.runWS.Trim(maxPoolRetain)
	ws.bwtWS.Trim(maxPoolRetain)
	if cap(ws.u32Arena) > (20<<20)/4 {
		ws.u32Arena = nil
	}
	if cap(ws.filtBuf) > maxPoolRetain {
		ws.filtBuf = nil
	}
	if cap(ws.auxBuf) > maxPoolRetain {
		ws.auxBuf = nil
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
	subChunkSizeMed  = 1 << 20
	subChunkSizeHigh = 1 << 20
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

func chunkSizeForLevel(level int) int {
	switch {
	case level <= LevelFast:
		return subChunkSizeFast
	case level == LevelDefault:
		return subChunkSizeMed
	default:
		return subChunkSizeHigh
	}
}

type rawStreamSpec struct {
	data        []byte
	allowBWT    bool
	allowFilter bool
}

// compressStreams encodes multiple streams using a single shared, LPT-ordered worker pool
// so small streams do not spawn excess 32 MiB LZ/BWT workspaces concurrently with large chunks.
func compressStreams(specs []rawStreamSpec, level int, workers int, donatedU32 []uint32, ctx context.Context) ([][]byte, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	outStreams := make([][]byte, len(specs))
	cSize := chunkSizeForLevel(level)

	type chunkJob struct {
		sIdx int
		cIdx int
		size int
	}
	var jobs []chunkJob
	perStreamChunks := make([][][]byte, len(specs))
	remInStream := make([]atomic.Int32, len(specs))
	var totalRaw int

	for sIdx := range specs {
		src := specs[sIdx].data
		if len(src) == 0 {
			outStreams[sIdx] = []byte{0}
			continue
		}
		totalRaw += len(src)
		nC := (len(src) + cSize - 1) / cSize
		perStreamChunks[sIdx] = make([][]byte, nC)
		remInStream[sIdx].Store(int32(nC))
		for cIdx := range nC {
			s := cIdx * cSize
			e := min(len(src), s+cSize)
			jobs = append(jobs, chunkJob{sIdx: sIdx, cIdx: cIdx, size: e - s})
		}
	}

	if len(jobs) == 0 {
		return outStreams, nil
	}

	slices.SortStableFunc(jobs, func(a, b chunkJob) int {
		return cmp.Compare(b.size, a.size)
	})

	runJob := func(jb chunkJob, ws *codecWS) {
		sp := &specs[jb.sIdx]
		src := sp.data
		s := jb.cIdx * cSize
		e := min(len(src), s+cSize)
		perStreamChunks[jb.sIdx][jb.cIdx] = encodeSubChunk(src[s:e], level, sp.allowBWT, sp.allowFilter, ws)
		if remInStream[jb.sIdx].Add(-1) == 0 {
			sp.data = nil
		}
	}

	nW := min(workers, len(jobs))
	if level >= LevelDefault && nW > 4 && totalRaw <= 32<<20 {
		nW = 4
	}

	if nW <= 1 {
		ws := acquireCodecWS()
		if cap(donatedU32) > cap(ws.u32Arena) {
			ws.u32Arena = donatedU32[:0]
		}
		donatedU32 = nil
		for _, jb := range jobs {
			if ctx != nil {
				if err := ctx.Err(); err != nil {
					releaseCodecWS(ws)
					return nil, err
				}
			}
			runJob(jb, ws)
		}
		releaseCodecWS(ws)
	} else {
		var fe firstErr
		var nextJob atomic.Uint32
		var wg sync.WaitGroup
		wg.Add(nW)
		for wIdx := range nW {
			var donated []uint32
			if wIdx == 0 {
				donated = donatedU32
				donatedU32 = nil
			}
			go func(don []uint32) {
				defer wg.Done()
				ws := acquireCodecWS()
				if cap(don) > cap(ws.u32Arena) {
					ws.u32Arena = don[:0]
				}
				don = nil
				defer releaseCodecWS(ws)
				for {
					if fe.Failed() {
						return
					}
					if ctx != nil {
						if err := ctx.Err(); err != nil {
							fe.Set(err)
							return
						}
					}
					idx := int(nextJob.Add(1) - 1)
					if idx >= len(jobs) {
						return
					}
					runJob(jobs[idx], ws)
				}
			}(donated)
		}
		wg.Wait()
		if err := fe.Err(); err != nil {
			return nil, err
		}
	}

	for sIdx, chunks := range perStreamChunks {
		if chunks == nil {
			continue
		}
		total := 10
		for _, c := range chunks {
			total += len(c)
		}
		out := make([]byte, 0, total)
		out = putUvar(out, uint64(len(chunks)))
		for _, c := range chunks {
			out = append(out, c...)
		}
		outStreams[sIdx] = out
	}
	return outStreams, nil
}

func compressStream(src []byte, level int, allowBWT bool, allowFilter bool, workers int) []byte {
	out, _ := compressStreamCtx(nil, src, level, allowBWT, allowFilter, workers)
	return out
}

func compressStreamCtx(ctx context.Context, src []byte, level int, allowBWT bool, allowFilter bool, workers int) ([]byte, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	if len(src) == 0 {
		return []byte{0}, nil
	}
	cSize := chunkSizeForLevel(level)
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
			if ctx != nil {
				if err := ctx.Err(); err != nil {
					releaseCodecWS(ws)
					return nil, err
				}
			}
			encodeOne(i, ws)
		}
		releaseCodecWS(ws)
	} else {
		var fe firstErr
		nW := min(workers, nChunks)
		var nextIdx atomic.Uint32
		var wg sync.WaitGroup
		wg.Add(nW)
		for range nW {
			go func() {
				defer wg.Done()
				ws := acquireCodecWS()
				defer releaseCodecWS(ws)
				for {
					if fe.Failed() {
						return
					}
					if ctx != nil {
						if err := ctx.Err(); err != nil {
							fe.Set(err)
							return
						}
					}
					idx := int(nextIdx.Add(1) - 1)
					if idx >= nChunks {
						return
					}
					encodeOne(idx, ws)
				}
			}()
		}
		wg.Wait()
		if err := fe.Err(); err != nil {
			return nil, err
		}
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
	return out, nil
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
			comp := quick.EncodeScratch(work, &ws.quickWS)
			if len(comp) > 0 && len(comp)+16 < rawLen {
				return packSubHeader(rawLen, subCodecQuick, spans, dStride, nil, 0, 0, nil, comp)
			}
		}
		return emitStored()
	}

	if rawLen > 512<<10 {
		needU32 := 2293760
		if level >= LevelBest {
			needU32 = 4521984
		}
		if allowBWT && rawLen > needU32 {
			needU32 = rawLen
		}
		if cap(ws.u32Arena) < needU32 {
			ws.u32Arena = make([]uint32, 0, needU32)
		}
	}

	var best []byte
	lzComp := lz.EncodeScratch(work, &ws.lzWS, level)
	if len(lzComp) > 0 && len(lzComp)+16 < rawLen {
		best = packSubHeader(rawLen, subCodecLZ, spans, dStride, nil, 0, 0, nil, lzComp)
	}

	if allowBWT && len(spans) == 0 && dStride == 0 && len(chunk) <= (4<<20) {
		isTxt := isTextLike(chunk)
		skipBWT := !isTxt && rawLen >= 65536 &&
			(best == nil || len(best) > rawLen-(rawLen>>3)) &&
			delta.SampleEntropyQ16(chunk) >= 491520
		if !skipBWT {
			bwtWork := chunk
			var dictBytes []byte
			if isTxt && rawLen >= 2048 && rawLen < 256*1024 {
				if wd, db := text.BuildWordDict(chunk); wd != nil {
					if cap(ws.filtBuf) < rawLen*2 {
						ws.filtBuf = make([]byte, rawLen*2)
					}
					enc := wd.Encode(chunk, ws.filtBuf[:0:rawLen])
					if len(enc)+len(db)+32 < rawLen {
						bwtWork = enc
						dictBytes = db
					}
				}
			}
			ws.auxBuf = text.BWTEncode(bwtWork, ws.auxBuf[:0], &ws.bwtWS)
			runComp := runs.EncodeScratch(ws.auxBuf[20:], &ws.runWS)
			if len(runComp) > 0 {
				candLen := bwtSubChunkSize(rawLen, dictBytes, uint32(len(bwtWork)), 0, 20+len(runComp))
				if candLen < rawLen && (best == nil || candLen < len(best)) {
					best = packSubHeader(rawLen, subCodecBWT, nil, 0, dictBytes, uint32(len(bwtWork)), 0, ws.auxBuf[:20], runComp)
				}
			}

			if isTxt {
				var lzpDst []byte
				if len(dictBytes) > 0 {
					lzpDst = ws.filtBuf[rawLen:rawLen]
				} else {
					lzpDst = ws.filtBuf[:0]
				}
				if lzpOut, ok := text.LZPEncode(bwtWork, 48, lzpDst, &ws.lzpWS); ok && len(lzpOut) < (1<<24) {
					if len(dictBytes) == 0 {
						ws.filtBuf = lzpOut
					}
					ws.auxBuf = text.BWTEncode(lzpOut, ws.auxBuf[:0], &ws.bwtWS)
					runComp2 := runs.EncodeScratch(ws.auxBuf[20:], &ws.runWS)
					if len(runComp2) > 0 {
						candLen2 := bwtSubChunkSize(rawLen, dictBytes, uint32(len(bwtWork)), uint32(len(lzpOut)), 20+len(runComp2))
						if candLen2 < rawLen && (best == nil || candLen2 < len(best)) {
							best = packSubHeader(rawLen, subCodecBWT, nil, 0, dictBytes, uint32(len(bwtWork)), uint32(len(lzpOut)), ws.auxBuf[:20], runComp2)
						}
					}
				}
			}
		}
	}

	if best == nil || len(best) >= rawLen+2 {
		return emitStored()
	}
	return best
}

func uvarSize(v uint64) int {
	return (bits.Len64(v|1) + 6) / 7
}

func bwtSubChunkSize(rawLen int, dictBytes []byte, midLen, lzpLen uint32, payLen int) int {
	n := uvarSize(uint64(rawLen)) + 1 + uvarSize(uint64(payLen)) + payLen
	if len(dictBytes) > 0 {
		n += uvarSize(uint64(len(dictBytes))) + len(dictBytes) + uvarSize(uint64(midLen))
	}
	if lzpLen > 0 {
		n += uvarSize(uint64(lzpLen))
	}
	return n
}

func packSubHeader(rawLen int, codec uint8, spans []exe.CodeSpan, dStride uint8, dictBytes []byte, midLen, lzpLen uint32, prefix, payload []byte) []byte {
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
	payLen := len(prefix) + len(payload)
	out := make([]byte, 0, 24+len(dictBytes)+len(spans)*10+payLen)
	out = putUvar(out, uint64(rawLen))
	out = append(out, flags)
	out = putUvar(out, uint64(payLen))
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
	out = append(out, prefix...)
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
		if !ok1 || !ok2 || off > math.MaxUint32 || sz > math.MaxUint32 || sz > math.MaxUint32-off {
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

func parseStreamMetas(src []byte, pos int, expectedTotal int, maxMem int64) ([]chunkSlice, int, error) {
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

	metas := make([]chunkSlice, nChunks)
	accRaw := 0

	for i := range nChunks {
		rLenU, p2, ok := readUvar(src, p)
		if !ok || rLenU == 0 || rLenU > 16<<20 || rLenU > uint64(expectedTotal-accRaw) {
			return nil, pos, ErrCorrupt
		}
		rLen := int(rLenU)
		if i+1 < nChunks && rLen < 4096 {
			return nil, pos, ErrCorrupt
		}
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
		if (flags&subFlagWordDict) != 0 && codec != subCodecBWT {
			return nil, pos, ErrCorrupt
		}
		if (flags&subFlagExe) != 0 && ((flags&subFlagDelta) != 0 || codec == subCodecBWT) {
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
	return metas, p, nil
}

func decodeChunkSlice(m *chunkSlice, out []byte, ws *codecWS) error {
	dst := out[m.rawOff : m.rawOff+m.rawLen : m.rawOff+m.rawLen]
	codec := m.flags & 0x07
	switch codec {
	case subCodecStored:
		copy(dst, m.payload)
		return nil
	case subCodecQuick:
		if m.rawLen > quick.MaxBlock {
			return ErrCorrupt
		}
		dec, ok := quick.Decode(m.payload, m.rawLen, dst, &ws.quickWS)
		if !ok || len(dec) != m.rawLen {
			return ErrCorrupt
		}
	case subCodecLZ:
		dec, ok := lz.Decode(m.payload, m.rawLen, dst, &ws.lzWS)
		if !ok || len(dec) != m.rawLen {
			return ErrCorrupt
		}
	case subCodecBWT:
		if len(m.payload) < 20 {
			return ErrCorrupt
		}
		hasDict := len(m.dict) > 0
		hasLZP := m.lzpLen > 0
		targetBWT := m.rawLen
		if hasDict {
			targetBWT = m.midLen
		}
		if hasLZP {
			targetBWT = m.lzpLen
		}
		if targetBWT <= 0 || targetBWT >= 1<<24 {
			return ErrCorrupt
		}
		runRaw, ok := runs.Decode(m.payload[20:], targetBWT, ws.filtBuf[:0], &ws.runWS)
		if !ok || len(runRaw) != targetBWT {
			return ErrCorrupt
		}
		ws.filtBuf = runRaw

		if !hasLZP && !hasDict {
			bwtDec, ok := text.BWTDecodeParts(m.payload[:20], runRaw, dst[:0:m.rawLen], &ws.bwtWS)
			if !ok || len(bwtDec) != m.rawLen {
				return ErrCorrupt
			}
		} else {
			bwtDec, ok := text.BWTDecodeParts(m.payload[:20], runRaw, ws.auxBuf[:0], &ws.bwtWS)
			if !ok || len(bwtDec) != targetBWT {
				return ErrCorrupt
			}
			ws.auxBuf = bwtDec
			cur := bwtDec
			if hasLZP {
				afterLZP := m.rawLen
				var lzpDst []byte
				if hasDict {
					afterLZP = m.midLen
					if cap(ws.filtBuf) < afterLZP {
						ws.filtBuf = make([]byte, 0, afterLZP)
					}
					lzpDst = ws.filtBuf[:0]
				} else {
					lzpDst = dst[:0:m.rawLen]
				}
				decLZP, okL := text.LZPDecode(cur, afterLZP, lzpDst, &ws.lzpWS)
				if !okL || len(decLZP) != afterLZP {
					return ErrCorrupt
				}
				if hasDict {
					ws.filtBuf = decLZP
				} else if m.rawLen > 0 && &decLZP[0] != &dst[0] {
					copy(dst, decLZP)
				}
				cur = decLZP
			}
			if hasDict {
				wd, okD := text.ParseWordDict(m.dict)
				if !okD {
					return ErrCorrupt
				}
				decWD, okW := wd.Decode(cur, dst[:0:m.rawLen], m.rawLen)
				if !okW || len(decWD) != m.rawLen {
					return ErrCorrupt
				}
				if m.rawLen > 0 && &decWD[0] != &dst[0] {
					copy(dst, decWD)
				}
			}
		}
	default:
		return ErrCorrupt
	}

	if m.dStride != 0 {
		if !delta.DecodeInPlace(dst, m.dStride) {
			return ErrCorrupt
		}
	}
	if len(m.spans) > 0 {
		exe.FilterInverse(dst, m.spans)
	}
	return nil
}

type compStreamSpec struct {
	src           []byte
	expectedTotal int
}

func decompressStreams(specs []compStreamSpec, maxMem int64, workers int, ctx context.Context) ([][]byte, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	outs := make([][]byte, len(specs))
	allMetas := make([][]chunkSlice, len(specs))
	type decJob struct {
		sIdx int
		cIdx int
		size int
	}
	var jobs []decJob

	for sIdx, sp := range specs {
		metas, endP, err := parseStreamMetas(sp.src, 0, sp.expectedTotal, maxMem)
		if err != nil {
			return nil, err
		}
		if endP != len(sp.src) {
			return nil, ErrCorrupt
		}
		if len(metas) == 0 {
			continue
		}
		outs[sIdx] = make([]byte, sp.expectedTotal)
		allMetas[sIdx] = metas
		for cIdx := range metas {
			jobs = append(jobs, decJob{sIdx: sIdx, cIdx: cIdx, size: metas[cIdx].rawLen})
		}
	}

	if len(jobs) == 0 {
		return outs, nil
	}

	slices.SortStableFunc(jobs, func(a, b decJob) int {
		return cmp.Compare(b.size, a.size)
	})

	if len(jobs) == 1 || workers <= 1 {
		ws := acquireCodecWS()
		defer releaseCodecWS(ws)
		for _, jb := range jobs {
			if ctx != nil {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
			}
			if err := decodeChunkSlice(&allMetas[jb.sIdx][jb.cIdx], outs[jb.sIdx], ws); err != nil {
				return nil, err
			}
		}
		return outs, nil
	}

	var fe firstErr
	nW := min(workers, len(jobs))
	var nextJob atomic.Uint32
	var wg sync.WaitGroup
	wg.Add(nW)
	for range nW {
		go func() {
			defer wg.Done()
			ws := acquireCodecWS()
			defer releaseCodecWS(ws)
			for {
				if fe.Failed() {
					return
				}
				if ctx != nil {
					if err := ctx.Err(); err != nil {
						fe.Set(err)
						return
					}
				}
				idx := int(nextJob.Add(1) - 1)
				if idx >= len(jobs) {
					return
				}
				jb := jobs[idx]
				if err := decodeChunkSlice(&allMetas[jb.sIdx][jb.cIdx], outs[jb.sIdx], ws); err != nil {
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
	return outs, nil
}

func decompressStream(src []byte, pos int, expectedTotal int, maxMem int64, workers int) ([]byte, int, error) {
	return decompressStreamCtx(nil, src, pos, expectedTotal, maxMem, workers)
}

func decompressStreamCtx(ctx context.Context, src []byte, pos int, expectedTotal int, maxMem int64, workers int) ([]byte, int, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, pos, err
		}
	}
	metas, p, err := parseStreamMetas(src, pos, expectedTotal, maxMem)
	if err != nil {
		return nil, pos, err
	}
	if len(metas) == 0 {
		return nil, p, nil
	}

	out := make([]byte, expectedTotal)
	nChunks := len(metas)
	if nChunks == 1 || workers <= 1 {
		ws := acquireCodecWS()
		defer releaseCodecWS(ws)
		for i := range nChunks {
			if ctx != nil {
				if err := ctx.Err(); err != nil {
					return nil, pos, err
				}
			}
			if err := decodeChunkSlice(&metas[i], out, ws); err != nil {
				return nil, pos, err
			}
		}
		return out, p, nil
	}

	var fe firstErr
	nW := min(workers, nChunks)
	var nextIdx atomic.Uint32
	var wg sync.WaitGroup
	wg.Add(nW)
	for range nW {
		go func() {
			defer wg.Done()
			ws := acquireCodecWS()
			defer releaseCodecWS(ws)
			for {
				if fe.Failed() {
					return
				}
				if ctx != nil {
					if err := ctx.Err(); err != nil {
						fe.Set(err)
						return
					}
				}
				idx := int(nextIdx.Add(1) - 1)
				if idx >= nChunks {
					return
				}
				if err := decodeChunkSlice(&metas[idx], out, ws); err != nil {
					fe.Set(err)
					return
				}
			}
		}()
	}
	wg.Wait()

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
