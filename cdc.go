// Content-defined chunking and root-confined filesystem primitives:
//   - Normalized dual-mask 64-bit Gear-hash FastCDC (4x unrolled) with SHA-256-128 chunk digests
//   - os.OpenRoot symlink-confined directory traversal, O_EXCL fast-path writes, and bottom-up pruning
package zd

import (
	"cmp"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

const (
	scanScratchSize = 128 << 10
	cdcScratchSize  = 256 << 10
)

var scanBufPool = sync.Pool{
	New: func() any { return new([scanScratchSize]byte) },
}

var cdcStreamPool = sync.Pool{
	New: func() any { return new([cdcScratchSize]byte) },
}

// treeEntry represents a normalized directory or regular file inside a directory tree.
type treeEntry struct {
	Path    string
	Mode    fs.FileMode
	ModTime int64 // UTC Unix seconds
	Size    uint64
	CRC32   uint32
	Digest  [16]byte // Truncated SHA-256-128 content digest
	Data    []byte
}

func digest128(b []byte) [16]byte {
	sum := sha256.Sum256(b)
	var out [16]byte
	copy(out[:], sum[:16])
	return out
}

func validateRelPath(p string) bool {
	if p == "" || len(p) > 4096 || p[0] == '/' || !utf8.ValidString(p) {
		return false
	}
	slashes := 0
	for i := 0; i < len(p); i++ {
		c := p[i]
		if c < 0x20 || c == 0x7F || c == '\\' || c == ':' {
			return false
		}
		if c == '/' {
			slashes++
			if slashes >= 128 {
				return false
			}
		}
	}
	clean := path.Clean(p)
	if clean != p || clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return false
	}
	for _, part := range strings.Split(p, "/") {
		if part == "" || part == "." || part == ".." || len(part) > 255 {
			return false
		}
	}
	return true
}

func isRootCaseInsensitive(root *os.Root) (bool, error) {
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	lowName := ".zd.ci." + hex.EncodeToString(rnd[:]) + ".tmp"
	upName := strings.ToUpper(lowName)
	f, err := root.OpenFile(lowName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return false, err
	}
	_ = f.Close()
	defer func() { _ = root.Remove(lowName) }()

	stLow, err1 := root.Lstat(lowName)
	if err1 != nil {
		return false, err1
	}
	stUp, err2 := root.Lstat(upName)
	if err2 != nil {
		return false, nil
	}
	return os.SameFile(stLow, stUp), nil
}

func foldCaseKey(s string) string {
	hasNonASCII := false
	for i := range len(s) {
		if s[i] >= utf8.RuneSelf {
			hasNonASCII = true
			break
		}
	}
	if !hasNonASCII {
		return strings.ToLower(s)
	}
	// Replace any path component containing non-ASCII bytes with "*" so NFC vs NFD
	// ("caf\u00e9" vs "cafe\u0301") and multi-rune Unicode case folds ("ß" vs "SS")
	// always land in the same parent directory bucket for os.SameFile verification.
	parts := strings.Split(s, "/")
	for i, p := range parts {
		nonASCII := false
		for j := range len(p) {
			if p[j] >= utf8.RuneSelf {
				nonASCII = true
				break
			}
		}
		if nonASCII {
			parts[i] = "*"
		} else {
			parts[i] = strings.ToLower(p)
		}
	}
	return strings.Join(parts, "/")
}

// walkTreeMeta performs a fast metadata-only os.OpenRoot walk in deterministic sorted order.
func walkTreeMeta(rootDir string, cfg config) ([]treeEntry, error) {
	if err := cfg.ctxErr(); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	var entries []treeEntry
	err = fs.WalkDir(root.FS(), ".", func(rel string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := cfg.ctxErr(); err != nil {
			return err
		}
		if rel == "." || isInternalStagingRel(rel) {
			return nil
		}
		typ := d.Type()
		if !typ.IsDir() && !typ.IsRegular() {
			return nil
		}
		if !validateRelPath(rel) {
			return fmt.Errorf("zd: unsupported relative path %q", rel)
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		mode := info.Mode() & (fs.ModeDir | fs.ModePerm)
		if typ.IsDir() {
			entries = append(entries, treeEntry{
				Path:    rel,
				Mode:    mode | fs.ModeDir,
				ModTime: info.ModTime().UTC().Unix(),
			})
			return nil
		}
		sz := info.Size()
		if sz < 0 {
			return fmt.Errorf("zd: negative file size on %q", rel)
		}
		entries = append(entries, treeEntry{
			Path:    rel,
			Mode:    mode,
			ModTime: info.ModTime().UTC().Unix(),
			Size:    uint64(sz),
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(entries, func(a, b treeEntry) int {
		return cmp.Compare(a.Path, b.Path)
	})
	return entries, nil
}

// scanTree walks rootDir safely under os.OpenRoot and computes parallel CRC-32C + SHA-256-128 digests.
func scanTree(rootDir string, keepData bool, cfg config) ([]treeEntry, error) {
	entries, _, err := scanTreeOpt(rootDir, keepData, 0, cfg)
	return entries, err
}

func scanTreeOpt(rootDir string, keepData bool, cdcBits uint, cfg config) ([]treeEntry, [][][16]byte, error) {
	if err := cfg.ctxErr(); err != nil {
		return nil, nil, err
	}
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return nil, nil, err
	}
	defer root.Close()

	rfs := root.FS()
	var entries []treeEntry
	var totalBytes int64

	err = fs.WalkDir(rfs, ".", func(rel string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := cfg.ctxErr(); err != nil {
			return err
		}
		if rel == "." || isInternalStagingRel(rel) {
			return nil
		}
		typ := d.Type()
		if !typ.IsDir() && !typ.IsRegular() {
			return nil
		}
		if !validateRelPath(rel) {
			return fmt.Errorf("zd: unsupported relative path %q", rel)
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		mode := info.Mode() & (fs.ModeDir | fs.ModePerm)
		if typ.IsDir() {
			entries = append(entries, treeEntry{
				Path:    rel,
				Mode:    mode | fs.ModeDir,
				ModTime: info.ModTime().UTC().Unix(),
			})
			return nil
		}
		sz := info.Size()
		if sz < 0 {
			return fmt.Errorf("zd: negative file size on %q", rel)
		}
		if keepData {
			if sz > cfg.maxMemory-totalBytes {
				return ErrLimitExceeded
			}
			totalBytes += sz
		}
		entries = append(entries, treeEntry{
			Path:    rel,
			Mode:    mode,
			ModTime: info.ModTime().UTC().Unix(),
			Size:    uint64(sz),
		})
		return nil
	})
	if err != nil {
		return nil, nil, err
	}

	slices.SortFunc(entries, func(a, b treeEntry) int {
		return cmp.Compare(a.Path, b.Path)
	})

	var cdcDigests [][][16]byte
	if cdcBits > 0 {
		cdcDigests = make([][][16]byte, len(entries))
	}

	var fileIdxs []int
	for i := range entries {
		if !entries[i].Mode.IsDir() {
			fileIdxs = append(fileIdxs, i)
		}
	}
	if len(fileIdxs) == 0 {
		return entries, cdcDigests, nil
	}

	var fe firstErr
	var memUsed atomic.Int64

	processFile := func(idx int, scratch *[scanScratchSize]byte) {
		if err := cfg.ctxErr(); err != nil {
			fe.Set(err)
			return
		}
		e := &entries[idx]
		if e.Size == 0 {
			e.CRC32 = 0
			e.Digest = digest128(nil)
			return
		}
		f, err := root.Open(filepath.FromSlash(e.Path))
		if err != nil {
			fe.Set(err)
			return
		}
		defer f.Close()

		if keepData {
			if e.Size > uint64(cfg.maxMemory) || memUsed.Add(int64(e.Size)) > cfg.maxMemory {
				fe.Set(ErrLimitExceeded)
				return
			}
			buf := make([]byte, int(e.Size))
			if _, err := io.ReadFull(f, buf); err != nil {
				fe.Set(err)
				return
			}
			e.CRC32 = crc32c(buf)
			e.Digest = digest128(buf)
			e.Data = buf
			if cdcBits > 0 && e.Size >= 512 {
				spans := splitFastCDC(buf, cdcBits)
				dgs := make([][16]byte, len(spans))
				for k := range spans {
					dgs[k] = spans[k].digest
				}
				cdcDigests[idx] = dgs
			}
			return
		}

		if e.Size <= scanScratchSize {
			b := scratch[:int(e.Size)]
			if _, err := io.ReadFull(f, b); err != nil {
				fe.Set(err)
				return
			}
			e.CRC32 = crc32c(b)
			e.Digest = digest128(b)
			if cdcBits > 0 && e.Size >= 512 {
				spans := splitFastCDC(b, cdcBits)
				dgs := make([][16]byte, len(spans))
				for k := range spans {
					dgs[k] = spans[k].digest
				}
				cdcDigests[idx] = dgs
			}
			return
		}

		h256 := sha256.New()
		var crc uint32
		var readN uint64
		if cdcBits > 0 && e.Size >= 512 {
			avg := 1 << cdcBits
			minC := max(256, avg>>2)
			maxC := avg << 2
			var cBuf []byte
			if maxC <= cdcScratchSize/2 {
				pooled := cdcStreamPool.Get().(*[cdcScratchSize]byte)
				defer cdcStreamPool.Put(pooled)
				cBuf = pooled[:]
			} else {
				cBuf = make([]byte, maxC*2)
			}
			dgs := make([][16]byte, 0, int(e.Size)/avg+2)
			valid := 0
			eof := false
			for {
				for valid < len(cBuf) && !eof {
					n, rErr := f.Read(cBuf[valid:])
					if n > 0 {
						readN += uint64(n)
						_, _ = h256.Write(cBuf[valid : valid+n])
						crc = updateCRC32C(crc, cBuf[valid:valid+n])
						valid += n
					}
					if rErr == io.EOF {
						eof = true
						break
					}
					if rErr != nil {
						fe.Set(rErr)
						return
					}
					if valid >= maxC {
						break
					}
				}
				if valid == 0 {
					break
				}
				pos := 0
				for pos < valid {
					rem := valid - pos
					if !eof && rem < maxC {
						break
					}
					if rem <= minC {
						dgs = append(dgs, digest128(cBuf[pos:valid]))
						pos = valid
						break
					}
					maskS := ((uint64(1) << (cdcBits + 1)) - 1) << (64 - (cdcBits + 1))
					maskL := ((uint64(1) << (cdcBits - 1)) - 1) << (64 - (cdcBits - 1))
					cut := findFastCDCCut(cBuf, pos, minC, avg, min(valid, pos+maxC), maskS, maskL)
					dgs = append(dgs, digest128(cBuf[pos:cut]))
					pos = cut
				}
				if pos == valid {
					valid = 0
					if eof {
						break
					}
				} else if pos > 0 {
					copy(cBuf, cBuf[pos:valid])
					valid -= pos
				}
			}
			if readN != e.Size {
				fe.Set(fmt.Errorf("zd: concurrent file size change while reading %q", e.Path))
				return
			}
			var sum [32]byte
			copy(sum[:], h256.Sum(nil))
			copy(e.Digest[:], sum[:16])
			e.CRC32 = crc
			cdcDigests[idx] = dgs
			return
		}

		for {
			n, rErr := f.Read(scratch[:])
			if n > 0 {
				readN += uint64(n)
				_, _ = h256.Write(scratch[:n])
				crc = updateCRC32C(crc, scratch[:n])
			}
			if rErr == io.EOF {
				break
			}
			if rErr != nil {
				fe.Set(rErr)
				return
			}
		}
		if readN != e.Size {
			fe.Set(fmt.Errorf("zd: concurrent file size change while reading %q", e.Path))
			return
		}
		var sum [32]byte
		copy(sum[:], h256.Sum(nil))
		copy(e.Digest[:], sum[:16])
		e.CRC32 = crc
	}

	if len(fileIdxs) == 1 || cfg.workers <= 1 {
		scratch := scanBufPool.Get().(*[scanScratchSize]byte)
		defer scanBufPool.Put(scratch)
		for _, idx := range fileIdxs {
			processFile(idx, scratch)
			if err := fe.Err(); err != nil {
				return nil, nil, err
			}
		}
	} else {
		nW := min(cfg.workers, len(fileIdxs))
		ch := make(chan int, len(fileIdxs))
		for _, idx := range fileIdxs {
			ch <- idx
		}
		close(ch)
		var wg sync.WaitGroup
		wg.Add(nW)
		for range nW {
			go func() {
				defer wg.Done()
				scratch := scanBufPool.Get().(*[scanScratchSize]byte)
				defer scanBufPool.Put(scratch)
				for idx := range ch {
					if fe.Failed() {
						return
					}
					processFile(idx, scratch)
				}
			}()
		}
		wg.Wait()
		if err := fe.Err(); err != nil {
			return nil, nil, err
		}
	}

	return entries, cdcDigests, nil
}

// computeFileCRCInRoot streams relPath inside root using a pooled scratch buffer and returns
// its Castagnoli CRC-32C, or ErrBaseMismatch if its regular-file status or byte length differs.
func computeFileCRCInRoot(root *os.Root, relPath string, expectedSize uint64) (uint32, error) {
	f, err := root.Open(filepath.FromSlash(relPath))
	if err != nil {
		return 0, err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return 0, err
	}
	if !st.Mode().IsRegular() || st.Size() != int64(expectedSize) {
		return 0, ErrBaseMismatch
	}
	if expectedSize == 0 {
		return 0, nil
	}
	scratch := scanBufPool.Get().(*[scanScratchSize]byte)
	defer scanBufPool.Put(scratch)

	var crc uint32
	var readN uint64
	for {
		n, rErr := f.Read(scratch[:])
		if n > 0 {
			readN += uint64(n)
			crc = updateCRC32C(crc, scratch[:n])
		}
		if rErr == io.EOF {
			break
		}
		if rErr != nil {
			return 0, rErr
		}
	}
	if readN != expectedSize {
		return 0, ErrBaseMismatch
	}
	return crc, nil
}

// readFileInRoot reads an exact-sized regular file inside root without overallocating.
func readFileInRoot(root *os.Root, relPath string, expectedSize uint64) ([]byte, error) {
	if expectedSize == 0 {
		return nil, nil
	}
	f, err := root.Open(filepath.FromSlash(relPath))
	if err != nil {
		return nil, err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() != int64(expectedSize) {
		return nil, ErrBaseMismatch
	}
	buf := make([]byte, int(expectedSize))
	if _, err := io.ReadFull(f, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

var cdcGear = func() [256]uint64 {
	var t [256]uint64
	x := uint64(0x9E3779B97F4A7C15)
	for i := range 256 {
		x ^= x >> 12
		x ^= x << 25
		x ^= x >> 27
		t[i] = x * 0x2545F4914F6CDD1D
	}
	return t
}()

type cdcSpan struct {
	off    int
	len    int
	digest [16]byte
}

func findFastCDCCut(data []byte, pos, minC, avg, limit int, maskS, maskL uint64) int {
	gt := &cdcGear
	normPivot := min(limit, pos+avg)
	var h uint64
	warmEnd := pos + minC
	i := max(pos, warmEnd-32)
	sw := data[:warmEnd]
	for ; i >= 0 && i <= len(sw)-4; i += 4 {
		u := binary.LittleEndian.Uint32(sw[i:])
		g0 := gt[byte(u)]
		g1 := gt[byte(u>>8)]
		g2 := gt[byte(u>>16)]
		g3 := gt[byte(u>>24)]
		p01 := (g0 << 1) + g1
		p23 := (g2 << 1) + g3
		h = (h << 4) + (p01 << 2) + p23
	}
	for ; i >= 0 && i < len(sw); i++ {
		h = (h << 1) + gt[sw[i]]
	}

	s1 := data[:normPivot]
	for ; i >= 0 && i <= len(s1)-8; i += 8 {
		u := binary.LittleEndian.Uint64(s1[i:])
		g0 := gt[byte(u)]
		g1 := gt[byte(u>>8)]
		g2 := gt[byte(u>>16)]
		g3 := gt[byte(u>>24)]
		g4 := gt[byte(u>>32)]
		g5 := gt[byte(u>>40)]
		g6 := gt[byte(u>>48)]
		g7 := gt[byte(u>>56)]
		p01 := (g0 << 1) + g1
		p23 := (g2 << 1) + g3
		p45 := (g4 << 1) + g5
		p67 := (g6 << 1) + g7
		p03 := (p01 << 2) + p23
		p47 := (p45 << 2) + p67
		h0 := (h << 1) + g0
		h1 := (h << 2) + p01
		h2 := (h1 << 1) + g2
		h3 := (h << 4) + p03
		h4 := (h3 << 1) + g4
		h5 := (h3 << 2) + p45
		h6 := (h5 << 1) + g6
		h7 := (h << 8) + (p03 << 4) + p47
		if (h0&maskS) == 0 || (h1&maskS) == 0 || (h2&maskS) == 0 || (h3&maskS) == 0 ||
			(h4&maskS) == 0 || (h5&maskS) == 0 || (h6&maskS) == 0 || (h7&maskS) == 0 {
			switch {
			case (h0 & maskS) == 0:
				return i + 1
			case (h1 & maskS) == 0:
				return i + 2
			case (h2 & maskS) == 0:
				return i + 3
			case (h3 & maskS) == 0:
				return i + 4
			case (h4 & maskS) == 0:
				return i + 5
			case (h5 & maskS) == 0:
				return i + 6
			case (h6 & maskS) == 0:
				return i + 7
			default:
				return i + 8
			}
		}
		h = h7
	}
	for ; i >= 0 && i <= len(s1)-4; i += 4 {
		u := binary.LittleEndian.Uint32(s1[i:])
		g0 := gt[byte(u)]
		g1 := gt[byte(u>>8)]
		g2 := gt[byte(u>>16)]
		g3 := gt[byte(u>>24)]
		p01 := (g0 << 1) + g1
		p23 := (g2 << 1) + g3
		h0 := (h << 1) + g0
		h1 := (h << 2) + p01
		h2 := (h1 << 1) + g2
		h3 := (h << 4) + (p01 << 2) + p23
		if (h0&maskS) == 0 || (h1&maskS) == 0 || (h2&maskS) == 0 || (h3&maskS) == 0 {
			if (h0 & maskS) == 0 {
				return i + 1
			}
			if (h1 & maskS) == 0 {
				return i + 2
			}
			if (h2 & maskS) == 0 {
				return i + 3
			}
			return i + 4
		}
		h = h3
	}
	for ; i >= 0 && i < len(s1); i++ {
		h = (h << 1) + gt[s1[i]]
		if (h & maskS) == 0 {
			return i + 1
		}
	}

	s2 := data[:limit]
	for ; i >= 0 && i <= len(s2)-8; i += 8 {
		u := binary.LittleEndian.Uint64(s2[i:])
		g0 := gt[byte(u)]
		g1 := gt[byte(u>>8)]
		g2 := gt[byte(u>>16)]
		g3 := gt[byte(u>>24)]
		g4 := gt[byte(u>>32)]
		g5 := gt[byte(u>>40)]
		g6 := gt[byte(u>>48)]
		g7 := gt[byte(u>>56)]
		p01 := (g0 << 1) + g1
		p23 := (g2 << 1) + g3
		p45 := (g4 << 1) + g5
		p67 := (g6 << 1) + g7
		p03 := (p01 << 2) + p23
		p47 := (p45 << 2) + p67
		h0 := (h << 1) + g0
		h1 := (h << 2) + p01
		h2 := (h1 << 1) + g2
		h3 := (h << 4) + p03
		h4 := (h3 << 1) + g4
		h5 := (h3 << 2) + p45
		h6 := (h5 << 1) + g6
		h7 := (h << 8) + (p03 << 4) + p47
		if (h0&maskL) == 0 || (h1&maskL) == 0 || (h2&maskL) == 0 || (h3&maskL) == 0 ||
			(h4&maskL) == 0 || (h5&maskL) == 0 || (h6&maskL) == 0 || (h7&maskL) == 0 {
			switch {
			case (h0 & maskL) == 0:
				return i + 1
			case (h1 & maskL) == 0:
				return i + 2
			case (h2 & maskL) == 0:
				return i + 3
			case (h3 & maskL) == 0:
				return i + 4
			case (h4 & maskL) == 0:
				return i + 5
			case (h5 & maskL) == 0:
				return i + 6
			case (h6 & maskL) == 0:
				return i + 7
			default:
				return i + 8
			}
		}
		h = h7
	}
	for ; i >= 0 && i <= len(s2)-4; i += 4 {
		u := binary.LittleEndian.Uint32(s2[i:])
		g0 := gt[byte(u)]
		g1 := gt[byte(u>>8)]
		g2 := gt[byte(u>>16)]
		g3 := gt[byte(u>>24)]
		p01 := (g0 << 1) + g1
		p23 := (g2 << 1) + g3
		h0 := (h << 1) + g0
		h1 := (h << 2) + p01
		h2 := (h1 << 1) + g2
		h3 := (h << 4) + (p01 << 2) + p23
		if (h0&maskL) == 0 || (h1&maskL) == 0 || (h2&maskL) == 0 || (h3&maskL) == 0 {
			if (h0 & maskL) == 0 {
				return i + 1
			}
			if (h1 & maskL) == 0 {
				return i + 2
			}
			if (h2 & maskL) == 0 {
				return i + 3
			}
			return i + 4
		}
		h = h3
	}
	for ; i >= 0 && i < len(s2); i++ {
		h = (h << 1) + gt[s2[i]]
		if (h & maskL) == 0 {
			return i + 1
		}
	}
	return limit
}

func splitFastCDC(data []byte, targetBits uint) []cdcSpan {
	n := len(data)
	if n == 0 {
		return nil
	}
	avg := 1 << targetBits
	minC := max(256, avg>>2)
	maxC := avg << 2
	if n <= minC {
		return []cdcSpan{{off: 0, len: n, digest: digest128(data)}}
	}

	maskS := ((uint64(1) << (targetBits + 1)) - 1) << (64 - (targetBits + 1))
	maskL := ((uint64(1) << (targetBits - 1)) - 1) << (64 - (targetBits - 1))

	out := make([]cdcSpan, 0, n/avg+4)
	pos := 0
	for pos < n {
		rem := n - pos
		if rem <= minC {
			out = append(out, cdcSpan{off: pos, len: rem, digest: digest128(data[pos:])})
			break
		}
		limit := min(n, pos+maxC)
		cut := findFastCDCCut(data, pos, minC, avg, limit, maskS, maskL)
		out = append(out, cdcSpan{off: pos, len: cut - pos, digest: digest128(data[pos:cut])})
		pos = cut
	}
	return out
}

// splitFastCDCStream chunks data using normalized FastCDC; when eof is false it stops once
// fewer than maxChunk bytes remain so callers can slide the unconsumed tail into the next read
// window while producing bit-identical cut points to a full-file splitFastCDC pass.
func splitFastCDCStream(data []byte, targetBits uint, eof bool) ([]cdcSpan, int) {
	n := len(data)
	if n == 0 {
		return nil, 0
	}
	avg := 1 << targetBits
	minC := max(256, avg>>2)
	maxC := avg << 2
	if !eof && n < maxC {
		return nil, 0
	}
	maskS := ((uint64(1) << (targetBits + 1)) - 1) << (64 - (targetBits + 1))
	maskL := ((uint64(1) << (targetBits - 1)) - 1) << (64 - (targetBits - 1))

	out := make([]cdcSpan, 0, n/avg+2)
	pos := 0
	for pos < n {
		rem := n - pos
		if !eof && rem < maxC {
			break
		}
		if rem <= minC {
			out = append(out, cdcSpan{off: pos, len: rem, digest: digest128(data[pos:])})
			pos = n
			break
		}
		limit := min(n, pos+maxC)
		cut := findFastCDCCut(data, pos, minC, avg, limit, maskS, maskL)
		out = append(out, cdcSpan{off: pos, len: cut - pos, digest: digest128(data[pos:cut])})
		pos = cut
	}
	return out, pos
}

// streamFastCDCFile chunks relPath inside root with bit-identical cut points to splitFastCDC
// using a pooled sliding buffer without loading the entire file into memory.
func streamFastCDCFile(root *os.Root, relPath string, expectedSize uint64, targetBits uint, fn func(off, length int, dg [16]byte)) error {
	_, err := streamFastCDCFileCRC(root, relPath, expectedSize, targetBits, fn)
	return err
}

func streamFastCDCFileCRC(root *os.Root, relPath string, expectedSize uint64, targetBits uint, fn func(off, length int, dg [16]byte)) (uint32, error) {
	return streamFastCDCFile64CRC(root, relPath, expectedSize, targetBits, func(off int64, length int, dg [16]byte) {
		fn(int(off), length, dg)
	})
}

// streamFastCDCFile64 chunks relPath inside root using 64-bit file offsets so multi-GiB files
// stream safely across both 64-bit and 32-bit platforms.
func streamFastCDCFile64(root *os.Root, relPath string, expectedSize uint64, targetBits uint, fn func(off int64, length int, dg [16]byte)) error {
	_, err := streamFastCDCFile64CRC(root, relPath, expectedSize, targetBits, fn)
	return err
}

func streamFastCDCFile64CRC(root *os.Root, relPath string, expectedSize uint64, targetBits uint, fn func(off int64, length int, dg [16]byte)) (uint32, error) {
	if expectedSize == 0 {
		return 0, nil
	}
	f, err := root.Open(filepath.FromSlash(relPath))
	if err != nil {
		return 0, err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return 0, err
	}
	if !st.Mode().IsRegular() || st.Size() != int64(expectedSize) {
		return 0, ErrBaseMismatch
	}

	avg := 1 << targetBits
	minC := max(256, avg>>2)
	maxC := avg << 2
	maskS := ((uint64(1) << (targetBits + 1)) - 1) << (64 - (targetBits + 1))
	maskL := ((uint64(1) << (targetBits - 1)) - 1) << (64 - (targetBits - 1))

	if expectedSize <= cdcScratchSize {
		pooled := cdcStreamPool.Get().(*[cdcScratchSize]byte)
		defer cdcStreamPool.Put(pooled)
		data := pooled[:int(expectedSize)]
		if _, err := io.ReadFull(f, data); err != nil {
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				return 0, ErrBaseMismatch
			}
			return 0, err
		}
		crc := crc32c(data)
		n := len(data)
		if n <= minC {
			fn(0, n, digest128(data))
			return crc, nil
		}
		pos := 0
		for pos < n {
			rem := n - pos
			if rem <= minC {
				fn(int64(pos), rem, digest128(data[pos:]))
				break
			}
			limit := min(n, pos+maxC)
			cut := findFastCDCCut(data, pos, minC, avg, limit, maskS, maskL)
			fn(int64(pos), cut-pos, digest128(data[pos:cut]))
			pos = cut
		}
		return crc, nil
	}

	var buf []byte
	if maxC <= cdcScratchSize/2 {
		pooled := cdcStreamPool.Get().(*[cdcScratchSize]byte)
		defer cdcStreamPool.Put(pooled)
		buf = pooled[:]
	} else {
		buf = make([]byte, maxC*2)
	}

	valid := 0
	var baseOff int64
	var totalRead uint64
	var runningCRC uint32
	eof := false

	for {
		for valid < len(buf) && !eof {
			n, rErr := f.Read(buf[valid:])
			if n > 0 {
				runningCRC = updateCRC32C(runningCRC, buf[valid:valid+n])
				valid += n
				totalRead += uint64(n)
				if totalRead > expectedSize {
					return 0, ErrBaseMismatch
				}
			}
			if rErr == io.EOF {
				eof = true
				break
			}
			if rErr != nil {
				return 0, rErr
			}
			if valid >= maxC {
				break
			}
		}
		if eof && totalRead != expectedSize {
			return 0, ErrBaseMismatch
		}
		if valid == 0 {
			break
		}

		pos := 0
		for pos < valid {
			rem := valid - pos
			if !eof && rem < maxC {
				break
			}
			if rem <= minC {
				fn(baseOff+int64(pos), rem, digest128(buf[pos:valid]))
				pos = valid
				break
			}
			limit := min(valid, pos+maxC)
			cut := findFastCDCCut(buf, pos, minC, avg, limit, maskS, maskL)
			fn(baseOff+int64(pos), cut-pos, digest128(buf[pos:cut]))
			pos = cut
		}
		if pos == valid {
			baseOff += int64(valid)
			valid = 0
			if eof {
				break
			}
		} else if pos > 0 {
			copy(buf, buf[pos:valid])
			baseOff += int64(pos)
			valid -= pos
		}
	}
	return runningCRC, nil
}

func targetCDCBitsForSize(sz uint64) uint {
	switch {
	case sz < 64<<10:
		return 10
	case sz < 1<<20:
		return 12
	case sz < 32<<20:
		return 13
	case sz < 256<<20:
		return 15
	default:
		return 17
	}
}

func isInternalStagingRel(rel string) bool {
	if !strings.HasPrefix(rel, ".zd.donor.") || !strings.HasSuffix(rel, ".tmp") || strings.IndexByte(rel, '/') >= 0 {
		return false
	}
	mid := rel[len(".zd.donor.") : len(rel)-len(".tmp")]
	dot := strings.IndexByte(mid, '.')
	if dot <= 0 || len(mid)-(dot+1) != 16 {
		return false
	}
	for i := 0; i < dot; i++ {
		if mid[i] < '0' || mid[i] > '9' {
			return false
		}
	}
	for i := dot + 1; i < len(mid); i++ {
		c := mid[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// removeStaleStagedDonors deletes staged donor files that an earlier receive left in the root
// when it was killed before it could clean up. Scans skip them, so nothing else ever would.
func removeStaleStagedDonors(root *os.Root) {
	ents, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return
	}
	for _, de := range ents {
		if name := de.Name(); isInternalStagingRel(name) && strings.HasSuffix(name, ".tmp") && de.Type().IsRegular() {
			_ = root.Remove(name)
		}
	}
}

func randomTempName(dirSlash string) string {
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	name := ".zd." + hex.EncodeToString(rnd[:]) + ".tmp"
	if dirSlash == "." || dirSlash == "" {
		return name
	}
	return dirSlash + "/" + name
}

// destAliasTracker tracks pre-existing regular files in a destination root after on-disk case
// and Unicode-normalization aliases have been canonicalized, so any unexpected O_CREATE|O_EXCL
// EEXIST on a newly created target path immediately detects intra-manifest filesystem collisions.
type destAliasTracker struct {
	knownExistingFiles map[string]bool
	knownExistingDirs  map[string]bool
	mu                 sync.Mutex
	createdDirsByPar   map[string][]string
}

func (t *destAliasTracker) claimKnownFile(relPath string) bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.knownExistingFiles[relPath] {
		return false
	}
	delete(t.knownExistingFiles, relPath)
	return true
}

func (t *destAliasTracker) checkOrRecordDir(root *os.Root, relDir string, st fs.FileInfo) error {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.createdDirsByPar == nil {
		t.createdDirsByPar = make(map[string][]string)
	}
	par := path.Dir(relDir)
	if st != nil && !t.knownExistingDirs[relDir] {
		for _, sib := range t.createdDirsByPar[par] {
			if sib == relDir {
				return nil
			}
			if stSib, err := root.Lstat(filepath.FromSlash(sib)); err == nil && os.SameFile(st, stSib) {
				return ErrCorrupt
			}
		}
	}
	if !slices.Contains(t.createdDirsByPar[par], relDir) {
		t.createdDirsByPar[par] = append(t.createdDirsByPar[par], relDir)
	}
	return nil
}

func renameAliasIfResolvesInRoot(root *os.Root, dirSlash, oldNative, newNative string) (bool, error) {
	if oldNative == newNative {
		return true, nil
	}
	if dirSlash != "." && dirSlash != "" {
		_ = root.Chmod(filepath.FromSlash(dirSlash), 0o755)
	}
	tmpNative := filepath.FromSlash(randomTempName(dirSlash))
	if err := root.Rename(oldNative, tmpNative); err != nil {
		return false, err
	}
	if _, lErr := root.Lstat(newNative); lErr == nil {
		// Another hardlinked sibling still resolves newNative; restore oldNative untouched.
		_ = root.Rename(tmpNative, oldNative)
		return false, nil
	}
	if err := root.Rename(tmpNative, newNative); err != nil {
		_ = root.Rename(tmpNative, oldNative)
		return false, err
	}
	return true, nil
}

func renameViaTempInRoot(root *os.Root, dirSlash, oldNative, newNative string) error {
	if oldNative == newNative {
		return nil
	}
	if dirSlash != "." && dirSlash != "" {
		_ = root.Chmod(filepath.FromSlash(dirSlash), 0o755)
	}
	tmpNative := filepath.FromSlash(randomTempName(dirSlash))
	if err := root.Rename(oldNative, tmpNative); err != nil {
		return err
	}
	if err := root.Rename(tmpNative, newNative); err != nil {
		_ = root.Rename(tmpNative, oldNative)
		return err
	}
	return nil
}

// detectAliasedOverwrites scans oldEntries against wanted target file paths in dstRoot and returns
// a boolean slice marking every oldEntries[oi] that will be overwritten either by exact path match
// or by a case-insensitive / Unicode-normalizing (NFC/NFD) alias on the destination filesystem.
func detectAliasedOverwrites(dstRoot *os.Root, oldEntries []treeEntry, targetPaths []string) []bool {
	overwritten := make([]bool, len(oldEntries))
	if len(oldEntries) == 0 || len(targetPaths) == 0 {
		return overwritten
	}
	oldByPath := make(map[string]int, len(oldEntries))
	for i := range oldEntries {
		if !oldEntries[i].Mode.IsDir() {
			oldByPath[oldEntries[i].Path] = i
		}
	}
	var nonExactTargets []string
	for _, tp := range targetPaths {
		if oi, exact := oldByPath[tp]; exact {
			overwritten[oi] = true
		} else {
			nonExactTargets = append(nonExactTargets, tp)
		}
	}
	if len(nonExactTargets) == 0 {
		return overwritten
	}

	oldByDir := make(map[string][]int)
	unmatchedTotal := 0
	for i := range oldEntries {
		if oldEntries[i].Mode.IsDir() || overwritten[i] {
			continue
		}
		d := strings.ToLower(path.Dir(oldEntries[i].Path))
		oldByDir[d] = append(oldByDir[d], i)
		unmatchedTotal++
	}
	if unmatchedTotal == 0 {
		return overwritten
	}

	oldInfoCache := make(map[int]fs.FileInfo)
	getOldInfo := func(oi int) fs.FileInfo {
		if fi, ok := oldInfoCache[oi]; ok {
			return fi
		}
		fi, err := dstRoot.Lstat(filepath.FromSlash(oldEntries[oi].Path))
		if err != nil {
			return nil
		}
		oldInfoCache[oi] = fi
		return fi
	}

	for _, tp := range nonExactTargets {
		stT, err := dstRoot.Lstat(filepath.FromSlash(tp))
		if err != nil || !stT.Mode().IsRegular() {
			continue
		}
		cands := oldByDir[strings.ToLower(path.Dir(tp))]
		matched := false
		for _, oi := range cands {
			if !overwritten[oi] {
				if fi := getOldInfo(oi); fi != nil && os.SameFile(stT, fi) {
					overwritten[oi] = true
					matched = true
					break
				}
			}
		}
		if !matched {
			for oi := range oldEntries {
				if oldEntries[oi].Mode.IsDir() || overwritten[oi] {
					continue
				}
				if fi := getOldInfo(oi); fi != nil && os.SameFile(stT, fi) {
					overwritten[oi] = true
					break
				}
			}
		}
	}
	return overwritten
}

// detectTypeConflictOldEntries returns a boolean slice marking every oldEntries[oi] regular file
// in dstRoot that will be removed or obstructed by file<->directory type-conflict clearing,
// including case-insensitive / Unicode-normalizing aliases on APFS and NTFS.
func detectTypeConflictOldEntries(dstRoot *os.Root, oldEntries []treeEntry, wantDirs, wantFiles map[string]bool) []bool {
	conflicted := make([]bool, len(oldEntries))
	if len(oldEntries) == 0 {
		return conflicted
	}
	keepDirs := buildKeepDirs(wantDirs, wantFiles)
	seenOldDirs := make(map[string]bool, len(oldEntries)/4+4)
	seenOldFiles := make(map[string]bool, len(oldEntries))
	for i := range oldEntries {
		if oldEntries[i].Mode.IsDir() {
			seenOldDirs[oldEntries[i].Path] = true
		} else {
			seenOldFiles[oldEntries[i].Path] = true
		}
	}
	missingKeepDirsByPar := make(map[string][]string)
	for kd := range keepDirs {
		if !seenOldDirs[kd] {
			par := foldCaseKey(path.Dir(kd))
			missingKeepDirsByPar[par] = append(missingKeepDirsByPar[par], kd)
		}
	}
	missingWantFilesByPar := make(map[string][]string)
	for wf := range wantFiles {
		if !seenOldFiles[wf] {
			par := foldCaseKey(path.Dir(wf))
			missingWantFilesByPar[par] = append(missingWantFilesByPar[par], wf)
		}
	}

	dirObstructedCache := make(map[string]bool)
	isDirObstructedByFile := func(dirRel string) bool {
		if res, cached := dirObstructedCache[dirRel]; cached {
			return res
		}
		if wantFiles[dirRel] {
			dirObstructedCache[dirRel] = true
			return true
		}
		cands := missingWantFilesByPar[foldCaseKey(path.Dir(dirRel))]
		if len(cands) > 0 {
			if stD, err := dstRoot.Lstat(filepath.FromSlash(dirRel)); err == nil {
				for _, wf := range cands {
					if stW, wErr := dstRoot.Lstat(filepath.FromSlash(wf)); wErr == nil && os.SameFile(stD, stW) {
						dirObstructedCache[dirRel] = true
						return true
					}
				}
			}
		}
		dirObstructedCache[dirRel] = false
		return false
	}

	for oi := range oldEntries {
		if oldEntries[oi].Mode.IsDir() {
			continue
		}
		rel := oldEntries[oi].Path
		if keepDirs[rel] {
			conflicted[oi] = true
			continue
		}
		for idx := 0; ; {
			slash := strings.IndexByte(rel[idx:], '/')
			if slash < 0 {
				break
			}
			anc := rel[:idx+slash]
			if isDirObstructedByFile(anc) {
				conflicted[oi] = true
				break
			}
			idx += slash + 1
		}
		if conflicted[oi] {
			continue
		}
		if cands := missingKeepDirsByPar[foldCaseKey(path.Dir(rel))]; len(cands) > 0 {
			if stF, err := dstRoot.Lstat(filepath.FromSlash(rel)); err == nil {
				for _, kd := range cands {
					if stK, kErr := dstRoot.Lstat(filepath.FromSlash(kd)); kErr == nil && os.SameFile(stF, stK) {
						conflicted[oi] = true
						break
					}
				}
			}
		}
	}
	return conflicted
}

// canonicalizeAliasesInRoot renames any pre-existing directory or regular file in root whose
// on-disk spelling differs only by case or Unicode normalization (NFC/NFD) from a wanted path,
// and returns a destAliasTracker recording all pre-existing entries now at canonical paths.
func canonicalizeAliasesInRoot(root *os.Root, wantDirs, wantFiles map[string]bool) (*destAliasTracker, error) {
	dirCache := make(map[string][]fs.DirEntry)
	readDirCached := func(relDir string) ([]fs.DirEntry, error) {
		key := relDir
		if key == "" {
			key = "."
		}
		if ents, ok := dirCache[key]; ok {
			return ents, nil
		}
		ents, err := fs.ReadDir(root.FS(), key)
		if err != nil {
			return nil, err
		}
		dirCache[key] = ents
		return ents, nil
	}

	// Fast path for empty / brand-new destination directories (1 ReadDir, 0 Walks, 0 Lstats).
	if rootEnts, err := readDirCached("."); err == nil {
		hasNonStaging := false
		for _, de := range rootEnts {
			if !isInternalStagingRel(de.Name()) {
				hasNonStaging = true
				break
			}
		}
		if !hasNonStaging {
			return &destAliasTracker{
				knownExistingFiles: make(map[string]bool),
				knownExistingDirs:  make(map[string]bool),
			}, nil
		}
	}

	keepDirs := buildKeepDirs(wantDirs, wantFiles)

	// Step 1: Canonicalize directory spellings top-down using cached parent ReadDir scans
	// so exact canonical directories incur zero Lstat syscalls.
	sortedKeepDirs := make([]string, 0, len(keepDirs))
	for d := range keepDirs {
		sortedKeepDirs = append(sortedKeepDirs, d)
	}
	slices.SortFunc(sortedKeepDirs, func(a, b string) int {
		da := strings.Count(a, "/")
		db := strings.Count(b, "/")
		if da != db {
			return cmp.Compare(da, db)
		}
		return cmp.Compare(a, b)
	})

	for _, wd := range sortedKeepDirs {
		par := path.Dir(wd)
		ents, err := readDirCached(par)
		if err != nil {
			continue
		}
		wantBase := path.Base(wd)
		hasExact := false
		var unclaimedSubdirs []string
		for _, de := range ents {
			if de.Name() == wantBase && de.IsDir() {
				hasExact = true
				break
			}
			if de.IsDir() {
				diskRel := de.Name()
				if par != "." && par != "" {
					diskRel = par + "/" + de.Name()
				}
				if !keepDirs[diskRel] {
					unclaimedSubdirs = append(unclaimedSubdirs, diskRel)
				}
			}
		}
		if hasExact || len(unclaimedSubdirs) == 0 {
			continue
		}
		stWant, err := root.Lstat(filepath.FromSlash(wd))
		if err != nil || !stWant.IsDir() {
			continue
		}
		for _, diskRel := range unclaimedSubdirs {
			if stDisk, sErr := root.Lstat(filepath.FromSlash(diskRel)); sErr == nil && os.SameFile(stWant, stDisk) {
				if err := renameViaTempInRoot(root, par, filepath.FromSlash(diskRel), filepath.FromSlash(wd)); err != nil {
					return nil, err
				}
				delete(dirCache, par)
				if par == "" {
					delete(dirCache, ".")
				}
				break
			}
		}
	}

	// Step 2: Walk root once after directory canonicalization, indexing only unclaimed files by parent dir
	// so new or already-canonical wanted files incur zero Lstat syscalls.
	unclaimedFilesByDir := make(map[string][]string)
	knownFiles := make(map[string]bool)
	knownDirs := make(map[string]bool)
	err := fs.WalkDir(root.FS(), ".", func(rel string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if rel == "." || isInternalStagingRel(rel) {
			return nil
		}
		if d.IsDir() {
			knownDirs[rel] = true
		} else if d.Type().IsRegular() {
			knownFiles[rel] = true
			if !wantFiles[rel] {
				par := path.Dir(rel)
				unclaimedFilesByDir[par] = append(unclaimedFilesByDir[par], rel)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	if len(unclaimedFilesByDir) > 0 {
		for wf := range wantFiles {
			if knownFiles[wf] {
				continue
			}
			par := path.Dir(wf)
			cands := unclaimedFilesByDir[par]
			if len(cands) == 0 {
				continue
			}
			stWant, lErr := root.Lstat(filepath.FromSlash(wf))
			if lErr != nil || !stWant.Mode().IsRegular() {
				continue
			}
			for _, diskRel := range cands {
				if !knownFiles[diskRel] {
					continue
				}
				if stDisk, sErr := root.Lstat(filepath.FromSlash(diskRel)); sErr == nil && os.SameFile(stWant, stDisk) {
					matched, err := renameAliasIfResolvesInRoot(root, par, filepath.FromSlash(diskRel), filepath.FromSlash(wf))
					if err != nil {
						return nil, err
					}
					if !matched {
						continue
					}
					delete(knownFiles, diskRel)
					knownFiles[wf] = true
					break
				}
			}
		}
	}

	return &destAliasTracker{
		knownExistingFiles: knownFiles,
		knownExistingDirs:  knownDirs,
	}, nil
}

func prepareDirsInRoot(root *os.Root, dirs []string, tracker ...*destAliasTracker) error {
	var tr *destAliasTracker
	if len(tracker) > 0 {
		tr = tracker[0]
	}
	if len(dirs) == 0 {
		return nil
	}
	verified := make(map[string]struct{}, len(dirs)*2)
	for _, relDir := range dirs {
		if relDir == "" || relDir == "." {
			continue
		}
		if _, ok := verified[relDir]; ok {
			continue
		}
		cur := ""
		for rem := relDir; rem != ""; {
			var pt string
			if idx := strings.IndexByte(rem, '/'); idx >= 0 {
				pt = rem[:idx]
				rem = rem[idx+1:]
			} else {
				pt = rem
				rem = ""
			}
			if pt == "" || pt == "." {
				continue
			}
			if cur == "" {
				cur = pt
			} else {
				cur = cur + "/" + pt
			}
			if _, ok := verified[cur]; ok {
				continue
			}
			nativeCur := filepath.FromSlash(cur)
			if err := root.Mkdir(nativeCur, 0o755); err != nil {
				st, sErr := root.Lstat(nativeCur)
				if sErr != nil || !st.IsDir() {
					return err
				}
				if err := tr.checkOrRecordDir(root, cur, st); err != nil {
					return err
				}
				if (st.Mode().Perm() & 0o700) != 0o700 {
					_ = root.Chmod(nativeCur, 0o755)
				}
			} else {
				if err := tr.checkOrRecordDir(root, cur, nil); err != nil {
					return err
				}
			}
			verified[cur] = struct{}{}
		}
	}
	return nil
}

// writeFileInPreparedDir writes data to relPath assuming parent directory dirSlash has already
// been created and Lstat-verified via prepareDirsInRoot. It uses a single-syscall O_CREATE|O_EXCL
// fast path for brand-new files (which never follows terminal symlinks), falling back to an atomic
// sibling temp file + Rename only when the target path already exists.
func writeFileInPreparedDir(root *os.Root, dirSlash, relPath string, data []byte, mode fs.FileMode, modUnix int64, tracker ...*destAliasTracker) error {
	var tr *destAliasTracker
	if len(tracker) > 0 {
		tr = tracker[0]
	}
	perm := mode.Perm()
	if perm == 0 {
		perm = 0o644
	}
	dstNative := filepath.FromSlash(relPath)

	if !tr.claimKnownFile(relPath) {
		f, err := root.OpenFile(dstNative, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
		if err != nil && os.IsPermission(err) && dirSlash != "." && dirSlash != "" {
			_ = root.Chmod(filepath.FromSlash(dirSlash), 0o755)
			f, err = root.OpenFile(dstNative, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
		}
		if err == nil {
			var wErr error
			if len(data) > 0 {
				_, wErr = f.Write(data)
			}
			if wErr == nil {
				if f.Chmod(perm) != nil {
					_ = root.Chmod(dstNative, perm)
				}
			}
			cErr := f.Close()
			if wErr != nil || cErr != nil {
				_ = root.Remove(dstNative)
				if wErr != nil {
					return wErr
				}
				return cErr
			}
			mt := time.Unix(modUnix, 0).UTC()
			_ = root.Chtimes(dstNative, mt, mt)
			return nil
		}
		if !os.IsExist(err) {
			return err
		}
		if tr != nil {
			if st, lErr := root.Lstat(dstNative); lErr == nil && st.Mode().IsRegular() {
				return ErrCorrupt
			}
		}
	}

	tmpSlash := randomTempName(dirSlash)
	tmpNative := filepath.FromSlash(tmpSlash)
	f, err := root.OpenFile(tmpNative, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
	if err != nil && os.IsPermission(err) && dirSlash != "." && dirSlash != "" {
		_ = root.Chmod(filepath.FromSlash(dirSlash), 0o755)
		f, err = root.OpenFile(tmpNative, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
	}
	if err != nil {
		return err
	}
	var wErr error
	if len(data) > 0 {
		_, wErr = f.Write(data)
	}
	if wErr == nil {
		if f.Chmod(perm) != nil {
			_ = root.Chmod(tmpNative, perm)
		}
	}
	cErr := f.Close()
	if wErr != nil || cErr != nil {
		_ = root.Remove(tmpNative)
		if wErr != nil {
			return wErr
		}
		return cErr
	}
	mt := time.Unix(modUnix, 0).UTC()
	_ = root.Chtimes(tmpNative, mt, mt)

	if err := root.Rename(tmpNative, dstNative); err != nil {
		if st, sErr := root.Lstat(dstNative); sErr == nil && st.Mode().IsRegular() {
			_ = root.Chmod(dstNative, 0o644)
			if err2 := root.Rename(tmpNative, dstNative); err2 == nil {
				return nil
			}
		}
		_ = root.Remove(tmpNative)
		return err
	}
	return nil
}

// copyFileInPreparedDir streams srcRel (of exact expectedSize) from srcRoot to dstRel in dstRoot
// using a pooled 128 KiB scratch buffer without buffering large files on the heap.
// The copy is checked against wantCRC before it replaces anything: on a mismatch the function
// returns mismatchErr and whatever was at dstRel beforehand is left exactly as it was. Checking
// after the rename would already have destroyed the previous version of the destination.
func copyFileInPreparedDir(srcRoot *os.Root, srcRel string, expectedSize uint64, wantCRC uint32, mismatchErr error, dstRoot *os.Root, dirSlash, dstRel string, mode fs.FileMode, modUnix int64, tracker ...*destAliasTracker) error {
	if expectedSize == 0 {
		if wantCRC != 0 {
			return mismatchErr
		}
		return writeFileInPreparedDir(dstRoot, dirSlash, dstRel, nil, mode, modUnix, tracker...)
	}
	var tr *destAliasTracker
	if len(tracker) > 0 {
		tr = tracker[0]
	}

	inF, err := srcRoot.Open(filepath.FromSlash(srcRel))
	if err != nil {
		return err
	}
	inClosed := false
	closeIn := func() {
		if !inClosed {
			inClosed = true
			_ = inF.Close()
		}
	}
	defer closeIn()

	st, sErr := inF.Stat()
	if sErr != nil {
		return sErr
	}
	if !st.Mode().IsRegular() || st.Size() != int64(expectedSize) {
		return ErrBaseMismatch
	}

	scratch := scanBufPool.Get().(*[scanScratchSize]byte)
	defer scanBufPool.Put(scratch)

	if expectedSize <= scanScratchSize {
		buf := scratch[:int(expectedSize)]
		if _, rErr := io.ReadFull(inF, buf); rErr != nil {
			if rErr == io.EOF || rErr == io.ErrUnexpectedEOF {
				return ErrBaseMismatch
			}
			return rErr
		}
		closeIn()
		if crc32c(buf) != wantCRC {
			return mismatchErr
		}
		return writeFileInPreparedDir(dstRoot, dirSlash, dstRel, buf, mode, modUnix, tr)
	}

	perm := mode.Perm()
	if perm == 0 {
		perm = 0o644
	}
	dstNative := filepath.FromSlash(dstRel)
	useDirectExcl := !tr.claimKnownFile(dstRel)
	writeTarget := dstNative
	if !useDirectExcl {
		writeTarget = filepath.FromSlash(randomTempName(dirSlash))
	}

	openOut := func(target string) (*os.File, error) {
		f, oErr := dstRoot.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
		if oErr != nil && os.IsPermission(oErr) && dirSlash != "." && dirSlash != "" {
			_ = dstRoot.Chmod(filepath.FromSlash(dirSlash), 0o755)
			f, oErr = dstRoot.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
		}
		return f, oErr
	}

	outF, err := openOut(writeTarget)
	if err != nil && useDirectExcl && os.IsExist(err) {
		if tr != nil {
			if stEx, lErr := dstRoot.Lstat(dstNative); lErr == nil && stEx.Mode().IsRegular() {
				return ErrCorrupt
			}
		}
		useDirectExcl = false
		writeTarget = filepath.FromSlash(randomTempName(dirSlash))
		outF, err = openOut(writeTarget)
	}
	if err != nil {
		return err
	}

	var crc uint32
	var copied uint64
	var copyErr error
	for copied < expectedSize {
		want := int(min(uint64(len(scratch)), expectedSize-copied))
		n, rErr := inF.Read(scratch[:want])
		if n > 0 {
			crc = updateCRC32C(crc, scratch[:n])
			if _, wErr := outF.Write(scratch[:n]); wErr != nil {
				copyErr = wErr
				break
			}
			copied += uint64(n)
		}
		if rErr == io.EOF {
			break
		}
		if rErr != nil {
			copyErr = rErr
			break
		}
	}
	closeIn()
	if copyErr == nil && copied != expectedSize {
		copyErr = ErrBaseMismatch
	}
	if copyErr == nil && crc != wantCRC {
		// writeTarget is a file this call created (a temp name, or dstRel when it did not
		// exist), so removing it below cannot take a pre-existing destination with it.
		copyErr = mismatchErr
	}
	if copyErr == nil {
		if outF.Chmod(perm) != nil {
			_ = dstRoot.Chmod(writeTarget, perm)
		}
	}
	cErr := outF.Close()
	if copyErr != nil || cErr != nil {
		_ = dstRoot.Remove(writeTarget)
		if copyErr != nil {
			return copyErr
		}
		return cErr
	}
	mt := time.Unix(modUnix, 0).UTC()
	_ = dstRoot.Chtimes(writeTarget, mt, mt)

	if !useDirectExcl {
		if err := dstRoot.Rename(writeTarget, dstNative); err != nil {
			if stEx, sErr := dstRoot.Lstat(dstNative); sErr == nil && stEx.Mode().IsRegular() {
				_ = dstRoot.Chmod(dstNative, 0o644)
				if err2 := dstRoot.Rename(writeTarget, dstNative); err2 == nil {
					return nil
				}
			}
			_ = dstRoot.Remove(writeTarget)
			return err
		}
	}
	return nil
}

// writeFileInRoot atomically writes data to slash-separated relPath inside root via O_EXCL
// fast path or sibling temporary file + Rename, preventing intra-root symlink following.
func writeFileInRoot(root *os.Root, relPath string, data []byte, mode fs.FileMode, modUnix int64) error {
	dir := path.Dir(relPath)
	if dir != "." && dir != "" {
		if err := mkdirAllInRoot(root, dir); err != nil {
			return err
		}
	}
	return writeFileInPreparedDir(root, dir, relPath, data, mode, modUnix)
}

// mkdirAllInRoot creates slash-separated relDir and all parents inside root, verifying via Lstat
// that every component is a real directory (never a regular file or symlink).
func mkdirAllInRoot(root *os.Root, relDir string) error {
	parts := strings.Split(relDir, "/")
	cur := ""
	for _, pt := range parts {
		if pt == "" || pt == "." {
			continue
		}
		if cur == "" {
			cur = pt
		} else {
			cur = cur + "/" + pt
		}
		nativeCur := filepath.FromSlash(cur)
		if err := root.Mkdir(nativeCur, 0o755); err != nil {
			st, sErr := root.Lstat(nativeCur)
			if sErr != nil || !st.IsDir() {
				return err
			}
			if (st.Mode().Perm() & 0o700) != 0o700 {
				_ = root.Chmod(nativeCur, 0o755)
			}
		}
	}
	return nil
}

func buildKeepDirs(wantDirs, wantFiles map[string]bool) map[string]bool {
	keep := make(map[string]bool, len(wantDirs)+len(wantFiles)/2+4)
	addAncestors := func(p string) {
		for idx := 0; ; {
			slash := strings.IndexByte(p[idx:], '/')
			if slash < 0 {
				break
			}
			keep[p[:idx+slash]] = true
			idx += slash + 1
		}
	}
	for d := range wantDirs {
		keep[d] = true
		addAncestors(d)
	}
	for f := range wantFiles {
		addAncestors(f)
	}
	return keep
}

// preflightOccupiedDirsInRoot performs a zero-mutation check returning ErrDirNotEmpty when
// WithDelete(false) would need to replace a non-empty destination directory with a file.
func preflightOccupiedDirsInRoot(root *os.Root, wantFiles map[string]bool) error {
	if len(wantFiles) == 0 {
		return nil
	}
	type diskItem struct {
		rel   string
		isDir bool
	}
	var items []diskItem
	seenDiskNonDirs := make(map[string]bool)
	err := fs.WalkDir(root.FS(), ".", func(rel string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if rel == "." || isInternalStagingRel(rel) {
			return nil
		}
		isDir := d.IsDir()
		items = append(items, diskItem{rel: rel, isDir: isDir})
		if !isDir {
			seenDiskNonDirs[rel] = true
		}
		return nil
	})
	if err != nil || len(items) == 0 {
		return err
	}
	missingWantFilesByPar := make(map[string][]string)
	for wf := range wantFiles {
		if !seenDiskNonDirs[wf] {
			par := foldCaseKey(path.Dir(wf))
			missingWantFilesByPar[par] = append(missingWantFilesByPar[par], wf)
		}
	}
	hasFileConflict := func(rel string) bool {
		if wantFiles[rel] {
			return true
		}
		for idx := 0; ; {
			slash := strings.IndexByte(rel[idx:], '/')
			if slash < 0 {
				break
			}
			if wantFiles[rel[:idx+slash]] {
				return true
			}
			idx += slash + 1
		}
		cands := missingWantFilesByPar[foldCaseKey(path.Dir(rel))]
		if len(cands) == 0 {
			return false
		}
		if stIt, err := root.Lstat(filepath.FromSlash(rel)); err == nil {
			for _, wf := range cands {
				if stW, wErr := root.Lstat(filepath.FromSlash(wf)); wErr == nil && os.SameFile(stIt, stW) {
					return true
				}
			}
		}
		return false
	}
	obstructedDirs := make(map[string]bool)
	var nonDirRels []string
	for i := range items {
		if items[i].isDir {
			if hasFileConflict(items[i].rel) {
				obstructedDirs[items[i].rel] = true
			} else {
				for idx := 0; ; {
					slash := strings.IndexByte(items[i].rel[idx:], '/')
					if slash < 0 {
						break
					}
					if obstructedDirs[items[i].rel[:idx+slash]] {
						obstructedDirs[items[i].rel] = true
						break
					}
					idx += slash + 1
				}
			}
		} else {
			nonDirRels = append(nonDirRels, items[i].rel)
		}
	}
	if dir, occupied := firstOccupiedDir(nonDirRels, obstructedDirs); occupied {
		return fmt.Errorf("%w: %q", ErrDirNotEmpty, dir)
	}
	return nil
}

// clearTypeConflictsInRoot removes existing non-directories obstructing target directories (and
// directories obstructing target files) before creating target directories.
func clearTypeConflictsInRoot(root *os.Root, wantDirs map[string]bool, wantFiles map[string]bool, deleteExtraneous bool) error {
	type diskItem struct {
		rel   string
		isDir bool
		other bool // neither a directory nor a regular file (symlink, device, FIFO, socket)
	}
	var items []diskItem
	seenDiskDirs := make(map[string]bool)
	seenDiskNonDirs := make(map[string]bool)
	err := fs.WalkDir(root.FS(), ".", func(rel string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if rel == "." || isInternalStagingRel(rel) {
			return nil
		}
		isDir := d.IsDir()
		items = append(items, diskItem{rel: rel, isDir: isDir, other: !isDir && !d.Type().IsRegular()})
		if isDir {
			seenDiskDirs[rel] = true
		} else {
			seenDiskNonDirs[rel] = true
		}
		return nil
	})
	if err != nil || len(items) == 0 {
		return err
	}

	keepDirs := buildKeepDirs(wantDirs, wantFiles)
	missingKeepDirsByPar := make(map[string][]string)
	for kd := range keepDirs {
		if !seenDiskDirs[kd] {
			par := foldCaseKey(path.Dir(kd))
			missingKeepDirsByPar[par] = append(missingKeepDirsByPar[par], kd)
		}
	}
	missingWantFilesByPar := make(map[string][]string)
	for wf := range wantFiles {
		if !seenDiskNonDirs[wf] {
			par := foldCaseKey(path.Dir(wf))
			missingWantFilesByPar[par] = append(missingWantFilesByPar[par], wf)
		}
	}

	hasDirObstruction := func(rel string) bool {
		if keepDirs[rel] {
			return true
		}
		cands := missingKeepDirsByPar[foldCaseKey(path.Dir(rel))]
		if len(cands) == 0 {
			return false
		}
		stIt, err := root.Lstat(filepath.FromSlash(rel))
		if err != nil {
			return false
		}
		for _, kd := range cands {
			if stK, kErr := root.Lstat(filepath.FromSlash(kd)); kErr == nil && os.SameFile(stIt, stK) {
				return true
			}
		}
		return false
	}
	hasFileConflict := func(rel string) bool {
		if wantFiles[rel] {
			return true
		}
		for idx := 0; ; {
			slash := strings.IndexByte(rel[idx:], '/')
			if slash < 0 {
				break
			}
			if wantFiles[rel[:idx+slash]] {
				return true
			}
			idx += slash + 1
		}
		cands := missingWantFilesByPar[foldCaseKey(path.Dir(rel))]
		if len(cands) == 0 {
			return false
		}
		if stIt, err := root.Lstat(filepath.FromSlash(rel)); err == nil {
			for _, wf := range cands {
				if stW, wErr := root.Lstat(filepath.FromSlash(wf)); wErr == nil && os.SameFile(stIt, stW) {
					return true
				}
			}
		}
		return false
	}
	obstructedDirs := make(map[string]bool)
	hasObstructedAncestor := func(rel string) bool {
		for idx := 0; ; {
			slash := strings.IndexByte(rel[idx:], '/')
			if slash < 0 {
				return false
			}
			if obstructedDirs[rel[:idx+slash]] {
				return true
			}
			idx += slash + 1
		}
	}
	for i := range items {
		if items[i].isDir && (hasFileConflict(items[i].rel) || hasObstructedAncestor(items[i].rel)) {
			obstructedDirs[items[i].rel] = true
			if deleteExtraneous {
				_ = root.Chmod(filepath.FromSlash(items[i].rel), 0o755)
			}
		}
	}
	if !deleteExtraneous {
		// Directories nested in an obstructed directory are obstructed too and go with it;
		// only the files beneath it stay, and those are what make its removal fail.
		var rels []string
		for i := range items {
			if !items[i].isDir {
				rels = append(rels, items[i].rel)
			}
		}
		if dir, occupied := firstOccupiedDir(rels, obstructedDirs); occupied {
			return fmt.Errorf("%w: %q", ErrDirNotEmpty, dir)
		}
	}
	for i := len(items) - 1; i >= 0; i-- {
		it := items[i]
		shouldRemove := false
		inObstructedDir := hasObstructedAncestor(it.rel)
		if !it.isDir && hasDirObstruction(it.rel) {
			shouldRemove = true
		} else if it.other && (hasFileConflict(it.rel) || inObstructedDir) {
			shouldRemove = true
		} else if !it.isDir && deleteExtraneous && inObstructedDir {
			shouldRemove = true
		} else if it.isDir && obstructedDirs[it.rel] {
			shouldRemove = true
		}
		if shouldRemove {
			parent := path.Dir(it.rel)
			if parent != "." && parent != "" {
				_ = root.Chmod(filepath.FromSlash(parent), 0o755)
			}
			nat := filepath.FromSlash(it.rel)
			if err := root.Remove(nat); err != nil && !os.IsNotExist(err) {
				if !it.isDir && !it.other {
					_ = root.Chmod(nat, 0o666)
					err = root.Remove(nat)
				}
				if err != nil && !os.IsNotExist(err) {
					return err
				}
			}
		}
	}
	return nil
}

// firstOccupiedDir reports the first directory in doomed that still has an entry beneath it.
// rels must list every path on disk. Without WithDelete nothing beneath such a directory is
// removed, so removing the directory itself is bound to fail; callers check this before they
// change anything, because failing halfway leaves a tree that matches neither old nor new.
func firstOccupiedDir(rels []string, doomed map[string]bool) (string, bool) {
	if len(doomed) == 0 {
		return "", false
	}
	for _, rel := range rels {
		for idx := 0; ; {
			slash := strings.IndexByte(rel[idx:], '/')
			if slash < 0 {
				break
			}
			if anc := rel[:idx+slash]; doomed[anc] {
				return anc, true
			}
			idx += slash + 1
		}
	}
	return "", false
}

// pruneDestinationRoot removes extraneous files and directories when WithDelete(true) is active,
// and clears file-vs-directory type obstructions. Symlinks and other non-regular entries are never
// scanned or transferred, so the target tree cannot say whether they belong: they are removed
// only when they sit on or under a path the target needs, and the directories that hold one are
// kept with it. Before removing any entry on
// case-insensitive or Unicode-normalizing filesystems, it checks os.SameFile against wanted
// sibling paths and renames any remaining alias to its canonical wanted spelling instead of deleting.
func pruneDestinationRoot(root *os.Root, wantDirs map[string]bool, wantFiles map[string]bool, deleteExtraneous bool) error {
	keepDirs := buildKeepDirs(wantDirs, wantFiles)
	type diskItem struct {
		rel   string
		isDir bool
		other bool // neither a directory nor a regular file (symlink, device, FIFO, socket)
	}
	var items []diskItem
	seenDiskDirs := make(map[string]bool)
	seenDiskNonDirs := make(map[string]bool)
	err := fs.WalkDir(root.FS(), ".", func(rel string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if rel == "." || (!deleteExtraneous && isInternalStagingRel(rel)) {
			return nil
		}
		isDir := d.IsDir()
		items = append(items, diskItem{rel: rel, isDir: isDir, other: !isDir && !d.Type().IsRegular()})
		if isDir {
			seenDiskDirs[rel] = true
		} else {
			seenDiskNonDirs[rel] = true
		}
		return nil
	})
	if err != nil || len(items) == 0 {
		return err
	}

	missingWantFilesByDir := make(map[string][]string)
	for wf := range wantFiles {
		if !seenDiskNonDirs[wf] {
			d := foldCaseKey(path.Dir(wf))
			missingWantFilesByDir[d] = append(missingWantFilesByDir[d], wf)
		}
	}
	missingWantDirsByDir := make(map[string][]string)
	for wd := range keepDirs {
		if !seenDiskDirs[wd] {
			d := foldCaseKey(path.Dir(wd))
			missingWantDirsByDir[d] = append(missingWantDirsByDir[d], wd)
		}
	}

	resolveWantedAlias := func(it diskItem) (string, bool) {
		if it.other {
			return "", false
		}
		par := foldCaseKey(path.Dir(it.rel))
		var cands []string
		if it.isDir {
			cands = missingWantDirsByDir[par]
		} else {
			cands = missingWantFilesByDir[par]
		}
		if len(cands) == 0 {
			return "", false
		}
		stIt, err := root.Lstat(filepath.FromSlash(it.rel))
		if err != nil {
			return "", false
		}
		for _, wp := range cands {
			if stW, wErr := root.Lstat(filepath.FromSlash(wp)); wErr == nil && os.SameFile(stIt, stW) {
				return wp, true
			}
		}
		return "", false
	}

	hasDirObstruction := func(rel string) bool {
		if keepDirs[rel] {
			return true
		}
		cands := missingWantDirsByDir[foldCaseKey(path.Dir(rel))]
		if len(cands) == 0 {
			return false
		}
		stIt, err := root.Lstat(filepath.FromSlash(rel))
		if err != nil {
			return false
		}
		for _, kd := range cands {
			if stK, kErr := root.Lstat(filepath.FromSlash(kd)); kErr == nil && os.SameFile(stIt, stK) {
				return true
			}
		}
		return false
	}
	hasFileConflict := func(rel string) bool {
		if wantFiles[rel] {
			return true
		}
		for idx := 0; ; {
			slash := strings.IndexByte(rel[idx:], '/')
			if slash < 0 {
				break
			}
			if wantFiles[rel[:idx+slash]] {
				return true
			}
			idx += slash + 1
		}
		cands := missingWantFilesByDir[foldCaseKey(path.Dir(rel))]
		if len(cands) == 0 {
			return false
		}
		if stIt, err := root.Lstat(filepath.FromSlash(rel)); err == nil {
			for _, wf := range cands {
				if stW, wErr := root.Lstat(filepath.FromSlash(wf)); wErr == nil && os.SameFile(stIt, stW) {
					return true
				}
			}
		}
		return false
	}

	obstructedDirs := make(map[string]bool)
	hasObstructedAncestor := func(rel string) bool {
		for idx := 0; ; {
			slash := strings.IndexByte(rel[idx:], '/')
			if slash < 0 {
				return false
			}
			if obstructedDirs[rel[:idx+slash]] {
				return true
			}
			idx += slash + 1
		}
	}
	for i := range items {
		if items[i].isDir && (hasFileConflict(items[i].rel) || hasObstructedAncestor(items[i].rel)) {
			obstructedDirs[items[i].rel] = true
		}
	}

	if !deleteExtraneous {
		var rels []string
		for i := range items {
			if !items[i].isDir {
				rels = append(rels, items[i].rel)
			}
		}
		if dir, occupied := firstOccupiedDir(rels, obstructedDirs); occupied {
			return fmt.Errorf("%w: %q", ErrDirNotEmpty, dir)
		}
	}

	// retained holds the extraneous directories that must stay because an unrepresentable entry
	// beneath them was kept. Children are visited before their parents.
	retained := make(map[string]bool)

	for i := len(items) - 1; i >= 0; i-- {
		it := items[i]
		shouldRemove := false
		inObstructedDir := hasObstructedAncestor(it.rel)
		if deleteExtraneous {
			if it.isDir && retained[it.rel] {
				if par := path.Dir(it.rel); par != "." {
					retained[par] = true
				}
				continue
			}
			if it.isDir && !keepDirs[it.rel] {
				if !obstructedDirs[it.rel] {
					if canon, isAlias := resolveWantedAlias(it); isAlias {
						_ = renameViaTempInRoot(root, path.Dir(it.rel), filepath.FromSlash(it.rel), filepath.FromSlash(canon))
						continue
					}
				}
				shouldRemove = true
			} else if it.other {
				if hasDirObstruction(it.rel) || hasFileConflict(it.rel) || inObstructedDir {
					shouldRemove = true
				} else if par := path.Dir(it.rel); par != "." {
					retained[par] = true
				}
			} else if !it.isDir && !wantFiles[it.rel] {
				if !inObstructedDir {
					if canon, isAlias := resolveWantedAlias(it); isAlias {
						matched, _ := renameAliasIfResolvesInRoot(root, path.Dir(it.rel), filepath.FromSlash(it.rel), filepath.FromSlash(canon))
						if matched {
							continue
						}
					}
				}
				shouldRemove = true
			}
		} else {
			if !it.isDir && hasDirObstruction(it.rel) {
				shouldRemove = true
			} else if it.other && (hasFileConflict(it.rel) || inObstructedDir) {
				shouldRemove = true
			} else if it.isDir && obstructedDirs[it.rel] {
				shouldRemove = true
			}
		}
		if shouldRemove {
			if it.isDir {
				_ = root.Chmod(filepath.FromSlash(it.rel), 0o755)
			}
			parent := path.Dir(it.rel)
			if parent != "." && parent != "" {
				_ = root.Chmod(filepath.FromSlash(parent), 0o755)
			}
			nat := filepath.FromSlash(it.rel)
			if err := root.Remove(nat); err != nil && !os.IsNotExist(err) {
				if !it.isDir && !it.other {
					_ = root.Chmod(nat, 0o666)
					err = root.Remove(nat)
				}
				if err != nil && !os.IsNotExist(err) {
					return err
				}
			}
		}
	}
	return nil
}
