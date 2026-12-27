// Content-defined chunking and root-confined filesystem primitives:
//   - Normalized dual-mask 64-bit Gear-hash FastCDC with SHA-256-128 chunk digests
//   - os.OpenRoot symlink-confined directory traversal, atomic temp-file writes, and bottom-up pruning
package zd

import (
	"cmp"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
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
)

// TreeEntry represents a normalized directory or regular file inside a directory tree.
type TreeEntry struct {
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
	if p == "" || len(p) > 4096 || strings.HasPrefix(p, "/") || strings.ContainsRune(p, 0) || strings.ContainsRune(p, '\\') {
		return false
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

// walkTreeMeta performs a fast metadata-only os.OpenRoot walk in deterministic sorted order.
func walkTreeMeta(rootDir string, cfg config) ([]TreeEntry, error) {
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	var entries []TreeEntry
	err = fs.WalkDir(root.FS(), ".", func(rel string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if rel == "." {
			return nil
		}
		if err := cfg.ctxErr(); err != nil {
			return err
		}
		typ := d.Type()
		if !typ.IsDir() && !typ.IsRegular() {
			return nil
		}
		if !validateRelPath(rel) {
			return ErrCorrupt
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		mode := info.Mode() & (fs.ModeDir | fs.ModePerm)
		if typ.IsDir() {
			entries = append(entries, TreeEntry{
				Path:    rel,
				Mode:    mode | fs.ModeDir,
				ModTime: info.ModTime().UTC().Unix(),
			})
			return nil
		}
		sz := info.Size()
		if sz < 0 {
			return ErrCorrupt
		}
		entries = append(entries, TreeEntry{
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
	slices.SortFunc(entries, func(a, b TreeEntry) int {
		return cmp.Compare(a.Path, b.Path)
	})
	return entries, nil
}

// scanTree walks rootDir safely under os.OpenRoot and computes parallel CRC-32C + SHA-256-128 digests.
func scanTree(rootDir string, keepData bool, cfg config) ([]TreeEntry, error) {
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	rfs := root.FS()
	var entries []TreeEntry
	var totalBytes int64

	err = fs.WalkDir(rfs, ".", func(rel string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if rel == "." {
			return nil
		}
		if err := cfg.ctxErr(); err != nil {
			return err
		}
		typ := d.Type()
		if !typ.IsDir() && !typ.IsRegular() {
			return nil
		}
		if !validateRelPath(rel) {
			return ErrCorrupt
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		mode := info.Mode() & (fs.ModeDir | fs.ModePerm)
		if typ.IsDir() {
			entries = append(entries, TreeEntry{
				Path:    rel,
				Mode:    mode | fs.ModeDir,
				ModTime: info.ModTime().UTC().Unix(),
			})
			return nil
		}
		sz := info.Size()
		if sz < 0 {
			return ErrCorrupt
		}
		if keepData {
			if sz > cfg.maxMemory-totalBytes {
				return ErrLimitExceeded
			}
			totalBytes += sz
		}
		entries = append(entries, TreeEntry{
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

	slices.SortFunc(entries, func(a, b TreeEntry) int {
		return cmp.Compare(a.Path, b.Path)
	})

	var fileIdxs []int
	for i := range entries {
		if !entries[i].Mode.IsDir() {
			fileIdxs = append(fileIdxs, i)
		}
	}
	if len(fileIdxs) == 0 {
		return entries, nil
	}

	var fe firstErr
	var memUsed atomic.Int64

	processFile := func(idx int) {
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
			return
		}

		h256 := sha256.New()
		hCRC := crc32cWriter{crc: 0}
		buf := make([]byte, int(min(e.Size, 128<<10)))
		var readN uint64
		for {
			n, rErr := f.Read(buf)
			if n > 0 {
				readN += uint64(n)
				_, _ = h256.Write(buf[:n])
				_, _ = hCRC.Write(buf[:n])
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
			fe.Set(ErrCorrupt)
			return
		}
		var sum [32]byte
		copy(sum[:], h256.Sum(nil))
		copy(e.Digest[:], sum[:16])
		e.CRC32 = hCRC.crc
	}

	if len(fileIdxs) == 1 || cfg.workers <= 1 {
		for _, idx := range fileIdxs {
			processFile(idx)
			if err := fe.Err(); err != nil {
				return nil, err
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
				for idx := range ch {
					if fe.Failed() {
						return
					}
					processFile(idx)
				}
			}()
		}
		wg.Wait()
		if err := fe.Err(); err != nil {
			return nil, err
		}
	}

	return entries, nil
}

type crc32cWriter struct {
	crc uint32
}

func (w *crc32cWriter) Write(p []byte) (int, error) {
	w.crc = updateCRC32C(w.crc, p)
	return len(p), nil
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
	gt := &cdcGear

	out := make([]cdcSpan, 0, n/avg+4)
	pos := 0
	for pos < n {
		rem := n - pos
		if rem <= minC {
			out = append(out, cdcSpan{off: pos, len: rem, digest: digest128(data[pos:])})
			break
		}
		limit := min(n, pos+maxC)
		normPivot := min(limit, pos+avg)
		var h uint64
		warm := max(pos, pos+minC-32)
		for i := warm; i < pos+minC; i++ {
			h = (h << 1) + gt[data[i]]
		}
		cut := limit
		i := pos + minC
		for ; i < normPivot; i++ {
			h = (h << 1) + gt[data[i]]
			if (h & maskS) == 0 {
				cut = i + 1
				break
			}
		}
		if cut == limit {
			for ; i < limit; i++ {
				h = (h << 1) + gt[data[i]]
				if (h & maskL) == 0 {
					cut = i + 1
					break
				}
			}
		}
		out = append(out, cdcSpan{off: pos, len: cut - pos, digest: digest128(data[pos:cut])})
		pos = cut
	}
	return out
}

func targetCDCBitsForSize(sz uint64) uint {
	switch {
	case sz < 64<<10:
		return 10
	case sz < 1<<20:
		return 12
	default:
		return 13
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

// writeFileInRoot atomically writes data to slash-separated relPath inside root via an O_EXCL
// sibling temporary file + Rename, preventing intra-root symlink following, ETXTBSY, and 0444 EACCES.
func writeFileInRoot(root *os.Root, relPath string, data []byte, mode fs.FileMode, modUnix int64) error {
	dir := path.Dir(relPath)
	if dir != "." && dir != "" {
		if err := mkdirAllInRoot(root, dir); err != nil {
			return err
		}
	}
	// Ensure parent directory is writable if an earlier run left it 0o555.
	if dir != "." && dir != "" {
		_ = root.Chmod(filepath.FromSlash(dir), 0o755)
	}

	perm := mode.Perm()
	if perm == 0 {
		perm = 0o644
	}
	tmpSlash := randomTempName(dir)
	tmpNative := filepath.FromSlash(tmpSlash)
	dstNative := filepath.FromSlash(relPath)

	f, err := root.OpenFile(tmpNative, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
	if err != nil {
		return err
	}
	_, wErr := f.Write(data)
	cErr := f.Close()
	if wErr != nil || cErr != nil {
		_ = root.Remove(tmpNative)
		if wErr != nil {
			return wErr
		}
		return cErr
	}
	_ = root.Chmod(tmpNative, perm)
	mt := time.Unix(modUnix, 0).UTC()
	_ = root.Chtimes(tmpNative, mt, mt)

	if err := root.Rename(tmpNative, dstNative); err != nil {
		_ = root.Remove(tmpNative)
		return err
	}
	return nil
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
		}
	}
	return nil
}

// pruneDestinationRoot removes extraneous entries (including symlinks) and entries whose
// file-vs-directory type changed before writing new entries when WithDelete(true) is active.
// If deleteExtraneous is false, it still removes any existing non-directory obstructing a target directory
// or existing symlink at a target file path is handled atomically by Rename.
func pruneDestinationRoot(root *os.Root, wantDirs map[string]bool, wantFiles map[string]bool, deleteExtraneous bool) error {
	type diskItem struct {
		rel   string
		isDir bool
	}
	var items []diskItem
	err := fs.WalkDir(root.FS(), ".", func(rel string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if rel == "." || rel == HTTPManifestName {
			return nil
		}
		items = append(items, diskItem{rel: rel, isDir: d.IsDir()})
		return nil
	})
	if err != nil {
		return err
	}
	// Make directories writable before pruning children, then delete bottom-up!
	for i := range items {
		if items[i].isDir && deleteExtraneous && !wantDirs[items[i].rel] {
			_ = root.Chmod(filepath.FromSlash(items[i].rel), 0o755)
		}
	}
	for i := len(items) - 1; i >= 0; i-- {
		it := items[i]
		shouldRemove := false
		if deleteExtraneous {
			if it.isDir && !wantDirs[it.rel] {
				shouldRemove = true
			} else if !it.isDir && !wantFiles[it.rel] {
				shouldRemove = true
			}
		} else {
			// Even without --delete, if an existing file/symlink blocks a target directory (or empty dir blocks a target file), clear type conflicts if safe.
			if !it.isDir && wantDirs[it.rel] {
				shouldRemove = true
			}
		}
		if shouldRemove {
			parent := path.Dir(it.rel)
			if parent != "." && parent != "" {
				_ = root.Chmod(filepath.FromSlash(parent), 0o755)
			}
			_ = root.Remove(filepath.FromSlash(it.rel))
		}
	}
	return nil
}
