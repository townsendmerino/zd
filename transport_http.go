// Stateless HTTP/HTTPS Range file and directory synchronization (ZDHI / ZDHD):
//   - Static sidecar (.zdi) and tree (.zdmanifest) FastCDC chunk indexes with SHA-256 verification
//   - Coalesced multi-connection HTTP 206 Content-Range fetching with single-flight 200 OK fallback
package zd

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	httpFileIdxMagic = "ZDHI\x00\x02"
	httpDirIdxMagic  = "ZDHD\x00\x02"

	HTTPManifestName = ".zdmanifest"
	HTTPFileIdxExt   = ".zdi"
)

type HTTPStats struct {
	IndexBytes       int64
	RangeBytes       int64
	TotalHTTPBytes   int64
	LocalReusedBytes int64
	RangeRequests    int
	FilesUnchanged   int
	FilesCloned      int
	FilesPatched     int
	FilesDownloaded  int
}

type countingReader struct {
	r io.Reader
	n atomic.Int64
}

func (cr *countingReader) Read(p []byte) (int, error) {
	n, err := cr.r.Read(p)
	cr.n.Add(int64(n))
	return n, err
}

func defaultSafeHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 5 * time.Minute,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("zd http: too many redirects")
			}
			if len(via) > 0 && via[0].URL.Scheme == "https" && req.URL.Scheme != "https" {
				return errors.New("zd http: refused https to http downgrade redirect")
			}
			return nil
		},
	}
}

// appendURLSuffix appends suffix to the URL path component while preserving any presigned query string.
func appendURLSuffix(rawURL, suffix string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", ErrInvalidEndpoint
	}
	u.Path += suffix
	if u.RawPath != "" {
		u.RawPath += suffix
	}
	return u.String(), nil
}

// joinBaseURLPath appends slash-separated relPath onto baseURL's path component while preserving query parameters.
func joinBaseURLPath(baseURL, relPath string) (string, error) {
	u, err := url.Parse(baseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", ErrInvalidEndpoint
	}
	basePath := strings.TrimRight(u.Path, "/")
	rawBase := strings.TrimRight(u.RawPath, "/")
	if rawBase == "" {
		rawBase = basePath
	}
	parts := strings.Split(relPath, "/")
	escaped := make([]string, len(parts))
	for i, p := range parts {
		escaped[i] = url.PathEscape(p)
	}
	u.Path = basePath + "/" + strings.Join(parts, "/")
	u.RawPath = rawBase + "/" + strings.Join(escaped, "/")
	return u.String(), nil
}

func BuildHTTPFileIndex(data []byte, opts ...Option) ([]byte, error) {
	cfg := applyOptions(opts)
	if int64(len(data)) > cfg.maxMemory {
		return nil, ErrLimitExceeded
	}
	bits := targetCDCBitsForSize(uint64(len(data)))
	spans := splitFastCDC(data, bits)
	fullSHA := sha256.Sum256(data)
	crc := crc32c(data)

	var raw []byte
	raw = append(raw, httpFileIdxMagic...)
	raw = putUvar(raw, uint64(len(data)))
	var c4 [4]byte
	binary.LittleEndian.PutUint32(c4[:], crc)
	raw = append(raw, c4[:]...)
	raw = append(raw, fullSHA[:]...)
	raw = append(raw, uint8(bits))
	raw = putUvar(raw, uint64(len(spans)))
	for _, sp := range spans {
		raw = putUvar(raw, uint64(sp.len))
		raw = append(raw, sp.digest[:]...)
	}

	comp := compressStream(raw, cfg.level, false, false, cfg.workers)
	out := make([]byte, 0, 12+len(comp))
	out = append(out, httpFileIdxMagic...)
	out = putUvar(out, uint64(len(raw)))
	out = append(out, comp...)
	return out, nil
}

func SyncHTTPFile(remoteFileURL, localPath string, opts ...Option) (HTTPStats, error) {
	cfg := applyOptions(opts)
	client := cfg.httpClient
	if client == nil {
		client = defaultSafeHTTPClient()
	}
	ctx := cfg.ctx
	if ctx == nil {
		ctx = context.Background()
	}

	var stats HTTPStats
	idxURL, err := appendURLSuffix(remoteFileURL, HTTPFileIdxExt)
	if err != nil {
		return stats, err
	}
	idxBytes, err := httpGetFull(ctx, client, idxURL, cfg.maxMemory)
	if err != nil {
		return stats, err
	}
	stats.IndexBytes = int64(len(idxBytes))

	if len(idxBytes) < len(httpFileIdxMagic)+2 || string(idxBytes[:len(httpFileIdxMagic)]) != httpFileIdxMagic {
		return stats, ErrCorrupt
	}
	rawIdxLenU, p, ok := readUvar(idxBytes, len(httpFileIdxMagic))
	if !ok {
		return stats, ErrCorrupt
	}
	if rawIdxLenU > uint64(cfg.maxMemory) {
		return stats, ErrLimitExceeded
	}
	rawIdx, endP, err := decompressStream(idxBytes[p:], 0, int(rawIdxLenU), cfg.maxMemory, cfg.workers)
	if err != nil {
		return stats, err
	}
	if endP != len(idxBytes)-p || len(rawIdx) < len(httpFileIdxMagic) || string(rawIdx[:len(httpFileIdxMagic)]) != httpFileIdxMagic {
		return stats, ErrCorrupt
	}

	rp := len(httpFileIdxMagic)
	fSizeU, rp, ok := readUvar(rawIdx, rp)
	if !ok || rp+37 > len(rawIdx) {
		return stats, ErrCorrupt
	}
	if fSizeU > uint64(cfg.maxMemory) {
		return stats, ErrLimitExceeded
	}
	fSize := int(fSizeU)
	expCRC := binary.LittleEndian.Uint32(rawIdx[rp : rp+4])
	var expSHA [32]byte
	copy(expSHA[:], rawIdx[rp+4:rp+36])
	bits := uint(rawIdx[rp+36])
	rp += 37
	if bits < 8 || bits > 20 {
		return stats, ErrCorrupt
	}
	nChunksU, rp, ok := readUvar(rawIdx, rp)
	if !ok || nChunksU > 1<<20 || nChunksU > uint64((len(rawIdx)-rp)/17+1) {
		return stats, ErrCorrupt
	}

	type remoteChunk struct {
		off    int
		len    int
		digest [16]byte
	}
	rChunks := make([]remoteChunk, int(nChunksU))
	curOff := 0
	for i := range rChunks {
		cLenU, rp2, okL := readUvar(rawIdx, rp)
		if !okL || cLenU == 0 || cLenU > uint64(fSize-curOff) || rp2+16 > len(rawIdx) {
			return stats, ErrCorrupt
		}
		var dg [16]byte
		copy(dg[:], rawIdx[rp2:rp2+16])
		rp = rp2 + 16
		rChunks[i] = remoteChunk{off: curOff, len: int(cLenU), digest: dg}
		curOff += int(cLenU)
	}
	if rp != len(rawIdx) || curOff != fSize {
		return stats, ErrCorrupt
	}

	existingPerm := fs.FileMode(0o644)
	if st, err := os.Lstat(localPath); err == nil && st.Mode().IsRegular() {
		existingPerm = st.Mode().Perm()
	}

	oldBytes, _ := os.ReadFile(localPath)
	if len(oldBytes) == fSize && crc32c(oldBytes) == expCRC && sha256.Sum256(oldBytes) == expSHA {
		stats.LocalReusedBytes = int64(fSize)
		stats.FilesUnchanged = 1
		stats.TotalHTTPBytes = stats.IndexBytes
		return stats, nil
	}

	type localChunkKey struct {
		len    int
		digest [16]byte
	}
	localMap := make(map[localChunkKey]int)
	if len(oldBytes) > 0 {
		for _, sp := range splitFastCDC(oldBytes, bits) {
			k := localChunkKey{len: sp.len, digest: sp.digest}
			if _, exists := localMap[k]; !exists {
				localMap[k] = sp.off
			}
		}
	}

	out := make([]byte, fSize)
	var missing []httpByteRange
	for _, rc := range rChunks {
		if lOff, hit := localMap[localChunkKey{len: rc.len, digest: rc.digest}]; hit {
			copy(out[rc.off:rc.off+rc.len], oldBytes[lOff:lOff+rc.len])
			stats.LocalReusedBytes += int64(rc.len)
		} else {
			if len(missing) > 0 && rc.off-missing[len(missing)-1].end <= 2048 {
				missing[len(missing)-1].end = rc.off + rc.len
			} else {
				missing = append(missing, httpByteRange{start: rc.off, end: rc.off + rc.len})
			}
		}
	}

	if len(missing) > 0 {
		rangeBytes, reqCnt, err := fetchRangesGeneric(ctx, client, remoteFileURL, out, missing, cfg.workers, cfg.maxMemory)
		if err != nil {
			return stats, err
		}
		stats.RangeBytes = rangeBytes
		stats.RangeRequests = reqCnt
		if stats.LocalReusedBytes > 0 {
			stats.FilesPatched = 1
		} else {
			stats.FilesDownloaded = 1
		}
	} else if fSize > 0 {
		stats.FilesCloned = 1
	}

	if crc32c(out) != expCRC || sha256.Sum256(out) != expSHA {
		return stats, ErrChecksum
	}

	parentDir := filepath.Dir(localPath)
	if err := os.MkdirAll(parentDir, 0o755); err != nil {
		return stats, err
	}
	root, err := os.OpenRoot(parentDir)
	if err != nil {
		return stats, err
	}
	defer root.Close()

	baseName := filepath.Base(localPath)
	if !validateRelPath(baseName) {
		return stats, ErrInvalidEndpoint
	}
	if err := writeFileInRoot(root, baseName, out, existingPerm, time.Now().UTC().Unix()); err != nil {
		return stats, err
	}
	stats.TotalHTTPBytes = stats.IndexBytes + stats.RangeBytes
	return stats, nil
}

func BuildHTTPDirIndex(pubDir string, opts ...Option) ([]byte, error) {
	cfg := applyOptions(opts)
	entries, err := scanTree(pubDir, true, cfg)
	if err != nil {
		return nil, err
	}

	type perFileChunks struct {
		bits  uint8
		spans []cdcSpan
	}
	chunks := make([]perFileChunks, len(entries))

	var wg sync.WaitGroup
	nW := min(cfg.workers, max(1, len(entries)))
	ch := make(chan int, len(entries))
	for i := range entries {
		if entries[i].Path == HTTPManifestName {
			continue
		}
		if !entries[i].Mode.IsDir() && entries[i].Size > 0 {
			ch <- i
		}
	}
	close(ch)
	wg.Add(nW)
	for range nW {
		go func() {
			defer wg.Done()
			for idx := range ch {
				b := targetCDCBitsForSize(entries[idx].Size)
				chunks[idx] = perFileChunks{
					bits:  uint8(b),
					spans: splitFastCDC(entries[idx].Data, b),
				}
			}
		}()
	}
	wg.Wait()

	validCount := 0
	for i := range entries {
		if entries[i].Path != HTTPManifestName {
			validCount++
		}
	}

	var raw []byte
	raw = append(raw, httpDirIdxMagic...)
	raw = putUvar(raw, uint64(validCount))
	for i := range entries {
		e := &entries[i]
		if e.Path == HTTPManifestName {
			continue
		}
		raw = putUvar(raw, uint64(len(e.Path)))
		raw = append(raw, e.Path...)
		raw = putUvar(raw, uint64(e.Mode))
		raw = putUvar(raw, zigZagEncode(e.ModTime))
		if e.Mode.IsDir() {
			continue
		}
		raw = putUvar(raw, e.Size)
		var c4 [4]byte
		binary.LittleEndian.PutUint32(c4[:], e.CRC32)
		raw = append(raw, c4[:]...)
		raw = append(raw, e.Digest[:]...)
		if e.Size > 0 {
			raw = append(raw, chunks[i].bits)
			raw = putUvar(raw, uint64(len(chunks[i].spans)))
			for _, sp := range chunks[i].spans {
				raw = putUvar(raw, uint64(sp.len))
				raw = append(raw, sp.digest[:]...)
			}
		}
	}

	comp := compressStream(raw, cfg.level, true, false, cfg.workers)
	out := make([]byte, 0, 12+len(comp))
	out = append(out, httpDirIdxMagic...)
	out = putUvar(out, uint64(len(raw)))
	out = append(out, comp...)
	return out, nil
}

type httpByteRange struct {
	start int
	end   int
}

func SyncHTTPDir(baseURL, localDstDir string, opts ...Option) (HTTPStats, error) {
	cfg := applyOptions(opts)
	client := cfg.httpClient
	if client == nil {
		client = defaultSafeHTTPClient()
	}
	ctx := cfg.ctx
	if ctx == nil {
		ctx = context.Background()
	}

	var stats HTTPStats
	manURL, err := joinBaseURLPath(baseURL, HTTPManifestName)
	if err != nil {
		return stats, err
	}
	if err := os.MkdirAll(localDstDir, 0o755); err != nil {
		return stats, err
	}

	var localEntries []TreeEntry
	var localErr error
	var scanWG sync.WaitGroup
	scanWG.Add(1)
	go func() {
		defer scanWG.Done()
		localEntries, localErr = scanTree(localDstDir, true, cfg)
	}()

	manBytes, err := httpGetFull(ctx, client, manURL, cfg.maxMemory)
	scanWG.Wait()
	if err != nil {
		return stats, err
	}
	if localErr != nil {
		return stats, localErr
	}
	stats.IndexBytes = int64(len(manBytes))

	if len(manBytes) < len(httpDirIdxMagic)+2 || string(manBytes[:len(httpDirIdxMagic)]) != httpDirIdxMagic {
		return stats, ErrCorrupt
	}
	rawLenU, p, ok := readUvar(manBytes, len(httpDirIdxMagic))
	if !ok {
		return stats, ErrCorrupt
	}
	if rawLenU > uint64(cfg.maxMemory) {
		return stats, ErrLimitExceeded
	}
	raw, endP, err := decompressStream(manBytes[p:], 0, int(rawLenU), cfg.maxMemory, cfg.workers)
	if err != nil {
		return stats, err
	}
	if endP != len(manBytes)-p || len(raw) < len(httpDirIdxMagic) || string(raw[:len(httpDirIdxMagic)]) != httpDirIdxMagic {
		return stats, ErrCorrupt
	}

	type rChunk struct {
		off    int
		len    int
		digest [16]byte
	}
	type remoteEntry struct {
		path    string
		mode    fs.FileMode
		modTime int64
		size    int
		crc     uint32
		digest  [16]byte
		bits    uint
		chunks  []rChunk
	}

	rp := len(httpDirIdxMagic)
	nEntU, rp, ok := readUvar(raw, rp)
	if !ok || nEntU > 1<<20 || nEntU > uint64(len(raw)-rp) {
		return stats, ErrCorrupt
	}
	if int64(nEntU)*128 > cfg.maxMemory {
		return stats, ErrLimitExceeded
	}

	remotes := make([]remoteEntry, int(nEntU))
	var totExpected uint64
	maxExpected := uint64(cfg.maxMemory) * 2
	pathValidator := newPathOrderValidator(int(nEntU))

	for i := range remotes {
		pLenU, rp2, okP := readUvar(raw, rp)
		if !okP || pLenU == 0 || pLenU > 4096 || pLenU > uint64(len(raw)-rp2) {
			return stats, ErrCorrupt
		}
		relP := string(raw[rp2 : rp2+int(pLenU)])
		rp = rp2 + int(pLenU)
		modeU, rp3, okM := readUvar(raw, rp)
		modZ, rp4, okT := readUvar(raw, rp3)
		if !okM || !okT {
			return stats, ErrCorrupt
		}
		rp = rp4
		mode := fs.FileMode(modeU)
		if !pathValidator.Add(relP, mode.IsDir()) {
			return stats, ErrCorrupt
		}
		re := remoteEntry{
			path:    relP,
			mode:    mode,
			modTime: zigZagDecode(modZ),
		}
		if re.mode.IsDir() {
			remotes[i] = re
			continue
		}
		szU, rp5, okS := readUvar(raw, rp)
		if !okS || rp5+20 > len(raw) {
			return stats, ErrCorrupt
		}
		if szU > uint64(cfg.maxMemory) || totExpected > maxExpected-szU {
			return stats, ErrLimitExceeded
		}
		re.size = int(szU)
		totExpected += szU
		re.crc = binary.LittleEndian.Uint32(raw[rp5 : rp5+4])
		copy(re.digest[:], raw[rp5+4:rp5+20])
		rp = rp5 + 20
		if re.size > 0 {
			if rp >= len(raw) {
				return stats, ErrCorrupt
			}
			re.bits = uint(raw[rp])
			rp++
			if re.bits < 8 || re.bits > 20 {
				return stats, ErrCorrupt
			}
			ncU, rp6, okN := readUvar(raw, rp)
			if !okN || ncU > 1<<20 || ncU > uint64((len(raw)-rp6)/17+1) {
				return stats, ErrCorrupt
			}
			rp = rp6
			re.chunks = make([]rChunk, int(ncU))
			off := 0
			for k := range re.chunks {
				cLenU, rp7, okL := readUvar(raw, rp)
				if !okL || cLenU == 0 || cLenU > uint64(re.size-off) || rp7+16 > len(raw) {
					return stats, ErrCorrupt
				}
				var dg [16]byte
				copy(dg[:], raw[rp7:rp7+16])
				rp = rp7 + 16
				re.chunks[k] = rChunk{off: off, len: int(cLenU), digest: dg}
				off += int(cLenU)
			}
			if off != re.size {
				return stats, ErrCorrupt
			}
		}
		remotes[i] = re
	}
	if rp != len(raw) {
		return stats, ErrCorrupt
	}

	byDigest := make(map[fileDigestKey]int, len(localEntries))
	byPath := make(map[string]int, len(localEntries))
	type chunkRef struct {
		fileIdx int
		off     int
		len     int
	}
	type chunkKey struct {
		len    int
		digest [16]byte
	}
	localChunks := make(map[chunkKey]chunkRef, len(localEntries)*4)

	neededBitsMap := make(map[uint]bool)
	for i := range localEntries {
		le := &localEntries[i]
		if le.Mode.IsDir() {
			continue
		}
		byPath[le.Path] = i
		if le.Size > 0 {
			k := fileDigestKey{size: le.Size, crc: le.CRC32, digest: le.Digest}
			if _, ok := byDigest[k]; !ok {
				byDigest[k] = i
			}
		}
	}
	for i := range remotes {
		re := &remotes[i]
		if re.mode.IsDir() || re.size == 0 {
			continue
		}
		if _, ok := byDigest[fileDigestKey{size: uint64(re.size), crc: re.crc, digest: re.digest}]; !ok {
			neededBitsMap[re.bits] = true
		}
	}
	if len(neededBitsMap) > 0 {
		// Deterministic sorted list of needed FastCDC bit widths (at most 3 widths: 10, 12, 13).
		sortedBits := make([]uint, 0, len(neededBitsMap))
		for b := range neededBitsMap {
			sortedBits = append(sortedBits, b)
		}
		slices.Sort(sortedBits)
		// Cap distinct bit widths indexed per local file to <= 3 so untrusted manifests cannot trigger 13x re-chunking.
		if len(sortedBits) > 3 {
			sortedBits = sortedBits[:3]
		}
		for i := range localEntries {
			le := &localEntries[i]
			if le.Mode.IsDir() || le.Size == 0 {
				continue
			}
			defB := targetCDCBitsForSize(le.Size)
			if neededBitsMap[defB] {
				for _, sp := range splitFastCDC(le.Data, defB) {
					ck := chunkKey{len: sp.len, digest: sp.digest}
					if _, exists := localChunks[ck]; !exists {
						localChunks[ck] = chunkRef{fileIdx: i, off: sp.off, len: sp.len}
					}
				}
			} else {
				for _, b := range sortedBits {
					for _, sp := range splitFastCDC(le.Data, b) {
						ck := chunkKey{len: sp.len, digest: sp.digest}
						if _, exists := localChunks[ck]; !exists {
							localChunks[ck] = chunkRef{fileIdx: i, off: sp.off, len: sp.len}
						}
					}
				}
			}
		}
	}

	dstRoot, err := os.OpenRoot(localDstDir)
	if err != nil {
		return stats, err
	}
	defer dstRoot.Close()

	wantDirs := make(map[string]bool, len(remotes))
	wantFiles := make(map[string]bool, len(remotes))
	for i := range remotes {
		if remotes[i].mode.IsDir() {
			wantDirs[remotes[i].path] = true
		} else {
			wantFiles[remotes[i].path] = true
		}
	}
	if err := pruneDestinationRoot(dstRoot, wantDirs, wantFiles, cfg.deleteDst); err != nil {
		return stats, err
	}

	var dirList []remoteEntry
	var workIdxs []int
	for i := range remotes {
		re := &remotes[i]
		if re.mode.IsDir() {
			if err := mkdirAllInRoot(dstRoot, re.path); err != nil {
				return stats, err
			}
			dirList = append(dirList, *re)
			continue
		}
		if li, okP := byPath[re.path]; okP && !localEntries[li].Mode.IsDir() && int(localEntries[li].Size) == re.size &&
			localEntries[li].CRC32 == re.crc && localEntries[li].Digest == re.digest &&
			localEntries[li].Mode.Perm() == re.mode.Perm() {
			stats.FilesUnchanged++
			stats.LocalReusedBytes += int64(re.size)
			continue
		}
		workIdxs = append(workIdxs, i)
	}

	var rangeBytesAtomic, reusedAtomic atomic.Int64
	var rangeReqAtomic, clonedAtomic, patchedAtomic, dlAtomic atomic.Int64
	var activeMem atomic.Int64
	var syncFE firstErr

	syncOneFile := func(rIdx int) {
		re := &remotes[rIdx]
		if re.size == 0 {
			if err := writeFileInRoot(dstRoot, re.path, nil, re.mode, re.modTime); err != nil {
				syncFE.Set(err)
			}
			dlAtomic.Add(1)
			return
		}
		fk := fileDigestKey{size: uint64(re.size), crc: re.crc, digest: re.digest}
		if li, okD := byDigest[fk]; okD {
			if err := writeFileInRoot(dstRoot, re.path, localEntries[li].Data, re.mode, re.modTime); err != nil {
				syncFE.Set(err)
				return
			}
			clonedAtomic.Add(1)
			reusedAtomic.Add(int64(re.size))
			return
		}

		if activeMem.Add(int64(re.size)) > cfg.maxMemory {
			activeMem.Add(-int64(re.size))
			syncFE.Set(ErrLimitExceeded)
			return
		}
		defer activeMem.Add(-int64(re.size))

		out := make([]byte, re.size)
		var missing []httpByteRange
		var fileReused int64

		var extraLocal map[chunkKey]int
		if li, okP := byPath[re.path]; okP && !localEntries[li].Mode.IsDir() && localEntries[li].Size > 0 && targetCDCBitsForSize(localEntries[li].Size) != re.bits {
			extraLocal = make(map[chunkKey]int)
			for _, sp := range splitFastCDC(localEntries[li].Data, re.bits) {
				ck := chunkKey{len: sp.len, digest: sp.digest}
				if _, ex := extraLocal[ck]; !ex {
					extraLocal[ck] = sp.off
				}
			}
		}

		for _, rc := range re.chunks {
			ck := chunkKey{len: rc.len, digest: rc.digest}
			if cref, hit := localChunks[ck]; hit {
				copy(out[rc.off:rc.off+rc.len], localEntries[cref.fileIdx].Data[cref.off:cref.off+cref.len])
				fileReused += int64(rc.len)
				continue
			}
			if extraLocal != nil {
				if lOff, hit2 := extraLocal[ck]; hit2 {
					li := byPath[re.path]
					copy(out[rc.off:rc.off+rc.len], localEntries[li].Data[lOff:lOff+rc.len])
					fileReused += int64(rc.len)
					continue
				}
			}
			if len(missing) > 0 && rc.off-missing[len(missing)-1].end <= 2048 {
				missing[len(missing)-1].end = rc.off + rc.len
			} else {
				missing = append(missing, httpByteRange{start: rc.off, end: rc.off + rc.len})
			}
		}

		if len(missing) > 0 {
			fileURL, err := joinBaseURLPath(baseURL, re.path)
			if err != nil {
				syncFE.Set(err)
				return
			}
			rb, rq, err := fetchRangesGeneric(ctx, client, fileURL, out, missing, 2, cfg.maxMemory)
			if err != nil {
				syncFE.Set(err)
				return
			}
			rangeBytesAtomic.Add(rb)
			rangeReqAtomic.Add(int64(rq))
			if fileReused > 0 {
				patchedAtomic.Add(1)
			} else {
				dlAtomic.Add(1)
			}
		} else {
			clonedAtomic.Add(1)
		}
		reusedAtomic.Add(fileReused)

		if crc32c(out) != re.crc || digest128(out) != re.digest {
			syncFE.Set(ErrChecksum)
			return
		}
		if err := writeFileInRoot(dstRoot, re.path, out, re.mode, re.modTime); err != nil {
			syncFE.Set(err)
			return
		}
	}

	if len(workIdxs) > 0 {
		nW := min(max(1, min(cfg.workers, 8)), len(workIdxs))
		ch := make(chan int, len(workIdxs))
		for _, wi := range workIdxs {
			ch <- wi
		}
		close(ch)
		var wg sync.WaitGroup
		wg.Add(nW)
		for range nW {
			go func() {
				defer wg.Done()
				for wi := range ch {
					if !syncFE.Failed() {
						syncOneFile(wi)
					}
				}
			}()
		}
		wg.Wait()
		if err := syncFE.Err(); err != nil {
			return stats, err
		}
	}

	for i := len(dirList) - 1; i >= 0; i-- {
		nativeDir := filepath.FromSlash(dirList[i].path)
		if perm := dirList[i].mode.Perm(); perm != 0 {
			_ = dstRoot.Chmod(nativeDir, perm)
		}
		mt := time.Unix(dirList[i].modTime, 0).UTC()
		_ = dstRoot.Chtimes(nativeDir, mt, mt)
	}

	stats.RangeBytes = rangeBytesAtomic.Load()
	stats.RangeRequests = int(rangeReqAtomic.Load())
	stats.LocalReusedBytes += reusedAtomic.Load()
	stats.FilesCloned += int(clonedAtomic.Load())
	stats.FilesPatched += int(patchedAtomic.Load())
	stats.FilesDownloaded += int(dlAtomic.Load())
	stats.TotalHTTPBytes = stats.IndexBytes + stats.RangeBytes
	return stats, nil
}

func httpGetFull(ctx context.Context, client *http.Client, targetURL string, maxBytes int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("zd http GET %s: status %d", targetURL, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, ErrLimitExceeded
	}
	return data, nil
}

func validContentRange(cr string, start, endExcl, total int) bool {
	if cr == "" {
		return false
	}
	prefix := "bytes " + strconv.Itoa(start) + "-" + strconv.Itoa(endExcl-1) + "/"
	if !strings.HasPrefix(cr, prefix) {
		return false
	}
	tail := cr[len(prefix):]
	return tail == "*" || tail == strconv.Itoa(total)
}

func fetchRangesGeneric(ctx context.Context, client *http.Client, fileURL string, dst []byte, ranges []httpByteRange, workers int, maxMem int64) (int64, int, error) {
	if len(ranges) == 0 {
		return 0, 0, nil
	}
	if len(ranges) == 1 && ranges[0].start == 0 && ranges[0].end == len(dst) {
		b, err := httpGetFull(ctx, client, fileURL, maxMem)
		if err != nil {
			return 0, 0, err
		}
		if len(b) != len(dst) {
			return 0, 0, ErrCorrupt
		}
		copy(dst, b)
		return int64(len(b)), 1, nil
	}

	rangeCtx, cancelRanges := context.WithCancel(ctx)
	defer cancelRanges()

	var totalBytes atomic.Int64
	var reqCount atomic.Int64
	var claimedFull atomic.Bool
	var fullBody []byte
	var fe firstErr

	fetchOne := func(rg httpByteRange) {
		if claimedFull.Load() || fe.Failed() {
			return
		}
		need := rg.end - rg.start
		req, err := http.NewRequestWithContext(rangeCtx, http.MethodGet, fileURL, nil)
		if err != nil {
			fe.Set(err)
			return
		}
		req.Header.Set("Range", "bytes="+strconv.Itoa(rg.start)+"-"+strconv.Itoa(rg.end-1))
		resp, err := client.Do(req)
		if err != nil {
			if claimedFull.Load() && errors.Is(err, context.Canceled) {
				return
			}
			fe.Set(err)
			return
		}
		defer resp.Body.Close()

		switch resp.StatusCode {
		case http.StatusPartialContent:
			if !validContentRange(resp.Header.Get("Content-Range"), rg.start, rg.end, len(dst)) {
				fe.Set(ErrCorrupt)
				return
			}
			if resp.ContentLength >= 0 && resp.ContentLength != int64(need) {
				fe.Set(ErrCorrupt)
				return
			}
			buf := dst[rg.start:rg.end]
			n, rErr := io.ReadFull(resp.Body, buf)
			if rErr != nil || n != need {
				fe.Set(ErrCorrupt)
				return
			}
			// Verify exact EOF (no trailing extra bytes on 206 response).
			var extra [1]byte
			if en, eErr := resp.Body.Read(extra[:]); en > 0 || (eErr != nil && eErr != io.EOF) {
				fe.Set(ErrCorrupt)
				return
			}
			totalBytes.Add(int64(n))
			reqCount.Add(1)

		case http.StatusOK:
			// Server ignored Range and returned 200 OK: claim once, cancel sibling requests, and copy after wg.Wait()!
			if !claimedFull.CompareAndSwap(false, true) {
				return
			}
			if int64(len(dst)) > maxMem {
				fe.Set(ErrLimitExceeded)
				cancelRanges()
				return
			}
			body, rErr := io.ReadAll(io.LimitReader(resp.Body, int64(len(dst))+1))
			if rErr != nil || len(body) != len(dst) {
				fe.Set(ErrCorrupt)
				cancelRanges()
				return
			}
			fullBody = body
			totalBytes.Store(int64(len(body)))
			reqCount.Store(1)
			cancelRanges()

		default:
			fe.Set(fmt.Errorf("zd http Range %s: status %d", fileURL, resp.StatusCode))
		}
	}

	nW := min(max(1, min(workers, 8)), len(ranges))
	if nW == 1 {
		for _, rg := range ranges {
			if claimedFull.Load() || fe.Failed() {
				break
			}
			fetchOne(rg)
		}
	} else {
		ch := make(chan httpByteRange, len(ranges))
		for _, rg := range ranges {
			ch <- rg
		}
		close(ch)
		var wg sync.WaitGroup
		wg.Add(nW)
		for range nW {
			go func() {
				defer wg.Done()
				for rg := range ch {
					if claimedFull.Load() || fe.Failed() {
						return
					}
					fetchOne(rg)
				}
			}()
		}
		wg.Wait()
	}

	if err := fe.Err(); err != nil {
		return 0, 0, err
	}
	if fullBody != nil {
		copy(dst, fullBody)
	}
	return totalBytes.Load(), int(reqCount.Load()), nil
}
