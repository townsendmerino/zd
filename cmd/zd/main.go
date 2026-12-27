// Command zd provides single-file binary diff/patch, solid directory delta bundles,
// SSH/pipe directory sync, and stateless HTTP Range sync with a >= 8 MiB read-only mmap fast path.
package main

import (
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"github.com/townsendmerino/zd"
)

var version = ""

func resolvedVersion() string {
	if version != "" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return "dev"
}

const cliMaxAllowedMem = int64(uint(math.MaxInt) >> 2)

func clampMaxMemoryMB(mb int64) int64 {
	if mb <= 0 {
		return min(2<<30, cliMaxAllowedMem)
	}
	if mb >= cliMaxAllowedMem>>20 {
		return cliMaxAllowedMem
	}
	return mb << 20
}

func readFileFast(path string, maxMem int64) ([]byte, func(), error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, func() {}, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, func() {}, err
	}
	if info.Mode().IsRegular() {
		sz := info.Size()
		if sz > maxMem {
			_ = f.Close()
			return nil, func() {}, zd.ErrLimitExceeded
		}
		if mapped, cleanup, ok := mmapReadOnly(f, sz); ok {
			_ = f.Close()
			return mapped, cleanup, nil
		}
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxMem+1))
	if err != nil {
		return nil, func() {}, err
	}
	if int64(len(data)) > maxMem {
		return nil, func() {}, zd.ErrLimitExceeded
	}
	return data, func() {}, nil
}

func writeFileAtomic(dstPath string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(dstPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	tmp := filepath.Join(dir, ".zd."+hex.EncodeToString(rnd[:])+".tmp")
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
	if err != nil {
		return err
	}
	_, wErr := f.Write(data)
	cErr := f.Close()
	if wErr != nil || cErr != nil {
		_ = os.Remove(tmp)
		if wErr != nil {
			return wErr
		}
		return cErr
	}
	if err := os.Rename(tmp, dstPath); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	if os.Args[1] == "--server" {
		runServerMode(os.Args[2:])
		return
	}

	cmd := os.Args[1]
	if cmd == "help" || cmd == "-h" || cmd == "--help" {
		usage()
		return
	}
	if cmd == "version" || cmd == "-V" || cmd == "--version" {
		fmt.Printf("zd %s (%s %s/%s, simd=%v)\n", resolvedVersion(), runtime.Version(), runtime.GOOS, runtime.GOARCH, zd.SIMDEnabled())
		return
	}

	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	fast := fs.Bool("1", false, "Fast level (-1)")
	def := fs.Bool("2", false, "Default level (-2)")
	best := fs.Bool("3", false, "Best level (-3)")
	workers := fs.Int("j", runtime.NumCPU(), "Worker goroutines")
	del := fs.Bool("delete", false, "Delete extraneous files in destination")
	rsh := fs.String("e", "ssh", "Remote shell command for SSH endpoints")
	remoteBin := fs.String("remote-path", "zd", "Remote zd binary path for SSH endpoints")
	maxMemMB := fs.Int64("max-memory-mb", 2048, "Maximum memory budget in MiB")
	quiet := fs.Bool("q", false, "Quiet output")
	_ = fs.Parse(os.Args[2:])

	level := zd.LevelDefault
	if *fast {
		level = zd.LevelFast
	}
	if *def {
		level = zd.LevelDefault
	}
	if *best {
		level = zd.LevelBest
	}
	maxMem := clampMaxMemoryMB(*maxMemMB)
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(50)
	}
	if os.Getenv("GOMEMLIMIT") == "" && maxMem > 0 && maxMem < math.MaxInt64/2 {
		debug.SetMemoryLimit(maxMem)
	}
	opts := []zd.Option{
		zd.WithLevel(level),
		zd.WithWorkers(*workers),
		zd.WithDelete(*del),
		zd.WithMaxMemory(maxMem),
		zd.WithRemoteShell(*rsh),
		zd.WithRemoteBinary(*remoteBin),
	}
	args := fs.Args()
	t0 := time.Now()

	switch cmd {
	case "diff":
		if len(args) != 3 {
			usage()
			os.Exit(2)
		}
		oldB, cleanOld, err := readFileFast(args[0], maxMem)
		must(err)
		newB, cleanNew, err := readFileFast(args[1], maxMem)
		if err != nil {
			cleanOld()
			must(err)
		}
		oldLen, newLen := len(oldB), len(newB)
		patch, err := zd.Diff(nil, oldB, newB, opts...)
		// Unmap inputs before writing output so in-place output paths work cleanly on Windows & Unix.
		cleanNew()
		cleanOld()
		must(err)
		must(writeFileAtomic(args[2], patch, 0o644))
		if !*quiet {
			fmt.Fprintf(os.Stderr, "diff: %d -> %d bytes, patch=%d bytes (%.2f%%) in %v\n",
				oldLen, newLen, len(patch), float64(len(patch))*100/float64(max(1, newLen)), time.Since(t0))
		}

	case "patch":
		if len(args) != 3 {
			usage()
			os.Exit(2)
		}
		perm := os.FileMode(0o644)
		if st, err := os.Stat(args[0]); err == nil {
			perm = st.Mode().Perm()
		}
		oldB, cleanOld, err := readFileFast(args[0], maxMem)
		must(err)
		patchB, cleanPatch, err := readFileFast(args[1], maxMem)
		if err != nil {
			cleanOld()
			must(err)
		}
		out, err := zd.Patch(nil, oldB, patchB, opts...)
		cleanPatch()
		cleanOld()
		must(err)
		must(writeFileAtomic(args[2], out, perm))
		if !*quiet {
			fmt.Fprintf(os.Stderr, "patch: restored %d bytes in %v\n", len(out), time.Since(t0))
		}

	case "dir-diff":
		if len(args) != 3 {
			usage()
			os.Exit(2)
		}
		patch, err := zd.DiffDir(args[0], args[1], opts...)
		must(err)
		must(writeFileAtomic(args[2], patch, 0o644))
		if !*quiet {
			fmt.Fprintf(os.Stderr, "dir-diff: patch=%d bytes in %v\n", len(patch), time.Since(t0))
		}

	case "dir-patch":
		if len(args) != 3 {
			usage()
			os.Exit(2)
		}
		patchB, cleanPatch, err := readFileFast(args[1], maxMem)
		must(err)
		err = zd.PatchDir(args[0], args[2], patchB, opts...)
		cleanPatch()
		must(err)
		if !*quiet {
			fmt.Fprintf(os.Stderr, "dir-patch: restored %s in %v\n", args[2], time.Since(t0))
		}

	case "http-index":
		if len(args) < 1 || len(args) > 2 {
			usage()
			os.Exit(2)
		}
		target := args[0]
		info, err := os.Stat(target)
		must(err)
		if info.IsDir() {
			outPath := filepath.Join(target, zd.HTTPManifestName)
			if len(args) == 2 {
				outPath = args[1]
			}
			idxBytes, err := zd.BuildHTTPDirIndex(target, opts...)
			must(err)
			must(writeFileAtomic(outPath, idxBytes, 0o644))
			if !*quiet {
				fmt.Fprintf(os.Stderr, "http-index: wrote directory manifest %s (%d bytes) in %v\n", outPath, len(idxBytes), time.Since(t0))
			}
		} else {
			outPath := target + zd.HTTPFileIdxExt
			if len(args) == 2 {
				outPath = args[1]
			}
			data, cleanData, err := readFileFast(target, maxMem)
			must(err)
			idxBytes, err := zd.BuildHTTPFileIndex(data, opts...)
			cleanData()
			must(err)
			must(writeFileAtomic(outPath, idxBytes, 0o644))
			if !*quiet {
				fmt.Fprintf(os.Stderr, "http-index: wrote file index %s (%d bytes) in %v\n", outPath, len(idxBytes), time.Since(t0))
			}
		}

	case "sync":
		if len(args) != 2 {
			usage()
			os.Exit(2)
		}
		srcEP, err := zd.ParseEndpoint(args[0])
		must(err)
		dstEP, err := zd.ParseEndpoint(args[1])
		must(err)

		switch {
		case srcEP.Kind == zd.EndpointHTTP && dstEP.Kind == zd.EndpointLocal:
			isDirSync := strings.HasSuffix(srcEP.Path, "/")
			if !isDirSync {
				if st, err := os.Stat(dstEP.Path); err == nil && st.IsDir() {
					isDirSync = true
				}
			}
			if isDirSync {
				hst, err := zd.SyncHTTPDir(srcEP.Path, dstEP.Path, opts...)
				must(err)
				if !*quiet {
					fmt.Fprintf(os.Stderr, "http-sync dir: http=%d B (idx=%d range=%d reqs=%d) reused_local=%d B unchanged=%d cloned=%d patched=%d dl=%d in %v\n",
						hst.TotalHTTPBytes, hst.IndexBytes, hst.RangeBytes, hst.RangeRequests, hst.LocalReusedBytes,
						hst.FilesUnchanged, hst.FilesCloned, hst.FilesPatched, hst.FilesDownloaded, time.Since(t0))
				}
			} else {
				hst, err := zd.SyncHTTPFile(srcEP.Path, dstEP.Path, opts...)
				must(err)
				if !*quiet {
					fmt.Fprintf(os.Stderr, "http-sync file: http=%d B (idx=%d range=%d reqs=%d) reused_local=%d B in %v\n",
						hst.TotalHTTPBytes, hst.IndexBytes, hst.RangeBytes, hst.RangeRequests, hst.LocalReusedBytes, time.Since(t0))
				}
			}

		case srcEP.Kind == zd.EndpointSSH || dstEP.Kind == zd.EndpointSSH:
			st, err := zd.SyncSSH(args[0], args[1], opts...)
			must(err)
			if !*quiet {
				fmt.Fprintf(os.Stderr, "ssh-sync: wire=%d B (tx=%d rx=%d) in %v\n",
					st.TotalWireBytes, st.TxBytes, st.RxBytes, time.Since(t0))
			}

		default:
			st, err := zd.SyncWire(srcEP.Path, dstEP.Path, opts...)
			must(err)
			if !*quiet {
				fmt.Fprintf(os.Stderr, "sync: wire=%d B (tx=%d rx=%d) unchanged=%d cloned=%d patched=%d new=%d in %v\n",
					st.TotalWireBytes, st.TxBytes, st.RxBytes, st.FilesUnchanged, st.FilesCloned, st.FilesPatched, st.FilesNew, time.Since(t0))
			}
		}

	default:
		usage()
		os.Exit(2)
	}
}

func runServerMode(args []string) {
	fs := flag.NewFlagSet("server", flag.ExitOnError)
	isRecv := fs.Bool("receiver", false, "Run receiver endpoint")
	isSend := fs.Bool("sender", false, "Run sender endpoint")
	fast := fs.Bool("1", false, "Fast")
	def := fs.Bool("2", false, "Default")
	best := fs.Bool("3", false, "Best")
	del := fs.Bool("delete", false, "Delete extraneous destination files")
	_ = fs.Parse(args)

	rem := fs.Args()
	if len(rem) != 1 || (*isRecv == *isSend) {
		fmt.Fprintln(os.Stderr, "zd --server: invalid server arguments")
		os.Exit(2)
	}
	level := zd.LevelDefault
	if *fast {
		level = zd.LevelFast
	}
	if *def {
		level = zd.LevelDefault
	}
	if *best {
		level = zd.LevelBest
	}
	opts := []zd.Option{zd.WithLevel(level), zd.WithDelete(*del)}
	if *isRecv {
		must(zd.RunReceiver(rem[0], os.Stdin, os.Stdout, opts...))
	} else {
		must(zd.RunSender(rem[0], os.Stdin, os.Stdout, nil, opts...))
	}
}

func must(err error) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "zd: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `zd %s — binary delta, solid directory patch, & remote sync (simd=%v)

Usage:
  zd diff       [-1|-2|-3] [-j N] <old_file> <new_file> <patch.zd>
  zd patch      [-j N]            <old_file> <patch.zd> <out_file>
  zd dir-diff   [-1|-2|-3] [-j N] <old_dir>  <new_dir>  <patch.zdd>
  zd dir-patch  [-j N] [--delete] <old_dir>  <patch.zdd> <out_dir>
  zd sync       [-1|-2|-3] [-j N] [--delete] [-e ssh] <src> <dst>
                (supports local paths, [user@]host:path over SSH, and http(s):// static Range sync)
  zd http-index [-1|-2|-3] [-j N] <file_or_dir> [out_index]
  zd version                      Print version, toolchain, and SIMD status
  zd help                         Show this help text
`, resolvedVersion(), zd.SIMDEnabled())
}
