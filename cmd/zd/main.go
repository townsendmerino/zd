// Command zd provides single-file binary diff/patch, solid directory delta bundles,
// SSH/pipe directory sync, and stateless HTTP Range sync with a >= 8 MiB read-only mmap fast path.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net/url"
	"os"
	"os/signal"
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

func writeFileAtomic(dstPath string, data []byte, perm os.FileMode, preservePerm bool) error {
	if st, err := os.Lstat(dstPath); err == nil && !st.Mode().IsRegular() {
		return fmt.Errorf("refusing to overwrite non-regular destination %q", dstPath)
	}
	dir := filepath.Dir(dstPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	tmp := filepath.Join(dir, ".zd."+hex.EncodeToString(rnd[:])+".tmp")
	openPerm := os.FileMode(0o666)
	if preservePerm {
		openPerm = perm
	}
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, openPerm)
	if err != nil {
		return err
	}
	_, wErr := f.Write(data)
	if wErr == nil && preservePerm {
		if f.Chmod(perm) != nil {
			_ = os.Chmod(tmp, perm)
		}
	}
	cErr := f.Close()
	if wErr != nil || cErr != nil {
		_ = os.Remove(tmp)
		if wErr != nil {
			return wErr
		}
		return cErr
	}
	if err := os.Rename(tmp, dstPath); err != nil {
		if st, sErr := os.Lstat(dstPath); sErr == nil && st.Mode().IsRegular() {
			_ = os.Chmod(dstPath, 0o644)
			if err2 := os.Rename(tmp, dstPath); err2 == nil {
				return nil
			}
		}
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func isValueFlag(arg string) bool {
	switch arg {
	case "-j", "--j", "-e", "--e", "-remote-path", "--remote-path", "-max-memory-mb", "--max-memory-mb":
		return true
	default:
		return false
	}
}

// hoistFlags reorders CLI arguments so flags placed after positional paths are still parsed
// by Go's flag.FlagSet while preserving "--" end-of-flags semantics.
func hoistFlags(rawArgs []string) (hoisted []string, hadDashDash bool) {
	var flagArgs, posArgs []string
	for i := 0; i < len(rawArgs); i++ {
		a := rawArgs[i]
		if a == "--" {
			hadDashDash = true
			posArgs = append(posArgs, rawArgs[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flagArgs = append(flagArgs, a)
			if !strings.Contains(a, "=") && isValueFlag(a) && i+1 < len(rawArgs) {
				i++
				flagArgs = append(flagArgs, rawArgs[i])
			}
		} else {
			posArgs = append(posArgs, a)
		}
	}
	out := make([]string, 0, len(flagArgs)+1+len(posArgs))
	out = append(out, flagArgs...)
	if hadDashDash {
		out = append(out, "--")
	}
	out = append(out, posArgs...)
	return out, hadDashDash
}

func resolveLevelFlags(fast, def, best bool) int {
	cnt := 0
	lvl := zd.LevelDefault
	if fast {
		cnt++
		lvl = zd.LevelFast
	}
	if def {
		cnt++
		lvl = zd.LevelDefault
	}
	if best {
		cnt++
		lvl = zd.LevelBest
	}
	if cnt > 1 {
		fmt.Fprintln(os.Stderr, "zd: specify at most one of -1, -2, or -3")
		os.Exit(2)
	}
	return lvl
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), notifySignals()...)
	defer stop()
	// Restore default OS signal termination immediately after the first Ctrl-C / SIGTERM cancels ctx.
	stopReset := context.AfterFunc(ctx, stop)
	defer stopReset()

	if os.Args[1] == "--server" {
		runServerMode(ctx, os.Args[2:])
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
	fs.Usage = usage
	fast := fs.Bool("1", false, "Fast level (-1)")
	def := fs.Bool("2", false, "Default level (-2)")
	best := fs.Bool("3", false, "Best level (-3)")
	workers := fs.Int("j", runtime.NumCPU(), "Worker goroutines")
	del := fs.Bool("delete", false, "Delete extraneous files in destination")
	strictPaths := fs.Bool("strict-paths", false, "Fail instead of skipping non-portable relative paths")
	rsh := fs.String("e", "ssh", "Remote shell command for SSH endpoints")
	remoteBin := fs.String("remote-path", "zd", "Remote zd binary path for SSH endpoints")
	maxMemMB := fs.Int64("max-memory-mb", 2048, "Maximum memory budget in MiB")
	quiet := fs.Bool("q", false, "Quiet output")

	normArgs, hadDashDash := hoistFlags(os.Args[2:])
	_ = fs.Parse(normArgs)

	level := resolveLevelFlags(*fast, *def, *best)
	maxMem := clampMaxMemoryMB(*maxMemMB)
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(50)
	}
	opts := []zd.Option{
		zd.WithLevel(level),
		zd.WithWorkers(*workers),
		zd.WithDelete(*del),
		zd.WithStrictPaths(*strictPaths),
		zd.WithMaxMemory(maxMem),
		zd.WithRemoteShell(*rsh),
		zd.WithRemoteBinary(*remoteBin),
		zd.WithContext(ctx),
	}
	if !*quiet {
		opts = append(opts, zd.WithWarningHandler(func(msg string) {
			fmt.Fprintln(os.Stderr, msg)
		}))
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
		must(ctx, err)
		newB, cleanNew, err := readFileFast(args[1], maxMem)
		if err != nil {
			cleanOld()
			must(ctx, err)
		}
		oldLen, newLen := len(oldB), len(newB)
		patch, err := zd.Diff(nil, oldB, newB, opts...)
		// Unmap inputs before writing output so in-place output paths work cleanly on Windows & Unix.
		cleanNew()
		cleanOld()
		must(ctx, err)
		must(ctx, writeFileAtomic(args[2], patch, 0o666, false))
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
		preservePerm := false
		if st, err := os.Stat(args[0]); err == nil {
			perm = st.Mode().Perm()
			preservePerm = true
		}
		oldB, cleanOld, err := readFileFast(args[0], maxMem)
		must(ctx, err)
		patchB, cleanPatch, err := readFileFast(args[1], maxMem)
		if err != nil {
			cleanOld()
			must(ctx, err)
		}
		out, err := zd.Patch(nil, oldB, patchB, opts...)
		cleanPatch()
		cleanOld()
		must(ctx, err)
		must(ctx, writeFileAtomic(args[2], out, perm, preservePerm))
		if !*quiet {
			fmt.Fprintf(os.Stderr, "patch: restored %d bytes in %v\n", len(out), time.Since(t0))
		}

	case "dir-diff":
		if len(args) != 3 {
			usage()
			os.Exit(2)
		}
		patch, err := zd.DiffDir(args[0], args[1], opts...)
		must(ctx, err)
		must(ctx, writeFileAtomic(args[2], patch, 0o666, false))
		if !*quiet {
			fmt.Fprintf(os.Stderr, "dir-diff: patch=%d bytes in %v\n", len(patch), time.Since(t0))
		}

	case "dir-patch":
		if len(args) != 3 {
			usage()
			os.Exit(2)
		}
		patchB, cleanPatch, err := readFileFast(args[1], maxMem)
		must(ctx, err)
		err = zd.PatchDir(args[0], args[2], patchB, opts...)
		cleanPatch()
		must(ctx, err)
		if !*quiet {
			fmt.Fprintf(os.Stderr, "dir-patch: restored %s in %v\n", args[2], time.Since(t0))
		}

	case "http-index":
		if len(args) < 1 || len(args) > 2 {
			usage()
			os.Exit(2)
		}
		if len(args) == 2 && !hadDashDash && strings.HasPrefix(args[1], "-") {
			fmt.Fprintf(os.Stderr, "zd http-index: output path %q begins with '-' (pass '--' before paths or use './%s')\n", args[1], args[1])
			os.Exit(2)
		}
		target := args[0]
		info, err := os.Stat(target)
		must(ctx, err)
		if info.IsDir() {
			outPath := filepath.Join(target, zd.HTTPManifestName)
			if len(args) == 2 {
				outPath = args[1]
			}
			idxBytes, err := zd.BuildHTTPDirIndex(target, opts...)
			must(ctx, err)
			must(ctx, writeFileAtomic(outPath, idxBytes, 0o666, false))
			if !*quiet {
				fmt.Fprintf(os.Stderr, "http-index: wrote directory manifest %s (%d bytes) in %v\n", outPath, len(idxBytes), time.Since(t0))
			}
		} else {
			outPath := target + zd.HTTPFileIdxExt
			if len(args) == 2 {
				outPath = args[1]
			}
			data, cleanData, err := readFileFast(target, maxMem)
			must(ctx, err)
			idxBytes, err := zd.BuildHTTPFileIndex(data, opts...)
			cleanData()
			must(ctx, err)
			must(ctx, writeFileAtomic(outPath, idxBytes, 0o666, false))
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
		must(ctx, err)
		dstEP, err := zd.ParseEndpoint(args[1])
		must(ctx, err)

		switch {
		case srcEP.Kind == zd.EndpointHTTP && dstEP.Kind == zd.EndpointLocal:
			isDirSync := strings.HasSuffix(srcEP.Path, "/")
			if !isDirSync {
				if u, uErr := url.Parse(srcEP.Path); uErr == nil && strings.HasSuffix(u.Path, "/") {
					isDirSync = true
				}
			}
			if !isDirSync {
				if st, err := os.Stat(dstEP.Path); err == nil && st.IsDir() {
					isDirSync = true
				}
			}
			if isDirSync {
				hst, err := zd.SyncHTTPDir(srcEP.Path, dstEP.Path, opts...)
				must(ctx, err)
				if !*quiet {
					fmt.Fprintf(os.Stderr, "http-sync dir: http=%d B (idx=%d range=%d reqs=%d) reused_local=%d B unchanged=%d cloned=%d patched=%d dl=%d in %v\n",
						hst.TotalHTTPBytes, hst.IndexBytes, hst.RangeBytes, hst.RangeRequests, hst.LocalReusedBytes,
						hst.FilesUnchanged, hst.FilesCloned, hst.FilesPatched, hst.FilesDownloaded, time.Since(t0))
				}
			} else {
				hst, err := zd.SyncHTTPFile(srcEP.Path, dstEP.Path, opts...)
				must(ctx, err)
				if !*quiet {
					fmt.Fprintf(os.Stderr, "http-sync file: http=%d B (idx=%d range=%d reqs=%d) reused_local=%d B in %v\n",
						hst.TotalHTTPBytes, hst.IndexBytes, hst.RangeBytes, hst.RangeRequests, hst.LocalReusedBytes, time.Since(t0))
				}
			}

		case srcEP.Kind == zd.EndpointHTTP || dstEP.Kind == zd.EndpointHTTP:
			must(ctx, unsupportedHTTPSync(srcEP, dstEP))

		case srcEP.Kind == zd.EndpointSSH || dstEP.Kind == zd.EndpointSSH:
			st, err := zd.SyncSSH(args[0], args[1], opts...)
			must(ctx, err)
			if !*quiet {
				fmt.Fprintf(os.Stderr, "ssh-sync: wire=%d B (tx=%d rx=%d) unchanged=%d cloned=%d patched=%d new=%d in %v\n",
					st.TotalWireBytes, st.TxBytes, st.RxBytes, st.FilesUnchanged, st.FilesCloned, st.FilesPatched, st.FilesNew, time.Since(t0))
			}

		default:
			st, err := zd.SyncWire(srcEP.Path, dstEP.Path, opts...)
			must(ctx, err)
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

func runServerMode(ctx context.Context, args []string) {
	fs := flag.NewFlagSet("server", flag.ExitOnError)
	isRecv := fs.Bool("receiver", false, "Run receiver endpoint")
	isSend := fs.Bool("sender", false, "Run sender endpoint")
	fast := fs.Bool("1", false, "Fast")
	def := fs.Bool("2", false, "Default")
	best := fs.Bool("3", false, "Best")
	del := fs.Bool("delete", false, "Delete extraneous destination files")
	strictPaths := fs.Bool("strict-paths", false, "Fail instead of skipping non-portable relative paths")
	maxMemMB := fs.Int64("max-memory-mb", 2048, "Maximum memory budget in MiB")
	normArgs, _ := hoistFlags(args)
	_ = fs.Parse(normArgs)

	rem := fs.Args()
	if len(rem) != 1 || (*isRecv == *isSend) {
		fmt.Fprintln(os.Stderr, "zd --server: invalid server arguments")
		os.Exit(2)
	}
	level := resolveLevelFlags(*fast, *def, *best)
	opts := []zd.Option{
		zd.WithLevel(level),
		zd.WithDelete(*del),
		zd.WithStrictPaths(*strictPaths),
		zd.WithMaxMemory(clampMaxMemoryMB(*maxMemMB)),
		zd.WithContext(ctx),
	}
	stopStdin := context.AfterFunc(ctx, func() { _ = os.Stdin.Close() })
	defer stopStdin()
	if *isRecv {
		must(ctx, zd.RunReceiver(rem[0], os.Stdin, os.Stdout, opts...))
	} else {
		must(ctx, zd.RunSender(rem[0], os.Stdin, os.Stdout, nil, opts...))
	}
}

// unsupportedHTTPSync explains why a sync with an HTTP endpoint cannot run. Only pulling from
// an HTTP source into a local path is supported; without this check any other combination fell
// through to a local sync that treated the URL as a relative directory name.
func unsupportedHTTPSync(src, dst zd.Endpoint) error {
	if dst.Kind == zd.EndpointHTTP {
		return fmt.Errorf("zd sync: cannot write to an HTTP destination %q (HTTP is a read-only source; publish with zd http-index and upload the files)", dst.Path)
	}
	dstLabel := dst.Path
	if dst.Kind == zd.EndpointSSH && dst.Host != "" {
		dstLabel = dst.Host + ":" + dst.Path
	}
	return fmt.Errorf("zd sync: an HTTP source can only be synced to a local path, not %q", dstLabel)
}

func must(ctx context.Context, err error) {
	if err != nil {
		if ctx != nil && ctx.Err() != nil && errors.Is(err, context.Canceled) {
			fmt.Fprintln(os.Stderr, "zd: interrupted")
			os.Exit(130)
		}
		msg := strings.TrimPrefix(err.Error(), "zd: ")
		fmt.Fprintf(os.Stderr, "zd: %s\n", msg)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `zd %s — binary delta, solid directory patch, & remote sync (simd=%v)

Usage:
  zd diff       [-1|-2|-3] [-j N] [--max-memory-mb M] [-q] <old_file> <new_file> <patch.zd>
  zd patch      [-j N] [--max-memory-mb M] [-q]            <old_file> <patch.zd> <out_file>
  zd dir-diff   [-1|-2|-3] [-j N] [--max-memory-mb M] [-q] <old_dir>  <new_dir>  <patch.zdd>
  zd dir-patch  [-j N] [--delete] [--max-memory-mb M] [-q] <old_dir>  <patch.zdd> <out_dir>
  zd sync       [-1|-2|-3] [-j N] [--delete] [-e rsh] [--remote-path bin] [--max-memory-mb M] [-q] <src> <dst>
                (supports local paths, [user@]host:path over SSH, and http(s):// static Range sync)
  zd http-index [-1|-2|-3] [-j N] [--max-memory-mb M] [-q] <file_or_dir> [out_index]
  zd version                                               Print version, toolchain, and SIMD status
  zd help                                                  Show this help text

Flags:
  -1, -2, -3           Compression & delta search level: Fast (-1), Default (-2), Best (-3)
  -j N                 Worker goroutines (default: NumCPU)
  --delete             Delete extraneous destination files/directories during dir-patch or sync
  --strict-paths       Fail instead of skipping non-portable relative paths during directory scans
  -e <rsh>             Remote shell command for SSH endpoints (default: "ssh")
  --remote-path <bin>  Remote zd executable path for SSH endpoints (default: "zd")
  --max-memory-mb <M>  Maximum single-buffer / tree payload budget in MiB (default: 2048)
  -q                   Suppress progress summary on stderr
`, resolvedVersion(), zd.SIMDEnabled())
}
