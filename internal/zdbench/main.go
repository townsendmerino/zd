package main

import (
	"bytes"
	"crypto/sha256"
	"flag"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/townsendmerino/zd"
)

type binRow struct {
	tool      string
	patchSize int
	diffDur   time.Duration
	patchDur  time.Duration
}

type syncRow struct {
	tool      string
	wireBytes int64
	syncDur   time.Duration
	notes     string
}

func main() {
	zzRepo := flag.String("zz-repo", "", "Optional local git repo with v0.1.0 and v0.2.0 tags for Workload 1")
	binOnly := flag.Bool("bin-only", false, "Run only single-file binary benchmarks")
	treeOnly := flag.Bool("tree-only", false, "Run only directory sync and bundle benchmarks")
	flag.Parse()

	fmt.Printf("zd Pareto Benchmark Suite — %s/%s (%d CPUs, SIMD=%v)\n",
		runtime.GOOS, runtime.GOARCH, runtime.NumCPU(), zd.SIMDEnabled())
	fmt.Println(strings.Repeat("=", 86))

	workDir, err := os.MkdirTemp("", "zdbench-*")
	must(err)
	defer os.RemoveAll(workDir)

	// -------------------------------------------------------------------------
	// WORKLOAD 1: Real Compiled ARM64 Go Binary Release Update
	// -------------------------------------------------------------------------
	v1BinSmall := filepath.Join(workDir, "cli_v1")
	v2BinSmall := filepath.Join(workDir, "cli_v2")
	if *zzRepo != "" {
		fmt.Println("\n[Preparing Workload 1: Building v0.1.0 and v0.2.0 ARM64 binaries from -zz-repo...]")
		buildGitRefBinary(*zzRepo, "v0.1.0", "./cmd/zz", v1BinSmall)
		buildGitRefBinary(*zzRepo, "v0.2.0", "./cmd/zz", v2BinSmall)
	} else {
		fmt.Println("\n[Preparing Workload 1: Building real ARM64 CLI release pair (v1 -> v2)...]")
		v1BinSmall, v2BinSmall = buildSmallRealCLIPair(workDir)
	}
	if !*treeOnly {
		runBinaryBenchmark("Workload 1: Real Compiled ARM64 CLI Upgrade (v1 -> v2)", v1BinSmall, v2BinSmall, workDir)
	}

	// -------------------------------------------------------------------------
	// WORKLOAD 2: Large Real ARM64 Go Toolchain Binary Update
	// -------------------------------------------------------------------------
	fmt.Println("\n[Preparing Workload 2: Building large real ARM64 Go multi-service binary v1 -> v2...]")
	v1BinLarge, v2BinLarge := buildLargeRealGoBinaryPair(workDir)
	if !*treeOnly {
		runBinaryBenchmark("Workload 2: Large ARM64 Server/Toolchain Binary Update (v1 -> v2)", v1BinLarge, v2BinLarge, workDir)
	}

	if *binOnly {
		return
	}
	// -------------------------------------------------------------------------
	// WORKLOAD 3: Real GOROOT/src Source Tree Point-Release & Package Refactor
	// -------------------------------------------------------------------------
	fmt.Println("\n[Preparing Workload 3: Real GOROOT/src tree update (edits + package move/rename + new files)...]")
	treeV1, treeV2, rawTreeBytes, fileCount := buildGoSrcReleasePair(workDir)
	fmt.Printf("Corpus: %d files, %.2f MB total\n", fileCount, float64(rawTreeBytes)/(1024*1024))
	runTreeSyncBenchmark("Workload 3A: Blind 2-Party Directory Wire Sync (GOROOT/src update)", treeV1, treeV2, rawTreeBytes, workDir)
	runDirBundleBenchmark("Workload 3B: Release Directory Delta Bundle (GOROOT/src update)", treeV1, treeV2, rawTreeBytes, workDir)

	// -------------------------------------------------------------------------
	// WORKLOAD 4: Mixed SDK Distribution Update (ARM64 Binaries + Docs/Source/Configs)
	// -------------------------------------------------------------------------
	fmt.Println("\n[Preparing Workload 4: Mixed SDK Release Directory (ARM64 binaries + source/config)...]")
	sdkV1, sdkV2, sdkBytes, sdkFiles := buildMixedSDKPair(workDir, v1BinSmall, v2BinSmall, v1BinLarge, v2BinLarge, treeV1, treeV2)
	fmt.Printf("Corpus: %d files, %.2f MB total\n", sdkFiles, float64(sdkBytes)/(1024*1024))
	runTreeSyncBenchmark("Workload 4A: Blind 2-Party Directory Wire Sync (Mixed SDK v1 -> v2)", sdkV1, sdkV2, sdkBytes, workDir)
	runDirBundleBenchmark("Workload 4B: Release Directory Delta Bundle (Mixed SDK v1 -> v2)", sdkV1, sdkV2, sdkBytes, workDir)
}

func buildGitRefBinary(repoDir, ref, pkg, outBin string) {
	srcDir, err := os.MkdirTemp("", "gitref-*")
	must(err)
	defer os.RemoveAll(srcDir)

	cmd := exec.Command("sh", "-c", fmt.Sprintf("git -C %q archive %q | tar -x -C %q", repoDir, ref, srcDir))
	cmd.Stderr = os.Stderr
	must(cmd.Run())

	bCmd := exec.Command("go", "build", "-o", outBin, pkg)
	bCmd.Dir = srcDir
	bCmd.Env = append(os.Environ(), "GOWORK=off", "CGO_ENABLED=0", "GOEXPERIMENT=simd")
	bCmd.Stderr = os.Stderr
	must(bCmd.Run())
}

func buildSmallRealCLIPair(workDir string) (string, string) {
	mk := func(tag, body string) string {
		dir := filepath.Join(workDir, "smallcli_"+tag)
		must(os.MkdirAll(dir, 0o755))
		must(os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module smallcli\n\ngo 1.27.5\n"), 0o644))
		src := `package main

import (
	"archive/tar"
	"compress/flate"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
)

var anchor = []any{tar.NewReader, flate.NewWriter, gzip.NewReader, sha256.Sum256, json.Marshal, url.Parse, filepath.WalkDir, regexp.Compile}
` + body
		must(os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o644))
		out := filepath.Join(workDir, "cli_"+tag)
		cmd := exec.Command("go", "build", "-o", out, ".")
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GOWORK=off", "CGO_ENABLED=0")
		cmd.Stderr = os.Stderr
		must(cmd.Run())
		return out
	}
	v1 := mk("v1", `func main() { flag.Parse(); if len(os.Args) > 99 { fmt.Println(len(anchor)) } }`)
	var sb strings.Builder
	for i := range 40 {
		fmt.Fprintf(&sb, "func cliCmdV2_%d(s string) string { return fmt.Sprintf(\"cmd-%d:%%s\", s) }\n", i, i)
	}
	sb.WriteString(`func main() { flag.Parse(); if len(os.Args) > 99 { fmt.Println(len(anchor), cliCmdV2_0("ok")) } }`)
	v2 := mk("v2", sb.String())
	return v1, v2
}

// buildLargeRealGoBinaryPair compiles two real ~20 MB ARM64 Mach-O binaries importing
// heavy stdlib packages (net/http, crypto/tls, go/types, debug/*, html/template, database/sql)
// simulating a real service/CLI point release with new endpoints, struct fields, and shifted symbols.
func buildLargeRealGoBinaryPair(workDir string) (string, string) {
	mkProj := func(tag string, extraCode string) string {
		dir := filepath.Join(workDir, "largeproj_"+tag)
		must(os.MkdirAll(dir, 0o755))
		must(os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module benchapp\n\ngo 1.27.5\n"), 0o644))
		base := `package main

import (
	"archive/tar"
	"archive/zip"
	"compress/bzip2"
	"compress/flate"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"debug/dwarf"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"encoding/asn1"
	"encoding/csv"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"fmt"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/printer"
	"go/types"
	"html/template"
	"image/gif"
	"image/jpeg"
	"image/png"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/http/pprof"
	"net/rpc"
	"os"
	"regexp"
	"runtime/debug"
	"text/tabwriter"
)

var keepRefs = []any{
	tar.NewReader, zip.NewReader, bzip2.NewReader, flate.NewReader, gzip.NewReader,
	ecdsa.GenerateKey, ed25519.GenerateKey, elliptic.P256, rsa.GenerateKey,
	tls.Server, x509.ParseCertificate, sql.Drivers,
	dwarf.New, elf.NewFile, macho.NewFile, pe.NewFile,
	asn1.Marshal, csv.NewReader, json.Marshal, pem.Decode, xml.Marshal,
	ast.Inspect, importer.Default, parser.ParseFile, printer.Fprint, types.CheckExpr,
	template.Must, gif.Decode, jpeg.Decode, png.Decode, big.NewInt,
	http.ListenAndServe, httptest.NewServer, pprof.Index, rpc.NewServer,
	regexp.Compile, debug.ReadBuildInfo, tabwriter.NewWriter,
}
` + extraCode + `
func main() {
	if len(os.Args) > 999 {
		fmt.Println(len(keepRefs), extraEntry())
	}
}
`
		must(os.WriteFile(filepath.Join(dir, "main.go"), []byte(base), 0o644))
		out := filepath.Join(workDir, "large_app_"+tag)
		bCmd := exec.Command("go", "build", "-o", out, ".")
		bCmd.Dir = dir
		bCmd.Env = append(os.Environ(), "GOWORK=off", "CGO_ENABLED=0")
		bCmd.Stderr = os.Stderr
		must(bCmd.Run())
		return out
	}

	v1Extra := `
func extraEntry() string {
	m := map[string]int{"alpha": 1, "beta": 2}
	b, _ := json.Marshal(m)
	return string(b)
}
`
	var sb strings.Builder
	sb.WriteString(`
type ReleaseConfigV2 struct {
	Endpoint string   ` + "`json:\"endpoint\" xml:\"endpoint\"`" + `
	Retries  int      ` + "`json:\"retries\" xml:\"retries\"`" + `
	Features []string ` + "`json:\"features\" xml:\"features\"`" + `
}

func extraEntry() string {
	cfg := ReleaseConfigV2{Endpoint: "https://api.example.com/v2", Retries: 5, Features: []string{"simd", "cdc", "exe"}}
	b, _ := json.MarshalIndent(cfg, "", "  ")
	x, _ := xml.Marshal(cfg)
	re := regexp.MustCompile("[a-z0-9_]+")
	_ = re.FindAllString(string(b), -1)
	mux := http.NewServeMux()
	mux.HandleFunc("/v2/healthz", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(b)
		_, _ = w.Write(x)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	return string(b) + srv.URL
}
`)
	for i := range 80 {
		fmt.Fprintf(&sb, "func helperHandlerV2_%d(x int) string { return fmt.Sprintf(\"v2-route-%d:%%d\", x*%d+17) }\n", i, i, i+3)
	}
	return mkProj("v1", v1Extra), mkProj("v2", sb.String())
}

func runBinaryBenchmark(title, oldPath, newPath, workDir string) {
	oldB, err := os.ReadFile(oldPath)
	must(err)
	newB, err := os.ReadFile(newPath)
	must(err)
	wantHash := sha256.Sum256(newB)

	fmt.Printf("\n### %s\n", title)
	fmt.Printf("Base: %.2f MB (%d B) -> Target: %.2f MB (%d B)\n\n",
		float64(len(oldB))/(1024*1024), len(oldB), float64(len(newB))/(1024*1024), len(newB))

	var rows []binRow

	// 1. zd (-1, -2, -3)
	for _, tc := range []struct {
		name string
		lvl  int
	}{
		{"zd -1 (Fast)", zd.LevelFast},
		{"zd -2 (Default)", zd.LevelDefault},
		{"zd -3 (Best)", zd.LevelBest},
	} {
		// Warmup once
		_, err := zd.Diff(nil, oldB, newB, zd.WithLevel(tc.lvl))
		must(err)

		reps := 3
		if tc.lvl == zd.LevelBest && len(newB) > 15<<20 {
			reps = 2
		}
		var dTimes, pTimes []time.Duration
		var patchBytes []byte
		for range reps {
			t0 := time.Now()
			p, err := zd.Diff(nil, oldB, newB, zd.WithLevel(tc.lvl))
			must(err)
			dTimes = append(dTimes, time.Since(t0))
			patchBytes = p

			t1 := time.Now()
			rest, err := zd.Patch(nil, oldB, p)
			must(err)
			pTimes = append(pTimes, time.Since(t1))
			if sha256.Sum256(rest) != wantHash {
				panic("zd SHA-256 mismatch!")
			}
		}
		rows = append(rows, binRow{
			tool:      tc.name,
			patchSize: len(patchBytes),
			diffDur:   medianDur(dTimes),
			patchDur:  medianDur(pTimes),
		})
	}

	// 2. zstd --patch-from (-3 and -19)
	for _, zLvl := range []string{"-3", "-19"} {
		pFile := filepath.Join(workDir, "patch_zstd"+zLvl+".zst")
		oFile := filepath.Join(workDir, "out_zstd"+zLvl)
		var dTimes, pTimes []time.Duration
		reps := 3
		if zLvl == "-19" && len(newB) > 10<<20 {
			reps = 1
		}
		for range reps {
			t0 := time.Now()
			c1 := exec.Command("zstd", "-q", "-f", zLvl, "-T0", "--long=27", "--patch-from="+oldPath, newPath, "-o", pFile)
			must(c1.Run())
			dTimes = append(dTimes, time.Since(t0))

			t1 := time.Now()
			c2 := exec.Command("zstd", "-q", "-f", "-d", "--long=27", "--patch-from="+oldPath, pFile, "-o", oFile)
			must(c2.Run())
			pTimes = append(pTimes, time.Since(t1))
		}
		verifyFileHash(oFile, wantHash)
		st, err := os.Stat(pFile)
		must(err)
		rows = append(rows, binRow{
			tool:      "zstd --patch-from " + zLvl + " -T0",
			patchSize: int(st.Size()),
			diffDur:   medianDur(dTimes),
			patchDur:  medianDur(pTimes),
		})
	}

	// 3. xdelta3 (-1 and -9)
	for _, xLvl := range []string{"-1", "-9"} {
		pFile := filepath.Join(workDir, "patch_xd"+xLvl)
		oFile := filepath.Join(workDir, "out_xd"+xLvl)
		var dTimes, pTimes []time.Duration
		for range 3 {
			t0 := time.Now()
			c1 := exec.Command("xdelta3", "-f", xLvl, "-e", "-s", oldPath, newPath, pFile)
			must(c1.Run())
			dTimes = append(dTimes, time.Since(t0))

			t1 := time.Now()
			c2 := exec.Command("xdelta3", "-f", "-d", "-s", oldPath, pFile, oFile)
			must(c2.Run())
			pTimes = append(pTimes, time.Since(t1))
		}
		verifyFileHash(oFile, wantHash)
		st, err := os.Stat(pFile)
		must(err)
		rows = append(rows, binRow{
			tool:      "xdelta3 " + xLvl + " (C)",
			patchSize: int(st.Size()),
			diffDur:   medianDur(dTimes),
			patchDur:  medianDur(pTimes),
		})
	}

	// 4. bsdiff / bspatch (C)
	{
		pFile := filepath.Join(workDir, "patch_bsdiff")
		oFile := filepath.Join(workDir, "out_bsdiff")
		t0 := time.Now()
		must(exec.Command("bsdiff", oldPath, newPath, pFile).Run())
		dDur := time.Since(t0)

		t1 := time.Now()
		must(exec.Command("bspatch", oldPath, oFile, pFile).Run())
		pDur := time.Since(t1)

		verifyFileHash(oFile, wantHash)
		st, err := os.Stat(pFile)
		must(err)
		rows = append(rows, binRow{
			tool:      "bsdiff 4.3 / bspatch (C)",
			patchSize: int(st.Size()),
			diffDur:   dDur,
			patchDur:  pDur,
		})
	}

	fmt.Printf("| %-26s | %12s | %9s | %10s | %11s | %10s | %11s |\n",
		"Tool", "Patch Size", "% of New", "Diff Time", "Diff MB/s", "Patch Time", "Patch MB/s")
	fmt.Printf("|%s|%s:|%s:|%s:|%s:|%s:|%s:|\n",
		strings.Repeat("-", 28), strings.Repeat("-", 13), strings.Repeat("-", 10),
		strings.Repeat("-", 11), strings.Repeat("-", 12), strings.Repeat("-", 11), strings.Repeat("-", 12))
	mb := float64(len(newB)) / (1024 * 1024)
	for _, r := range rows {
		fmt.Printf("| %-26s | %9.2f KB | %8.2f%% | %8.1fms | %7.0f MB/s | %8.1fms | %7.0f MB/s |\n",
			r.tool,
			float64(r.patchSize)/1024.0,
			float64(r.patchSize)*100.0/float64(len(newB)),
			float64(r.diffDur.Microseconds())/1000.0,
			mb/r.diffDur.Seconds(),
			float64(r.patchDur.Microseconds())/1000.0,
			mb/r.patchDur.Seconds(),
		)
	}
}

func buildGoSrcReleasePair(workDir string) (string, string, int64, int) {
	goRootOut, err := exec.Command("go", "env", "GOROOT").Output()
	must(err)
	goSrc := filepath.Join(strings.TrimSpace(string(goRootOut)), "src")

	v1 := filepath.Join(workDir, "gosrc_v1")
	v2 := filepath.Join(workDir, "gosrc_v2")

	// Copy real Go stdlib packages (net, crypto, encoding, go, compress, archive, math, runtime, sync, slices)
	subdirs := []string{"net", "crypto", "encoding", "go", "compress", "archive", "math", "sync", "slices", "bytes", "strings", "io", "os", "bufio"}
	var allFiles []string
	var totalBytes int64
	var fileCount int

	for _, sd := range subdirs {
		srcSub := filepath.Join(goSrc, sd)
		_ = filepath.WalkDir(srcSub, func(p string, d fs.DirEntry, wErr error) error {
			if wErr != nil || d.IsDir() || !d.Type().IsRegular() {
				return nil
			}
			rel, err := filepath.Rel(goSrc, p)
			if err != nil {
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return nil
			}
			baseMT := time.Unix(1700000000, 0).UTC()
			for _, dstBase := range []string{v1, v2} {
				dstP := filepath.Join(dstBase, rel)
				must(os.MkdirAll(filepath.Dir(dstP), 0o755))
				must(os.WriteFile(dstP, b, 0o644))
				must(os.Chtimes(dstP, baseMT, baseMT))
			}
			allFiles = append(allFiles, rel)
			totalBytes += int64(len(b))
			fileCount++
			return nil
		})
	}
	slices.Sort(allFiles)
	rng := rand.New(rand.NewPCG(2027, 100))

	// Simulate realistic v1 -> v2 release changes on v2:
	// 1. Move/rename crypto/internal -> crypto/internal_v2 (~pure move + half with small edits!)
	movedCnt := 0
	for _, rel := range allFiles {
		if strings.HasPrefix(rel, filepath.Join("crypto", "subtle")) || strings.HasPrefix(rel, filepath.Join("encoding", "hex")) || strings.HasPrefix(rel, filepath.Join("compress", "lzw")) {
			oldP := filepath.Join(v2, rel)
			b, err := os.ReadFile(oldP)
			if err != nil {
				continue
			}
			must(os.Remove(oldP))
			newRel := filepath.Join("relocated_v2", rel)
			if movedCnt%3 == 0 {
				b = append([]byte("// Copyright 2027 Go Release v2 Refactor\n"), b...)
			}
			dstP := filepath.Join(v2, newRel)
			must(os.MkdirAll(filepath.Dir(dstP), 0o755))
			must(os.WriteFile(dstP, b, 0o644))
			movedCnt++
		}
	}

	// 2. Edit ~120 existing .go files across packages (inserting helper + middle edit)
	edited := 0
	for i := 0; i < len(allFiles) && edited < 120; i += max(1, len(allFiles)/130) {
		rel := allFiles[i]
		p := filepath.Join(v2, rel)
		b, err := os.ReadFile(p)
		if err != nil || len(b) < 512 || !strings.HasSuffix(rel, ".go") {
			continue
		}
		mid := len(b) / 2
		nl := bytes.IndexByte(b[mid:], '\n')
		if nl < 0 {
			continue
		}
		cut := mid + nl + 1
		patchSnippet := fmt.Sprintf("\n// v2.0 fast-path instrumentation hook #%d\nconst _v2HookTrace_%d = %d\n", edited, edited, rng.IntN(100000))
		nb := make([]byte, 0, len(b)+len(patchSnippet))
		nb = append(nb, b[:cut]...)
		nb = append(nb, patchSnippet...)
		nb = append(nb, b[cut:]...)
		must(os.WriteFile(p, nb, 0o644))
		edited++
	}

	// 3. Add 15 brand-new source files
	for k := range 15 {
		p := filepath.Join(v2, "net", "v2ext", fmt.Sprintf("feature_%02d.go", k))
		must(os.MkdirAll(filepath.Dir(p), 0o755))
		content := fmt.Sprintf("package v2ext\n\n// Feature %d added in release v2.0\nfunc HandleRoute%d(req string) string { return \"v2:\" + req }\n", k, k)
		must(os.WriteFile(p, bytes.Repeat([]byte(content), 40), 0o644))
	}

	return v1, v2, totalBytes, fileCount
}

func buildMixedSDKPair(workDir, sBin1, sBin2, lBin1, lBin2, srcV1, srcV2 string) (string, string, int64, int) {
	sdk1 := filepath.Join(workDir, "sdk_v1")
	sdk2 := filepath.Join(workDir, "sdk_v2")
	must(os.MkdirAll(filepath.Join(sdk1, "bin"), 0o755))
	must(os.MkdirAll(filepath.Join(sdk2, "bin"), 0o755))

	cpFile := func(src, dst string, mode os.FileMode) int64 {
		b, err := os.ReadFile(src)
		must(err)
		st, err := os.Stat(src)
		must(err)
		must(os.MkdirAll(filepath.Dir(dst), 0o755))
		must(os.WriteFile(dst, b, mode))
		mt := st.ModTime().UTC()
		must(os.Chtimes(dst, mt, mt))
		return int64(len(b))
	}

	var tot int64
	var cnt int
	// Binaries in SDK (zz + large_app + a renamed helper binary!)
	cpFile(sBin1, filepath.Join(sdk1, "bin", "zz"), 0o755)
	tot += cpFile(sBin2, filepath.Join(sdk2, "bin", "zz"), 0o755)
	cnt++

	cpFile(lBin1, filepath.Join(sdk1, "bin", "sdk-daemon"), 0o755)
	tot += cpFile(lBin2, filepath.Join(sdk2, "bin", "sdk-daemon"), 0o755)
	cnt++

	// Unchanged binary that was moved from bin/legacy-agent -> libexec/agent!
	cpFile(sBin1, filepath.Join(sdk1, "bin", "legacy-agent"), 0o755)
	tot += cpFile(sBin1, filepath.Join(sdk2, "libexec", "agent"), 0o755)
	cnt++

	// Include a subset of SDK headers/source files (net + crypto + relocated_v2)
	for _, basePair := range [][2]string{{srcV1, sdk1}, {srcV2, sdk2}} {
		srcRoot, dstRoot := basePair[0], basePair[1]
		for _, sub := range []string{"net", "crypto", "relocated_v2"} {
			sDir := filepath.Join(srcRoot, sub)
			_ = filepath.WalkDir(sDir, func(p string, d fs.DirEntry, wErr error) error {
				if wErr != nil || d.IsDir() || !d.Type().IsRegular() {
					return nil
				}
				rel, _ := filepath.Rel(srcRoot, p)
				sz := cpFile(p, filepath.Join(dstRoot, "src", rel), 0o644)
				if dstRoot == sdk2 {
					tot += sz
					cnt++
				}
				return nil
			})
		}
	}
	return sdk1, sdk2, tot, cnt
}

var rsyncSummaryRe = regexp.MustCompile(`sent\s+([0-9,]+)\s+bytes\s+received\s+([0-9,]+)\s+bytes`)

func parseRsyncBytes(out string) int64 {
	m := rsyncSummaryRe.FindStringSubmatch(out)
	if len(m) < 3 {
		return 0
	}
	s, _ := strconv.ParseInt(strings.ReplaceAll(m[1], ",", ""), 10, 64)
	r, _ := strconv.ParseInt(strings.ReplaceAll(m[2], ",", ""), 10, 64)
	return s + r
}

func cloneDirTree(src, dst string) {
	_ = os.RemoveAll(dst)
	_ = filepath.WalkDir(src, func(p string, d fs.DirEntry, wErr error) error {
		if wErr != nil {
			return wErr
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		if d.Type().IsRegular() {
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			info, err := d.Info()
			if err != nil {
				return err
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			if err := os.WriteFile(target, b, info.Mode().Perm()); err != nil {
				return err
			}
			mt := info.ModTime().UTC()
			return os.Chtimes(target, mt, mt)
		}
		return nil
	})
}

func runTreeSyncBenchmark(title, v1Dir, v2Dir string, totalBytes int64, workDir string) {
	fmt.Printf("\n### %s\n\n", title)
	var rows []syncRow
	dstScratch := filepath.Join(workDir, "sync_target")

	for _, tc := range []struct {
		name string
		lvl  int
	}{
		{"zd sync -1 (Fast)", zd.LevelFast},
		{"zd sync -2 (Default)", zd.LevelDefault},
		{"zd sync -3 (Best)", zd.LevelBest},
	} {
		var durs []time.Duration
		var lastSt zd.WireStats
		for range 3 {
			cloneDirTree(v1Dir, dstScratch)
			t0 := time.Now()
			st, err := zd.SyncWire(v2Dir, dstScratch, zd.WithLevel(tc.lvl), zd.WithDelete(true))
			must(err)
			durs = append(durs, time.Since(t0))
			lastSt = st
		}
		verifyTreesIdentical(v2Dir, dstScratch)
		rows = append(rows, syncRow{
			tool:      tc.name,
			wireBytes: lastSt.TotalWireBytes,
			syncDur:   medianDur(durs),
			notes:     fmt.Sprintf("tx=%.1fKB rx=%.1fKB cloned=%d patched=%d new=%d", float64(lastSt.TxBytes)/1024, float64(lastSt.RxBytes)/1024, lastSt.FilesCloned, lastSt.FilesPatched, lastSt.FilesNew),
		})
	}

	// Stateless HTTP Range directory sync (zsync-style static CDN server, 0 custom server process)
	{
		manifestBytes, err := zd.BuildHTTPDirIndex(v2Dir, zd.WithLevel(zd.LevelDefault))
		must(err)
		httpFS := http.FileServer(http.Dir(v2Dir))
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/"+zd.HTTPManifestName {
				w.Header().Set("Content-Type", "application/octet-stream")
				_, _ = w.Write(manifestBytes)
				return
			}
			httpFS.ServeHTTP(w, r)
		}))
		var durs []time.Duration
		var lastHTTP zd.HTTPStats
		for range 3 {
			cloneDirTree(v1Dir, dstScratch)
			t0 := time.Now()
			hst, err := zd.SyncHTTPDir(srv.URL, dstScratch, zd.WithDelete(true))
			must(err)
			durs = append(durs, time.Since(t0))
			lastHTTP = hst
		}
		srv.Close()
		verifyTreesIdentical(v2Dir, dstScratch)
		rows = append(rows, syncRow{
			tool:      "zd http-sync (stateless CDN)",
			wireBytes: lastHTTP.TotalHTTPBytes,
			syncDur:   medianDur(durs),
			notes:     fmt.Sprintf("idx=%.1fKB range=%.1fKB reqs=%d cloned=%d", float64(lastHTTP.IndexBytes)/1024, float64(lastHTTP.RangeBytes)/1024, lastHTTP.RangeRequests, lastHTTP.FilesCloned),
		})
	}

	// rsync baselines over zero-SSH local stdio pipe (rshPipe) so rsync activates its true
	// remote rolling-checksum delta protocol without SSH encryption overhead (100% apples-to-apples with zd.SyncWire).
	rshPipe := `sh -c 'shift; exec "$@"' sh`
	for _, tc := range []struct {
		name string
		args []string
		pipe bool
	}{
		{"rsync -az (pipe delta+zlib)", []string{"-a", "-z", "--del", "--stats", "-e", rshPipe}, true},
		{"rsync -a  (pipe delta raw)", []string{"-a", "--del", "--stats", "-e", rshPipe}, true},
		{"rsync -az -W (whole+zlib)", []string{"-a", "-z", "-W", "--del", "--stats", "-e", rshPipe}, true},
	} {
		var durs []time.Duration
		var wire int64
		for range 3 {
			cloneDirTree(v1Dir, dstScratch)
			args := append([]string{}, tc.args...)
			dstArg := dstScratch + "/"
			if tc.pipe {
				dstArg = "localhost:" + dstArg
			}
			args = append(args, v2Dir+"/", dstArg)
			t0 := time.Now()
			out, err := exec.Command("rsync", args...).CombinedOutput()
			if err != nil {
				fmt.Fprintf(os.Stderr, "rsync failed: %v\n%s\n", err, string(out))
				os.Exit(1)
			}
			durs = append(durs, time.Since(t0))
			wire = parseRsyncBytes(string(out))
		}
		verifyTreesIdentical(v2Dir, dstScratch)
		rows = append(rows, syncRow{
			tool:      tc.name,
			wireBytes: wire,
			syncDur:   medianDur(durs),
			notes:     "openrsync stdio pipe (0 SSH crypto)",
		})
	}

	fmt.Printf("| %-30s | %12s | %9s | %10s | %11s | %-44s |\n",
		"2-Party Sync Tool", "Wire Bytes", "% of Tree", "Wall Time", "Eff. MB/s", "Details")
	fmt.Printf("|%s|%s:|%s:|%s:|%s:|%s|\n",
		strings.Repeat("-", 32), strings.Repeat("-", 13), strings.Repeat("-", 10),
		strings.Repeat("-", 11), strings.Repeat("-", 12), strings.Repeat("-", 46))
	mb := float64(totalBytes) / (1024 * 1024)
	for _, r := range rows {
		fmt.Printf("| %-30s | %9.2f KB | %8.2f%% | %8.1fms | %7.0f MB/s | %-44s |\n",
			r.tool,
			float64(r.wireBytes)/1024.0,
			float64(r.wireBytes)*100.0/float64(totalBytes),
			float64(r.syncDur.Microseconds())/1000.0,
			mb/r.syncDur.Seconds(),
			r.notes,
		)
	}
}

func runDirBundleBenchmark(title, v1Dir, v2Dir string, totalBytes int64, workDir string) {
	fmt.Printf("\n### %s\n\n", title)
	var rows []binRow
	outDir := filepath.Join(workDir, "bundle_out")

	for _, tc := range []struct {
		name string
		lvl  int
	}{
		{"zd dir-diff -1 (Fast)", zd.LevelFast},
		{"zd dir-diff -2 (Default)", zd.LevelDefault},
		{"zd dir-diff -3 (Best)", zd.LevelBest},
	} {
		var dTimes, pTimes []time.Duration
		var patch []byte
		for range 3 {
			t0 := time.Now()
			p, err := zd.DiffDir(v1Dir, v2Dir, zd.WithLevel(tc.lvl))
			must(err)
			dTimes = append(dTimes, time.Since(t0))
			patch = p

			_ = os.RemoveAll(outDir)
			t1 := time.Now()
			must(zd.PatchDir(v1Dir, outDir, p))
			pTimes = append(pTimes, time.Since(t1))
		}
		verifyTreesIdentical(v2Dir, outDir)
		rows = append(rows, binRow{
			tool:      tc.name,
			patchSize: len(patch),
			diffDur:   medianDur(dTimes),
			patchDur:  medianDur(pTimes),
		})
	}

	// C Baselines for directory delta bundle: tar(v1), tar(v2) + zstd --patch-from (-3, -19) & xdelta3 (-1, -9)
	tar1 := filepath.Join(workDir, "v1.tar")
	tar2 := filepath.Join(workDir, "v2.tar")
	patchOutTar := filepath.Join(workDir, "out_v2.tar")

	// Pre-build v1.tar once (assuming publisher already has v1.tar, and timing tar(v2)+diff and patch+untar(v2) end-to-end!)
	must(exec.Command("tar", "-cf", tar1, "-C", v1Dir, ".").Run())

	for _, zLvl := range []string{"-3", "-19"} {
		pFile := filepath.Join(workDir, "dir_zstd"+zLvl+".zst")
		var dTimes, pTimes []time.Duration
		reps := 2
		if zLvl == "-19" {
			reps = 1
		}
		for range reps {
			t0 := time.Now()
			must(exec.Command("tar", "-cf", tar2, "-C", v2Dir, ".").Run())
			must(exec.Command("zstd", "-q", "-f", zLvl, "-T0", "--long=27", "--patch-from="+tar1, tar2, "-o", pFile).Run())
			dTimes = append(dTimes, time.Since(t0))

			_ = os.RemoveAll(outDir)
			must(os.MkdirAll(outDir, 0o755))
			t1 := time.Now()
			must(exec.Command("zstd", "-q", "-f", "-d", "--long=27", "--patch-from="+tar1, pFile, "-o", patchOutTar).Run())
			must(exec.Command("tar", "-xf", patchOutTar, "-C", outDir).Run())
			pTimes = append(pTimes, time.Since(t1))
		}
		st, err := os.Stat(pFile)
		must(err)
		rows = append(rows, binRow{
			tool:      "tar + zstd --patch-from " + zLvl,
			patchSize: int(st.Size()),
			diffDur:   medianDur(dTimes),
			patchDur:  medianDur(pTimes),
		})
	}

	for _, xLvl := range []string{"-1", "-9"} {
		pFile := filepath.Join(workDir, "dir_xd"+xLvl)
		var dTimes, pTimes []time.Duration
		for range 2 {
			t0 := time.Now()
			must(exec.Command("tar", "-cf", tar2, "-C", v2Dir, ".").Run())
			must(exec.Command("xdelta3", "-f", xLvl, "-e", "-s", tar1, tar2, pFile).Run())
			dTimes = append(dTimes, time.Since(t0))

			_ = os.RemoveAll(outDir)
			must(os.MkdirAll(outDir, 0o755))
			t1 := time.Now()
			must(exec.Command("xdelta3", "-f", "-d", "-s", tar1, pFile, patchOutTar).Run())
			must(exec.Command("tar", "-xf", patchOutTar, "-C", outDir).Run())
			pTimes = append(pTimes, time.Since(t1))
		}
		st, err := os.Stat(pFile)
		must(err)
		rows = append(rows, binRow{
			tool:      "tar + xdelta3 " + xLvl + " (C)",
			patchSize: int(st.Size()),
			diffDur:   medianDur(dTimes),
			patchDur:  medianDur(pTimes),
		})
	}

	fmt.Printf("| %-28s | %12s | %9s | %10s | %11s | %10s | %11s |\n",
		"Directory Bundle Tool", "Bundle Size", "% of New", "Diff Time", "Diff MB/s", "Patch Time", "Patch MB/s")
	fmt.Printf("|%s|%s:|%s:|%s:|%s:|%s:|%s:|\n",
		strings.Repeat("-", 30), strings.Repeat("-", 13), strings.Repeat("-", 10),
		strings.Repeat("-", 11), strings.Repeat("-", 12), strings.Repeat("-", 11), strings.Repeat("-", 12))
	mb := float64(totalBytes) / (1024 * 1024)
	for _, r := range rows {
		fmt.Printf("| %-28s | %9.2f KB | %8.2f%% | %8.1fms | %7.0f MB/s | %8.1fms | %7.0f MB/s |\n",
			r.tool,
			float64(r.patchSize)/1024.0,
			float64(r.patchSize)*100.0/float64(totalBytes),
			float64(r.diffDur.Microseconds())/1000.0,
			mb/r.diffDur.Seconds(),
			float64(r.patchDur.Microseconds())/1000.0,
			mb/r.patchDur.Seconds(),
		)
	}
}

func verifyFileHash(p string, want [32]byte) {
	b, err := os.ReadFile(p)
	must(err)
	if sha256.Sum256(b) != want {
		panic("SHA-256 mismatch on " + p)
	}
}

func verifyTreesIdentical(wantDir, gotDir string) {
	collect := func(root string) map[string][32]byte {
		m := make(map[string][32]byte)
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, wErr error) error {
			if wErr != nil {
				return wErr
			}
			if d.IsDir() || !d.Type().IsRegular() {
				return nil
			}
			rel, _ := filepath.Rel(root, p)
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			m[rel] = sha256.Sum256(b)
			return nil
		})
		must(err)
		return m
	}
	wMap := collect(wantDir)
	gMap := collect(gotDir)
	if len(wMap) != len(gMap) {
		panic(fmt.Sprintf("tree file count mismatch: want %d got %d", len(wMap), len(gMap)))
	}
	for k, wh := range wMap {
		gh, ok := gMap[k]
		if !ok || gh != wh {
			panic("tree content mismatch on " + k)
		}
	}
}

func medianDur(ds []time.Duration) time.Duration {
	cp := append([]time.Duration(nil), ds...)
	slices.Sort(cp)
	return cp[len(cp)/2]
}

func must(err error) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "zdbench error: %v\n", err)
		os.Exit(1)
	}
}
