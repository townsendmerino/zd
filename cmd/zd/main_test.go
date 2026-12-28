package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/townsendmerino/zd"
)

func TestUnsupportedHTTPSyncNamesTheProblem(t *testing.T) {
	local := zd.Endpoint{Kind: zd.EndpointLocal, Path: "./dist"}
	web := zd.Endpoint{Kind: zd.EndpointHTTP, Path: "https://cdn.example.com/dist/"}
	ssh := zd.Endpoint{Kind: zd.EndpointSSH, Host: "host", Path: "/srv"}
	for _, c := range []struct {
		src, dst zd.Endpoint
		want     string
	}{
		{local, web, "HTTP destination"},
		{web, web, "HTTP destination"},
		{ssh, web, "HTTP destination"},
		{web, ssh, `only be synced to a local path, not "host:/srv"`},
	} {
		err := unsupportedHTTPSync(c.src, c.dst)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v -> %v: got %v, want an error containing %q", c.src, c.dst, err, c.want)
		}
	}
}

// `zd sync ./dir https://host/path/` used to run a local sync into a directory tree literally
// named "https:/host/path" under the working directory and report success.
func TestSyncToHTTPDestinationFailsWithoutWritingLocally(t *testing.T) {
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "zd_bin")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	buildCmd := exec.Command("go", "build", "-o", bin, ".")
	buildCmd.Env = append(os.Environ(), "GOWORK=off")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	src := filepath.Join(tmp, "src")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "a.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	work := filepath.Join(tmp, "work")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "sync", src, "https://cdn.example.invalid/dist/")
	cmd.Dir = work
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Errorf("zd sync to an HTTP destination exited 0; output:\n%s", out)
	}
	if !strings.Contains(string(out), "HTTP destination") {
		t.Errorf("error does not explain the problem:\n%s", out)
	}
	if ents, _ := os.ReadDir(work); len(ents) != 0 {
		t.Errorf("zd sync wrote into the working directory: %v", ents)
	}
}
