// OpenSSH remote transport for 2-party directory push and pull:
//   - Endpoint parser for local paths, [user@]host:path, bracketed IPv6, and HTTP(S) URLs
//   - POSIX shell-safe remote zd --server --receiver|--sender invocation with bounded stderr
package zd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ErrInvalidEndpoint indicates a malformed, empty, or shell-unsafe local, SSH, or HTTP endpoint specifier.
var ErrInvalidEndpoint = errors.New("zd: invalid or unsafe remote endpoint")

// EndpointKind classifies a parsed sync source or destination endpoint.
type EndpointKind uint8

const (
	// EndpointLocal identifies a local filesystem path.
	EndpointLocal EndpointKind = iota
	// EndpointSSH identifies an OpenSSH remote directory endpoint ([user@]host:path).
	EndpointSSH
	// EndpointHTTP identifies an HTTP or HTTPS URL endpoint.
	EndpointHTTP
)

// Endpoint holds a classified sync endpoint parsed by ParseEndpoint.
type Endpoint struct {
	Kind EndpointKind
	Host string
	Path string
}

// ParseEndpoint classifies spec as a local path, an SSH [user@]host:path (including bracketed IPv6
// [user@][2001:db8::1]:path; prefix local relative paths containing ':' with "./"), or an HTTP(S) URL.
func ParseEndpoint(spec string) (Endpoint, error) {
	if spec == "" || strings.ContainsRune(spec, 0) {
		return Endpoint{}, ErrInvalidEndpoint
	}
	low := strings.ToLower(spec)
	if strings.HasPrefix(low, "http://") {
		return Endpoint{Kind: EndpointHTTP, Path: "http://" + spec[len("http://"):]}, nil
	}
	if strings.HasPrefix(low, "https://") {
		return Endpoint{Kind: EndpointHTTP, Path: "https://" + spec[len("https://"):]}, nil
	}
	if schemeSep := strings.Index(spec, "://"); schemeSep >= 0 {
		firstSlash := strings.IndexByte(spec, '/')
		if firstSlash == schemeSep+1 {
			return Endpoint{}, ErrInvalidEndpoint
		}
	}
	if strings.HasPrefix(spec, "/") || strings.HasPrefix(spec, "./") || strings.HasPrefix(spec, "../") || spec == "." || spec == ".." {
		return Endpoint{Kind: EndpointLocal, Path: spec}, nil
	}
	if len(spec) >= 3 && ((spec[0] >= 'A' && spec[0] <= 'Z') || (spec[0] >= 'a' && spec[0] <= 'z')) &&
		spec[1] == ':' && (spec[2] == '\\' || (runtime.GOOS == "windows" && spec[2] == '/')) {
		return Endpoint{Kind: EndpointLocal, Path: spec}, nil
	}

	// Support bracketed IPv6 SSH targets: [::1]:/dir or user@[2001:db8::1]:/dir
	searchFrom := 0
	if lb := strings.IndexByte(spec, '['); lb >= 0 {
		slash := strings.IndexByte(spec, '/')
		if slash < 0 || lb < slash {
			rb := strings.IndexByte(spec[lb:], ']')
			if rb < 0 {
				return Endpoint{}, ErrInvalidEndpoint
			}
			searchFrom = lb + rb + 1
		}
	}

	relColon := strings.IndexByte(spec[searchFrom:], ':')
	slash := strings.IndexByte(spec, '/')
	if relColon >= 0 {
		colon := searchFrom + relColon
		if colon > 0 && (slash < 0 || colon < slash) {
			host := spec[:colon]
			rPath := spec[colon+1:]
			if rPath == "" || !isSafeSSHHost(host) {
				return Endpoint{}, ErrInvalidEndpoint
			}
			// Unwrap outer brackets for OpenSSH CLI invocation (`[::1]` -> `::1`, `user@[::1]` -> `user@::1`).
			host = unwrapIPv6Brackets(host)
			if !isSafeSSHHost(host) {
				return Endpoint{}, ErrInvalidEndpoint
			}
			return Endpoint{Kind: EndpointSSH, Host: host, Path: rPath}, nil
		}
	}
	return Endpoint{Kind: EndpointLocal, Path: spec}, nil
}

func unwrapIPv6Brackets(host string) string {
	at := strings.IndexByte(host, '@')
	userPrefix := ""
	addr := host
	if at >= 0 {
		userPrefix = host[:at+1]
		addr = host[at+1:]
	}
	if len(addr) >= 2 && addr[0] == '[' && addr[len(addr)-1] == ']' {
		return userPrefix + addr[1:len(addr)-1]
	}
	return host
}

func isSafeSSHHost(host string) bool {
	if host == "" || strings.HasPrefix(host, "-") {
		return false
	}
	if at := strings.IndexByte(host, '@'); at >= 0 {
		if at == 0 || at == len(host)-1 || strings.HasPrefix(host[at+1:], "-") || strings.IndexByte(host[at+1:], '@') >= 0 {
			return false
		}
	}
	for _, r := range host {
		if r <= 0x20 || r == 0x7F || r == '\'' || r == '"' || r == '`' || r == '$' || r == ';' || r == '&' || r == '|' {
			return false
		}
	}
	return true
}

// shellQuotePOSIX wraps s in single quotes for POSIX remote shells, rejecting control characters
// (including \x00, \n, \r) and escaping single quotes and '!' (for csh/tcsh safety).
// shellQuoteRemotePath quotes a remote path for the login shell, leaving a leading "~" or "~/"
// outside the quotes so that host:~/dir means the remote home directory, as it does for scp
// and rsync. Only the bare tilde is expanded: "~user" stays literal.
func shellQuoteRemotePath(p string) (string, error) {
	if p == "~" || p == "~/" {
		return "~/", nil
	}
	if rest, ok := strings.CutPrefix(p, "~/"); ok {
		q, err := shellQuotePOSIX(rest)
		if err != nil {
			return "", err
		}
		return "~/" + q, nil
	}
	return shellQuotePOSIX(p)
}

func shellQuotePOSIX(s string) (string, error) {
	if s == "" {
		return "", ErrInvalidEndpoint
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7F {
			return "", ErrInvalidEndpoint
		}
	}
	var b strings.Builder
	b.Grow(len(s) + 8)
	b.WriteByte('\'')
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\'':
			b.WriteString(`'\''`)
		case '!':
			b.WriteString(`'\!'`)
		default:
			b.WriteByte(s[i])
		}
	}
	b.WriteByte('\'')
	return b.String(), nil
}

// splitCommandArgs splits an -e rsh command string while preserving valid UTF-8 bytes and rejecting NULs.
func splitCommandArgs(cmd string) ([]string, error) {
	if strings.ContainsRune(cmd, 0) {
		return nil, ErrInvalidEndpoint
	}
	var args []string
	var cur strings.Builder
	inToken := false
	var quote byte
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			} else if c == '\\' && quote == '"' && i+1 < len(cmd) {
				i++
				cur.WriteByte(cmd[i])
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
			inToken = true
		case ' ', '\t':
			if inToken {
				args = append(args, cur.String())
				cur.Reset()
				inToken = false
			}
		default:
			cur.WriteByte(c)
			inToken = true
		}
	}
	if quote != 0 {
		return nil, ErrInvalidEndpoint
	}
	if inToken {
		args = append(args, cur.String())
	}
	if len(args) == 0 {
		return nil, ErrInvalidEndpoint
	}
	return args, nil
}

type boundedStderr struct {
	mu  sync.Mutex
	buf bytes.Buffer
	cap int
}

func (b *boundedStderr) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	rem := b.cap - b.buf.Len()
	if rem > 0 {
		take := min(len(p), rem)
		_, _ = b.buf.Write(p[:take])
	}
	return len(p), nil
}

func (b *boundedStderr) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// SyncSSH synchronizes a directory tree between a local path and an OpenSSH remote endpoint
// ([user@]host:path, push or pull) by invoking remote zd --server over ssh (or WithRemoteShell).
func SyncSSH(srcSpec, dstSpec string, opts ...Option) (WireStats, error) {
	cfg := applyOptions(opts)
	if err := cfg.ctxErr(); err != nil {
		return WireStats{}, err
	}
	srcEP, err := ParseEndpoint(srcSpec)
	if err != nil {
		return WireStats{}, err
	}
	dstEP, err := ParseEndpoint(dstSpec)
	if err != nil {
		return WireStats{}, err
	}
	if (srcEP.Kind == EndpointSSH) == (dstEP.Kind == EndpointSSH) ||
		srcEP.Kind == EndpointHTTP || dstEP.Kind == EndpointHTTP {
		return WireStats{}, ErrInvalidEndpoint
	}

	rsh := cfg.remoteShell
	if rsh == "" {
		rsh = "ssh"
	}
	rshArgs, err := splitCommandArgs(rsh)
	if err != nil {
		return WireStats{}, err
	}
	rBin := cfg.remoteBin
	if rBin == "" {
		rBin = "zd"
	}
	qBin, err := shellQuotePOSIX(rBin)
	if err != nil {
		return WireStats{}, err
	}

	push := (dstEP.Kind == EndpointSSH)
	var host, remotePath, localDir, roleFlag string
	if push {
		host = dstEP.Host
		remotePath = dstEP.Path
		localDir = srcEP.Path
		roleFlag = "--receiver"
		stSrc, sErr := os.Stat(localDir)
		if sErr != nil {
			return WireStats{}, sErr
		}
		if !stSrc.IsDir() {
			return WireStats{}, fmt.Errorf("zd: source %q is not a directory", localDir)
		}
	} else {
		host = srcEP.Host
		remotePath = srcEP.Path
		localDir = dstEP.Path
		roleFlag = "--sender"
	}
	qPath, err := shellQuoteRemotePath(remotePath)
	if err != nil {
		return WireStats{}, err
	}

	var remoteCmd strings.Builder
	remoteCmd.WriteString(qBin)
	remoteCmd.WriteString(" --server ")
	remoteCmd.WriteString(roleFlag)
	remoteCmd.WriteString(" -")
	remoteCmd.WriteString(strconv.Itoa(cfg.level))
	if cfg.deleteDst {
		remoteCmd.WriteString(" --delete")
	}
	if cfg.maxMemory != defaultMaxMemory {
		mb := max(1, (cfg.maxMemory+(1<<20)-1)>>20)
		remoteCmd.WriteString(" --max-memory-mb ")
		remoteCmd.WriteString(strconv.FormatInt(mb, 10))
	}
	remoteCmd.WriteString(" -- ")
	remoteCmd.WriteString(qPath)

	parentCtx := cfg.ctx
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	subCtx, cancel := context.WithCancel(parentCtx)
	defer cancel()

	fullArgs := append(append([]string{}, rshArgs[1:]...), "--", host, remoteCmd.String())
	cmd := exec.CommandContext(subCtx, rshArgs[0], fullArgs...)
	cmd.WaitDelay = 3 * time.Second
	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		return WireStats{}, err
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return WireStats{}, err
	}
	stderrBuf := &boundedStderr{cap: 64 << 10}
	cmd.Stderr = stderrBuf

	if err := cmd.Start(); err != nil {
		return WireStats{}, err
	}

	txCount := &countingWriter{w: stdinPipe}
	rxReader := &countingReader{r: stdoutPipe}

	var stats WireStats
	var protoErr error
	// The receiver's final ACK is what makes a sync succeed. Once it is in, a remote shell
	// that is slow to hang up is cut off after a grace period, and that is not a failure.
	var cutOffAfterAck atomic.Bool
	if push {
		protoErr = RunSender(localDir, rxReader, txCount, &stats, opts...)
	} else {
		protoErr = runReceiver(localDir, rxReader, txCount, &stats, cfg)
	}
	_ = stdinPipe.Close()
	if protoErr != nil {
		// Prevent pipe deadlock if remote child is blocked writing >64 KiB to stdoutPipe.
		_ = stdoutPipe.Close()
		cancel()
	} else {
		// Verify clean EOF from remote peer without hanging indefinitely if remote writes trailing bytes.
		eofDone := make(chan error, 1)
		go func() {
			var extra [1]byte
			n, rErr := stdoutPipe.Read(extra[:])
			if n > 0 {
				eofDone <- ErrCorrupt
				return
			}
			if rErr != nil && rErr != io.EOF {
				eofDone <- rErr
				return
			}
			eofDone <- nil
		}()
		select {
		case trailErr := <-eofDone:
			_ = stdoutPipe.Close()
			if trailErr != nil {
				protoErr = trailErr
				cancel()
			}
		case <-time.After(3 * time.Second):
			cutOffAfterAck.Store(true)
			_ = stdoutPipe.Close()
			cancel()
		case <-subCtx.Done():
			_ = stdoutPipe.Close()
			cancel()
		}
	}
	waitTimer := time.AfterFunc(3*time.Second, func() {
		if protoErr == nil {
			cutOffAfterAck.Store(true)
		}
		cancel()
	})
	waitErr := cmd.Wait()
	waitTimer.Stop()

	stats.TxBytes = txCount.n.Load()
	stats.RxBytes = rxReader.n.Load()
	stats.TotalWireBytes = stats.TxBytes + stats.RxBytes

	if ctxErr := cfg.ctxErr(); ctxErr != nil {
		return stats, ctxErr
	}
	if protoErr != nil {
		if msg := strings.TrimSpace(stderrBuf.String()); msg != "" {
			return stats, fmt.Errorf("%w (remote: %s)", protoErr, msg)
		}
		return stats, protoErr
	}
	if waitErr != nil && !cutOffAfterAck.Load() {
		return stats, fmt.Errorf("zd ssh transport: %w (%s)", waitErr, strings.TrimSpace(stderrBuf.String()))
	}
	return stats, nil
}
