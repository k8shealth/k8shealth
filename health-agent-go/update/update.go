// Package update replaces the running agent with a newer, signed build without restarting the container.
//
// The manager tells an agent (a response header on the normal callback) which version it should run. The agent
// streams that build from the manager to a file in /tmp (never into memory), checks its ed25519 signature against the
// public key compiled into this binary, runs it once with --selftest, and then exec()s it: same process id, so the
// container does not restart, and the old process's whole heap goes away. A build that is not signed by the
// k8shealth release key is never run, whoever serves it.
package update

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/fx/health-agent-go/config"
)

// ReleasePublicKey is the ed25519 public key (base64) the update builds must be signed with.
const ReleasePublicKey = "X6/cLDd6/ndSaMWwKxmPqg9yBUcYc+yJntrhb24zgzE="

const (
	maxBinaryBytes = 96 << 20
	selftestWait   = 15 * time.Second
	retryAfterFail = 10 * time.Minute
	// SelftestFlag makes a build print its version and exit; used to check a downloaded build runs here.
	SelftestFlag = "--selftest"
	// ImageBinary is the agent baked into the container image (see the Dockerfile). Updates never modify it, so
	// switching back to it is how an agent returns to the committed version.
	ImageBinary    = "/app/health-agent-go"
	imageCapPrefix = "image-version-"
)

var versionRe = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._-]{0,63}$`)

// StartedAt is when this process started; an in-place update exec()s a new process, so it starts over.
var StartedAt = time.Now()

var (
	mu          sync.Mutex
	running     bool
	failedVer   string
	failedUntil time.Time
)

// Capabilities announces to the manager that this agent can replace itself in place, and for which platform.
func Capabilities() []string {
	if Disabled() || runtime.GOOS == "windows" {
		return nil
	}
	caps := []string{"self-update-" + runtime.GOARCH}
	if v := ImageVersion(); v != "" {
		caps = append(caps, imageCapPrefix+v)
	}
	return caps
}

var (
	imageOnce sync.Once
	imageVer  string
)

// ImageVersion is the version of the agent baked into this container's image, learned once by running that binary
// with --selftest. Empty when it cannot be run (rolling back to it is then not offered).
func ImageVersion() string {
	imageOnce.Do(func() {
		if _, err := os.Stat(ImageBinary); err != nil {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, ImageBinary, SelftestFlag).Output()
		if err != nil {
			return
		}
		v := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(string(out)), "k8shealth-agent-ok "))
		if versionRe.MatchString(v) {
			imageVer = v
		}
	})
	return imageVer
}

// Dir is where downloaded builds live (the container's writable /tmp).
func Dir() string { return filepath.Join(os.TempDir(), "k8shealth-agent-update") }

// Message is what a build is signed over: bound to its version, platform and exact bytes.
func Message(version, arch, sha256hex string) []byte {
	return []byte("k8shealth-agent\n" + version + "\n" + arch + "\n" + sha256hex)
}

// Disabled reports whether the operator turned self-update off for this pod (HEALTH_AGENT_AUTOUPDATE=off).
func Disabled() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("HEALTH_AGENT_AUTOUPDATE")))
	return v == "off" || v == "false" || v == "0" || v == "no"
}

// Maybe starts an update in the background when the manager asked for a version other than the running one.
// It returns at once; on success the process is replaced and the old image simply stops existing.
func Maybe(baseURL, podName, current, wanted string) {
	wanted = strings.TrimSpace(wanted)
	if wanted == "" || wanted == current || Disabled() {
		return
	}
	mu.Lock()
	if running || (wanted == failedVer && time.Now().Before(failedUntil)) {
		mu.Unlock()
		return
	}
	running = true
	mu.Unlock()
	go func() {
		err := Apply(baseURL, podName, wanted)
		mu.Lock()
		running = false
		if err != nil {
			failedVer, failedUntil = wanted, time.Now().Add(retryAfterFail)
		}
		mu.Unlock()
		if err != nil {
			config.LogWarnf("agent self-update to %s failed (staying on %s): %v", wanted, current, err)
		}
	}()
}

// Apply downloads, verifies and starts version. It only returns when something went wrong.
func Apply(baseURL, podName, version string) error {
	if !versionRe.MatchString(version) {
		return errors.New("refusing an unsafe version string")
	}
	if iv := ImageVersion(); iv != "" && iv == version {
		// The committed version is already on disk in the image: nothing to download or verify.
		config.LogWarnf("agent self-update: returning to the image's own build %s in place (same container, no restart)", version)
		return replaceProcess(ImageBinary)
	}
	arch := runtime.GOARCH
	dir := Dir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	final := filepath.Join(dir, "agent-"+version)
	part := final + ".part"
	defer os.Remove(part)

	// Own client: the shared one has a 15 s timeout, too short for a few megabytes over a busy link.
	hc := &http.Client{Timeout: 5 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	q := url.Values{"version": {version}, "arch": {arch}, "pod": {podName}}
	resp, err := hc.Get(strings.TrimSuffix(baseURL, "/") + "/api/agent-update/download?" + q.Encode())
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("manager answered HTTP %d", resp.StatusCode)
	}
	wantSum := strings.ToLower(resp.Header.Get("X-Agent-Sha256"))
	sig, err := base64.StdEncoding.DecodeString(resp.Header.Get("X-Agent-Signature"))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("the build carries no valid signature")
	}

	f, err := os.OpenFile(part, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, maxBinaryBytes+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if n > maxBinaryBytes || n < 1<<20 {
		return fmt.Errorf("unexpected build size %d", n)
	}
	gotSum := hex.EncodeToString(h.Sum(nil))
	if gotSum != wantSum {
		return errors.New("checksum does not match what the manager announced")
	}
	pub, err := base64.StdEncoding.DecodeString(ReleasePublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return errors.New("this agent has no release key compiled in")
	}
	if !ed25519.Verify(pub, Message(version, arch, gotSum), sig) {
		return errors.New("signature is not from the k8shealth release key")
	}
	if err := os.Rename(part, final); err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), selftestWait)
	defer cancel()
	out, err := exec.CommandContext(ctx, final, SelftestFlag).Output()
	if err != nil {
		os.Remove(final)
		return fmt.Errorf("the new build does not start here: %v", err)
	}
	if strings.TrimSpace(string(out)) != "k8shealth-agent-ok "+version {
		os.Remove(final)
		return fmt.Errorf("the new build identifies as %q, not %s", strings.TrimSpace(string(out)), version)
	}
	config.LogWarnf("agent self-update: starting %s in place (same container, no restart)", version)
	err = replaceProcess(final)
	os.Remove(final)
	return err
}

// Cleanup removes older downloaded builds, keeping only the one that is running.
func Cleanup() {
	self, err := os.Executable()
	if err != nil {
		return
	}
	entries, err := os.ReadDir(Dir())
	if err != nil {
		return
	}
	for _, e := range entries {
		p := filepath.Join(Dir(), e.Name())
		if p != self {
			os.Remove(p)
		}
	}
}
