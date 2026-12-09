package update

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// serve answers the download endpoint with body, announcing sum and sig the way the manager does.
func serve(t *testing.T, body []byte, sum string, sig []byte) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Agent-Sha256", sum)
		w.Header().Set("X-Agent-Signature", base64.StdEncoding.EncodeToString(sig))
		_, _ = w.Write(body)
	}))
}

func blob() ([]byte, string) {
	b := make([]byte, 2<<20)
	_, _ = rand.Read(b)
	s := sha256.Sum256(b)
	return b, hex.EncodeToString(s[:])
}

func TestABuildSignedByAnotherKeyIsNeverRun(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	t.Setenv("TEMP", os.Getenv("TMPDIR"))
	b, sum := blob()
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	srv := serve(t, b, sum, ed25519.Sign(otherPriv, Message("9.9.9", "amd64", sum)))
	defer srv.Close()
	err := Apply(srv.URL, "pod", "9.9.9")
	if err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("want a signature error, got %v", err)
	}
	if _, statErr := os.Stat(Dir() + "/agent-9.9.9"); statErr == nil {
		t.Fatal("the unsigned build was left on disk as runnable")
	}
}

func TestAChecksumThatDoesNotMatchIsRefused(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	t.Setenv("TEMP", os.Getenv("TMPDIR"))
	b, _ := blob()
	srv := serve(t, b, strings.Repeat("0", 64), make([]byte, ed25519.SignatureSize))
	defer srv.Close()
	err := Apply(srv.URL, "pod", "1.2.3")
	if err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("want a checksum error, got %v", err)
	}
}

func TestAnUnsafeVersionNeverReachesTheFilesystem(t *testing.T) {
	for _, v := range []string{"../../etc/passwd", "1.0 && rm", "", "a/b"} {
		if err := Apply("http://127.0.0.1:1", "pod", v); err == nil || !strings.Contains(err.Error(), "unsafe") {
			t.Fatalf("version %q: want refusal, got %v", v, err)
		}
	}
}

func TestATooSmallBodyIsRefused(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	t.Setenv("TEMP", os.Getenv("TMPDIR"))
	srv := serve(t, []byte("<html>proxy error</html>"), "x", make([]byte, ed25519.SignatureSize))
	defer srv.Close()
	if err := Apply(srv.URL, "pod", "1.2.3"); err == nil || !strings.Contains(err.Error(), "size") {
		t.Fatalf("want a size error, got %v", err)
	}
}

func TestOptOutByEnvironment(t *testing.T) {
	t.Setenv("HEALTH_AGENT_AUTOUPDATE", "off")
	if !Disabled() {
		t.Fatal("HEALTH_AGENT_AUTOUPDATE=off must disable self-update")
	}
}

func TestNoImageBuildNoRollbackOffered(t *testing.T) {
	if _, err := os.Stat(ImageBinary); err == nil {
		t.Skip("an image build exists on this machine")
	}
	for _, c := range Capabilities() {
		if strings.HasPrefix(c, imageCapPrefix) {
			t.Fatalf("rollback offered without an image build: %s", c)
		}
	}
}
