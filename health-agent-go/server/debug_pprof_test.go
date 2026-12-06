package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestDebugRoutesAreOffUnlessTheFlagFileExists(t *testing.T) {
	t.Setenv("HEALTH_AGENT_LISTEN_ALL", "")
	saved := debugFlagFile
	defer func() { debugFlagFile = saved }()
	debugFlagFile = filepath.Join(t.TempDir(), "flag")

	mux := http.NewServeMux()
	registerDebugRoutes(mux)
	get := func(path, remote string) int {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.RemoteAddr = remote
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w.Code
	}
	for _, p := range []string{"/debug/memstats", "/debug/pprof/", "/debug/pprof/heap"} {
		if c := get(p, "127.0.0.1:1000"); c != http.StatusNotFound {
			t.Errorf("%s without the flag file: %d, want 404", p, c)
		}
	}
	if err := os.WriteFile(debugFlagFile, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/debug/memstats", "/debug/pprof/", "/debug/pprof/heap?debug=1"} {
		if c := get(p, "127.0.0.1:1000"); c != http.StatusOK {
			t.Errorf("%s with the flag file from loopback: %d, want 200", p, c)
		}
		if c := get(p, "10.42.1.9:1000"); c != http.StatusNotFound {
			t.Errorf("%s with the flag file from another pod: %d, want 404", p, c)
		}
	}
}
