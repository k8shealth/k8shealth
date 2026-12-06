package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// resetFailLog points the fail log at a fresh file in dir (the log is process-wide state).
func resetFailLog(t *testing.T, maxKB string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "fail.log")
	t.Setenv("HEALTH_AGENT_FAIL_LOG", p)
	t.Setenv("HEALTH_AGENT_FAIL_LOG_MAX_KB", maxKB)
	failLogMu.Lock()
	if failLogFile != nil {
		failLogFile.Close()
	}
	failLogFile, failLogOff, failLogSize, failLogMax = nil, false, 0, 1<<20
	failLogDups = map[string]*failDup{}
	failLogOnce = sync.Once{}
	failLogMu.Unlock()
	t.Cleanup(func() { // runs before the temp dir is removed: Windows will not delete an open file
		failLogMu.Lock()
		if failLogFile != nil {
			failLogFile.Close()
			failLogFile = nil
		}
		failLogMu.Unlock()
	})
	return p
}

func lines(t *testing.T, p string) []string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimRight(string(b), "\n"), "\n")
}

func TestFailLogWritesAnIdenticalLineOncePerWindow(t *testing.T) {
	p := resetFailLog(t, "1024")
	for i := 0; i < 1000; i++ {
		WriteFailLogf("ERROR Agent sync to %s: %v", "http://10.0.0.9:8082/api/sync", "context deadline exceeded")
	}
	WriteFailLogf("ERROR something else")
	got := lines(t, p)
	if len(got) != 2 {
		t.Fatalf("1000 identical failures + 1 other should be 2 lines, got %d", len(got))
	}
	// the window passes: the next identical line is written and says how many it covered
	failLogMu.Lock()
	failLogDups["ERROR Agent sync to http://10.0.0.9:8082/api/sync: context deadline exceeded"].last = time.Now().Add(-11 * time.Minute)
	failLogMu.Unlock()
	WriteFailLogf("ERROR Agent sync to %s: %v", "http://10.0.0.9:8082/api/sync", "context deadline exceeded")
	got = lines(t, p)
	if len(got) != 3 || !strings.Contains(got[2], "repeated 999 more times") {
		t.Fatalf("expected a third line that reports the 999 swallowed repeats, got %q", got)
	}
}

func TestFailLogNeverGrowsPastTwiceItsCap(t *testing.T) {
	p := resetFailLog(t, "16") // 16 KB
	for i := 0; i < 5000; i++ {
		WriteFailLogf("health FAIL check=%d detail=%s", i, strings.Repeat("x", 100)) // all different
	}
	cur, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	old, err := os.Stat(p + ".1")
	if err != nil {
		t.Fatalf("the full file should have been rotated to .1: %v", err)
	}
	if cur.Size() > 16<<10 || old.Size() > 16<<10 {
		t.Fatalf("each file must stay within the 16 KB cap, got %d and %d", cur.Size(), old.Size())
	}
	// the newest lines are the ones kept
	last := lines(t, p)
	if !strings.Contains(last[len(last)-1], fmt.Sprintf("check=%d ", 4999)) {
		t.Fatalf("newest line missing: %q", last[len(last)-1])
	}
}

func TestFailLogOffStillWritesNothing(t *testing.T) {
	resetFailLog(t, "1024")
	t.Setenv("HEALTH_AGENT_FAIL_LOG", "off")
	failLogOnce = sync.Once{}
	failLogOff = false
	WriteFailLogf("ERROR nothing is written")
	if !failLogOff {
		t.Fatal("the log should have switched itself off")
	}
}
