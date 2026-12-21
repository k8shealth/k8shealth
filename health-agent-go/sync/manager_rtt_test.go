package sync

import (
	"net"
	"testing"
	"time"
)

func TestMedianRttMsRoundsUpAndNeverReadsZero(t *testing.T) {
	if got := medianRttMs(nil); got != 0 {
		t.Fatalf("no samples must read 0 (not measured), got %d", got)
	}
	if got := medianRttMs([]time.Duration{200 * time.Microsecond}); got != 1 {
		t.Fatalf("a sub-millisecond connect must read 1 ms, got %d", got)
	}
	got := medianRttMs([]time.Duration{90 * time.Millisecond, 2 * time.Millisecond, 3 * time.Millisecond})
	if got != 3 {
		t.Fatalf("one outlier must not move the median: got %d, want 3", got)
	}
	if got := medianRttMs([]time.Duration{1500 * time.Microsecond}); got != 2 {
		t.Fatalf("1.5 ms rounds up to 2, got %d", got)
	}
}

func TestMeasureTCPRttReadsConnectTimeOnly(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	got := measureTCPRtt("http://" + ln.Addr().String())
	if got < 1 || got > 100 {
		t.Fatalf("loopback connect should read 1..100 ms, got %d", got)
	}
}

func TestMeasureTCPRttReturnsZeroWhenUnreachableOrInvalid(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close() // nothing listens any more
	if got := measureTCPRtt("http://" + addr); got != 0 {
		t.Fatalf("refused connect must read 0, got %d", got)
	}
	if got := measureTCPRtt("://bad"); got != 0 {
		t.Fatalf("unparsable URL must read 0, got %d", got)
	}
}

func TestManagerRttAddressCachesResolutionAndPassesIPsThrough(t *testing.T) {
	if got := managerRttAddress("10.1.2.3"); got != "10.1.2.3" {
		t.Fatalf("an IP literal is used as is, got %q", got)
	}
	first := managerRttAddress("localhost")
	if first == "" {
		t.Skip("localhost does not resolve here")
	}
	managerRttResolved.mu.Lock()
	managerRttResolved.ip = "203.0.113.9" // sentinel: a cached entry must be returned without a new lookup
	managerRttResolved.mu.Unlock()
	if got := managerRttAddress("localhost"); got != "203.0.113.9" {
		t.Fatalf("a fresh cached entry must be reused, got %q", got)
	}
	managerRttForget()
	if got := managerRttAddress("localhost"); got == "203.0.113.9" || got == "" {
		t.Fatalf("after a failed dial the name must be resolved again, got %q", got)
	}
}
