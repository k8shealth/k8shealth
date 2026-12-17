package health

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fx/health-agent-go/config"
)

// referenceKeys is the scan as it was before the byte-level rewrite (strings.Fields per line, everything decoded
// first, filtered afterwards). The rewrite must find exactly the same connections.
func referenceKeys(paths []string, skipFrom int) map[connKey]struct{} {
	seen := make(map[connKey]struct{})
	for _, path := range paths {
		f, err := os.Open(path)
		if err != nil {
			continue
		}
		scanner := bufio.NewScanner(f)
		scanner.Scan() // header
		for scanner.Scan() {
			fields := strings.Fields(scanner.Text())
			if len(fields) < 4 || fields[3] != tcpStateEstablished {
				continue
			}
			isIPv6 := strings.HasSuffix(path, "tcp6")
			ip, remotePort, err := decodeHexAddr(fields[2], isIPv6)
			if err != nil || skipIP(ip) {
				continue
			}
			if skipFrom > 0 && remotePort >= skipFrom {
				continue
			}
			_, localPort, localErr := decodeHexAddr(fields[1], isIPv6)
			if localErr != nil {
				localPort = 0
			}
			seen[connKey{remote: fmt.Sprintf("%s:%d", ip, remotePort), localPort: normalizeLocalPort(localPort)}] = struct{}{}
		}
		f.Close()
	}
	return seen
}

func row(sl int, local, remote, st string) string {
	return fmt.Sprintf("%4d: %s %s %s 00000000:00000000 00:00000000 00000000     0        0 12345 1 0000000000000000 100 0 0 10 0", sl, local, remote, st)
}

func TestScanFindsExactlyWhatTheOldScanFound(t *testing.T) {
	const hdr = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode"
	v4 := []string{hdr,
		row(0, "0500000A:9C40", "0500000A:0CEA", "01"), // outbound to 10.0.0.5:3306 from an ephemeral port
		row(1, "0500000A:1F90", "0600000A:0CEA", "01"), // same kind, local port 8080 (inbound-looking)
		row(2, "0500000A:1F90", "0700000A:9C41", "01"), // remote port 40001: ephemeral, skipped
		row(3, "0100007F:9C40", "0100007F:0CEA", "01"), // loopback, skipped
		row(4, "0500000A:9C40", "FEA9A9A9:0050", "01"), // 169.254.169.254 link-local, skipped
		row(5, "0500000A:9C40", "0800000A:0CEA", "0A"), // LISTEN, skipped
		row(6, "0500000A:9C40", "0900000A:0CEA", "06"), // TIME_WAIT, skipped
		row(7, "0500000A:9C40", "0A00000A:01BB", "01"), // 10.0.0.10:443
		row(8, "0500000A:9C42", "0A00000A:01BB", "01"), // same remote, another ephemeral local port: one key
		"garbage",
		"   9: 0500000A:9C40",
		row(10, "0500000A:9C40", "0B00000A:ZZZZ", "01"), // unparsable port
		row(11, "0500000A:9C40", "0B00000A:7530", "01"), // 30000 exactly: skipped (>= skip range)
		row(12, "0500000A:9C40", "0B00000A:752F", "01"), // 29999: kept
	}
	v6 := []string{hdr,
		row(0, "00000000000000000000000001000000:9C40", "0000000000000000FFFF000022D8B85D:01BB", "01"), // v4-mapped 93.184.216.34:443
		row(1, "00000000000000000000000001000000:9C40", "000080FE000000000000000001000000:01BB", "01"),  // fe80::1 link-local
		row(2, "00000000000000000000000001000000:9C40", "00000000000000000000000001000000:01BB", "01"),  // ::1 loopback
		row(3, "00000000000000000000000001000000:9C40", "00000000000000000000000000000000:01BB", "01"),  // :: unspecified
		row(4, "00000000000000000000000001000000:1F90", "20010DB8000000000000000001000000:0050", "01"),  // 2001:db8::1:80
	}
	dir := t.TempDir()
	p4, p6 := filepath.Join(dir, "tcp"), filepath.Join(dir, "tcp6")
	// CRLF on one table and no trailing newline on the other: neither may change the result
	if err := os.WriteFile(p4, []byte(strings.Join(v4, "\r\n")+"\r\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p6, []byte(strings.Join(v6, "\n")), 0o644); err != nil {
		t.Fatal(err)
	}

	saved := procNetTCPFiles
	procNetTCPFiles = []string{p4, p6}
	defer func() { procNetTCPFiles = saved }()
	skipFrom := config.AgentSettings.GetConnSkipPortRangeFrom()

	s := NewConnectionScanner()
	s.scan()
	got := map[connKey]struct{}{}
	for k := range s.connections {
		got[k] = struct{}{}
	}
	want := referenceKeys(procNetTCPFiles, skipFrom)

	if len(want) == 0 {
		t.Fatal("reference found nothing: fixture is wrong")
	}
	for k := range want {
		if _, ok := got[k]; !ok {
			t.Errorf("missing %+v", k)
		}
	}
	for k := range got {
		if _, ok := want[k]; !ok {
			t.Errorf("unexpected %+v", k)
		}
	}
	// spot checks so the comparison cannot pass by both sides being wrong in the same way
	if _, ok := got[connKey{remote: "10.0.0.10:443", localPort: 0}]; !ok {
		t.Error("10.0.0.10:443 with an ephemeral local port should be kept once, local port normalised to 0")
	}
	if _, ok := got[connKey{remote: "10.0.0.6:3306", localPort: 8080}]; !ok {
		t.Error("a low local port must be kept as is")
	}
	for k := range got {
		if strings.HasPrefix(k.remote, "127.") || strings.HasPrefix(k.remote, "169.254.") || strings.HasPrefix(k.remote, "10.0.0.7:") {
			t.Errorf("must have been filtered: %+v", k)
		}
	}
}

// A pod with thousands of sockets whose remote ports are all ephemeral (every inbound client) must not allocate per line.
func TestScanOfEphemeralSocketsAllocatesAlmostNothing(t *testing.T) {
	const hdr = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode"
	lines := []string{hdr}
	for i := 0; i < 3000; i++ {
		lines = append(lines, row(i, "0500000A:1F90", fmt.Sprintf("%02X00000A:%04X", i%250+1, 32768+i%20000), "01"))
	}
	dir := t.TempDir()
	p4 := filepath.Join(dir, "tcp")
	if err := os.WriteFile(p4, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	saved := procNetTCPFiles
	procNetTCPFiles = []string{p4}
	defer func() { procNetTCPFiles = saved }()

	s := NewConnectionScanner()
	s.scan() // warm: reader and set are sized
	allocs := testing.AllocsPerRun(20, s.scan)
	if allocs > 50 {
		t.Errorf("scan of 3000 ephemeral sockets made %.0f allocations; want almost none (it was ~3 per line)", allocs)
	}
	if len(s.connections) != 0 {
		t.Errorf("ephemeral remote ports must not be kept, got %d", len(s.connections))
	}
}

// Sockets to well-known ports are the ones the scanner keeps; report what a scan of 3000 of them costs.
func TestScanOfKeptSocketsAllocations(t *testing.T) {
	const hdr = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode"
	lines := []string{hdr}
	for i := 0; i < 3000; i++ {
		lines = append(lines, row(i, "0500000A:9C40", fmt.Sprintf("%02X00000A:0CEA", i%250+1), "01"))
	}
	p4 := filepath.Join(t.TempDir(), "tcp")
	if err := os.WriteFile(p4, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	saved := procNetTCPFiles
	procNetTCPFiles = []string{p4}
	defer func() { procNetTCPFiles = saved }()
	s := NewConnectionScanner()
	s.scan()
	allocs := testing.AllocsPerRun(20, s.scan)
	t.Logf("ALLOCS_PER_SCAN_3000_KEPT=%.0f", allocs)
	if allocs > 15003 {
		t.Errorf("scan allocations rose: %.0f", allocs)
	}
}
