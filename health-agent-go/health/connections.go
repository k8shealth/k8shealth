package health

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fx/health-agent-go/config"
	"github.com/fx/health-agent-go/models"
)

const (
	tcpStateEstablished = "01"
	connScanInterval    = time.Second
)

// connEntry tracks when a connection was first and last seen.
type connEntry struct {
	firstSeen time.Time
	lastSeen  time.Time
}

// ConnectionScanner reads /proc/net/tcp and /proc/net/tcp6 every second and
// accumulates a rolling-window union of all observed TCP connections.
// Filtering (port skip list, inbound detection) is now done server-side by the manager.
// No elevated privileges required — reads only the pod's own network namespace.
type ConnectionScanner struct {
	mu          sync.RWMutex
	connections map[connKey]*connEntry // key = (remote "ip:port", local port)
	software    *SoftwareScanner       // optional; see software_detect.go

	// Reused by every scan so the once-a-second pass over the kernel tables allocates next to nothing
	// (a pod with 2,400 sockets used to create ~1.3 MB of garbage per second just parsing them).
	rd   *bufio.Reader
	seen map[connKey]int32 // sockets per key in the current scan

	// Sockets per remote "ip:port" now and the highest over the last sockWindow minutes (see sockets.go).
	socks  map[string]*sockStat
	scanNo uint32
}

// NewConnectionScanner returns a new ConnectionScanner.
func NewConnectionScanner() *ConnectionScanner {
	return &ConnectionScanner{
		connections: make(map[connKey]*connEntry),
		rd:          bufio.NewReaderSize(nil, 32*1024),
		seen:        make(map[connKey]int32),
		socks:       make(map[string]*sockStat),
	}
}

// Run starts the 1-second scan loop. Call in a goroutine.
func (s *ConnectionScanner) Run() {
	for {
		s.scan()
		time.Sleep(connScanInterval)
	}
}

// ephemeralLocalPortFrom is the lowest local port treated as an ephemeral (client-side) port.
// Linux hands out 32768-60999 by default.
const ephemeralLocalPortFrom = 30000

// normalizeLocalPort collapses ephemeral local ports to 0.
//
// For an OUTBOUND connection the local port is a random ephemeral port that changes with every new
// connection. Using it in the map key meant each new connection to the same dependency (for example
// a DB or an HTTP API behind a pool or keep-alive churn) created a new entry that was kept for the
// whole 24 h TTL, and the whole set was copied and serialised on every manager callback. On busy pods
// that grew into tens of thousands of entries and showed up as steadily rising agent RAM.
//
// The manager only uses the local port to recognise INBOUND connections (a low server port,
// below conn_inbound_local_max, default 10000). An ephemeral local port is never inbound, and 0 is
// treated as "not inbound" too, so collapsing it does not change any classification.
func normalizeLocalPort(p int) int {
	if p >= ephemeralLocalPortFrom {
		return 0
	}
	return p
}

// procNetTCPFiles are the kernel tables read on every scan (a variable so tests can point them at fixtures).
var procNetTCPFiles = []string{"/proc/net/tcp", "/proc/net/tcp6"}

// connKey combines remote ip:port and local port into a map key.
type connKey struct {
	remote    string // "ip:port"
	localPort int
}

// scan reads the proc tcp files and updates the union set.
// Filtering (port skip list, inbound detection) is now done server-side by the manager,
// so the agent sends raw connections.  Only loopback / link-local IPs are still dropped
// here because they can never be valid external dependencies regardless of policy.
//
// The tables are parsed as bytes: the cheap tests (ESTABLISHED, remote port below the skip range) run first and
// a string is built only for the few sockets that survive them. On a pod whose remote ports are almost all
// ephemeral (every inbound client) that is nearly every line, so nearly nothing is allocated.
func (s *ConnectionScanner) scan() { s.scanAt(time.Now()) }

// scanAt is scan with the clock passed in (tests move it).
func (s *ConnectionScanner) scanAt(now time.Time) {
	clear(s.seen)
	skipFrom := config.AgentSettings.GetConnSkipPortRangeFrom()

	for _, path := range procNetTCPFiles {
		f, err := os.Open(path)
		if err != nil {
			continue // not available on Windows/local dev — silently skip
		}
		s.rd.Reset(f)
		s.readTable(s.rd, strings.HasSuffix(path, "tcp6"), skipFrom)
		f.Close()
	}

	// Configurable TTL — read on every scan tick so manager changes take effect without restart.
	ttlHours := config.AgentSettings.GetConnTtlHours()
	if ttlHours <= 0 {
		ttlHours = 24
	}
	connTTL := time.Duration(ttlHours) * time.Hour

	s.mu.Lock()
	defer s.mu.Unlock()
	s.scanNo++
	for k, n := range s.seen {
		s.countSockets(k.remote, n, now)
		if e, ok := s.connections[k]; ok {
			e.lastSeen = now
		} else {
			s.connections[k] = &connEntry{firstSeen: now, lastSeen: now}
		}
	}
	// Prune entries not seen within the rolling TTL window.
	cutoff := now.Add(-connTTL)
	for k, e := range s.connections {
		if e.lastSeen.Before(cutoff) {
			delete(s.connections, k)
		}
	}
	s.pruneSockets(now)
}

// readTable adds the sockets of one /proc/net/tcp{,6} table to s.seen.
func (s *ConnectionScanner) readTable(rd *bufio.Reader, isIPv6 bool, skipFrom int) {
	first := true
	for {
		line, err := rd.ReadSlice(lineEnd)
		if err != nil && err != bufio.ErrBufferFull {
			if len(line) == 0 {
				return
			}
		}
		if err == bufio.ErrBufferFull { // a line this long is not a socket row: drop the rest of it
			for err == bufio.ErrBufferFull {
				_, err = rd.ReadSlice(lineEnd)
			}
			continue
		}
		if first { // header
			first = false
			continue
		}
		s.addRow(line, isIPv6, skipFrom)
		if err != nil {
			return
		}
	}
}

// addRow handles one table row: "sl: local_address rem_address st ...".
func (s *ConnectionScanner) addRow(line []byte, isIPv6 bool, skipFrom int) {
	_, pos := nextField(line, 0) // sl
	local, pos := nextField(line, pos)
	remote, pos := nextField(line, pos)
	state, _ := nextField(line, pos)
	if len(state) != 2 || state[0] != '0' || state[1] != '1' {
		return // only ESTABLISHED connections
	}
	rc := bytes.LastIndexByte(remote, ':')
	if rc < 0 {
		return
	}
	remotePort, ok := parseHexInt(remote[rc+1:])
	if !ok {
		return
	}
	// Pre-filter ephemeral / NodePort range before accumulating in the map.
	// Inbound connections from Kubernetes clients have ephemeral source ports
	// (>= 32768 on Linux), which the manager also discards server-side via
	// conn_skip_port_range_from (default 30000).  Accumulating them agent-side
	// for 24 h caused OOM on high-traffic pods (e.g. mobile-notifications during
	// calendar events).  Only well-known service ports (3306, 6379, 443, 8080 ...)
	// are relevant for dependency insight - those are always < 30000.
	if skipFrom > 0 && remotePort >= skipFrom {
		return
	}
	ip, _, err := decodeHexAddr(string(remote), isIPv6)
	if err != nil || skipIP(ip) {
		return
	}
	// Local port - sent to manager so it can classify inbound vs. outbound.
	localPort := 0
	if lc := bytes.LastIndexByte(local, ':'); lc >= 0 {
		if p, ok := parseHexInt(local[lc+1:]); ok {
			localPort = p
		}
	}
	s.seen[connKey{remote: ip + ":" + strconv.Itoa(remotePort), localPort: normalizeLocalPort(localPort)}]++
}

const (
	lineEnd        = byte(10) // newline
	carriageReturn = byte(13)
	tabChar        = byte(9)
)

func isSep(c byte) bool { return c == ' ' || c == tabChar }

// nextField returns the next space-separated token of b at or after pos, and the position after it.
func nextField(b []byte, pos int) ([]byte, int) {
	for pos < len(b) && isSep(b[pos]) {
		pos++
	}
	start := pos
	for pos < len(b) && !isSep(b[pos]) && b[pos] != lineEnd && b[pos] != carriageReturn {
		pos++
	}
	return b[start:pos], pos
}

// parseHexInt parses a short hex number (a port) without allocating.
func parseHexInt(b []byte) (int, bool) {
	if len(b) == 0 || len(b) > 8 {
		return 0, false
	}
	n := 0
	for _, c := range b {
		var d int
		switch {
		case c >= '0' && c <= '9':
			d = int(c - '0')
		case c >= 'a' && c <= 'f':
			d = int(c-'a') + 10
		case c >= 'A' && c <= 'F':
			d = int(c-'A') + 10
		default:
			return 0, false
		}
		n = n<<4 | d
	}
	return n, true
}

// GetConnections returns the current rolling-window union set as a slice.
func (s *ConnectionScanner) GetConnections() []models.DetectedConnection {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.connections) == 0 {
		return nil
	}
	out := make([]models.DetectedConnection, 0, len(s.connections))
	for k, e := range s.connections {
		colon := strings.LastIndex(k.remote, ":")
		if colon < 0 {
			continue
		}
		remotePort, _ := strconv.Atoi(k.remote[colon+1:])
		out = append(out, models.DetectedConnection{
			RemoteIP:   k.remote[:colon],
			RemotePort: remotePort,
			LocalPort:  k.localPort,
			FirstSeen:  e.firstSeen.Unix(),
			LastSeen:   e.lastSeen.Unix(),
		})
	}
	return out
}

// decodeHexAddr decodes a /proc/net/tcp hex address "XXXXXXXX:XXXX" to IP and port.
// Both IPv4 (/proc/net/tcp) and IPv6 (/proc/net/tcp6) are stored little-endian per 4-byte group.
func decodeHexAddr(hexAddr string, isIPv6 bool) (string, int, error) {
	parts := strings.SplitN(hexAddr, ":", 2)
	if len(parts) != 2 {
		return "", 0, fmt.Errorf("invalid addr: %s", hexAddr)
	}
	port, err := strconv.ParseInt(parts[1], 16, 32)
	if err != nil {
		return "", 0, err
	}

	hexIP := parts[0]
	if isIPv6 {
		if len(hexIP) != 32 {
			return "", 0, fmt.Errorf("invalid ipv6 len: %d", len(hexIP))
		}
		// Decode 4 groups of 4 bytes, each group stored little-endian
		result := make([]byte, 16)
		for i := 0; i < 4; i++ {
			b, err := hex.DecodeString(hexIP[i*8 : (i+1)*8])
			if err != nil {
				return "", 0, err
			}
			// Reverse bytes (little-endian → big-endian)
			result[i*4], result[i*4+1], result[i*4+2], result[i*4+3] = b[3], b[2], b[1], b[0]
		}
		ip6 := net.IP(result)
		if ip4 := ip6.To4(); ip4 != nil {
			return ip4.String(), int(port), nil
		}
		return ip6.String(), int(port), nil
	}

	// IPv4: 8-char hex, little-endian
	if len(hexIP) != 8 {
		return "", 0, fmt.Errorf("invalid ipv4 len: %d", len(hexIP))
	}
	b, err := hex.DecodeString(hexIP)
	if err != nil {
		return "", 0, err
	}
	// Bytes are little-endian: reverse to get dotted-decimal
	return fmt.Sprintf("%d.%d.%d.%d", b[3], b[2], b[1], b[0]), int(port), nil
}

// skipIP returns true for IPs we should never report (loopback, unspecified, link-local).
func skipIP(ip string) bool {
	if ip == "" {
		return true
	}
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return true
	}
	return parsed.IsLoopback() || parsed.IsUnspecified() || parsed.IsLinkLocalUnicast()
}

// NOTE: skipPort() and isInboundConnection() have been removed from the agent.
// Port filtering and inbound-vs-outbound classification are now done server-side
// by the manager (DependencyInsightService.filterConnections) using configurable
// settings from manager_config.  The agent sends raw connections with LocalPort
// so the manager can perform the classification without needing a rebuilt agent.
// Old agents (without LocalPort) are handled gracefully: manager skips inbound
// detection for connections where localPort == 0 (treats them as outbound).
