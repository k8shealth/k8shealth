package health

import (
	"bufio"
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fx/health-agent-go/models"
)

// A fake MySQL that answers the load queries. The DSN picks the case: "cap0", "cap3" or "fail".
type loadDrv struct{}

func (loadDrv) Open(dsn string) (driver.Conn, error) { return loadConn{dsn}, nil }

type loadConn struct{ dsn string }

func (loadConn) Prepare(string) (driver.Stmt, error) { return nil, driver.ErrSkip }
func (loadConn) Close() error                        { return nil }
func (loadConn) Begin() (driver.Tx, error)           { return nil, driver.ErrSkip }
func (c loadConn) QueryContext(_ context.Context, q string, _ []driver.NamedValue) (driver.Rows, error) {
	if c.dsn == "fail" {
		return nil, errors.New("SELECT command denied to user 'x'@'y'\nfor table z")
	}
	switch {
	case strings.Contains(q, "@@session.max_user_connections"):
		cp := int64(0)
		if c.dsn == "cap3" {
			cp = 3
		}
		return &loadRows{cols: []string{"a", "b"}, data: [][]driver.Value{{cp, int64(60)}}}, nil
	case strings.Contains(q, "SHOW GLOBAL STATUS"):
		return &loadRows{cols: []string{"k", "v"}, data: [][]driver.Value{
			{"Threads_connected", "12"}, {"Max_used_connections", "31"}, {"Connection_errors_max_connections", "7"}}}, nil
	case strings.Contains(q, "SHOW PROCESSLIST"):
		row := func(user string) []driver.Value {
			return []driver.Value{int64(1), user, "h:1", nil, "Sleep", int64(0), "", nil}
		}
		return &loadRows{cols: []string{"Id", "User", "Host", "db", "Command", "Time", "State", "Info"},
			data: [][]driver.Value{row("app"), row("other"), row("app"), row("root"), row("app")}}, nil
	}
	return nil, errors.New("unexpected " + q)
}

type loadRows struct {
	cols []string
	data [][]driver.Value
	at   int
}

func (r *loadRows) Columns() []string { return r.cols }
func (r *loadRows) Close() error      { return nil }
func (r *loadRows) Next(dest []driver.Value) error {
	if r.at >= len(r.data) {
		return io.EOF
	}
	copy(dest, r.data[r.at])
	r.at++
	return nil
}

func init() { sql.Register("fakemysqlload", loadDrv{}) }

func fakeLoad(t *testing.T, dsn string) (*sql.DB, func()) {
	db, err := sql.Open("fakemysqlload", dsn)
	if err != nil {
		t.Fatal(err)
	}
	return db, func() { db.Close() }
}

func TestMySQLLoadCountsOnlyOwnSessionsAndReadsLimits(t *testing.T) {
	for dsn, wantCap := range map[string]int{"cap0": 0, "cap3": 3} {
		db, done := fakeLoad(t, dsn)
		info := readMySQLLoad(db, "app", "")
		done()
		if info.UserLimit == nil || *info.UserLimit != wantCap {
			t.Fatalf("%s: userLimit %v", dsn, info.UserLimit)
		}
		if info.Own == nil || *info.Own != 3 {
			t.Fatalf("%s: own %v, want 3 (only the 'app' rows)", dsn, info.Own)
		}
		if len(info.Holders) != 3 || info.Holders[0] != (models.Holder{User: "app", Client: "h", N: 3}) ||
			info.Holders[1] != (models.Holder{User: "other", Client: "h", N: 1}) || info.Holders[2] != (models.Holder{User: "root", Client: "h", N: 1}) {
			t.Fatalf("%s: holders %+v", dsn, info.Holders)
		}
		if *info.ServerMax != 60 || *info.ServerNow != 12 || *info.ServerPeak != 31 || *info.Refused != 7 {
			t.Fatalf("%s: server facts %+v", dsn, info)
		}
		if info.UserHourLimit != nil {
			t.Fatalf("%s: hour limit must stay nil, got %v", dsn, *info.UserHourLimit)
		}
		if info.Note != "" || info.Sockets != nil {
			t.Fatalf("%s: note %q sockets %v", dsn, info.Note, info.Sockets)
		}
	}
}

func TestMySQLLoadFailingQueriesGiveNoteAndNilFields(t *testing.T) {
	db, done := fakeLoad(t, "fail")
	defer done()
	info := readMySQLLoad(db, "app", "")
	if info.UserLimit != nil || info.ServerMax != nil || info.ServerNow != nil || info.Own != nil || info.UserHourLimit != nil {
		t.Fatalf("fields must stay nil: %+v", info)
	}
	if info.Note == "" || strings.Contains(info.Note, "\n") || len(info.Note) > 300 {
		t.Fatalf("note must be one short line: %q", info.Note)
	}
}

func TestLoadIsCachedAndFailedReadRetried(t *testing.T) {
	reads := 0
	read := func() *models.LoadInfo { reads++; return &models.LoadInfo{Engine: "x"} }
	loadFor("cache-test", read)
	loadFor("cache-test", read)
	if reads != 1 {
		t.Fatalf("read %d times within the refresh time, want 1", reads)
	}
	loadCache.Lock()
	c := loadCache.m["cache-test"]
	c.at = time.Now().Add(-loadRefresh - time.Second)
	loadCache.m["cache-test"] = c
	loadCache.Unlock()
	loadFor("cache-test", read)
	if reads != 2 {
		t.Fatalf("stale answer not re-read: %d", reads)
	}
}

// Scanner: several sockets to one remote, peak over the window, two IPs, no reset on read.
func TestScannerCountsSocketsAndPeak(t *testing.T) {
	const hdr = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode"
	write := func(path string, remotes ...string) {
		lines := []string{hdr}
		for i, r := range remotes {
			lines = append(lines, row(i, "0500000A:9C40", r, "01"))
		}
		if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	p4 := filepath.Join(t.TempDir(), "tcp")
	saved := procNetTCPFiles
	procNetTCPFiles = []string{p4}
	defer func() { procNetTCPFiles = saved }()
	a, b := "0A00000A:0CEA", "0B00000A:0CEA" // 10.0.0.10:3306 and 10.0.0.11:3306

	s := NewConnectionScanner()
	t0 := time.Unix(1_700_000_000, 0)
	write(p4, a, a, a, b)
	s.scanAt(t0)
	if n, pk := s.countToAt("10.0.0.10", 3306, t0); n != 3 || pk != 3 {
		t.Fatalf("now/peak %d/%d, want 3/3", n, pk)
	}
	if n, _ := s.countToAt("10.0.0.11", 3306, t0); n != 1 {
		t.Fatalf("second ip %d", n)
	}
	// reading twice changes nothing
	if n, pk := s.countToAt("10.0.0.10", 3306, t0); n != 3 || pk != 3 {
		t.Fatalf("read reset something: %d/%d", n, pk)
	}
	// sockets drop to 1 a minute later: now 1, peak still 3
	write(p4, a)
	t1 := t0.Add(61 * time.Second)
	s.scanAt(t1)
	if n, pk := s.countToAt("10.0.0.10", 3306, t1); n != 1 || pk != 3 {
		t.Fatalf("after drop %d/%d, want 1/3", n, pk)
	}
	// the other IP is no longer seen: now 0, peak still 1
	if n, pk := s.countToAt("10.0.0.11", 3306, t1); n != 0 || pk != 1 {
		t.Fatalf("gone ip %d/%d, want 0/1", n, pk)
	}
	// five minutes later the old peak has left the window
	t2 := t0.Add(6 * time.Minute)
	s.scanAt(t2)
	if n, pk := s.countToAt("10.0.0.10", 3306, t2); n != 1 || pk != 1 {
		t.Fatalf("after window %d/%d, want 1/1", n, pk)
	}
	if n, pk := s.countToAt("10.0.0.11", 3306, t2); n != 0 || pk != 0 {
		t.Fatalf("expired remote %d/%d, want 0/0", n, pk)
	}
	if _, ok := s.socks["10.0.0.11:3306"]; ok {
		t.Fatal("expired remote not pruned")
	}
	// the union-set output is unchanged: both remotes are still reported
	if got := len(s.GetConnections()); got != 2 {
		t.Fatalf("GetConnections %d, want 2", got)
	}
}

func newTestReader(c net.Conn) *bufio.Reader { return bufio.NewReader(c) }

func TestHolderCountFoldsTheSmallestPairsAndKeepsTheTotal(t *testing.T) {
	hc := holderCount{}
	total := 0
	for i := 0; i < 45; i++ {
		n := 100 - i
		hc.add("u"+strconv.Itoa(i), "10.0.0."+strconv.Itoa(i), n)
		total += n
	}
	hc.add("zero", "x", 0) // nothing held: no entry
	got := hc.holders()
	if len(got) != maxHolders+1 {
		t.Fatalf("%d entries, want %d", len(got), maxHolders+1)
	}
	sum := 0
	for _, h := range got {
		sum += h.N
	}
	if sum != total {
		t.Fatalf("sum %d, want %d", sum, total)
	}
	if got[0].User != "u0" || got[0].N != 100 || got[maxHolders-1].N != 71 {
		t.Fatalf("not the largest first: %+v ... %+v", got[0], got[maxHolders-1])
	}
	last := got[maxHolders]
	if last.User != "(others)" || last.Client != "" || last.N != (70+56)*15/2 {
		t.Fatalf("fold %+v", last)
	}
}

func TestHolderCountSmallSortedStableAndEmpty(t *testing.T) {
	if (holderCount{}).holders() != nil {
		t.Fatal("empty must be nil so the field is omitted")
	}
	hc := holderCount{}
	hc.add("b", "h1", 2)
	hc.add("a", "h2", 2)
	hc.add("a", "h1", 1)
	hc.add("a", "h1", 1)
	want := []models.Holder{{User: "a", Client: "h1", N: 2}, {User: "a", Client: "h2", N: 2}, {User: "b", Client: "h1", N: 2}}
	got := hc.holders()
	if len(got) != 3 || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Fatalf("got %+v", got)
	}
}

func TestHostOnly(t *testing.T) {
	for in, want := range map[string]string{
		"10.0.0.5:51234": "10.0.0.5", "db.internal:3306": "db.internal", "localhost": "", "": "", "connecting host": "connecting host",
		"/tmp/redis.sock:0": "", "::1:5000": "::1", "[fe80::1]:5000": "fe80::1", "localhost:123": "",
	} {
		if got := hostOnly(in); got != want {
			t.Errorf("hostOnly(%q) = %q, want %q", in, got, want)
		}
	}
}

func BenchmarkReadMySQLLoad(b *testing.B) {
	db, err := sql.Open("fakemysqlload", "cap3")
	if err != nil {
		b.Fatal(err)
	}
	defer db.Close()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		readMySQLLoad(db, "app", "")
	}
}
