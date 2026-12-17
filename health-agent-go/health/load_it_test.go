package health

import (
	"encoding/json"
	"context"
	"database/sql"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/fx/health-agent-go/models"
	"github.com/fx/health-agent-go/registry"
)

// Integration tests against real servers; skipped unless the variables are set (see the commented defaults below).
//   HEALTH_IT_MYSQL_ADDR=127.0.0.1:34306   users root/rootpw, lim/limpw (MAX_USER_CONNECTIONS 3), nolim/nolimpw, hr/hrpw; server --max-connections=60
//   HEALTH_IT_PG_ADDR=127.0.0.1:34432      roles postgres/rootpw, lim/limpw (CONNECTION LIMIT 3), nolim/nolimpw
//   HEALTH_IT_REDIS_ADDR=127.0.0.1:34379   ACL users withlist/wlpw (+info +client|list), nolist/nlpw (+info)
//   HEALTH_IT_MONGO_ADDR=127.0.0.1:34017

func itEnv(t *testing.T, k string) string {
	v := os.Getenv(k)
	if v == "" {
		t.Skip(k + " not set")
	}
	return v
}

func itMySQL(t *testing.T, addr, user, pass string) *sql.DB {
	dsn, err := buildMySQLDSN(user, pass, addr, "app1", 8*time.Second, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func hold(t *testing.T, db *sql.DB, n int) func() {
	var conns []*sql.Conn
	for i := 0; i < n; i++ {
		c, err := db.Conn(context.Background())
		if err != nil {
			t.Fatalf("hold %d: %v", i, err)
		}
		conns = append(conns, c)
	}
	return func() {
		for _, c := range conns {
			c.Close()
		}
		db.Close() // closes the idle connections too, or they would still count against the cap
	}
}

func ival(p *int) any {
	if p == nil {
		return nil
	}
	return *p
}

func TestITMySQLLoad(t *testing.T) {
	addr := itEnv(t, "HEALTH_IT_MYSQL_ADDR")
	lim, nolim, root, hr := itMySQL(t, addr, "lim", "limpw"), itMySQL(t, addr, "nolim", "nolimpw"), itMySQL(t, addr, "root", "rootpw"), itMySQL(t, addr, "hr", "hrpw")
	defer lim.Close()
	defer nolim.Close()
	defer root.Close()
	defer hr.Close()

	// cap 3 vs none; 2 sessions of lim held by another pool + the read's own = 3
	releaseLim := hold(t, itMySQL(t, addr, "lim", "limpw"), 2)
	releaseNolim := hold(t, itMySQL(t, addr, "nolim", "nolimpw"), 4)
	a := readMySQLLoad(lim, "lim", addr)
	b := readMySQLLoad(nolim, "nolim", addr)
	c := readMySQLLoad(root, "root", addr)
	h := readMySQLLoad(hr, "hr", addr)
	t.Logf("lim   : limit=%v hour=%v own=%v max=%v now=%v peak=%v refused=%d note=%q", ival(a.UserLimit), ival(a.UserHourLimit), ival(a.Own), ival(a.ServerMax), ival(a.ServerNow), ival(a.ServerPeak), *a.Refused, a.Note)
	t.Logf("nolim : limit=%v hour=%v own=%v now=%v note=%q", ival(b.UserLimit), ival(b.UserHourLimit), ival(b.Own), ival(b.ServerNow), b.Note)
	t.Logf("root  : limit=%v own=%v now=%v", ival(c.UserLimit), ival(c.Own), ival(c.ServerNow))
	t.Logf("hr    : hour=%v", ival(h.UserHourLimit))
	if *a.UserLimit != 3 || *b.UserLimit != 0 {
		t.Fatalf("caps %v / %v, want 3 / 0", ival(a.UserLimit), ival(b.UserLimit))
	}
	if *a.Own != 3 {
		t.Fatalf("lim own %d, want 3 (2 held + the read)", *a.Own)
	}
	if *b.Own != 5 {
		t.Fatalf("nolim own %d, want 5 (4 held + the read); it must not count lim's sessions", *b.Own)
	}
	if *c.Own != 1 { // root holds only the read's session; PROCESS shows everyone, the User filter must drop them
		t.Fatalf("root own %d, want 1 (a user with PROCESS sees all threads)", *c.Own)
	}
	if *a.ServerMax != 60 || *a.ServerNow < 7 || *a.ServerPeak < *a.ServerNow {
		t.Fatalf("server facts max=%v now=%v peak=%v", ival(a.ServerMax), ival(a.ServerNow), ival(a.ServerPeak))
	}
	if a.UserHourLimit != nil || h.UserHourLimit != nil { // MySQL 8 shows the per-hour limit nowhere a plain user can read
		t.Fatalf("hour limit must stay nil: %v / %v", ival(a.UserHourLimit), ival(h.UserHourLimit))
	}
	if a.Refused == nil {
		t.Fatal("refused counter missing")
	}

	// the cap is exhausted (3 held): the check must fail with the server's own message
	releaseLim()
	lim.Close()
	releaseLim = hold(t, itMySQL(t, addr, "lim", "limpw"), 3)
	reg := registry.New(nil)
	ok := runMySQLCheck("pod", "c", ResolvedCheck{Name: "m", Kind: "mysql", URL: "mysql://" + addr + "/app1", User: "lim", Pass: "limpw"}, reg)
	var got models.HealthCheck
	for _, x := range reg.GetHealthBaseChecks()["pod"]["c"] {
		got = x
	}
	t.Logf("exhausted check: passed=%v response=%q load=%v", ok, got.Response, got.Load != nil)
	if ok || !strings.Contains(got.Response, "max_user_connections") {
		t.Fatalf("exhausted cap: passed=%v response %q", ok, got.Response)
	}
	releaseLim()
	releaseNolim()

	// a working check carries the load, and the sockets of this process to the server are counted when a scanner exists
	loadCache.Lock()
	loadCache.m = map[string]cachedLoad{}
	loadCache.Unlock()
	ok = runMySQLCheck("pod", "c2", ResolvedCheck{Name: "m", Kind: "mysql", URL: "mysql://" + addr + "/app1", User: "nolim", Pass: "nolimpw"}, reg)
	for _, x := range reg.GetHealthBaseChecks()["pod"]["c2"] {
		got = x
	}
	if !ok || got.Load == nil || got.Load.UserLimit == nil || *got.Load.UserLimit != 0 {
		t.Fatalf("check result carries no load: %+v", got.Load)
	}

	// Refused: fill the server to max_connections as nolim; the next login is refused and the counter moves
	before := *readMySQLLoad(root, "root", addr).Refused
	fill := itMySQL(t, addr, "nolim", "nolimpw")
	var filled []*sql.Conn
	var err error
	for i := 0; i < 80 && err == nil; i++ {
		var c *sql.Conn
		if c, err = fill.Conn(context.Background()); err == nil {
			filled = append(filled, c)
		}
	}
		after := *readMySQLLoad(root, "root", addr).Refused
	for _, c := range filled {
		c.Close()
	}
	fill.Close()
	t.Logf("refused before=%d after=%d err=%v", before, after, err)
	if err == nil || after <= before {
		t.Fatalf("refused counter did not move (err=%v)", err)
	}
}

func TestITSocketsFromScanner(t *testing.T) {
	addr := itEnv(t, "HEALTH_IT_MYSQL_ADDR")
	if _, err := os.Stat("/proc/net/tcp"); err != nil {
		t.Skip("no /proc/net/tcp")
	}
	s := NewConnectionScanner()
	SetSocketScanner(s)
	defer SetSocketScanner(nil)
	db := itMySQL(t, addr, "nolim", "nolimpw")
	defer db.Close()
	rel := hold(t, db, 3)
	defer rel()
	s.scan()
	info := &models.LoadInfo{}
	loadSockets(info, addr)
	if info.Sockets == nil || *info.Sockets != 3 || *info.SocketsPeak != 3 {
		t.Fatalf("sockets %v/%v, want 3/3", ival(info.Sockets), ival(info.SocketsPeak))
	}
	if _, _, err := net.SplitHostPort(addr); err != nil {
		t.Fatal(err)
	}
}

func TestITPostgresLoad(t *testing.T) {
	addr := itEnv(t, "HEALTH_IT_PG_ADDR")
	to := 5 * time.Second
	// hold 2 sessions of lim and 2 of nolim on raw connections
	var conns []*pgConn
	for _, u := range []string{"lim", "lim", "nolim", "nolim"} {
		p, err := pgDial(addr, to)
		if err == nil {
			err = p.login(u, map[string]string{"lim": "limpw", "nolim": "nolimpw"}[u], "postgres")
		}
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, p)
	}
	a := readPostgresLoad(addr, "lim", "limpw", "postgres", to)
	b := readPostgresLoad(addr, "nolim", "nolimpw", "postgres", to)
	c := readPostgresLoad(addr, "postgres", "rootpw", "postgres", to)
	t.Logf("lim   : limit=%v own=%v max=%v now=%v note=%q", ival(a.UserLimit), ival(a.Own), ival(a.ServerMax), ival(a.ServerNow), a.Note)
	t.Logf("nolim : limit=%v own=%v max=%v now=%v note=%q", ival(b.UserLimit), ival(b.Own), ival(b.ServerMax), ival(b.ServerNow), b.Note)
	t.Logf("super : limit=%v own=%v max=%v now=%v note=%q", ival(c.UserLimit), ival(c.Own), ival(c.ServerMax), ival(c.ServerNow), c.Note)
	if *a.UserLimit != 3 || *b.UserLimit != 0 || *c.UserLimit != 0 {
		t.Fatalf("caps %v %v %v, want 3 0 0", ival(a.UserLimit), ival(b.UserLimit), ival(c.UserLimit))
	}
	if *a.Own != 3 || *b.Own != 3 || *c.Own != 1 {
		t.Fatalf("own %v %v %v, want 3 3 1", ival(a.Own), ival(b.Own), ival(c.Own))
	}
	if *a.ServerMax != 100 {
		t.Fatalf("max %v", ival(a.ServerMax))
	}
	if a.ServerNow != nil || b.ServerNow != nil || a.Note == "" {
		t.Fatalf("a plain role must not report a server-wide count: %v / %v note %q", ival(a.ServerNow), ival(b.ServerNow), a.Note)
	}
	if c.ServerNow == nil || *c.ServerNow < 5 {
		t.Fatalf("a superuser sees every session: now=%v", ival(c.ServerNow))
	}

	// the role's cap is exhausted (lim holds 2 + the next 1 = 3): the 4th login fails with the server's text
	third, err := pgDial(addr, to)
	if err == nil {
		err = third.login("lim", "limpw", "postgres")
	}
	if err != nil {
		t.Fatal(err)
	}
	conns = append(conns, third)
	d := readPostgresLoad(addr, "lim", "limpw", "postgres", to)
	t.Logf("exhausted: note=%q", d.Note)
	if d.UserLimit != nil || !strings.Contains(d.Note, "too many connections for role") {
		t.Fatalf("exhausted note %q", d.Note)
	}
	for _, p := range conns {
		p.c.Close()
	}
}

func TestITRedisLoad(t *testing.T) {
	addr := itEnv(t, "HEALTH_IT_REDIS_ADDR")
	to := 5 * time.Second
	var held []net.Conn
	for i := 0; i < 3; i++ { // 3 sessions of withlist
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, c)
		r := newTestReader(c)
		if _, err := redisCmd(c, r, "AUTH", "withlist", "wlpw"); err != nil {
			t.Fatal(err)
		}
	}
	defer func() {
		for _, c := range held {
			c.Close()
		}
	}()
	a := readRedisLoad(addr, "withlist", "wlpw", to)
	b := readRedisLoad(addr, "nolist", "nlpw", to)
	t.Logf("withlist: own=%v max=%v now=%v limit=%v note=%q", ival(a.Own), ival(a.ServerMax), ival(a.ServerNow), ival(a.UserLimit), a.Note)
	t.Logf("nolist  : own=%v max=%v now=%v note=%q", ival(b.Own), ival(b.ServerMax), ival(b.ServerNow), b.Note)
	if a.Own == nil || *a.Own != 4 || a.UserLimit != nil || *a.ServerMax != 200 || *a.ServerNow < 4 {
		t.Fatalf("withlist: %+v", a)
	}
	if b.Own != nil || b.Note == "" || *b.ServerMax != 200 || *b.ServerNow < 4 {
		t.Fatalf("nolist must give Own nil plus a Note: %+v", b)
	}
}

func TestITMongoLoad(t *testing.T) {
	addr := itEnv(t, "HEALTH_IT_MONGO_ADDR")
	reg := registry.New(nil)
	ok := runMongoCheck("pod", "c", ResolvedCheck{Name: "mg", Kind: "mongodb", Host: addr, User: "app", Pass: "x"}, reg)
	var got models.HealthCheck
	for _, x := range reg.GetHealthBaseChecks()["pod"]["c"] {
		got = x
	}
	if !ok || got.Load == nil || got.Load.Note == "" || got.Load.UserLimit != nil || got.Load.ServerMax != nil {
		t.Fatalf("mongo load %+v", got.Load)
	}
	t.Logf("mongo: %+v", *got.Load)
}

// Holders: who holds the sessions. Extra users for these tests (same servers as above):
//   MySQL: proc/procpw (PROCESS), plain/plainpw (no PROCESS); PostgreSQL: mon/monpw (pg_monitor), plain/plainpw, other/otherpw;
//   Redis: ACL users alice/alicepw and bob/bobpw (+@all).
func itJSON(t *testing.T, name string, info *models.LoadInfo) {
	b, err := json.Marshal(info.Holders)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%s holders: %s", name, b)
}

func holderN(info *models.LoadInfo, user string) (n int, clients map[string]bool) {
	clients = map[string]bool{}
	for _, h := range info.Holders {
		if h.User == user {
			n += h.N
			clients[h.Client] = true
		}
	}
	return
}

func TestITHoldersMySQL(t *testing.T) {
	addr := itEnv(t, "HEALTH_IT_MYSQL_ADDR")
	relP := hold(t, itMySQL(t, addr, "proc", "procpw"), 2)
	defer relP()
	relQ := hold(t, itMySQL(t, addr, "plain", "plainpw"), 3)
	defer relQ()
	proc, plain := itMySQL(t, addr, "proc", "procpw"), itMySQL(t, addr, "plain", "plainpw")
	defer proc.Close()
	defer plain.Close()
	a := readMySQLLoad(proc, "proc", addr)
	b := readMySQLLoad(plain, "plain", addr)
	itJSON(t, "mysql proc ", a)
	itJSON(t, "mysql plain", b)
	if pn, _ := holderN(a, "proc"); pn != 3 || *a.Own != 3 {
		t.Fatalf("proc holds %d, own %v, want 3 (2 held + the read)", pn, ival(a.Own))
	}
	if qn, _ := holderN(a, "plain"); qn != 3 {
		t.Fatalf("PROCESS user must see plain's 3 sessions, got %d", qn)
	}
	if qn, _ := holderN(b, "plain"); qn != 4 || *b.Own != 4 || len(b.Holders) != 1 {
		t.Fatalf("plain holders %+v own %v, want only itself with 4", b.Holders, ival(b.Own))
	}
	for _, h := range a.Holders {
		if strings.Contains(h.Client, ":") || h.Client == "" {
			t.Fatalf("client %q should be a bare host", h.Client)
		}
	}
}

func TestITHoldersPostgres(t *testing.T) {
	addr := itEnv(t, "HEALTH_IT_PG_ADDR")
	to := 5 * time.Second
	var conns []*pgConn
	defer func() {
		for _, p := range conns {
			p.c.Close()
		}
	}()
	pw := map[string]string{"mon": "monpw", "plain": "plainpw", "other": "otherpw"}
	for _, u := range []string{"mon", "plain", "plain", "plain", "other", "other"} {
		p, err := pgDial(addr, to)
		if err == nil {
			err = p.login(u, pw[u], "postgres")
		}
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, p)
	}
	a := readPostgresLoad(addr, "mon", "monpw", "postgres", to)
	b := readPostgresLoad(addr, "plain", "plainpw", "postgres", to)
	itJSON(t, "pg mon  ", a)
	itJSON(t, "pg plain", b)
	t.Logf("pg mon own=%v now=%v note=%q; plain own=%v now=%v note=%q", ival(a.Own), ival(a.ServerNow), a.Note, ival(b.Own), ival(b.ServerNow), b.Note)
	if n, _ := holderN(a, "plain"); n != 3 {
		t.Fatalf("pg_monitor must see plain's 3 held, got %d", n)
	}
	if n, _ := holderN(a, "other"); n != 2 {
		t.Fatalf("pg_monitor must see other's 2, got %d", n)
	}
	if n, _ := holderN(a, "mon"); n != 2 || *a.Own != 2 || a.ServerNow == nil {
		t.Fatalf("mon holds %d own %v now %v", n, ival(a.Own), ival(a.ServerNow))
	}
	if n, _ := holderN(b, "plain"); n != 4 || *b.Own != 4 {
		t.Fatalf("plain sees its own 4, got %d / %v", n, ival(b.Own))
	}
	if n, _ := holderN(b, "other"); n != 0 || b.ServerNow != nil || b.Note == "" {
		t.Fatalf("plain must not see other's sessions: %d now %v note %q", n, ival(b.ServerNow), b.Note)
	}
}

func TestITHoldersRedis(t *testing.T) {
	addr := itEnv(t, "HEALTH_IT_REDIS_ADDR")
	to := 5 * time.Second
	var held []net.Conn
	defer func() {
		for _, c := range held {
			c.Close()
		}
	}()
	for _, u := range []string{"alice", "alice", "bob"} {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, c)
		if _, err := redisCmd(c, newTestReader(c), "AUTH", u, u+"pw"); err != nil {
			t.Fatal(err)
		}
	}
	a := readRedisLoad(addr, "alice", "alicepw", to)
	itJSON(t, "redis alice", a)
	if n, _ := holderN(a, "alice"); n != 3 || *a.Own != 3 {
		t.Fatalf("alice holds %d own %v, want 3", n, ival(a.Own))
	}
	if n, _ := holderN(a, "bob"); n != 1 {
		t.Fatalf("bob holds %d, want 1", n)
	}
}
