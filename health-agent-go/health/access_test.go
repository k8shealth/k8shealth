package health

import (
	"encoding/json"
	"runtime"
	"bufio"
	"strings"
	"testing"

	"github.com/fx/health-agent-go/models"
)

func TestRESPParsesNestedArrays(t *testing.T) {
	r := bufio.NewReader(strings.NewReader("*4\r\n$5\r\nflags\r\n*2\r\n$2\r\non\r\n$6\r\nnopass\r\n$4\r\nkeys\r\n$2\r\n~*\r\n"))
	v, err := readResp(r, 0)
	if err != nil {
		t.Fatal(err)
	}
	m := redisFieldMap(v.([]interface{}))
	if m["keys"] != "~*" {
		t.Fatalf("got %+v", m)
	}
}

func TestAccessCacheReusesAnAnswerAndRetriesUnknownSoon(t *testing.T) {
	n := 0
	read := func() *models.AccessInfo { n++; return accessUnknown("mysql", "u", "x") }
	accessFor("t|cache", read)
	accessFor("t|cache", read)
	if n != 2 && n != 1 { // unknown is retried after a minute, so two quick calls read once
		t.Fatalf("reads: %d", n)
	}
	if n != 1 {
		t.Fatalf("expected one read within the retry window, got %d", n)
	}
}

func TestBSONRoundTripAndSkipsUnknownNumbers(t *testing.T) {
	doc := bsonEncode([]bsonEl{{"a", 1}, {"s", "hi"}, {"b", []byte{1, 2}}, {"t", true}, {"sub", []bsonEl{{"x", "y"}}}})
	m, err := bsonDecode(doc)
	if err != nil {
		t.Fatal(err)
	}
	if m["a"].(float64) != 1 || m["s"].(string) != "hi" || m["t"].(bool) != true || m["sub"].(map[string]interface{})["x"] != "y" {
		t.Fatalf("round trip lost data: %v", m)
	}
	if string(m["b"].([]byte)) != "\x01\x02" {
		t.Fatalf("binary lost: %v", m["b"])
	}
	if _, err := bsonDecode([]byte{9, 0, 0, 0, 0x30, 'k', 0, 0, 0}); err == nil {
		t.Fatal("an unknown type must be an error, not a silent skip")
	}
}

// RFC 7677 section 3 test vector.
func TestSCRAMSHA256MatchesRFC7677(t *testing.T) {
	s := newScram(sha256New, "user", "pencil")
	s.nonce = "rOprNGfwEbeRWgbNEkqO"
	if got := s.First(true); got != "n,,n=user,r=rOprNGfwEbeRWgbNEkqO" {
		t.Fatalf("first: %s", got)
	}
	final, err := s.Final("r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096")
	if err != nil {
		t.Fatal(err)
	}
	want := "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="
	if final != want {
		t.Fatalf("final:\n got %s\nwant %s", final, want)
	}
	if err := s.VerifyServer("v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4="); err != nil {
		t.Fatal(err)
	}
	if err := s.VerifyServer("v=AAAA"); err == nil {
		t.Fatal("a wrong server signature must be rejected")
	}
}

// The agent forwards a grant line without its account part, so a password hash never leaves the pod.
func TestCutMySQLGrantDropsTheAccountAndKeepsTheGrantOption(t *testing.T) {
	if got := cutMySQLGrant("GRANT USAGE ON *.* TO 'x'@'%' IDENTIFIED BY PASSWORD '*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19'"); got != "GRANT USAGE ON *.*" {
		t.Fatalf("got %q", got)
	}
	if got := cutMySQLGrant("GRANT ALL PRIVILEGES ON *.* TO `root`@`%` WITH GRANT OPTION"); got != "GRANT ALL PRIVILEGES ON *.* WITH GRANT OPTION" {
		t.Fatalf("got %q", got)
	}
	if got := cutMySQLGrant("GRANT SELECT ON `news_service`.`news` TO `app`@`%`"); got != "GRANT SELECT ON `news_service`.`news`" {
		t.Fatalf("got %q", got)
	}
}


func bigAccess(n int) *models.AccessInfo {
	a := &models.AccessInfo{Engine: "mysql", User: "app", Raw: true}
	for i := 0; i < n; i++ {
		a.Grants = append(a.Grants, "GRANT SELECT, INSERT, UPDATE ON `shop_"+strings.Repeat("x", 8)+"`.`table_"+strings.Repeat("y", 12)+"`")
		a.Visible = append(a.Visible, "schema_"+strings.Repeat("z", 10))
	}
	return a
}

// A frozen answer encodes exactly like the unfrozen one.
func TestFrozenAccessEncodesTheSame(t *testing.T) {
	a, b := bigAccess(50), bigAccess(50)
	want, _ := json.Marshal(a)
	b.Freeze()
	got, _ := json.Marshal(b)
	if string(want) != string(got) {
		t.Fatalf("frozen encoding differs:\n%s\n%s", want, got)
	}
}

// The agent keeps one cached answer per database check for minutes, so its size is agent memory. Typical users (about
// ten grants) must cost no more than the old derived summary did, and even a user with thousands of grants is bounded.
func TestFrozenAccessKeepsMemoryLow(t *testing.T) {
	heap := func(make1 func() *models.AccessInfo, freeze bool) uint64 {
		runtime.GC()
		var m0, m1 runtime.MemStats
		runtime.ReadMemStats(&m0)
		keep := make([]*models.AccessInfo, 50)
		for i := range keep {
			keep[i] = make1()
			if freeze {
				keep[i].Freeze()
			}
		}
		runtime.GC()
		runtime.ReadMemStats(&m1)
		runtime.KeepAlive(keep)
		return m1.HeapAlloc - m0.HeapAlloc
	}
	// What the agent cached before: a derived summary and database list, each cut to 30.
	old := func() *models.AccessInfo {
		a := &models.AccessInfo{Engine: "mysql", User: "app", Scope: "multiple"}
		for i := 0; i < 30; i++ {
			a.Summary = append(a.Summary, "SELECT, INSERT, UPDATE on shop_"+strings.Repeat("x", 8)+".table_"+strings.Repeat("y", 12))
			a.Databases = append(a.Databases, "schema_"+strings.Repeat("z", 10))
		}
		return a
	}
	typical := func() *models.AccessInfo { return bigAccess(10) }
	worst := func() *models.AccessInfo { return bigAccess(accessRawCap) }
	o, ty, wo := heap(old, false), heap(typical, true), heap(worst, true)
	t.Logf("50 cached answers: old design (30+30 entries) %d KB, new typical (10 grants) %d KB, new worst case %d KB", o/1024, ty/1024, wo/1024)
	if ty > o {
		t.Fatalf("a typical answer must not cost more than the old one: old %d, new %d", o, ty)
	}
	if wo/50 > 24*1024 {
		t.Fatalf("worst-case cached answer too big: %d bytes", wo/50)
	}
}
