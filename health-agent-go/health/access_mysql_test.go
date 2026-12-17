package health

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"io"
	"strings"
	"testing"
)

// A database/sql driver that answers the two queries readMySQLAccess sends, so the test runs the real function.
type fakeMySQL struct{}

func (fakeMySQL) Open(string) (driver.Conn, error) { return fakeMySQLConn{}, nil }

type fakeMySQLConn struct{}

func (fakeMySQLConn) Prepare(string) (driver.Stmt, error) { return nil, driver.ErrSkip }
func (fakeMySQLConn) Close() error                        { return nil }
func (fakeMySQLConn) Begin() (driver.Tx, error)           { return nil, driver.ErrSkip }
func (fakeMySQLConn) QueryContext(_ context.Context, q string, _ []driver.NamedValue) (driver.Rows, error) {
	if strings.Contains(q, "SHOW GRANTS") {
		return &fakeRows{cols: []string{"g"}, data: []string{
			"GRANT USAGE ON *.* TO `app`@`%` IDENTIFIED BY PASSWORD '*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19'",
			"GRANT SELECT, INSERT ON `shop`.* TO `app`@`%`",
		}}, nil
	}
	return &fakeRows{cols: []string{"schema_name"}, data: []string{"information_schema", "shop"}}, nil
}

type fakeRows struct {
	cols []string
	data []string
	at   int
}

func (r *fakeRows) Columns() []string { return r.cols }
func (r *fakeRows) Close() error      { return nil }
func (r *fakeRows) Next(dest []driver.Value) error {
	if r.at >= len(r.data) {
		return io.EOF
	}
	dest[0] = r.data[r.at]
	r.at++
	return nil
}

func init() { sql.Register("fakemysql", fakeMySQL{}) }

// The MySQL answer must say "raw": the manager derives scope, admin and summary only from raw facts. Without the flag the
// dashboard showed "Unknown" for every MySQL check.
func TestMySQLAccessIsSentAsRawFacts(t *testing.T) {
	db, err := sql.Open("fakemysql", "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	info := readMySQLAccess(db, "app")
	if !info.Raw {
		t.Fatal("the MySQL access answer must be sent with raw=true")
	}
	if len(info.Grants) != 2 || len(info.Visible) != 2 {
		t.Fatalf("grants %v visible %v", info.Grants, info.Visible)
	}
	if strings.Contains(info.Grants[0], "PASSWORD") || strings.Contains(info.Grants[0], "2470C0C0") {
		t.Fatalf("a password hash was forwarded: %q", info.Grants[0])
	}
	info.Freeze()
	b, _ := json.Marshal(info)
	if !strings.Contains(string(b), `"raw":true`) {
		t.Fatalf("the encoded answer has no raw flag: %s", b)
	}
}
