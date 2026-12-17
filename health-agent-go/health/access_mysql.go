package health

import (
	"database/sql"
	"strings"

	"github.com/fx/health-agent-go/models"
)

// readMySQLAccess reads the grants of the connected user (SHOW GRANTS and the schemas it can see) and forwards them as
// they are. It decides nothing: the manager works out the scope, the admin rights and the summary, so a rule fix there
// never needs an agent rollout. Each grant line is cut before " TO " (the account part, where a password hash can
// sit), keeping only a "WITH GRANT OPTION" tail.
func readMySQLAccess(db *sql.DB, user string) *models.AccessInfo {
	info := &models.AccessInfo{Engine: "mysql", User: user, Raw: true}
	rows, err := db.Query("SHOW GRANTS FOR CURRENT_USER()")
	if err != nil {
		return accessUnknown("mysql", user, "Could not read grants: "+shortErr(err))
	}
	for rows.Next() {
		var g string
		if rows.Scan(&g) != nil {
			continue
		}
		if len(info.Grants) >= accessRawCap {
			info.Truncated = true
			continue
		}
		info.Grants = append(info.Grants, cutMySQLGrant(g))
	}
	rows.Close()

	if sr, err := db.Query("SELECT schema_name FROM information_schema.schemata"); err == nil {
		for sr.Next() {
			var s string
			if sr.Scan(&s) != nil {
				continue
			}
			if len(info.Visible) >= accessRawCap {
				info.Truncated = true
				break
			}
			info.Visible = append(info.Visible, s)
		}
		sr.Close()
	}
	return info
}

// cutMySQLGrant drops the account part of a grant line (from " TO "), keeping only a "WITH GRANT OPTION" tail.
func cutMySQLGrant(g string) string {
	to := strings.Index(g, " TO ")
	if to < 0 {
		return g
	}
	if strings.Contains(g[to:], "WITH GRANT OPTION") {
		return g[:to] + " WITH GRANT OPTION"
	}
	return g[:to]
}

// shortErr keeps an error to one line without anything long.
func shortErr(err error) string {
	s := strings.Join(strings.Fields(err.Error()), " ")
	if len(s) > 160 {
		s = s[:160]
	}
	return s
}
