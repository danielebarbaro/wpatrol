package wpdb

import (
	"context"
	"os"
	"testing"
)

// TestReadOnlySession needs a MySQL or MariaDB server: set
// WPATROL_TEST_DB to "user:password@host/database" to run it.
func TestReadOnlySession(t *testing.T) {
	dsn := os.Getenv("WPATROL_TEST_DB")
	if dsn == "" {
		t.Skip("WPATROL_TEST_DB not set")
	}
	var c Credentials
	userPass, rest, _ := cutLast(dsn, "@")
	c.User, c.Password, _ = cut(userPass, ":")
	c.Host, c.Name, _ = cut(rest, "/")
	db, _, err := Open(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var tables []string
	rows, err := db.Query("SHOW TABLES")
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var n string
		rows.Scan(&n)
		tables = append(tables, n)
	}
	rows.Close()
	if len(tables) == 0 {
		t.Skip("the test database has no tables")
	}
	_, err = db.Exec("DELETE FROM `" + tables[0] + "` WHERE 1 = 0")
	if err == nil {
		t.Fatal("the session accepted a DELETE")
	}
	t.Log(err)
}

func cut(s, sep string) (string, string, bool) {
	for i := 0; i+len(sep) <= len(s); i++ {
		if s[i:i+len(sep)] == sep {
			return s[:i], s[i+len(sep):], true
		}
	}
	return s, "", false
}

func cutLast(s, sep string) (string, string, bool) {
	for i := len(s) - len(sep); i >= 0; i-- {
		if s[i:i+len(sep)] == sep {
			return s[:i], s[i+len(sep):], true
		}
	}
	return s, "", false
}
