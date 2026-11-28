package dbhealth

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"strings"

	"github.com/go-sql-driver/mysql"
)

// BlogTables are the tables of one site of a network (or of the site).
type BlogTables struct {
	ID     int64
	Prefix string
}

// Measures are what a scan reads from the database.
type Measures struct {
	Users int64
	Blogs map[int64]*BlogMeasures
	// Tables maps every table of the site to its size in bytes and its
	// estimated rows.
	Tables map[string]TableSize
}

// TableSize is from information_schema: rows are an estimate for InnoDB.
type TableSize struct{ Bytes, Rows int64 }

// BlogMeasures are the measures of the tables of one site.
type BlogMeasures struct {
	Options, Autoload, AutoloadBytes, ExpiredTransients int64
	// LargestAutoload are the three largest autoloaded options.
	LargestAutoload []NamedSize
	// Posts counts posts by type and status.
	Posts map[string]int64 // "post/publish"
	// Actions counts the Action Scheduler actions by status (nil without
	// the table).
	Actions map[string]int64
}

// NamedSize is an option and the size of its value.
type NamedSize struct {
	Name  string
	Bytes int64
}

// Published returns the published posts and pages.
func (b *BlogMeasures) Published() int64 {
	return b.Posts["post/publish"] + b.Posts["page/publish"]
}

// autoloadValues are the autoload values that load an option on every
// page (WordPress 6.6 added on/auto/auto-on to yes).
const autoloadValues = "('yes', 'on', 'auto', 'auto-on')"

func missing(err error) bool {
	var me *mysql.MySQLError
	return errors.As(err, &me) && me.Number == 1146
}

// Measure reads the measures. Every query is cheap: counts on small
// tables, an index scan of posts, information_schema.
func Measure(ctx context.Context, db *sql.DB, prefix, usersTable string, blogs []BlogTables) (*Measures, error) {
	m := &Measures{Blogs: map[int64]*BlogMeasures{}, Tables: map[string]TableSize{}}
	if usersTable == "" {
		usersTable = prefix + "users"
	}
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM `"+usersTable+"`").Scan(&m.Users); err != nil {
		return nil, err
	}
	like := strings.NewReplacer(`\`, `\\`, "_", `\_`, "%", `\%`).Replace(prefix) + "%"
	rows, err := db.QueryContext(ctx, "SELECT TABLE_NAME, COALESCE(TABLE_ROWS, 0), COALESCE(DATA_LENGTH, 0) + COALESCE(INDEX_LENGTH, 0)"+
		" FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME LIKE ?", like)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var name string
		var t TableSize
		if err := rows.Scan(&name, &t.Rows, &t.Bytes); err != nil {
			rows.Close()
			return nil, err
		}
		m.Tables[name] = t
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	for _, b := range blogs {
		bm := &BlogMeasures{Posts: map[string]int64{}}
		opt := "`" + b.Prefix + "options`"
		err := db.QueryRowContext(ctx, "SELECT COUNT(*), COALESCE(SUM(autoload IN "+autoloadValues+"), 0),"+
			" COALESCE(SUM(CASE WHEN autoload IN "+autoloadValues+" THEN LENGTH(option_value) ELSE 0 END), 0) FROM "+opt).
			Scan(&bm.Options, &bm.Autoload, &bm.AutoloadBytes)
		if missing(err) {
			continue // a site of the network without tables
		}
		if err != nil {
			return nil, err
		}
		if bm.AutoloadBytes > 0 {
			r, err := db.QueryContext(ctx, "SELECT option_name, LENGTH(option_value) AS l FROM "+opt+
				" WHERE autoload IN "+autoloadValues+" ORDER BY l DESC LIMIT 3")
			if err != nil {
				return nil, err
			}
			for r.Next() {
				var n NamedSize
				if err := r.Scan(&n.Name, &n.Bytes); err != nil {
					r.Close()
					return nil, err
				}
				bm.LargestAutoload = append(bm.LargestAutoload, n)
			}
			r.Close()
		}
		// option_name is indexed: the prefix search is cheap.
		if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+opt+
			" WHERE (option_name LIKE '\\_transient\\_timeout\\_%' OR option_name LIKE '\\_site\\_transient\\_timeout\\_%')"+
			" AND CAST(option_value AS UNSIGNED) < UNIX_TIMESTAMP()").Scan(&bm.ExpiredTransients); err != nil {
			return nil, err
		}
		// Covered by the type_status_date index.
		r, err := db.QueryContext(ctx, "SELECT post_type, post_status, COUNT(*) FROM `"+b.Prefix+"posts` GROUP BY post_type, post_status")
		if err != nil && !missing(err) {
			return nil, err
		}
		if err == nil {
			for r.Next() {
				var typ, status string
				var n int64
				if err := r.Scan(&typ, &status, &n); err != nil {
					r.Close()
					return nil, err
				}
				bm.Posts[typ+"/"+status] = n
			}
			r.Close()
		}
		r, err = db.QueryContext(ctx, "SELECT status, COUNT(*) FROM `"+b.Prefix+"actionscheduler_actions` GROUP BY status")
		if err != nil && !missing(err) {
			return nil, err
		}
		if err == nil {
			bm.Actions = map[string]int64{}
			for r.Next() {
				var status string
				var n int64
				if err := r.Scan(&status, &n); err != nil {
					r.Close()
					return nil, err
				}
				bm.Actions[status] = n
			}
			r.Close()
		}
		m.Blogs[b.ID] = bm
	}
	return m, nil
}

// maxOrphanRows is the size (estimated rows) above which a metadata table
// is not searched for orphans: the join would read all of it.
const maxOrphanRows = 3_000_000

// Orphans counts the metadata rows of posts and comments that no longer
// exist, for the tables small enough ("1/postmeta" → rows). It reads the
// whole tables: run it once a week.
func Orphans(ctx context.Context, db *sql.DB, blogs []BlogTables, tables map[string]TableSize) (map[string]int64, error) {
	out := map[string]int64{}
	for _, b := range blogs {
		for _, q := range []struct{ meta, parent, fk, pk string }{
			{"postmeta", "posts", "post_id", "ID"},
			{"commentmeta", "comments", "comment_id", "comment_ID"},
		} {
			t, ok := tables[b.Prefix+q.meta]
			if !ok || t.Rows > maxOrphanRows {
				continue
			}
			var n int64
			err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM `"+b.Prefix+q.meta+"` m LEFT JOIN `"+b.Prefix+q.parent+"` p ON p."+q.pk+" = m."+q.fk+
				" WHERE p."+q.pk+" IS NULL").Scan(&n)
			if missing(err) {
				continue
			}
			if err != nil {
				return out, err
			}
			out[strconv.FormatInt(b.ID, 10)+"/"+q.meta] = n
		}
	}
	return out, nil
}
