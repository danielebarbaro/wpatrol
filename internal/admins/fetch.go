package admins

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/go-sql-driver/mysql"

	"github.com/encodia/wpatrol/internal/wpdb"
)

// Blog is a site of the installation: the only one of a single site, or a
// site of a multisite network.
type Blog struct {
	ID     int64
	Name   string // domain and path (multisite)
	Prefix string // table prefix of its options and capabilities
}

// User is a row of the users table.
type User struct{ Login, Email string }

// CapRow is the capabilities of a user on a blog ({prefix}capabilities).
type CapRow struct {
	User, Blog int64
	Caps       map[string]any
}

// Raw is what is read from the database.
type Raw struct {
	Multisite bool
	Blogs     []Blog
	// Roles maps a blog to its roles and their capabilities. A blog
	// without a readable role list has no entry.
	Roles       map[int64]map[string]map[string]bool
	Caps        []CapRow
	Users       map[int64]User
	SuperAdmins []int64

	// AppPasswords and TwoFactor are read for the users with capabilities;
	// the *Read flags say whether that worked.
	AppPasswords     map[int64][]AppPassword
	AppPasswordsRead bool
	TwoFactor        map[int64]bool
	TwoFactorRead    bool
}

// Fetch reads the administrators of the installation. Only SELECT queries
// are run.
func Fetch(ctx context.Context, db *sql.DB, c wpdb.Credentials) (Snapshot, error) {
	raw, err := fetchRaw(ctx, db, c)
	if err != nil {
		return Snapshot{}, err
	}
	return Compute(raw), nil
}

func fetchRaw(ctx context.Context, db *sql.DB, c wpdb.Credentials) (*Raw, error) {
	p := c.Prefix
	users, usermeta := p+"users", p+"usermeta"
	if c.UserTable != "" {
		users = c.UserTable
	}
	if c.UserMetaTable != "" {
		usermeta = c.UserMetaTable
	}
	raw := &Raw{Roles: map[int64]map[string]map[string]bool{}, Users: map[int64]User{}}

	ok, err := tableExists(ctx, db, users)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("table %s not found: is the table prefix %q right?", users, p)
	}
	raw.Multisite, raw.Blogs, err = Blogs(ctx, db, c)
	if err != nil {
		return nil, err
	}

	// Roles of each blog.
	adminRoleNames := map[string]bool{"administrator": true}
	for _, b := range raw.Blogs {
		var val string
		err := db.QueryRowContext(ctx, "SELECT option_value FROM `"+b.Prefix+"options` WHERE option_name = ?", b.Prefix+"user_roles").Scan(&val)
		if errors.Is(err, sql.ErrNoRows) || isMissingTable(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		roles := parseRoles(val)
		if roles == nil {
			continue
		}
		raw.Roles[b.ID] = roles
		for name, caps := range roles {
			if len(roleDangerous(name, caps)) > 0 {
				adminRoleNames[name] = true
			}
		}
	}

	// Capabilities of the users who hold an administrator-level role or a
	// dangerous capability: the condition keeps sites with many customers
	// from returning every user.
	keyRe := regexp.MustCompile("^" + regexp.QuoteMeta(p) + `(?:(\d+)_)?capabilities$`)
	var conds []string
	var args []any
	args = append(args, likeEscape(p)+"%capabilities")
	for _, name := range sortedKeys(adminRoleNames, dangerousCaps) {
		conds = append(conds, "meta_value LIKE ?")
		args = append(args, `%"`+likeEscape(name)+`"%`)
	}
	q := "SELECT user_id, meta_key, meta_value FROM `" + usermeta + "` WHERE meta_key LIKE ? AND (" + strings.Join(conds, " OR ") + ")"
	rows, err := db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	blogIDs := map[int64]bool{}
	for _, b := range raw.Blogs {
		blogIDs[b.ID] = true
	}
	userIDs := map[int64]bool{}
	for rows.Next() {
		var uid int64
		var key, val string
		if err := rows.Scan(&uid, &key, &val); err != nil {
			rows.Close()
			return nil, err
		}
		m := keyRe.FindStringSubmatch(key)
		if m == nil {
			continue
		}
		blog := int64(1)
		if m[1] != "" {
			blog, _ = strconv.ParseInt(m[1], 10, 64)
		}
		if !blogIDs[blog] {
			continue // a deleted site of the network
		}
		v, err := wpdb.Unserialize(val)
		caps, ok := v.(map[string]any)
		if err != nil || !ok {
			continue
		}
		raw.Caps = append(raw.Caps, CapRow{User: uid, Blog: blog, Caps: caps})
		userIDs[uid] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// Network super admins: logins listed in the site_admins setting.
	var superLogins []string
	if raw.Multisite {
		rows, err := db.QueryContext(ctx, "SELECT meta_value FROM `"+p+"sitemeta` WHERE meta_key = 'site_admins'")
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var val string
			if err := rows.Scan(&val); err != nil {
				rows.Close()
				return nil, err
			}
			if v, err := wpdb.Unserialize(val); err == nil {
				if m, ok := v.(map[string]any); ok {
					for _, l := range m {
						if s, ok := l.(string); ok {
							superLogins = append(superLogins, s)
						}
					}
				}
			}
		}
		rows.Close()
	}

	// Logins and emails.
	ids := make([]any, 0, len(userIDs))
	for id := range userIDs {
		ids = append(ids, id)
	}
	if err := loadUsers(ctx, db, users, "ID", ids, raw); err != nil {
		return nil, err
	}
	if len(superLogins) > 0 {
		logins := make([]any, len(superLogins))
		for i, l := range superLogins {
			logins[i] = l
		}
		if err := loadUsers(ctx, db, users, "user_login", logins, raw); err != nil {
			return nil, err
		}
		byLogin := map[string]int64{}
		for id, u := range raw.Users {
			byLogin[u.Login] = id
		}
		for _, l := range superLogins {
			if id, ok := byLogin[l]; ok {
				raw.SuperAdmins = append(raw.SuperAdmins, id)
			}
		}
	}
	raw.AppPasswords, raw.AppPasswordsRead = appPasswords(ctx, db, usermeta, raw.Users)
	raw.TwoFactor, raw.TwoFactorRead = twoFactor(ctx, db, usermeta, p, raw.Users)
	return raw, nil
}

// userIDs lists the users read so far, as query arguments.
func userIDs(users map[int64]User) []any {
	ids := make([]any, 0, len(users))
	for id := range users {
		ids = append(ids, id)
	}
	return ids
}

func inClause(n int) string { return "(?" + strings.Repeat(",?", n-1) + ")" }

// appPasswords reads _application_passwords: a list of {uuid, name,
// created, …}.
func appPasswords(ctx context.Context, db *sql.DB, usermeta string, users map[int64]User) (map[int64][]AppPassword, bool) {
	out := map[int64][]AppPassword{}
	ids := userIDs(users)
	if len(ids) == 0 {
		return out, true
	}
	rows, err := db.QueryContext(ctx, "SELECT user_id, meta_value FROM `"+usermeta+"` WHERE meta_key = '_application_passwords' AND user_id IN "+inClause(len(ids)), ids...)
	if err != nil {
		return nil, false
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var val string
		if rows.Scan(&id, &val) != nil {
			return nil, false
		}
		v, err := wpdb.Unserialize(val)
		list, ok := v.(map[string]any)
		if err != nil || !ok {
			continue
		}
		for _, item := range list {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			ap := AppPassword{}
			ap.UUID, _ = m["uuid"].(string)
			ap.Name, _ = m["name"].(string)
			switch c := m["created"].(type) {
			case int64:
				ap.Created = c
			case string:
				ap.Created, _ = strconv.ParseInt(c, 10, 64)
			}
			if ap.UUID != "" {
				out[id] = append(out[id], ap)
			}
		}
	}
	return out, rows.Err() == nil
}

// twoFactor finds the users with two-factor authentication set up with the
// plugins of TwoFactorPlugins: Two Factor and Solid Security
// (_two_factor_enabled_providers), WP 2FA (wp_2fa_enabled_methods),
// Wordfence Login Security (its wfls_2fa_secrets table, with the main
// prefix on networks).
func twoFactor(ctx context.Context, db *sql.DB, usermeta, prefix string, users map[int64]User) (map[int64]bool, bool) {
	out := map[int64]bool{}
	ids := userIDs(users)
	if len(ids) == 0 {
		return out, true
	}
	rows, err := db.QueryContext(ctx, "SELECT user_id, meta_key, meta_value FROM `"+usermeta+"` WHERE meta_key IN ('_two_factor_enabled_providers', 'wp_2fa_enabled_methods') AND user_id IN "+inClause(len(ids)), ids...)
	if err != nil {
		return nil, false
	}
	for rows.Next() {
		var id int64
		var key, val string
		if rows.Scan(&id, &key, &val) != nil {
			rows.Close()
			return nil, false
		}
		switch key {
		case "wp_2fa_enabled_methods":
			if strings.TrimSpace(val) != "" {
				out[id] = true
			}
		default:
			if v, err := wpdb.Unserialize(val); err == nil {
				if m, ok := v.(map[string]any); ok && len(m) > 0 {
					out[id] = true
				}
			}
		}
	}
	rows.Close()
	if ok, _ := tableExists(ctx, db, prefix+"wfls_2fa_secrets"); ok {
		rows, err := db.QueryContext(ctx, "SELECT DISTINCT user_id FROM `"+prefix+"wfls_2fa_secrets` WHERE user_id IN "+inClause(len(ids)), ids...)
		if err != nil {
			return nil, false
		}
		defer rows.Close()
		for rows.Next() {
			var id int64
			if rows.Scan(&id) == nil {
				out[id] = true
			}
		}
	}
	return out, true
}

// Blogs lists the sites of an installation: the only one of a single site,
// or the sites of a multisite network that are not deleted. A network
// turned back into a single site keeps its tables: the configuration
// (MULTISITE) decides, when it can be read.
func Blogs(ctx context.Context, db *sql.DB, c wpdb.Credentials) (bool, []Blog, error) {
	p := c.Prefix
	blogsOK, _ := tableExists(ctx, db, p+"blogs")
	metaOK, _ := tableExists(ctx, db, p+"sitemeta")
	multisite := blogsOK && metaOK && (c.Multisite == nil || *c.Multisite)
	if !multisite {
		return false, []Blog{{ID: 1, Prefix: p}}, nil
	}
	rows, err := db.QueryContext(ctx, "SELECT blog_id, domain, path FROM `"+p+"blogs` WHERE deleted = 0 ORDER BY blog_id")
	if err != nil {
		return true, nil, err
	}
	defer rows.Close()
	var blogs []Blog
	for rows.Next() {
		var b Blog
		var domain, path string
		if err := rows.Scan(&b.ID, &domain, &path); err != nil {
			return true, nil, err
		}
		b.Name = domain + path
		b.Prefix = blogPrefix(p, b.ID)
		blogs = append(blogs, b)
	}
	return true, blogs, rows.Err()
}

func loadUsers(ctx context.Context, db *sql.DB, table, column string, keys []any, raw *Raw) error {
	for start := 0; start < len(keys); start += 500 {
		chunk := keys[start:min(start+500, len(keys))]
		q := "SELECT ID, user_login, user_email FROM `" + table + "` WHERE " + column + " IN (?" + strings.Repeat(",?", len(chunk)-1) + ")"
		rows, err := db.QueryContext(ctx, q, chunk...)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id int64
			var u User
			if err := rows.Scan(&id, &u.Login, &u.Email); err != nil {
				rows.Close()
				return err
			}
			raw.Users[id] = u
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
	}
	return nil
}

func blogPrefix(prefix string, id int64) string {
	if id == 1 {
		return prefix
	}
	return prefix + strconv.FormatInt(id, 10) + "_"
}

func tableExists(ctx context.Context, db *sql.DB, name string) (bool, error) {
	var n int
	err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = ?", name).Scan(&n)
	return n > 0, err
}

func isMissingTable(err error) bool {
	var me *mysql.MySQLError
	return errors.As(err, &me) && me.Number == 1146
}

// parseRoles reads the {prefix}user_roles option: role => {name,
// capabilities => {cap => bool}}.
func parseRoles(val string) map[string]map[string]bool {
	v, err := wpdb.Unserialize(val)
	m, ok := v.(map[string]any)
	if err != nil || !ok {
		return nil
	}
	out := map[string]map[string]bool{}
	for role, def := range m {
		d, _ := def.(map[string]any)
		caps := map[string]bool{}
		if cm, ok := d["capabilities"].(map[string]any); ok {
			for c, on := range cm {
				caps[c] = truthy(on)
			}
		}
		out[role] = caps
	}
	return out
}

func likeEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

func sortedKeys(maps ...map[string]bool) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range maps {
		for k := range m {
			if !seen[k] {
				seen[k] = true
				out = append(out, k)
			}
		}
	}
	sort.Strings(out)
	return out
}
