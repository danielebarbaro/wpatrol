package wpdb

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/go-sql-driver/mysql"
)

// Address is where the database server listens.
type Address struct {
	Net  string // "tcp" or "unix"
	Addr string
}

func (a Address) String() string {
	if a.Net == "unix" {
		return "socket " + a.Addr
	}
	return a.Addr
}

// socketPaths are where MySQL and MariaDB put their socket on common
// distributions. PHP connects to "localhost" through the socket.
var socketPaths = []string{
	"/var/run/mysqld/mysqld.sock", "/run/mysqld/mysqld.sock",
	"/var/lib/mysql/mysql.sock", "/tmp/mysql.sock", "/var/run/mysql/mysql.sock",
}

// ParseHost reads DB_HOST the way PHP's mysqli does: "localhost" (socket),
// "host", "host:port", "host:/path/to/socket", "[::1]:3306", with an
// optional "p:" prefix (persistent connection).
func ParseHost(host string) Address {
	host = strings.TrimPrefix(strings.TrimSpace(host), "p:")
	name, rest := host, ""
	if strings.HasPrefix(host, "[") {
		if i := strings.Index(host, "]"); i > 0 {
			name, rest = host[1:i], strings.TrimPrefix(host[i+1:], ":")
		}
	} else if i := strings.Index(host, ":"); i >= 0 {
		// One colon: host and port or socket. More: a bare IPv6 address.
		if strings.Count(host, ":") == 1 || strings.HasPrefix(host[i+1:], "/") {
			name, rest = host[:i], host[i+1:]
		}
	}
	if strings.HasPrefix(rest, "/") {
		return Address{Net: "unix", Addr: rest}
	}
	if name == "" || name == "localhost" {
		if rest == "" {
			for _, p := range socketPaths {
				if fi, err := os.Stat(p); err == nil && fi.Mode()&os.ModeSocket != 0 {
					return Address{Net: "unix", Addr: p}
				}
			}
		}
		name = "127.0.0.1"
	}
	port := "3306"
	if rest != "" {
		port = rest
	}
	return Address{Net: "tcp", Addr: net.JoinHostPort(name, port)}
}

// Timeouts keep a scan from hanging on an unreachable server.
const (
	dialTimeout  = 10 * time.Second
	queryTimeout = 30 * time.Second
)

var registerTLS sync.Mutex

// Open connects to the database of c in a read-only session: wpatrol only
// reads. The connection is encrypted when the server supports it; the
// certificate is verified when the configuration names a CA (MYSQL_SSL_CA),
// as WordPress does.
func Open(ctx context.Context, c Credentials) (*sql.DB, Address, error) {
	addr := ParseHost(c.Host)
	cfg := mysql.NewConfig()
	cfg.User, cfg.Passwd, cfg.DBName = c.User, c.Password, c.Name
	cfg.Net, cfg.Addr = addr.Net, addr.Addr
	cfg.Timeout, cfg.ReadTimeout, cfg.WriteTimeout = dialTimeout, queryTimeout, queryTimeout
	cfg.AllowNativePasswords = true
	cfg.AllowCleartextPasswords = false
	cfg.Collation = "utf8mb4_general_ci"
	if addr.Net == "tcp" {
		cfg.TLSConfig = "preferred"
		if c.SSLCA != "" {
			name, err := tlsWithCA(c.SSLCA, addr)
			if err != nil {
				return nil, addr, err
			}
			cfg.TLSConfig = name
		}
	}
	conn, err := mysql.NewConnector(cfg)
	if err != nil {
		return nil, addr, err
	}
	db := sql.OpenDB(conn)
	db.SetMaxOpenConns(1)
	db.SetConnMaxLifetime(5 * time.Minute)

	ctx, cancel := context.WithTimeout(ctx, dialTimeout+queryTimeout)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, addr, describeError(err, addr)
	}
	// Belt and braces: wpatrol only runs SELECT queries, and the session
	// refuses writes anyway (MySQL 5.6.5+, MariaDB 10.0+).
	db.ExecContext(ctx, "SET SESSION TRANSACTION READ ONLY")
	return db, addr, nil
}

func tlsWithCA(caFile string, addr Address) (string, error) {
	pem, err := os.ReadFile(caFile)
	if err != nil {
		return "", fmt.Errorf("MYSQL_SSL_CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return "", fmt.Errorf("MYSQL_SSL_CA: no certificate in %s", caFile)
	}
	host, _, _ := net.SplitHostPort(addr.Addr)
	name := "wpatrol-" + caFile
	registerTLS.Lock()
	defer registerTLS.Unlock()
	err = mysql.RegisterTLSConfig(name, &tls.Config{RootCAs: pool, ServerName: host, MinVersion: tls.VersionTLS12})
	return name, err
}

// describeError turns driver errors into messages that say what to check.
// They never contain the password.
func describeError(err error, addr Address) error {
	var me *mysql.MySQLError
	var ne net.Error
	switch {
	case errors.As(err, &me) && (me.Number == 1045 || me.Number == 1044):
		return fmt.Errorf("database at %s refused the credentials of the configuration (MySQL error %d)", addr, me.Number)
	case errors.As(err, &me) && me.Number == 1049:
		return fmt.Errorf("database at %s: the database named in the configuration does not exist", addr)
	case errors.As(err, &ne) && ne.Timeout():
		return fmt.Errorf("database at %s not reachable within %s (firewall, or a host only reachable from containers?)", addr, dialTimeout)
	case errors.Is(err, os.ErrNotExist):
		return fmt.Errorf("database socket %s not found", addr.Addr)
	default:
		return fmt.Errorf("cannot connect to the database at %s: %v", addr, err)
	}
}
