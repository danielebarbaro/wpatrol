package wpdb

import (
	"os"
	"path/filepath"
	"testing"
)

// The configuration of a site may have been written by an attacker: reading
// it must never crash or hang a scan.

func FuzzReadPHPConfig(f *testing.F) {
	for _, s := range []string{
		"<?php define('DB_NAME', 'wp'); $table_prefix = 'wp_'; require_once ABSPATH . 'wp-settings.php';",
		"<?php define( 'DB_PASSWORD', getenv('DB_PASSWORD') ); define('DB_HOST', \"db:3306\");",
		"<?php /* comment */ # x\n define('A', __DIR__ . '/x'); include dirname(__FILE__) . '/secrets.php';",
		"<?php define('X', env('X', 'default')); define('Y', $_SERVER['Y']); define('Z', true);",
		"<?php define(", "<?php '", "<?php \"\\", "<?php /*",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, src string) {
		dir := t.TempDir()
		path := filepath.Join(dir, "wp-config.php")
		if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := readPHPConfig(path)
		if err != nil {
			return
		}
		for name, vals := range cfg.defines {
			single(name, vals)
		}
		single("$table_prefix", cfg.prefix)
	})
}

func FuzzUnserialize(f *testing.F) {
	for _, s := range []string{
		`a:1:{s:13:"administrator";b:1;}`,
		`a:2:{i:0;s:3:"abc";s:1:"k";a:1:{i:1;d:1.5;}}`,
		`N;`, `b:0;`, `i:-3;`, `s:5:"short";`, `a:9999999999:{`, `s:-1:"";`,
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		Unserialize(s)
	})
}

func FuzzParseDotEnv(f *testing.F) {
	for _, s := range []string{
		"DB_NAME=wp\nDB_PASSWORD='p#ss'\nexport DB_HOST=\"localhost\"\n",
		"A=1\nB=${A}x\n# comment\nC=\"a\\\"b\\n\" # trailing\n",
		"=\n'\n\"\nX=${", "DATABASE_URL=mysql://u:p@h:3306/db",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		path := filepath.Join(t.TempDir(), ".env")
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		parseDotEnv(path)
	})
}

func FuzzParseHost(f *testing.F) {
	for _, s := range []string{"localhost", "db:3307", "localhost:/var/run/mysqld/mysqld.sock", "[::1]:3306", "p:db", "", ":", "[", "[::1"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		ParseHost(s)
	})
}
