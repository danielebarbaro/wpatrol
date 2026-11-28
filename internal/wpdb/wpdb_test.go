package wpdb

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/encodia/wpatrol/internal/discovery"
)

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

const wpConfig = `<?php
/** The name of the database for WordPress */
define( 'DB_NAME', 'shop_db' );
define( "DB_USER", "shop" ); // user
# define('DB_PASSWORD', 'old');
define('DB_PASSWORD', 'p@ss\'w"rd#1/*x*/');
define( 'DB_HOST', 'localhost:/run/mysqld/custom.sock' );
define('AUTH_KEY', 'put your unique phrase here');
$table_prefix = 'shp_';
if ( ! defined( 'ABSPATH' ) ) {
	define( 'ABSPATH', __DIR__ . '/' );
}
require_once ABSPATH . 'wp-settings.php';
define('DB_NAME', 'ignored after wp-settings');
`

func TestWPConfig(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "wp-config.php"), wpConfig)
	c, err := ReadCredentials(discovery.Site{WebRoot: dir, ProjectRoot: dir, ConfigFiles: []string{filepath.Join(dir, "wp-config.php")}})
	if err != nil {
		t.Fatal(err)
	}
	if c.Name != "shop_db" || c.User != "shop" || c.Password != `p@ss'w"rd#1/*x*/` || c.Host != "localhost:/run/mysqld/custom.sock" || c.Prefix != "shp_" {
		t.Errorf("credentials: %+v", c)
	}
}

func TestWPConfigIncludesAndEnv(t *testing.T) {
	dir := t.TempDir()
	web := filepath.Join(dir, "public_html")
	// Secrets kept outside the web root, included with __DIR__.
	write(t, filepath.Join(web, "wp-config.php"), `<?php
require __DIR__ . '/../secrets/db.php';
define('DB_HOST', getenv('WP_DB_HOST'));
$table_prefix = "wp_";
require_once ABSPATH . 'wp-settings.php';`)
	write(t, filepath.Join(dir, "secrets", "db.php"), `<?php define('DB_NAME','site'); define('DB_USER','u'); define('DB_PASSWORD','pw');`)
	write(t, filepath.Join(web, ".env"), "WP_DB_HOST=db.internal:3307\n")
	c, err := ReadCredentials(discovery.Site{WebRoot: web, ProjectRoot: web, ConfigFiles: []string{filepath.Join(web, "wp-config.php")}})
	if err != nil || c.Name != "site" || c.Password != "pw" || c.Host != "db.internal:3307" {
		t.Errorf("credentials: %+v, %v", c, err)
	}

	// An environment variable that is not in a .env file cannot be read.
	os.Remove(filepath.Join(web, ".env"))
	_, err = ReadCredentials(discovery.Site{WebRoot: web, ConfigFiles: []string{filepath.Join(web, "wp-config.php")}})
	if err == nil || !strings.Contains(err.Error(), "environment variable WP_DB_HOST") {
		t.Errorf("expected an environment error, got %v", err)
	}
}

func TestWPConfigPerEnvironment(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "wp-config.php"), `<?php
if ($_SERVER['HTTP_HOST'] === 'staging.example.com') {
	define('DB_NAME', 'staging');
} else {
	define('DB_NAME', 'production');
}`)
	_, err := ReadCredentials(discovery.Site{WebRoot: dir, ConfigFiles: []string{filepath.Join(dir, "wp-config.php")}})
	if err == nil || !strings.Contains(err.Error(), "more than once") {
		t.Errorf("expected an ambiguity error, got %v", err)
	}
	write(t, filepath.Join(dir, "wp-config.php"), `<?php define('DB_NAME', $name . '_db');`)
	if _, err := ReadCredentials(discovery.Site{WebRoot: dir, ConfigFiles: []string{filepath.Join(dir, "wp-config.php")}}); err == nil {
		t.Error("expected an error for a computed value")
	}
}

func TestBedrockEnv(t *testing.T) {
	proj := t.TempDir()
	write(t, filepath.Join(proj, ".env"), `# Bedrock
DB_NAME='bedrock'
DB_USER=bed
export DB_PASSWORD="se\"cret"   
DB_HOST=db.example.com:25060 # managed
DB_PREFIX=br_
WP_HOME=https://example.com
WP_SITEURL=${WP_HOME}/wp
`)
	site := discovery.Site{ProjectRoot: proj, WebRoot: filepath.Join(proj, "web"), Layout: discovery.LayoutBedrock,
		ConfigFiles: []string{filepath.Join(proj, "web", "wp-config.php"), filepath.Join(proj, ".env")}}
	c, err := ReadCredentials(site)
	if err != nil || c.Name != "bedrock" || c.User != "bed" || c.Password != `se"cret` || c.Host != "db.example.com:25060" || c.Prefix != "br_" {
		t.Errorf("credentials: %+v, %v", c, err)
	}
	write(t, filepath.Join(proj, ".env"), "DATABASE_URL=mysql://app:p%40ss@10.0.0.5:3306/appdb\n")
	c, err = ReadCredentials(site)
	if err != nil || c.Name != "appdb" || c.User != "app" || c.Password != "p@ss" || c.Host != "10.0.0.5:3306" || c.Prefix != "wp_" {
		t.Errorf("DATABASE_URL: %+v, %v", c, err)
	}
	// Prefixes are used in table names: anything unusual is refused.
	write(t, filepath.Join(proj, ".env"), "DB_NAME=x\nDB_PREFIX=wp_`; DROP\n")
	if _, err := ReadCredentials(site); err == nil {
		t.Error("expected an error for an unusual prefix")
	}
}

func TestParseHost(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "x.sock")
	cases := map[string]Address{
		"db.example.com":              {"tcp", "db.example.com:3306"},
		"db.example.com:25060":        {"tcp", "db.example.com:25060"},
		"127.0.0.1:3307":              {"tcp", "127.0.0.1:3307"},
		"localhost:" + sock:           {"unix", sock},
		"p:db.example.com":            {"tcp", "db.example.com:3306"},
		"[::1]:3307":                  {"tcp", "[::1]:3307"},
		"::1":                         {"tcp", "[::1]:3306"},
		"localhost:3307":              {"tcp", "127.0.0.1:3307"},
		":/var/run/mysqld/other.sock": {"unix", "/var/run/mysqld/other.sock"},
	}
	for in, want := range cases {
		if got := ParseHost(in); got != want {
			t.Errorf("%q: %+v, want %+v", in, got, want)
		}
	}
	// localhost uses the socket when there is one, TCP otherwise.
	if got := ParseHost("localhost"); got.Net != "unix" && got.Addr != "127.0.0.1:3306" {
		t.Errorf("localhost: %+v", got)
	}
}

func TestUnserialize(t *testing.T) {
	v, err := Unserialize(`a:2:{s:13:"administrator";a:2:{s:4:"name";s:13:"Administrator";s:12:"capabilities";a:2:{s:14:"manage_options";b:1;s:8:"level_10";i:1;}}i:5;s:6:"àèì";}`)
	if err != nil {
		t.Fatal(err)
	}
	m := v.(map[string]any)
	admin := m["administrator"].(map[string]any)["capabilities"].(map[string]any)
	if admin["manage_options"] != true || admin["level_10"] != int64(1) || m["5"] != "àèì" {
		t.Errorf("unserialize: %#v", m)
	}
	for _, bad := range []string{"", "a:1:{s:1:\"x\";}", `s:5:"abc";`, `O:8:"stdClass":0:{}`, "a:99999999:{"} {
		if _, err := Unserialize(bad); err == nil {
			t.Errorf("%q: expected an error", bad)
		}
	}
}

func TestMultisiteConstant(t *testing.T) {
	read := func(site discovery.Site) *bool {
		t.Helper()
		c, err := ReadCredentials(site)
		if err != nil {
			t.Fatal(err)
		}
		return c.Multisite
	}
	dir := t.TempDir()
	cfg := filepath.Join(dir, "wp-config.php")
	classic := discovery.Site{WebRoot: dir, ProjectRoot: dir, ConfigFiles: []string{cfg}}
	for src, want := range map[string]bool{
		`<?php define('DB_NAME','x');`:                                     false, // absent: single site
		`<?php define('DB_NAME','x'); define( 'MULTISITE', true );`:        true,
		`<?php define('DB_NAME','x'); define('MULTISITE', false);`:         false,
		`<?php define('DB_NAME','x'); // define('MULTISITE', true);`:       false,
		`<?php define('DB_NAME','x'); define('WP_ALLOW_MULTISITE', true);`: false, // network setup allowed, not enabled
	} {
		write(t, cfg, src)
		if got := read(classic); got == nil || *got != want {
			t.Errorf("%s: multisite = %v, want %v", src, got, want)
		}
	}
	write(t, cfg, `<?php define('DB_NAME','x'); define('MULTISITE', $multi);`)
	if got := read(classic); got != nil {
		t.Errorf("computed value: %v, want unknown", *got)
	}

	// Bedrock: Config::define in config/application.php, value from .env.
	proj := t.TempDir()
	write(t, filepath.Join(proj, ".env"), "DB_NAME=b\nMULTISITE=true\n")
	write(t, filepath.Join(proj, "config", "application.php"), `<?php
use Roots\WPConfig\Config;
use function Env\env;
Config::define('WP_HOME', env('WP_HOME'));
Config::define('MULTISITE', env('MULTISITE'));
Config::apply();`)
	bedrock := discovery.Site{ProjectRoot: proj, WebRoot: filepath.Join(proj, "web"), Layout: discovery.LayoutBedrock,
		ConfigFiles: []string{filepath.Join(proj, ".env")}}
	if got := read(bedrock); got == nil || !*got {
		t.Errorf("bedrock multisite from .env: %v", got)
	}
	write(t, filepath.Join(proj, ".env"), "DB_NAME=b\n")
	if got := read(bedrock); got == nil || *got {
		t.Errorf("bedrock without MULTISITE in .env: %v", got)
	}
}
