// Package wpdb reads the database settings of a WordPress installation and
// opens a read-only connection to its database.
package wpdb

import (
	"bufio"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/encodia/wpatrol/internal/discovery"
)

// Credentials are the database settings of a site. They never appear in
// output or errors.
type Credentials struct {
	Name, User, Password, Host string
	// Prefix is the table prefix ($table_prefix, DB_PREFIX).
	Prefix string
	// SSLCA is the CA certificate to verify the server with (MYSQL_SSL_CA).
	SSLCA string
	// UserTable and UserMetaTable replace the users tables when set
	// (CUSTOM_USER_TABLE, CUSTOM_USER_META_TABLE).
	UserTable, UserMetaTable string
	// Source is the file the settings were read from.
	Source string
	// Multisite tells whether the configuration enables a multisite
	// network (the MULTISITE constant); nil when it cannot be read.
	// WordPress decides on the constant, not on the tables, which stay in
	// the database of a site that was a network once.
	Multisite *bool
}

var reIdentifier = regexp.MustCompile(`^[A-Za-z0-9_$]+$`)

// ReadCredentials finds the database settings of site: the .env file of
// Bedrock and Radicle projects, otherwise wp-config.php and the files it
// includes. Values taken from environment variables are looked up in the
// .env files next to the configuration.
func ReadCredentials(site discovery.Site) (Credentials, error) {
	var wpConfig, envFile string
	for _, f := range site.ConfigFiles {
		switch filepath.Base(f) {
		case "wp-config.php":
			wpConfig = f
		case ".env":
			envFile = f
		}
	}
	envs := envLookup(site, envFile, wpConfig)

	var c Credentials
	var err error
	switch {
	case envFile != "" && (site.Layout == discovery.LayoutBedrock || site.Layout == discovery.LayoutRadicle || wpConfig == ""):
		c, err = fromEnv(envFile, envs)
	case wpConfig != "":
		c, err = fromWPConfig(wpConfig, envs)
	default:
		return c, errors.New("configuration file not found")
	}
	if err != nil {
		return c, err
	}
	c.Multisite = multisite(site, wpConfig, envs)
	if c.Name == "" {
		return c, errNoDBName
	}
	if c.Host == "" {
		c.Host = "localhost"
	}
	if c.Prefix == "" {
		c.Prefix = "wp_"
	}
	for _, t := range []string{c.Prefix, c.UserTable, c.UserMetaTable} {
		// Table names cannot be passed as query parameters: only plain
		// identifiers are accepted.
		if t != "" && !reIdentifier.MatchString(t) {
			return c, fmt.Errorf("unusual table prefix or table name %q in %s", t, c.Source)
		}
	}
	return c, nil
}

func fromWPConfig(path string, envs map[string]string) (Credentials, error) {
	c := Credentials{Source: path}
	cfg, err := readPHPConfig(path)
	if err != nil {
		return c, err
	}
	get := func(name string) (string, error) {
		v, err := single(name, cfg.defines[name])
		var ee errEnv
		if errors.As(err, &ee) {
			if s, ok := envs[ee.name]; ok {
				return s, nil
			}
		}
		return v, err
	}
	for _, f := range []struct {
		name string
		dst  *string
	}{
		{"DB_NAME", &c.Name}, {"DB_USER", &c.User}, {"DB_PASSWORD", &c.Password}, {"DB_HOST", &c.Host},
		{"MYSQL_SSL_CA", &c.SSLCA}, {"CUSTOM_USER_TABLE", &c.UserTable}, {"CUSTOM_USER_META_TABLE", &c.UserMetaTable},
	} {
		if *f.dst, err = get(f.name); err != nil {
			return c, err
		}
	}
	if c.Prefix, err = single("$table_prefix", cfg.prefix); err != nil {
		var ee errEnv
		if !errors.As(err, &ee) {
			return c, err
		}
		if c.Prefix = envs[ee.name]; c.Prefix == "" {
			return c, err
		}
	}
	return c, nil
}

// multisite reads the MULTISITE constant: from wp-config.php, and for
// Bedrock and Radicle from their configuration (config/application.php,
// bedrock/application.php), resolving env() with the .env files. Absent
// means a single site, as for WordPress.
func multisite(site discovery.Site, wpConfig string, envs map[string]string) *bool {
	files := []string{}
	if wpConfig != "" {
		files = append(files, wpConfig)
	}
	if site.ProjectRoot != "" {
		for _, f := range []string{"config/application.php", "bedrock/application.php"} {
			p := filepath.Join(site.ProjectRoot, filepath.FromSlash(f))
			if _, err := os.Stat(p); err == nil {
				files = append(files, p)
			}
		}
	}
	var vals []value
	for _, f := range files {
		cfg, err := readPHPConfig(f)
		if err != nil {
			return nil
		}
		vals = append(vals, cfg.defines["MULTISITE"]...)
	}
	v, err := single("MULTISITE", vals)
	var ee errEnv
	if errors.As(err, &ee) {
		v, err = envs[ee.name], nil
	}
	if err != nil {
		return nil
	}
	on := v != "" && v != "0" && !strings.EqualFold(v, "false")
	return &on
}

// fromEnv reads the settings used by Bedrock and Radicle: DB_NAME, DB_USER,
// DB_PASSWORD, DB_HOST, DB_PREFIX, or DATABASE_URL.
func fromEnv(path string, envs map[string]string) (Credentials, error) {
	vars, err := parseDotEnv(path)
	if err != nil {
		return Credentials{}, err
	}
	c := Credentials{
		Source: path, Name: vars["DB_NAME"], User: vars["DB_USER"], Password: vars["DB_PASSWORD"],
		Host: vars["DB_HOST"], Prefix: vars["DB_PREFIX"], SSLCA: vars["MYSQL_SSL_CA"],
	}
	if u := vars["DATABASE_URL"]; u != "" && c.Name == "" {
		pu, err := url.Parse(u)
		if err != nil || pu.Host == "" {
			return c, errors.New("DATABASE_URL in " + path + " cannot be read")
		}
		c.Host = pu.Host
		c.Name = strings.TrimPrefix(pu.Path, "/")
		c.User = pu.User.Username()
		c.Password, _ = pu.User.Password()
	}
	return c, nil
}

// envLookup collects the variables of the .env files a configuration may
// load: the project's, and one next to wp-config.php.
func envLookup(site discovery.Site, envFile, wpConfig string) map[string]string {
	out := map[string]string{}
	var files []string
	if envFile != "" {
		files = append(files, envFile)
	}
	if wpConfig != "" {
		files = append(files, filepath.Join(filepath.Dir(wpConfig), ".env"))
	}
	if site.ProjectRoot != "" {
		files = append(files, filepath.Join(site.ProjectRoot, ".env"))
	}
	for _, f := range files {
		vars, err := parseDotEnv(f)
		if err != nil {
			continue
		}
		for k, v := range vars {
			if _, ok := out[k]; !ok {
				out[k] = v
			}
		}
	}
	return out
}

var reEnvRef = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

// parseDotEnv reads a .env file the way phpdotenv does for the common
// cases: KEY=value, optional "export", quotes, comments and ${VAR}
// references to earlier variables.
func parseDotEnv(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	vars := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch {
		case len(v) >= 2 && v[0] == '\'' && strings.LastIndexByte(v, '\'') > 0:
			v = v[1:strings.LastIndexByte(v, '\'')] // literal
		case len(v) >= 2 && v[0] == '"' && strings.LastIndexByte(v, '"') > 0:
			v = v[1:strings.LastIndexByte(v, '"')]
			v = strings.NewReplacer(`\"`, `"`, `\\`, `\`, `\n`, "\n").Replace(v)
			v = expandEnv(v, vars)
		default:
			if i := strings.Index(v, " #"); i >= 0 {
				v = strings.TrimSpace(v[:i])
			}
			v = expandEnv(v, vars)
		}
		vars[k] = v
	}
	return vars, sc.Err()
}

func expandEnv(v string, vars map[string]string) string {
	return reEnvRef.ReplaceAllStringFunc(v, func(m string) string {
		return vars[m[2:len(m)-1]]
	})
}
