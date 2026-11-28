package wpdb

import (
	"errors"
	"os"
	"path/filepath"

	"github.com/encodia/wpatrol/internal/discovery"
)

// Constant is a constant of the configuration as read from its files.
type Constant struct {
	Value string
	// Known is false when the value cannot be told: computed at run time,
	// from a variable not in a .env file, or defined differently in
	// several places.
	Known bool
}

// Constants reads the constants the configuration of a site defines, the
// way WordPress would end up with them: wp-config.php (and the files it
// includes) for classic installations; for Bedrock and Radicle
// application.php, then the file of the environment (WP_ENV, production by
// default), whose definitions win. true is "1", false "".
func Constants(site discovery.Site) (map[string]Constant, error) {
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
	var files []string
	if site.Layout == discovery.LayoutBedrock || site.Layout == discovery.LayoutRadicle {
		env := envs["WP_ENV"]
		if env == "" {
			env = "production"
		}
		for _, dir := range []string{"config", "bedrock"} {
			app := filepath.Join(site.ProjectRoot, dir, "application.php")
			if _, err := os.Stat(app); err == nil {
				files = append(files, app, filepath.Join(site.ProjectRoot, dir, "environments", env+".php"))
				break
			}
		}
	} else if wpConfig != "" {
		files = append(files, wpConfig)
	}
	if len(files) == 0 {
		return nil, errors.New("configuration file not found")
	}
	out := map[string]Constant{}
	for _, f := range files {
		if _, err := os.Stat(f); err != nil {
			continue // no file for this environment
		}
		cfg, err := readPHPConfig(f)
		if err != nil {
			return nil, err
		}
		for name, vals := range cfg.defines {
			v, err := single(name, vals)
			var ee errEnv
			if errors.As(err, &ee) {
				if s, ok := envs[ee.name]; ok {
					v, err = s, nil
				}
			}
			c := Constant{Value: v, Known: err == nil}
			if c.Known && (v == "true" || v == "false") {
				// A boolean taken from .env (WP_DEBUG=true).
				if v == "true" {
					c.Value = "1"
				} else {
					c.Value = ""
				}
			}
			out[name] = c // later files win
		}
	}
	return out, nil
}

// On tells whether a known constant is true for PHP.
func (c Constant) On() bool {
	return c.Known && c.Value != "" && c.Value != "0"
}
