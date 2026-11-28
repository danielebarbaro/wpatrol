// Package discovery finds WordPress installations on the local filesystem.
//
// Discovery never executes site code: it only looks at files and directories.
// A directory is considered a WordPress core when it contains both
// wp-includes/version.php and wp-settings.php. Starting from the core, the
// surrounding layout (classic, Bedrock, Radicle, generic Composer) is inferred
// from marker files rather than hard-coded paths, so variants keep working.
package discovery

// Layout describes how a WordPress installation is organised on disk.
type Layout string

const (
	// LayoutClassic is the standard layout: core, wp-content and wp-config.php
	// in the same directory (wp-config.php may also sit one level above).
	LayoutClassic Layout = "classic"
	// LayoutBedrock is Roots Bedrock: core in web/wp, content in web/app,
	// configuration in config/application.php and .env.
	LayoutBedrock Layout = "bedrock"
	// LayoutRadicle is Roots Radicle: a Bedrock variant with public/ as web root
	// and a Laravel-style project structure (Acorn).
	LayoutRadicle Layout = "radicle"
	// LayoutComposer is any other layout where core lives in its own
	// subdirectory and content in a sibling directory.
	LayoutComposer Layout = "composer"
)

// Site is a WordPress installation found on disk.
type Site struct {
	// Name is a short human-friendly label (RunCloud app name or directory name).
	Name string `json:"name"`
	// ProjectRoot is the top directory of the installation (for Composer-based
	// layouts this is where composer.json and .env live).
	ProjectRoot string `json:"project_root"`
	// WebRoot is the directory served by the web server.
	WebRoot string `json:"web_root"`
	// CoreDir is the directory that contains wp-includes and wp-admin.
	CoreDir string `json:"core_dir"`
	// ContentDir is the directory holding plugins, themes and uploads.
	ContentDir string `json:"content_dir,omitempty"`
	Layout     Layout `json:"layout"`
	// Version is the WordPress core version read from wp-includes/version.php.
	Version string `json:"version,omitempty"`
	// Locale is the localized package (e.g. "it_IT"); empty means en_US.
	Locale string `json:"locale,omitempty"`
	// ConfigFiles lists the configuration files found (wp-config.php, .env).
	ConfigFiles []string `json:"config_files,omitempty"`
	// Platform is the hosting control panel detected, e.g. "runcloud".
	Platform string `json:"platform,omitempty"`
	// Owner is the system user owning the web root.
	Owner string `json:"owner,omitempty"`
	// Warnings lists what discovery could not determine. They matter: a check
	// that cannot run must be reported, never silently skipped.
	Warnings []string `json:"warnings,omitempty"`
}

// Skipped records a path discovery could not walk, so reports can state
// their real coverage.
type Skipped struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// Result is the outcome of a discovery run.
type Result struct {
	Sites   []Site    `json:"sites"`
	Skipped []Skipped `json:"skipped,omitempty"`
}
