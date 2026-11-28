package checks

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/encodia/wpatrol/internal/discovery"
	"github.com/encodia/wpatrol/internal/findings"
)

// phpExtensions are extensions that a web server may execute as PHP.
var phpExtensions = map[string]bool{
	".php": true, ".phtml": true, ".pht": true, ".phar": true, ".phps": true,
	".php3": true, ".php4": true, ".php5": true, ".php7": true, ".php8": true,
}

func isPHP(name string) bool {
	return phpExtensions[strings.ToLower(filepath.Ext(name))]
}

// sniffBytes is how much of each non-PHP file is inspected for PHP code.
// Payloads disguised as images (the classic fake .ico) start with PHP code,
// and reading only the head keeps large media libraries cheap to scan.
const sniffBytes = 1024

// UploadsPHP looks for executable code in the uploads directory, where
// WordPress only ever stores media.
type UploadsPHP struct{}

func (UploadsPHP) ID() string { return "uploads-php" }

func (u UploadsPHP) Run(_ context.Context, site discovery.Site) ([]findings.Finding, error) {
	if site.ContentDir == "" {
		return nil, errors.New("content directory unknown: uploads not checked")
	}
	dir := filepath.Join(site.ContentDir, "uploads")
	if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	// Deployment tools (Deployer, Capistrano) link uploads to a shared
	// directory, and WalkDir does not follow a link, not even as its root.
	dir = resolveDir(dir)

	var (
		phpFiles, hidden, disguised, infos []findings.Finding
		malwareHtaccess                    []string
		unreadable                         int
	)
	add := func(sev findings.Severity, path, msg string) findings.Finding {
		return findings.Finding{Severity: sev, Check: u.ID(), Site: site.WebRoot, Path: path, Message: msg}
	}

	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			unreadable++
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		name := strings.ToLower(d.Name())
		switch {
		case isPHP(name):
			benign, err := benignPHP(path)
			switch {
			case err != nil:
				unreadable++
			case benign:
			case knownUploadsFile(path) != "":
				if dangerous, err := fileContainsDangerous(path); err != nil {
					unreadable++
				} else if dangerous {
					phpFiles = append(phpFiles, add(findings.High, path, knownUploadsFile(path)+" containing suspicious code (eval, system, base64_decode...)"))
				} else {
					infos = append(infos, add(findings.Info, path, knownUploadsFile(path)+": custom code by design, review it now and then"))
				}
			default:
				phpFiles = append(phpFiles, add(findings.High, path, "PHP file in the uploads directory"))
			}
		case name == ".user.ini" || name == "php.ini":
			phpFiles = append(phpFiles, add(findings.High, path, "PHP configuration file in uploads: it can load code on every request (auto_prepend_file)"))
		case name == ".htaccess":
			enables, err := htaccessEnablesPHP(path)
			if data, rerr := readSmall(path, 256<<10); rerr == nil && malwareAllowList(data) != nil {
				malwareHtaccess = append(malwareHtaccess, path)
				return nil
			}
			if err != nil {
				unreadable++
			} else if enables {
				phpFiles = append(phpFiles, add(findings.High, path, ".htaccess in uploads makes the web server execute PHP"))
			}
		case strings.Contains(name, ".php."):
			hidden = append(hidden, add(findings.Medium, path, "file name hides a PHP extension"))
		default:
			found, err := startsWithPHP(path)
			if err != nil {
				unreadable++
			} else if found {
				disguised = append(disguised, add(findings.Critical, path, "PHP code hidden in a file with a non-PHP extension"))
			}
		}
		return nil
	})

	var out []findings.Finding
	// The malware writes its .htaccess in every directory: one finding.
	switch n := len(malwareHtaccess); {
	case n == 1:
		out = append(out, add(findings.Critical, malwareHtaccess[0], ".htaccess allows only a list of PHP files: the signature of known malware"))
	case n > 1:
		sort.Strings(malwareHtaccess)
		out = append(out, add(findings.Critical, malwareHtaccess[0],
			fmt.Sprintf("%d .htaccess files in uploads allow only a list of PHP files: the signature of known malware", n)))
	}
	out = append(out, capFindings(disguised, add(findings.Critical, dir, ""), "more files with hidden PHP code in uploads")...)
	out = append(out, capFindings(phpFiles, add(findings.High, dir, ""), "more PHP files in uploads")...)
	out = append(out, capFindings(hidden, add(findings.Medium, dir, ""), "more files hiding a PHP extension in uploads")...)
	out = append(out, infos...)

	if err != nil {
		return out, err
	}
	if unreadable > 0 {
		return out, fmt.Errorf("%d files or directories in uploads could not be read", unreadable)
	}
	return out, nil
}

var (
	// phpAtStart matches a file that is PHP from its first byte (the classic
	// fake .ico). The short "<?=" tag only counts there.
	phpAtStart = regexp.MustCompile(`(?i)^(\xef\xbb\xbf)?\s*<\?(php\s|=)`)
	// phpAnywhere matches a full opening tag followed by whitespace anywhere
	// in the head, e.g. after a GIF header in a polyglot file. Shorter
	// patterns such as "<?=" appear by chance in compressed image data: on
	// 300,000 random images they produced a dozen false positives.
	phpAnywhere = regexp.MustCompile(`(?i)<\?php\s`)
)

// enablePHP matches Apache directives that hand files to the PHP engine.
// Only the handler or type name counts: "AddHandler cgi-script .php" with
// "Options -ExecCGI" is the snippet (used by Wordfence, among others) that
// DISABLES PHP in uploads.
var enablePHP = regexp.MustCompile(`(?im)^\s*(AddHandler|SetHandler|AddType|ForceType)\s+["']?[^\s"']*(php|x-httpd)`)

// htaccessEnablesPHP reports whether an .htaccess file turns on PHP
// execution, the usual way to run a payload uploaded as an image. An
// .htaccess that blocks PHP (common hardening) is fine.
func htaccessEnablesPHP(path string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 64<<10))
	if err != nil {
		return false, err
	}
	return enablePHP.Match(data), nil
}

// startsWithPHP reports whether the first sniffBytes of a file contain PHP
// code: a file starting with an opening tag, or a full "<?php" tag anywhere.
func startsWithPHP(path string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	buf := make([]byte, sniffBytes)
	n, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return false, err
	}
	head := buf[:n]
	if isArchive(head) {
		return false, nil
	}
	if guardHeader.Match(head) {
		// Some plugins start their log files with "<?php exit; ?>" so that the
		// file cannot be read through the web: protective, not malicious.
		return false, nil
	}
	return phpAtStart.Match(head) || phpAnywhere.Match(head), nil
}

var guardHeader = regexp.MustCompile(`(?i)^\s*<\?php\s+(exit|die)\b[^?]*\?>`)

// knownUploadsPHP are PHP files that plugins keep in uploads on purpose,
// holding code written by the site's administrators.
var knownUploadsPHP = map[string]string{
	"wpallimport/functions.php": "WP All Import custom functions file",
}

func knownUploadsFile(path string) string {
	slash := filepath.ToSlash(path)
	for suffix, desc := range knownUploadsPHP {
		if strings.HasSuffix(slash, "/uploads/"+suffix) {
			return desc
		}
	}
	return ""
}

func fileContainsDangerous(path string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxClassifySize))
	if err != nil {
		return false, err
	}
	return containsDangerous(data), nil
}

// resolveDir returns the target of dir when it is a symbolic link, so that
// it can be walked; otherwise (or if it cannot be resolved) dir itself.
func resolveDir(dir string) string {
	if real, err := filepath.EvalSymlinks(dir); err == nil {
		return real
	}
	return dir
}
