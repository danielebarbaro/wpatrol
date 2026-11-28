package wpdb

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// The configuration is PHP code, which wpatrol never runs: it is read as
// text, and only the forms used in practice are understood. Anything else
// (credentials computed at run time, read from environment variables, or
// different per environment) is reported instead of guessed.

// token is a piece of PHP source: a string literal (str set), or anything
// else (text).
type token struct {
	text  string
	str   string
	isStr bool
}

// tokenize splits PHP source into tokens, dropping comments and whitespace.
// Only what is needed to read define() calls and assignments is handled.
func tokenize(src string) []token {
	var out []token
	i := 0
	for i < len(src) {
		c := src[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '#' && !(i+1 < len(src) && src[i+1] == '['), c == '/' && i+1 < len(src) && src[i+1] == '/':
			for i < len(src) && src[i] != '\n' {
				if src[i] == '?' && i+1 < len(src) && src[i+1] == '>' {
					break
				}
				i++
			}
		case c == '/' && i+1 < len(src) && src[i+1] == '*':
			end := strings.Index(src[i+2:], "*/")
			if end < 0 {
				return out
			}
			i += end + 4
		case c == '\'' || c == '"':
			s, n, ok := readString(src[i:])
			if !ok {
				return out
			}
			out = append(out, token{str: s, isStr: true, text: src[i : i+n]})
			i += n
		case isIdent(c) || c == '$':
			j := i + 1
			for j < len(src) && isIdent(src[j]) {
				j++
			}
			out = append(out, token{text: src[i:j]})
			i = j
		default:
			out = append(out, token{text: string(c)})
			i++
		}
	}
	return out
}

func isIdent(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '\\' || c >= 0x80
}

// readString reads a quoted PHP string at the start of s. It returns the
// value, the length consumed and false when the string is not closed.
// Double-quoted strings with variables ("$x") are returned as they are: they
// are not used for credentials in practice.
func readString(s string) (string, int, bool) {
	q := s[0]
	var b strings.Builder
	for i := 1; i < len(s); i++ {
		c := s[i]
		switch {
		case c == q:
			return b.String(), i + 1, true
		case c == '\\' && i+1 < len(s):
			n := s[i+1]
			if q == '\'' {
				// Single quotes only escape \' and \\.
				if n == '\'' || n == '\\' {
					b.WriteByte(n)
					i++
				} else {
					b.WriteByte(c)
				}
				continue
			}
			i++
			switch n {
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			case 'r':
				b.WriteByte('\r')
			case '\\', '"', '$':
				b.WriteByte(n)
			default:
				b.WriteByte('\\')
				b.WriteByte(n)
			}
		default:
			b.WriteByte(c)
		}
	}
	return "", 0, false
}

// value is the result of reading a PHP expression.
type value struct {
	s string
	// env is set when the value comes from an environment variable
	// (getenv('X'), $_ENV['X'], $_SERVER['X'], env('X')).
	env string
	ok  bool
}

// evalExpr reads the expressions wp-config.php files use for credentials
// and include paths: string literals, concatenations of them, __DIR__,
// dirname(__FILE__), ABSPATH and environment lookups.
func evalExpr(toks []token, dir string, consts map[string]string) value {
	var b strings.Builder
	envName := ""
	parts := 0
	for i := 0; i < len(toks); i++ {
		t := toks[i]
		switch {
		case t.isStr:
			b.WriteString(t.str)
		case t.text == ".":
			continue
		case t.text == "(" || t.text == ")":
			continue // parentheses around an expression
		case strings.EqualFold(t.text, "true"):
			b.WriteString("1")
		case strings.EqualFold(t.text, "false"):
			// PHP's false converts to an empty string.
		case t.text == "__DIR__":
			b.WriteString(dir)
		case t.text == "dirname" && i+3 < len(toks) && toks[i+1].text == "(" && toks[i+2].text == "__FILE__" && toks[i+3].text == ")":
			b.WriteString(dir)
			i += 3
		case (t.text == "getenv" || t.text == "env") && i+3 < len(toks) && toks[i+1].text == "(" && toks[i+2].isStr:
			envName = toks[i+2].str
			i += 2
			// Skip a default argument: env('X', 'default').
			for i+1 < len(toks) && toks[i+1].text != ")" {
				i++
			}
			i++
		case (t.text == "$_ENV" || t.text == "$_SERVER") && i+3 < len(toks) && toks[i+1].text == "[" && toks[i+2].isStr && toks[i+3].text == "]":
			envName = toks[i+2].str
			i += 3
		case consts[t.text] != "":
			b.WriteString(consts[t.text])
		default:
			return value{} // anything else: computed at run time
		}
		parts++
	}
	if envName != "" {
		return value{env: envName}
	}
	return value{s: b.String(), ok: parts > 0}
}

// phpConfig is what was read from wp-config.php and the files it includes.
type phpConfig struct {
	defines map[string][]value
	prefix  []value
}

// maxIncludes bounds the files followed from wp-config.php.
const maxIncludes = 8

// readPHPConfig reads define() calls and $table_prefix from path, following
// include and require with a fixed path.
func readPHPConfig(path string) (*phpConfig, error) {
	cfg := &phpConfig{defines: map[string][]value{}}
	seen := map[string]bool{}
	var read func(path string) error
	read = func(path string) error {
		if seen[path] || len(seen) >= maxIncludes {
			return nil
		}
		seen[path] = true
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		dir := filepath.Dir(path)
		consts := map[string]string{"ABSPATH": dir + "/"}
		toks := tokenize(string(data))
		for i := 0; i < len(toks); i++ {
			t := toks[i]
			switch {
			case strings.EqualFold(t.text, "define") && i+1 < len(toks) && toks[i+1].text == "(":
				args, end := callArgs(toks, i+1)
				i = end
				if len(args) >= 2 && len(args[0]) == 1 && args[0][0].isStr {
					cfg.defines[args[0][0].str] = append(cfg.defines[args[0][0].str], evalExpr(args[1], dir, consts))
				}
			case t.text == "$table_prefix" && i+1 < len(toks) && toks[i+1].text == "=":
				end := i + 2
				for end < len(toks) && toks[end].text != ";" {
					end++
				}
				cfg.prefix = append(cfg.prefix, evalExpr(toks[i+2:end], dir, consts))
				i = end
			case isInclude(t.text):
				end := i + 1
				for end < len(toks) && toks[end].text != ";" {
					end++
				}
				v := evalExpr(toks[i+1:end], dir, consts)
				i = end
				// wp-settings.php starts WordPress: everything after it is not
				// configuration.
				if v.ok && strings.HasSuffix(v.s, "wp-settings.php") {
					return nil
				}
				if v.ok && v.s != "" && !strings.Contains(v.s, "/vendor/") {
					p := v.s
					if !filepath.IsAbs(p) {
						p = filepath.Join(dir, p)
					}
					if _, err := os.Stat(p); err == nil {
						if err := read(filepath.Clean(p)); err != nil {
							return err
						}
					}
				}
			}
		}
		return nil
	}
	if err := read(path); err != nil {
		return nil, err
	}
	return cfg, nil
}

func isInclude(s string) bool {
	switch strings.ToLower(s) {
	case "include", "include_once", "require", "require_once":
		return true
	}
	return false
}

// callArgs splits the arguments of the call whose "(" is at toks[open]. It
// returns them and the index of the closing ")".
func callArgs(toks []token, open int) ([][]token, int) {
	var args [][]token
	var cur []token
	depth := 0
	for i := open; i < len(toks); i++ {
		t := toks[i]
		switch {
		case t.text == "(" || t.text == "[":
			if depth > 0 {
				cur = append(cur, t)
			}
			depth++
		case t.text == ")" || t.text == "]":
			depth--
			if depth == 0 {
				return append(args, cur), i
			}
			cur = append(cur, t)
		case t.text == "," && depth == 1:
			args = append(args, cur)
			cur = nil
		default:
			cur = append(cur, t)
		}
	}
	return args, len(toks) - 1
}

// errEnv reports credentials taken from environment variables.
type errEnv struct{ name string }

func (e errEnv) Error() string {
	return fmt.Sprintf("the database settings come from the environment variable %s, which wpatrol cannot read", e.name)
}

// single returns the only value of a setting: settings defined several
// times with different values (one per environment) cannot be resolved.
func single(name string, vals []value) (string, error) {
	if len(vals) == 0 {
		return "", nil
	}
	first := vals[0]
	for _, v := range vals {
		if v.env != "" {
			return "", errEnv{v.env}
		}
		if !v.ok {
			return "", fmt.Errorf("%s is computed at run time: wpatrol only reads fixed values", name)
		}
		if v.s != first.s {
			return "", fmt.Errorf("%s is defined more than once with different values (configuration per environment?)", name)
		}
	}
	return first.s, nil
}

var errNoDBName = errors.New("DB_NAME not found in the configuration")
