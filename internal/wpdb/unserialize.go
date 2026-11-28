package wpdb

import (
	"errors"
	"strconv"
	"strings"
)

// Unserialize reads the PHP serialize() format WordPress uses for roles and
// capabilities. Arrays become map[string]any (integer keys as strings),
// with strings, int64, float64, bool and nil values. Objects are refused:
// they never appear in these settings.
func Unserialize(s string) (any, error) {
	p := &phpParser{s: s}
	v, err := p.value(0)
	if err != nil {
		return nil, err
	}
	return v, nil
}

type phpParser struct {
	s string
	i int
}

var errSerialized = errors.New("invalid serialized PHP value")

const maxDepth = 16

func (p *phpParser) value(depth int) (any, error) {
	if depth > maxDepth || p.i+1 >= len(p.s) {
		return nil, errSerialized
	}
	kind := p.s[p.i]
	if kind == 'N' && p.s[p.i+1] == ';' {
		p.i += 2
		return nil, nil
	}
	if p.s[p.i+1] != ':' {
		return nil, errSerialized
	}
	p.i += 2
	switch kind {
	case 'b':
		n, err := p.until(';')
		if err != nil {
			return nil, err
		}
		return n == "1", nil
	case 'i':
		n, err := p.until(';')
		if err != nil {
			return nil, err
		}
		return strconv.ParseInt(n, 10, 64)
	case 'd':
		n, err := p.until(';')
		if err != nil {
			return nil, err
		}
		return strconv.ParseFloat(n, 64)
	case 's':
		n, err := p.until(':')
		if err != nil {
			return nil, err
		}
		size, err := strconv.Atoi(n)
		if err != nil || size < 0 || p.i+size+2 > len(p.s) || p.s[p.i] != '"' {
			return nil, errSerialized
		}
		str := p.s[p.i+1 : p.i+1+size]
		p.i += size + 1
		if !strings.HasPrefix(p.s[p.i:], `";`) {
			return nil, errSerialized
		}
		p.i += 2
		return str, nil
	case 'a':
		n, err := p.until(':')
		if err != nil {
			return nil, err
		}
		count, err := strconv.Atoi(n)
		if err != nil || count < 0 || p.i >= len(p.s) || p.s[p.i] != '{' {
			return nil, errSerialized
		}
		p.i++
		m := make(map[string]any, min(count, 256))
		for k := 0; k < count; k++ {
			key, err := p.value(depth + 1)
			if err != nil {
				return nil, err
			}
			val, err := p.value(depth + 1)
			if err != nil {
				return nil, err
			}
			switch k := key.(type) {
			case string:
				m[k] = val
			case int64:
				m[strconv.FormatInt(k, 10)] = val
			default:
				return nil, errSerialized
			}
		}
		if p.i >= len(p.s) || p.s[p.i] != '}' {
			return nil, errSerialized
		}
		p.i++
		return m, nil
	}
	return nil, errSerialized
}

func (p *phpParser) until(c byte) (string, error) {
	j := strings.IndexByte(p.s[p.i:], c)
	if j < 0 {
		return "", errSerialized
	}
	v := p.s[p.i : p.i+j]
	p.i += j + 1
	return v, nil
}

// truthy is PHP's idea of true for capability values: true, non-zero
// numbers and non-empty strings other than "0".
func truthy(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case int64:
		return x != 0
	case float64:
		return x != 0
	case string:
		return x != "" && x != "0"
	}
	return false
}
