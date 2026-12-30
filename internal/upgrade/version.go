package upgrade

import (
	"regexp"
	"strings"
)

var semver = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$`)
var digits = regexp.MustCompile("^[0-9]+$")

func identifiers(s string) []string {
	m := semver.FindStringSubmatch(s)
	if m == nil {
		return nil
	}
	ids := m[1:4:4]
	if m[4] != "" {
		for _, p := range strings.Split(m[4], ".") {
			if len(p) > 1 && p[0] == '0' && digits.MatchString(p) {
				return nil
			}
			ids = append(ids, p)
		}
	}
	return ids
}

// Compare numeric identifiers without limiting them to machine integers.
func newer(next, current string) bool {
	a, b := identifiers(next), identifiers(current)
	if a == nil || b == nil {
		return false
	}
	for i := 0; i < min(len(a), len(b)); i++ {
		x, y := a[i], b[i]
		if x == y {
			continue
		}
		nx, ny := digits.MatchString(x), digits.MatchString(y)
		if nx != ny {
			return ny
		}
		if nx && len(x) != len(y) {
			return len(x) > len(y)
		}
		return x > y
	}
	if len(a) == 3 || len(b) == 3 {
		return len(a) == 3 && len(b) > 3
	}
	return len(a) > len(b)
}
