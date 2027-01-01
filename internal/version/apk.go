package version

import (
	"fmt"
	"strconv"
	"strings"
)

// ParseAPK parses an Alpine Linux apk package version (`<upstream>[-r<rev>]`,
// e.g. `2.4.55-r0`, `1.2.3_alpha1-r2`) into an EVR where Revision holds the
// `rN` suffix (without the leading hyphen).
func ParseAPK(s string) (EVR, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return EVR{}, fmt.Errorf("empty apk version")
	}
	evr := EVR{Upstream: s}
	if i := strings.LastIndex(s, "-r"); i > 0 {
		rev := s[i+2:]
		if rev == "" || !allDigits(rev) {
			return EVR{}, fmt.Errorf("invalid apk revision in %q", s)
		}
		evr.Upstream = s[:i]
		evr.Revision = "r" + rev
	}
	if evr.Upstream == "" {
		return EVR{}, fmt.Errorf("empty apk upstream in %q", s)
	}
	return evr, nil
}

// CompareAPK orders two Alpine apk package versions following apk-tools
// semantics: numeric dot segments, optional trailing letter, pre/post suffixes
// (_alpha < _beta < _pre < _rc < none < _cvs < _svn < _git < _hg < _p), then
// numeric -rN revision.
func CompareAPK(a, b EVR) int {
	if c := compareAPKUpstream(a.Upstream, b.Upstream); c != 0 {
		return c
	}
	ra, rb := parseAPKRev(a.Revision), parseAPKRev(b.Revision)
	if ra != rb {
		if ra < rb {
			return -1
		}
		return 1
	}
	return 0
}

func parseAPKRev(rev string) int {
	if strings.HasPrefix(rev, "r") {
		n, _ := strconv.Atoi(rev[1:])
		return n
	}
	return 0
}

type apkSuffix struct {
	rank int
	num  string
}

var apkSuffixRank = map[string]int{
	"alpha": -4,
	"beta":  -3,
	"pre":   -2,
	"rc":    -1,
	"":      0,
	"cvs":   1,
	"svn":   2,
	"git":   3,
	"hg":    4,
	"p":     5,
}

func splitAPKSuffixes(u string) (base string, suffixes []apkSuffix) {
	parts := strings.Split(u, "_")
	base = parts[0]
	for _, p := range parts[1:] {
		p = strings.ToLower(p)
		i := 0
		for i < len(p) && p[i] >= 'a' && p[i] <= 'z' {
			i++
		}
		kind, num := p[:i], trimZeros(p[i:])
		r, ok := apkSuffixRank[kind]
		if !ok {
			r = 0
		}
		suffixes = append(suffixes, apkSuffix{rank: r, num: num})
	}
	return base, suffixes
}

func compareAPKUpstream(a, b string) int {
	ba, sa := splitAPKSuffixes(a)
	bb, sb := splitAPKSuffixes(b)
	pa, pb := strings.Split(ba, "."), strings.Split(bb, ".")
	n := max(len(pa), len(pb))
	for i := range n {
		xa, xb := "0", "0"
		if i < len(pa) {
			xa = pa[i]
		}
		if i < len(pb) {
			xb = pb[i]
		}
		if c := compareAPKSeg(xa, xb); c != 0 {
			return c
		}
	}
	m := max(len(sa), len(sb))
	for i := range m {
		var xa, xb apkSuffix
		if i < len(sa) {
			xa = sa[i]
		}
		if i < len(sb) {
			xb = sb[i]
		}
		if xa.rank != xb.rank {
			if xa.rank < xb.rank {
				return -1
			}
			return 1
		}
		if c := compareDigits(orZero(xa.num), orZero(xb.num)); c != 0 {
			return c
		}
	}
	return 0
}

func compareAPKSeg(a, b string) int {
	ia, ib := 0, 0
	for ia < len(a) && isDigit(a[ia]) {
		ia++
	}
	for ib < len(b) && isDigit(b[ib]) {
		ib++
	}
	if ia > 0 && ib > 0 {
		if c := compareDigits(trimZeros(a[:ia]), trimZeros(b[:ib])); c != 0 {
			return c
		}
		return strings.Compare(strings.ToLower(a[ia:]), strings.ToLower(b[ib:]))
	}
	return strings.Compare(strings.ToLower(a), strings.ToLower(b))
}
