package matcher

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"bunyip/internal/database"
	"bunyip/internal/version"
)

// PackageResult is the outcome of querying a package ecosystem + package name
// (+ optional version) against osv_packages.
type PackageResult struct {
	Ecosystem       string            `json:"ecosystem"`
	Package         string            `json:"package"`
	Version         string            `json:"version,omitempty"`
	MatchCount      int               `json:"match_count"`
	UnknownCount    int               `json:"unknown_count"`
	Vulnerabilities []PackageAdvisory `json:"vulnerabilities"`
}

// PackageAdvisory is one OSV package vulnerability enriched with CVE/KEV/EPSS/
// exploit/triage intelligence when linked to a CVE.
type PackageAdvisory struct {
	AdvisoryID      string         `json:"advisory_id"`
	CVE             string         `json:"cve,omitempty"`
	Ecosystem       string         `json:"ecosystem"`
	Package         string         `json:"package"`
	Introduced      string         `json:"introduced,omitempty"`
	Fixed           string         `json:"fixed,omitempty"`
	LastAffected    string         `json:"last_affected,omitempty"`
	VersionStatus   version.Status `json:"version_status"`
	Reason          string         `json:"reason"`
	Severity        string         `json:"severity,omitempty"`
	Summary         string         `json:"summary,omitempty"`
	CVSS            *float64       `json:"cvss,omitempty"`
	KnownExploited  bool           `json:"known_exploited"`
	KnownRansomware bool           `json:"known_ransomware"`
	EPSSScore       *float64       `json:"epss_score,omitempty"`
	EPSSPercentile  *float64       `json:"epss_percentile,omitempty"`
	PublicExploit   bool           `json:"public_exploit"`
	ExploitSources  []string       `json:"exploit_sources"`
	ExploitEvidence []Evidence     `json:"exploit_evidence"`
	Priority        Priority       `json:"priority"`
	PriorityReason  string         `json:"priority_reason"`
	RemoteUnauth    bool           `json:"remote_unauth,omitempty"`
	AttackClass     []string       `json:"attack_class,omitempty"`
	ExploitMaturity string         `json:"exploit_maturity,omitempty"`
}

// QueryPackage evaluates an ecosystem package + optional version against
// osv_packages and enriches matched advisories with CVE, KEV, EPSS, exploit
// evidence and deterministic triage metadata.
func (e *Engine) QueryPackage(ctx context.Context, ecosystem, pkg, ver string) (*PackageResult, error) {
	eco := normalizeEcosystem(ecosystem)
	pkg = strings.ToLower(strings.TrimSpace(pkg))
	ver = cleanPkgVersion(ver)
	if eco == "" || pkg == "" {
		return nil, fmt.Errorf("%w: --ecosystem and --package are required", ErrInsufficientIdentity)
	}
	advisories, err := e.Store.OSVPackageAdvisories(ctx, eco, pkg)
	if err != nil {
		return nil, err
	}
	res := &PackageResult{
		Ecosystem:       eco,
		Package:         pkg,
		Version:         ver,
		Vulnerabilities: []PackageAdvisory{},
	}
	if len(advisories) == 0 {
		return res, nil
	}

	cmp := packageComparator(eco)
	// Group by advisory_id (or CVE) keeping the strongest match status.
	byID := map[string]*PackageAdvisory{}
	var order []string
	var cveIDs []string
	seenCVE := map[string]bool{}

	for _, a := range advisories {
		st, reason := evalOSVRange(cmp, ver, a)
		if st == version.NoMatch {
			continue
		}
		key := a.AdvisoryID
		existing, ok := byID[key]
		if !ok {
			pa := &PackageAdvisory{
				AdvisoryID:      a.AdvisoryID,
				CVE:             a.CVEID,
				Ecosystem:       a.Ecosystem,
				Package:         a.Package,
				Introduced:      a.Introduced,
				Fixed:           a.Fixed,
				LastAffected:    a.LastAffected,
				VersionStatus:   st,
				Reason:          reason,
				Severity:        a.Severity,
				Summary:         a.Summary,
				ExploitSources:  []string{},
				ExploitEvidence: []Evidence{},
			}
			byID[key] = pa
			order = append(order, key)
			if a.CVEID != "" && !seenCVE[a.CVEID] {
				seenCVE[a.CVEID] = true
				cveIDs = append(cveIDs, a.CVEID)
			}
		} else if existing.VersionStatus != version.Match && st == version.Match {
			existing.VersionStatus = st
			existing.Reason = reason
			existing.Introduced, existing.Fixed, existing.LastAffected = a.Introduced, a.Fixed, a.LastAffected
		}
	}

	// Enrich CVE-backed advisories from cves/kev/epss/exploits/triage.
	var cves map[string]database.CVE
	var kevs map[string]database.KEVEntry
	var epss map[string]database.EPSSEntry
	var exploits map[string][]database.ExploitEvidence
	var triage map[string]database.CVETriage
	if len(cveIDs) > 0 {
		if cves, err = e.Store.CVEs(ctx, cveIDs); err != nil {
			return nil, err
		}
		if kevs, err = e.Store.KEV(ctx, cveIDs); err != nil {
			return nil, err
		}
		if epss, err = e.Store.EPSS(ctx, cveIDs); err != nil {
			return nil, err
		}
		if exploits, err = e.Store.Exploits(ctx, cveIDs); err != nil {
			return nil, err
		}
		if triage, err = e.Store.CVETriage(ctx, cveIDs); err != nil {
			return nil, err
		}
	}

	for _, id := range order {
		pa := byID[id]
		var tmp Vulnerability
		tmp.VersionStatus = pa.VersionStatus
		tmp.Applicability = Unconditional
		if pa.CVE != "" {
			enrich(&tmp, cves[pa.CVE], kevs, exploits[pa.CVE], epss, triage[pa.CVE])
			pa.CVSS = tmp.CVSS
			if pa.Severity == "" {
				pa.Severity = tmp.Severity
			}
			if pa.Summary == "" {
				pa.Summary = tmp.Description
			}
			pa.KnownExploited = tmp.KnownExploited
			pa.KnownRansomware = tmp.KnownRansomware
			pa.EPSSScore = tmp.EPSSScore
			pa.EPSSPercentile = tmp.EPSSPercentile
			pa.PublicExploit = tmp.PublicExploit
			pa.ExploitSources = tmp.ExploitSources
			pa.ExploitEvidence = tmp.ExploitEvidence
			pa.RemoteUnauth = tmp.RemoteUnauth
			pa.AttackClass = tmp.AttackClass
			pa.ExploitMaturity = tmp.ExploitMaturity
		}
		assignPriority(&tmp)
		pa.Priority, pa.PriorityReason = tmp.Priority, tmp.PriorityReason
		if pa.VersionStatus == version.Match {
			res.MatchCount++
		} else {
			res.UnknownCount++
		}
		res.Vulnerabilities = append(res.Vulnerabilities, *pa)
	}

	sort.SliceStable(res.Vulnerabilities, func(i, j int) bool {
		a, b := res.Vulnerabilities[i], res.Vulnerabilities[j]
		if (a.VersionStatus == version.Match) != (b.VersionStatus == version.Match) {
			return a.VersionStatus == version.Match
		}
		if a.KnownExploited != b.KnownExploited {
			return a.KnownExploited
		}
		if a.PublicExploit != b.PublicExploit {
			return a.PublicExploit
		}
		if x, y := cvssOrNeg(a.EPSSScore), cvssOrNeg(b.EPSSScore); x != y {
			return x > y
		}
		if x, y := cvssOrNeg(a.CVSS), cvssOrNeg(b.CVSS); x != y {
			return x > y
		}
		return a.AdvisoryID < b.AdvisoryID
	})
	return res, nil
}

func normalizeEcosystem(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "npm", "node", "javascript", "js":
		return "npm"
	case "pypi", "python", "pip":
		return "pypi"
	case "packagist", "composer", "php":
		return "packagist"
	case "go", "golang":
		return "go"
	case "maven", "java":
		return "maven"
	case "wordpress", "wp-plugin", "wordpress-plugin":
		return "wordpress-plugin"
	case "wp-theme", "wordpress-theme":
		return "wordpress-theme"
	case "drupal", "drupal-module":
		return "drupal-module"
	default:
		return strings.ToLower(strings.TrimSpace(s))
	}
}

func cleanPkgVersion(v string) string {
	v = strings.TrimSpace(v)
	v = strings.TrimLeft(v, "^~=")
	v = strings.TrimPrefix(v, "v")
	return strings.TrimSpace(v)
}

func packageComparator(eco string) version.Comparator {
	if eco == "pypi" {
		return version.PEP440{}
	}
	return version.Generic{}
}

func evalOSVRange(cmp version.Comparator, ver string, a database.OSVPackageAdvisory) (version.Status, string) {
	if ver == "" {
		return version.Unknown, "no version supplied; advisory affects " + describeOSVRange(a)
	}
	r := version.Range{}
	if intro := cleanPkgVersion(a.Introduced); intro != "" && intro != "0" {
		r.StartIncluding = intro
	}
	if fix := cleanPkgVersion(a.Fixed); fix != "" {
		r.EndExcluding = fix
	} else if la := cleanPkgVersion(a.LastAffected); la != "" {
		r.EndIncluding = la
	}
	if r.IsEmpty() {
		return version.Match, "advisory affects all versions (no fix recorded)"
	}
	vr := version.EvaluateRange(cmp, ver, r)
	return vr.Status, vr.Reason
}

func describeOSVRange(a database.OSVPackageAdvisory) string {
	parts := []string{}
	if a.Introduced != "" && a.Introduced != "0" {
		parts = append(parts, ">= "+a.Introduced)
	}
	if a.Fixed != "" {
		parts = append(parts, "< "+a.Fixed)
	} else if a.LastAffected != "" {
		parts = append(parts, "<= "+a.LastAffected)
	}
	if len(parts) == 0 {
		return "all versions"
	}
	return strings.Join(parts, ", ")
}
