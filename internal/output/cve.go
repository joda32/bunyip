package output

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"bunyip/internal/matcher"
)

type cveDocument struct {
	OutputVersion string              `json:"output_version"`
	Database      DatabaseInfo        `json:"database"`
	CVEs          []matcher.CVERecord `json:"cves"`
}

// WriteCVEJSON writes one or more CVE lookup records as indented JSON.
func WriteCVEJSON(w io.Writer, recs []matcher.CVERecord, db DatabaseInfo) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(cveDocument{OutputVersion: OutputVersion, Database: db, CVEs: recs})
}

// WriteCVEText writes human-readable CVE intelligence records.
func WriteCVEText(w io.Writer, recs []matcher.CVERecord) error {
	p := &printer{w: w}
	for i, r := range recs {
		if i > 0 {
			p.f("\n")
		}
		if !r.Found {
			p.f("%s   NOT FOUND in database\n", r.CVE)
			continue
		}
		cvss := "CVSS n/a"
		if r.CVSS != nil {
			cvss = fmt.Sprintf("CVSS %.1f (v%s)", *r.CVSS, r.CVSSVersion)
		}
		p.f("%-16s %-9s %s\n", r.CVE, orDash(r.Severity), cvss)
		if r.Priority != "" {
			p.f("  Priority:       %s - %s\n", strings.ToUpper(string(r.Priority)), wrap(r.PriorityReason, 18, 100))
		}
		if r.PublishedAt != "" {
			p.f("  Published:      %s\n", r.PublishedAt)
		}
		if r.CWE != "" {
			p.f("  CWE:            %s\n", r.CWE)
		}
		if r.CVSSVector != "" {
			p.f("  CVSS vector:    %s\n", r.CVSSVector)
		}
		if r.KnownExploited {
			s := "YES"
			if r.KEV != nil && r.KEV.DateAdded != "" {
				s += " (added " + r.KEV.DateAdded
				if r.KnownRansomware {
					s += "; known ransomware use"
				}
				s += ")"
			}
			p.f("  CISA KEV:       %s\n", s)
		} else {
			p.f("  CISA KEV:       NO\n")
		}
		if r.EPSSScore != nil {
			s := fmt.Sprintf("%.1f%% probability of exploitation", *r.EPSSScore*100)
			if r.EPSSPercentile != nil {
				s += fmt.Sprintf(" (%.0fth percentile)", *r.EPSSPercentile*100)
			}
			p.f("  EPSS:           %s\n", s)
		}
		if !r.PublicExploit {
			p.f("  Public exploit: NO\n")
		} else {
			verified := 0
			for _, e := range r.ExploitEvidence {
				if e.Verified {
					verified++
				}
			}
			suffix := ""
			if verified == 0 {
				suffix = "; unverified"
			}
			p.f("  Public exploit: YES (%s%s)\n", strings.Join(r.ExploitSources, ", "), suffix)
			for _, e := range r.ExploitEvidence {
				vtag := ""
				if e.Verified {
					vtag = " [verified]"
				}
				p.f("    - %-14s %s%s\n", e.Source+":", e.Reference, vtag)
			}
		}
		p.f("  CPE configs:    %v\n", r.HasCPEConfigurations)
		if r.Description != "" {
			p.f("  Description:    %s\n", wrap(r.Description, 18, 100))
		}
		if len(r.AffectedProducts) > 0 {
			p.f("  Affected products (%d):\n", len(r.AffectedProducts))
			for _, ap := range r.AffectedProducts {
				p.f("    - %s:%s:%s (%d rule(s))\n", ap.Part, ap.Vendor, ap.Product, ap.Rules)
			}
		}
		if len(r.DistroAdvisories) > 0 {
			p.f("  Distro advisories: %d\n", len(r.DistroAdvisories))
		}
	}
	return p.err
}
