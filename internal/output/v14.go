package output

import (
	"encoding/json"
	"io"
	"strings"

	"bunyip/internal/ingest"
	"bunyip/internal/matcher"
	"bunyip/internal/windows"
)

type packageDocument struct {
	OutputVersion string                 `json:"output_version"`
	Database      DatabaseInfo           `json:"database"`
	Result        *matcher.PackageResult `json:"result"`
}

// WritePackageJSON writes a package vulnerability lookup as indented JSON.
func WritePackageJSON(w io.Writer, r *matcher.PackageResult, db DatabaseInfo) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(packageDocument{OutputVersion: OutputVersion, Database: db, Result: r})
}

// WritePackageText writes a human-readable package vulnerability report.
func WritePackageText(w io.Writer, r *matcher.PackageResult) error {
	p := &printer{w: w}
	p.f("Ecosystem: %s\n", r.Ecosystem)
	p.f("Package:   %s\n", r.Package)
	p.f("Version:   %s\n\n", displayVersion(orWildcard(r.Version)))
	if len(r.Vulnerabilities) == 0 {
		p.f("No matching OSV package advisories found.\n")
		return p.err
	}
	p.f("Advisories: %d version match, %d undetermined\n", r.MatchCount, r.UnknownCount)
	for _, v := range r.Vulnerabilities {
		id := v.AdvisoryID
		if v.CVE != "" && v.CVE != v.AdvisoryID {
			id += " (" + v.CVE + ")"
		}
		p.f("\n%s  %s  [%s]\n", id, orDash(v.Severity), v.VersionStatus)
		if v.Priority != "" {
			p.f("  Priority:       %s - %s\n", strings.ToUpper(string(v.Priority)), wrap(v.PriorityReason, 18, 100))
		}
		if v.Fixed != "" {
			p.f("  Fixed in:       %s\n", v.Fixed)
		}
		if v.KnownExploited {
			p.f("  CISA KEV:       YES\n")
		}
		if len(v.AttackClass) > 0 {
			p.f("  Attack class:   %s\n", strings.Join(v.AttackClass, ", "))
		}
		p.f("  Match reason:   %s\n", wrap(v.Reason, 18, 100))
		if v.Summary != "" {
			p.f("  Summary:        %s\n", wrap(v.Summary, 18, 100))
		}
	}
	return p.err
}

func orWildcard(s string) string {
	if s == "" {
		return "*"
	}
	return s
}

type resolveDocument struct {
	OutputVersion string                    `json:"output_version"`
	Database      DatabaseInfo              `json:"database"`
	Query         string                    `json:"query"`
	Candidates    []matcher.ResolvedProduct `json:"candidates"`
}

// WriteResolveJSON writes `bunyip resolve` results as JSON.
func WriteResolveJSON(w io.Writer, query string, cands []matcher.ResolvedProduct, db DatabaseInfo) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(resolveDocument{OutputVersion: OutputVersion, Database: db, Query: query, Candidates: cands})
}

// WriteResolveText writes `bunyip resolve` results as human-readable text.
func WriteResolveText(w io.Writer, query string, cands []matcher.ResolvedProduct) error {
	p := &printer{w: w}
	p.f("Query: %s\n", query)
	if len(cands) == 0 {
		p.f("No matching CPE identities found.\n")
		return p.err
	}
	for _, c := range cands {
		p.f("  %s:%s:%s  [%s]  (%s)\n", c.Part, c.Vendor, c.Product, c.Confidence, c.Source)
	}
	return p.err
}

type nucleiReportDocument struct {
	OutputVersion string               `json:"output_version"`
	Database      DatabaseInfo         `json:"database"`
	Report        *ingest.NucleiReport `json:"report"`
}

// WriteNucleiJSON writes an enriched Nuclei report as JSON.
func WriteNucleiJSON(w io.Writer, r *ingest.NucleiReport, db DatabaseInfo) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(nucleiReportDocument{OutputVersion: OutputVersion, Database: db, Report: r})
}

// WriteNucleiText writes an enriched Nuclei report as text.
func WriteNucleiText(w io.Writer, r *ingest.NucleiReport) error {
	p := &printer{w: w}
	s := r.Summary
	p.f("Nuclei ingest: %d CVE finding(s) (%d unique CVEs, %d in CISA KEV, %d remote-unauth), %d non-CVE skipped\n",
		s.CVEFindings, s.UniqueCVEs, s.KnownExploited, s.RemoteUnauth, s.SkippedNonCVE)
	for _, f := range r.Findings {
		kev, prio, cls := "NO", "-", ""
		if f.Record != nil {
			if f.Record.KnownExploited {
				kev = "YES"
			}
			if f.Record.Priority != "" {
				prio = strings.ToUpper(string(f.Record.Priority))
			}
			if len(f.Record.AttackClass) > 0 {
				cls = " [" + strings.Join(f.Record.AttackClass, ",") + "]"
			}
		}
		p.f("  %-16s %-9s prio:%-6s KEV:%-3s host:%s template:%s%s\n",
			f.CVE, orDash(f.Severity), prio, kev, f.Host, f.TemplateID, cls)
	}
	return p.err
}

type packageReportDocument struct {
	OutputVersion string                `json:"output_version"`
	Database      DatabaseInfo          `json:"database"`
	Report        *ingest.PackageReport `json:"report"`
}

// WritePackageReportJSON writes `bunyip ingest --from packages|sbom` as JSON.
func WritePackageReportJSON(w io.Writer, r *ingest.PackageReport, db DatabaseInfo) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(packageReportDocument{OutputVersion: OutputVersion, Database: db, Report: r})
}

// WritePackageReportText writes `bunyip ingest --from packages|sbom` as text.
func WritePackageReportText(w io.Writer, r *ingest.PackageReport) error {
	p := &printer{w: w}
	s := r.Summary
	p.f("Packages checked: %d | vulnerable: %d (%d version matches, %d in CISA KEV, %d undetermined)\n",
		s.PackagesChecked, s.VulnerablePackages, s.VersionMatches, s.KnownExploited, s.Undetermined)
	for _, pkg := range r.Packages {
		p.f("\n%s:%s %s\n", pkg.Ecosystem, pkg.Package, pkg.Version)
		for _, v := range pkg.Vulnerabilities {
			id := v.AdvisoryID
			if v.CVE != "" {
				id = v.CVE + " (" + v.AdvisoryID + ")"
			}
			fix := ""
			if v.Fixed != "" {
				fix = " fix:" + v.Fixed
			}
			p.f("  %-34s %-9s KEV:%-3s %s%s\n", id, orDash(v.Severity), yesNo(v.KnownExploited), v.VersionStatus, fix)
		}
	}
	return p.err
}

type windowsQueryDocument struct {
	OutputVersion string               `json:"output_version"`
	Database      DatabaseInfo         `json:"database"`
	Assessments   []windows.Assessment `json:"assessments"`
}

// WriteWindowsQueryJSON writes `bunyip query --windows-build` output as JSON.
func WriteWindowsQueryJSON(w io.Writer, as []windows.Assessment, db DatabaseInfo) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(windowsQueryDocument{OutputVersion: OutputVersion, Database: db, Assessments: as})
}

// WriteWindowsQueryText writes `bunyip query --windows-build` output as text.
func WriteWindowsQueryText(w io.Writer, as []windows.Assessment) error {
	p := &printer{w: w}
	for _, a := range as {
		writeWindowsText(p, a)
	}
	return p.err
}
