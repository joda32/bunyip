package ingest

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"

	"bunyip/internal/matcher"
)

var nucleiCVERe = regexp.MustCompile(`(?i)\bCVE-\d{4}-\d{4,}\b`)

// NucleiFinding is one Nuclei JSONL hit enriched with offline Bunyip CVE intel.
type NucleiFinding struct {
	Host       string             `json:"host"`
	MatchedAt  string             `json:"matched_at,omitempty"`
	IP         string             `json:"ip,omitempty"`
	TemplateID string             `json:"template_id"`
	Name       string             `json:"name,omitempty"`
	Severity   string             `json:"severity,omitempty"`
	CVE        string             `json:"cve"`
	Record     *matcher.CVERecord `json:"record,omitempty"`
}

// NucleiReport is the enriched output of `bunyip ingest --from nuclei`.
type NucleiReport struct {
	Summary  NucleiSummary   `json:"summary"`
	Findings []NucleiFinding `json:"findings"`
}

type NucleiSummary struct {
	TotalLines     int `json:"total_lines"`
	CVEFindings    int `json:"cve_findings"`
	UniqueCVEs     int `json:"unique_cves"`
	KnownExploited int `json:"known_exploited"`
	RemoteUnauth   int `json:"remote_unauth"`
	SkippedNonCVE  int `json:"skipped_non_cve"`
}

type nucleiJSONLLine struct {
	TemplateID string `json:"template-id"`
	Host       string `json:"host"`
	MatchedAt  string `json:"matched-at"`
	IP         string `json:"ip"`
	Info       struct {
		Name           string `json:"name"`
		Severity       string `json:"severity"`
		Classification struct {
			CVEID json.RawMessage `json:"cve-id"`
		} `json:"classification"`
	} `json:"info"`
}

// ParseNucleiEnriched parses Nuclei -jsonl output, deduplicates (host, cve,
// template_id) findings, and enriches every CVE offline from Bunyip's DB.
func ParseNucleiEnriched(ctx context.Context, r io.Reader, engine *matcher.Engine) (*NucleiReport, error) {
	rep := &NucleiReport{Findings: []NucleiFinding{}}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 1<<20), 8<<20)

	seen := map[[3]string]bool{}
	cveSet := map[string]bool{}
	var cveIDs []string

	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] != '{' {
			continue
		}
		rep.Summary.TotalLines++
		var nl nucleiJSONLLine
		if err := json.Unmarshal([]byte(line), &nl); err != nil {
			return nil, fmt.Errorf("invalid nuclei jsonl line: %w", err)
		}
		cves := extractNucleiCVEs(nl)
		if len(cves) == 0 {
			rep.Summary.SkippedNonCVE++
			continue
		}
		host := firstNonEmpty(nl.Host, nl.MatchedAt)
		for _, cve := range cves {
			k := [3]string{host, cve, nl.TemplateID}
			if seen[k] {
				continue
			}
			seen[k] = true
			rep.Findings = append(rep.Findings, NucleiFinding{
				Host:       host,
				MatchedAt:  nl.MatchedAt,
				IP:         nl.IP,
				TemplateID: nl.TemplateID,
				Name:       nl.Info.Name,
				Severity:   strings.ToUpper(nl.Info.Severity),
				CVE:        cve,
			})
			if !cveSet[cve] {
				cveSet[cve] = true
				cveIDs = append(cveIDs, cve)
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(cveIDs) > 0 {
		recs, err := engine.LookupCVEs(ctx, cveIDs, false)
		if err != nil {
			return nil, err
		}
		byID := map[string]*matcher.CVERecord{}
		for i := range recs {
			byID[recs[i].CVE] = &recs[i]
		}
		for i := range rep.Findings {
			if rec, ok := byID[rep.Findings[i].CVE]; ok {
				rep.Findings[i].Record = rec
				if rec.KnownExploited {
					rep.Summary.KnownExploited++
				}
				if rec.RemoteUnauth {
					rep.Summary.RemoteUnauth++
				}
			}
		}
	}
	sort.SliceStable(rep.Findings, func(i, j int) bool {
		a, b := rep.Findings[i], rep.Findings[j]
		aKEV := a.Record != nil && a.Record.KnownExploited
		bKEV := b.Record != nil && b.Record.KnownExploited
		if aKEV != bKEV {
			return aKEV
		}
		if a.Host != b.Host {
			return a.Host < b.Host
		}
		return a.CVE < b.CVE
	})
	rep.Summary.CVEFindings = len(rep.Findings)
	rep.Summary.UniqueCVEs = len(cveIDs)
	return rep, nil
}

func extractNucleiCVEs(nl nucleiJSONLLine) []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		for _, m := range nucleiCVERe.FindAllString(s, -1) {
			id := strings.ToUpper(m)
			if !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
	}
	add(nl.TemplateID)
	if len(nl.Info.Classification.CVEID) > 0 {
		add(string(nl.Info.Classification.CVEID))
	}
	return out
}
