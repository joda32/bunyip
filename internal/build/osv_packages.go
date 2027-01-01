package build

import (
	"archive/zip"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"path"
	"strings"
)

// OSVPackageEcosystems are the package ecosystems ingested into osv_packages.
var OSVPackageEcosystems = []string{"npm", "PyPI", "Packagist", "Go", "Maven"}

// OSVPackageInput pairs an OSV ecosystem name with its local all.zip path.
type OSVPackageInput struct {
	Ecosystem string
	ZipPath   string
}

type osvPkgRecord struct {
	ID               string   `json:"id"`
	Summary          string   `json:"summary"`
	Modified         string   `json:"modified"`
	Withdrawn        string   `json:"withdrawn"`
	Aliases          []string `json:"aliases"`
	Upstream         []string `json:"upstream"`
	DatabaseSpecific struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
	Affected []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Ranges []struct {
			Type   string              `json:"type"`
			Events []map[string]string `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
}

// loadOSVPackages ingests OSV.dev package-ecosystem exports (npm, PyPI,
// Packagist, Go, Maven) into osv_packages, skipping malware-only MAL-* entries
// and withdrawn advisories.
func loadOSVPackages(ctx context.Context, db *sql.DB, inputs []OSVPackageInput, log func(string, ...any)) (int, error) {
	if len(inputs) == 0 {
		return 0, nil
	}
	total := 0
	for _, in := range inputs {
		n, err := loadOneOSVPackageZip(ctx, db, in)
		if err != nil {
			return total, err
		}
		total += n
		if log != nil {
			log("  OSV packages (%s): %d affected ranges", in.Ecosystem, n)
		}
	}
	return total, nil
}

func loadOneOSVPackageZip(ctx context.Context, db *sql.DB, in OSVPackageInput) (int, error) {
	zr, err := zip.OpenReader(in.ZipPath)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", in.ZipPath, err)
	}
	defer zr.Close()

	ecoLower := strings.ToLower(in.Ecosystem)
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	stmt, err := tx.PrepareContext(ctx, `
INSERT INTO osv_packages
  (advisory_id, cve_id, ecosystem, package, introduced, fixed, last_affected, severity, summary, modified_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		tx.Rollback()
		return 0, err
	}
	defer stmt.Close()

	count := 0
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		base := path.Base(f.Name)
		if !strings.HasSuffix(base, ".json") {
			continue
		}
		// Skip malicious-package spam advisories (MAL-*) which dominate npm
		// and are not software vulnerability advisories.
		if strings.HasPrefix(base, "MAL-") {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			tx.Rollback()
			return 0, err
		}
		data, err := io.ReadAll(io.LimitReader(rc, 4<<20))
		rc.Close()
		if err != nil {
			tx.Rollback()
			return 0, err
		}
		var rec osvPkgRecord
		if err := json.Unmarshal(data, &rec); err != nil {
			continue
		}
		if rec.Withdrawn != "" || rec.ID == "" {
			continue
		}
		cve := firstCVE(rec.Aliases, rec.Upstream, rec.ID)
		sev := normalizeOSVSeverity(rec.DatabaseSpecific.Severity)
		summary := strings.TrimSpace(rec.Summary)
		if len(summary) > 240 {
			summary = summary[:237] + "..."
		}
		for _, aff := range rec.Affected {
			if !strings.EqualFold(aff.Package.Ecosystem, in.Ecosystem) {
				continue
			}
			pkg := strings.ToLower(strings.TrimSpace(aff.Package.Name))
			if pkg == "" {
				continue
			}
			for _, rng := range aff.Ranges {
				if rng.Type != "ECOSYSTEM" && rng.Type != "SEMVER" {
					continue
				}
				for _, pair := range extractOSVRangePairs(rng.Events) {
					if _, err := stmt.ExecContext(ctx,
						rec.ID, cve, ecoLower, pkg,
						pair.introduced, pair.fixed, pair.lastAffected,
						sev, summary, nullStr(rec.Modified)); err != nil {
						tx.Rollback()
						return 0, err
					}
					count++
				}
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return count, nil
}

type osvRangePair struct {
	introduced, fixed, lastAffected string
}

// extractOSVRangePairs walks OSV range events in order, pairing each
// `introduced` event with its subsequent `fixed` or `last_affected` bound.
func extractOSVRangePairs(events []map[string]string) []osvRangePair {
	var out []osvRangePair
	curIntro := ""
	hasIntro := false
	for _, ev := range events {
		if v, ok := ev["introduced"]; ok {
			if hasIntro {
				out = append(out, osvRangePair{introduced: curIntro})
			}
			curIntro = strings.TrimSpace(v)
			hasIntro = true
		} else if v, ok := ev["fixed"]; ok {
			out = append(out, osvRangePair{introduced: curIntro, fixed: strings.TrimSpace(v)})
			curIntro, hasIntro = "", false
		} else if v, ok := ev["last_affected"]; ok {
			out = append(out, osvRangePair{introduced: curIntro, lastAffected: strings.TrimSpace(v)})
			curIntro, hasIntro = "", false
		}
	}
	if hasIntro {
		out = append(out, osvRangePair{introduced: curIntro})
	}
	return out
}

func firstCVE(aliases, upstream []string, id string) string {
	for _, list := range [][]string{aliases, upstream} {
		for _, s := range list {
			if c := normCVE(s); c != "" {
				return c
			}
		}
	}
	return normCVE(id)
}

func normalizeOSVSeverity(s string) string {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "CRITICAL":
		return "CRITICAL"
	case "HIGH":
		return "HIGH"
	case "MODERATE", "MEDIUM":
		return "MEDIUM"
	case "LOW":
		return "LOW"
	default:
		return ""
	}
}
