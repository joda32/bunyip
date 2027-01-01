package build

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"

	"bunyip/internal/cpe"
)

// ProductEOLRow is one product release cycle loaded from endoflife.date.
type ProductEOLRow struct {
	Part, Vendor, Product string
	Cycle                 string
	ProductSlug           string
	Label                 string
	ReleaseDate           string
	EOL                   string
	IsEOL                 bool
	IsLTS                 bool
	Latest                string
	Source                string
}

type eolFullDoc struct {
	GeneratedAt string `json:"generated_at"`
	Result      []struct {
		Name        string `json:"name"`
		Label       string `json:"label"`
		Identifiers []struct {
			Type string `json:"type"`
			ID   string `json:"id"`
		} `json:"identifiers"`
		Releases []struct {
			Name        string `json:"name"`
			ReleaseDate string `json:"releaseDate"`
			IsLTS       bool   `json:"isLts"`
			IsEOL       bool   `json:"isEol"`
			EOLFrom     string `json:"eolFrom"`
			Latest      *struct {
				Name string `json:"name"`
			} `json:"latest"`
		} `json:"releases"`
	} `json:"result"`
}

// ProductEOLData is the parsed endoflife.date snapshot.
type ProductEOLData struct {
	GeneratedAt string
	Rows        []ProductEOLRow
	Products    int
}

// LoadProductEOL parses endoflife.date's /api/v1/products/full JSON snapshot,
// keeping every product that carries at least one valid CPE identifier.
func LoadProductEOL(path string) (ProductEOLData, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return ProductEOLData{}, err
	}
	var doc eolFullDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		return ProductEOLData{}, fmt.Errorf("%s: %w", path, err)
	}
	var rows []ProductEOLRow
	seen := map[[4]string]bool{}
	matchedProducts := 0
	for _, p := range doc.Result {
		var cpes [][3]string
		seenCPE := map[[3]string]bool{}
		for _, id := range p.Identifiers {
			if !strings.EqualFold(id.Type, "cpe") || id.ID == "" {
				continue
			}
			part, vendor, product, ok := parseEOLCPE(id.ID)
			if !ok {
				continue
			}
			k := [3]string{part, vendor, product}
			if seenCPE[k] {
				continue
			}
			seenCPE[k] = true
			cpes = append(cpes, k)
		}
		if len(cpes) == 0 {
			continue
		}
		matchedProducts++
		label := strings.TrimSpace(p.Label)
		if label == "" {
			label = p.Name
		}
		for _, rel := range p.Releases {
			cycle := strings.TrimSpace(rel.Name)
			if cycle == "" {
				continue
			}
			latest := ""
			if rel.Latest != nil {
				latest = strings.TrimSpace(rel.Latest.Name)
			}
			for _, id := range cpes {
				k := [4]string{id[0], id[1], id[2], cycle}
				if seen[k] {
					continue
				}
				seen[k] = true
				rows = append(rows, ProductEOLRow{
					Part:        id[0],
					Vendor:      id[1],
					Product:     id[2],
					Cycle:       cycle,
					ProductSlug: strings.TrimSpace(p.Name),
					Label:       label,
					ReleaseDate: strings.TrimSpace(rel.ReleaseDate),
					EOL:         strings.TrimSpace(rel.EOLFrom),
					IsEOL:       rel.IsEOL,
					IsLTS:       rel.IsLTS,
					Latest:      latest,
					Source:      "endoflife.date",
				})
			}
		}
	}
	if len(rows) == 0 {
		return ProductEOLData{}, fmt.Errorf("%s: no CPE-mapped product EOL cycles parsed", path)
	}
	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if a.Part != b.Part {
			return a.Part < b.Part
		}
		if a.Vendor != b.Vendor {
			return a.Vendor < b.Vendor
		}
		if a.Product != b.Product {
			return a.Product < b.Product
		}
		return a.Cycle < b.Cycle
	})
	return ProductEOLData{GeneratedAt: doc.GeneratedAt, Rows: rows, Products: matchedProducts}, nil
}

// parseEOLCPE parses either a full CPE 2.2/2.3 string or a short CPE prefix
// like "cpe:2.3:a:php:php" as published by endoflife.date.
func parseEOLCPE(raw string) (part, vendor, product string, ok bool) {
	raw = strings.TrimSpace(raw)
	if strings.HasPrefix(raw, "cpe:2.3:") {
		parts := strings.Split(raw, ":")
		for len(parts) < 13 {
			parts = append(parts, "*")
		}
		raw = strings.Join(parts[:13], ":")
	}
	c, err := cpe.ParsePattern(raw)
	if err != nil {
		return "", "", "", false
	}
	if !cpe.IsSpecific(c.Vendor) || !cpe.IsSpecific(c.Product) {
		return "", "", "", false
	}
	return c.Part, c.Vendor, c.Product, true
}

func insertProductEOL(ctx context.Context, db *sql.DB, rows []ProductEOLRow) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	for _, r := range rows {
		if _, err := tx.ExecContext(ctx, `
INSERT OR REPLACE INTO product_eol
  (cpe_part, cpe_vendor, cpe_product, cycle, product_slug, label, release_date, eol, is_eol, is_lts, latest, source)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			r.Part, r.Vendor, r.Product, r.Cycle, r.ProductSlug, r.Label,
			r.ReleaseDate, r.EOL, b2i(r.IsEOL), b2i(r.IsLTS), r.Latest, r.Source); err != nil {
			tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}
