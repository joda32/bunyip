package build

import (
	"context"
	"database/sql"
	"strings"
)

// NormalizeProductKey converts a product or technology display name into a
// deterministic lower-case alphanumeric + underscore lookup key shared between
// the build-time product_index and query-time resolvers.
func NormalizeProductKey(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	prevSep := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
			prevSep = false
		} else if !prevSep && b.Len() > 0 {
			b.WriteByte('_')
			prevSep = true
		}
	}
	return strings.TrimRight(b.String(), "_")
}

type prodIdxEntry struct {
	normName, displayName, part, vendor, product, confidence, source string
}

// populateProductIndex builds the unified normalized product_index table from
// http_tech, product_names (exact), aliases, and product_eol.
func populateProductIndex(ctx context.Context, db *sql.DB) (int, error) {
	entries := map[[4]string]prodIdxEntry{}
	add := func(display, part, vendor, product, conf, source string) {
		norm := NormalizeProductKey(display)
		if norm == "" || part == "" || vendor == "" || product == "" {
			return
		}
		if conf != "HIGH" {
			conf = "MEDIUM"
		}
		k := [4]string{norm, part, vendor, product}
		if existing, ok := entries[k]; ok {
			// HIGH beats MEDIUM; keep curated sources ahead of derived ones.
			if existing.confidence == "HIGH" && conf != "HIGH" {
				return
			}
			if existing.confidence == conf && strings.HasPrefix(existing.source, "curated:") {
				return
			}
		}
		entries[k] = prodIdxEntry{norm, display, part, vendor, product, conf, source}
	}

	// 1. http_tech (curated enterprise + webappanalyzer).
	rows, err := db.QueryContext(ctx, `SELECT name, vendor, product, source FROM http_tech`)
	if err != nil {
		return 0, err
	}
	for rows.Next() {
		var name, v, p, src string
		if err := rows.Scan(&name, &v, &p, &src); err != nil {
			rows.Close()
			return 0, err
		}
		conf := "MEDIUM"
		if strings.HasPrefix(src, "curated:") {
			conf = "HIGH"
		}
		add(name, "a", v, p, conf, src)
		add(v+" "+p, "a", v, p, conf, src)
	}
	rows.Close()

	// 2. product_names (exact products only; regex patterns stay in product_names).
	rows, err = db.QueryContext(ctx, `SELECT pattern, part, vendor, product, confidence, source FROM product_names WHERE kind = 'product' AND match = 'exact'`)
	if err != nil {
		return 0, err
	}
	for rows.Next() {
		var pat, part, v, p, conf, src string
		if err := rows.Scan(&pat, &part, &v, &p, &conf, &src); err != nil {
			rows.Close()
			return 0, err
		}
		add(pat, part, v, p, conf, src)
	}
	rows.Close()

	// 3. aliases (canonical vendor+product and observed product).
	rows, err = db.QueryContext(ctx, `SELECT COALESCE(observed_vendor, ''), observed_product, canonical_vendor, canonical_product, canonical_cpe_prefix, confidence, source FROM aliases`)
	if err != nil {
		return 0, err
	}
	for rows.Next() {
		var ov, op, cv, cp, pref, conf, src string
		if err := rows.Scan(&ov, &op, &cv, &cp, &pref, &conf, &src); err != nil {
			rows.Close()
			return 0, err
		}
		part := "a"
		if f := strings.Split(pref, ":"); len(f) >= 3 && f[0] == "cpe" && f[1] == "2.3" {
			part = f[2]
		}
		if part != "a" {
			continue
		}
		add(cv+" "+cp, part, cv, cp, conf, src)
		if ov != "" {
			add(ov+" "+op, part, cv, cp, conf, src)
		}
	}
	rows.Close()

	// 4. product_eol labels and slugs.
	rows, err = db.QueryContext(ctx, `SELECT DISTINCT cpe_part, cpe_vendor, cpe_product, label, product_slug, source FROM product_eol`)
	if err != nil {
		return 0, err
	}
	for rows.Next() {
		var part, v, p, label, slug, src string
		if err := rows.Scan(&part, &v, &p, &label, &slug, &src); err != nil {
			rows.Close()
			return 0, err
		}
		if part != "a" {
			continue
		}
		add(label, part, v, p, "MEDIUM", src)
		add(slug, part, v, p, "MEDIUM", src)
		add(v+" "+p, part, v, p, "MEDIUM", src)
	}
	rows.Close()

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	stmt, err := tx.PrepareContext(ctx, `
INSERT OR REPLACE INTO product_index
  (norm_name, display_name, cpe_part, cpe_vendor, cpe_product, confidence, source)
VALUES (?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		tx.Rollback()
		return 0, err
	}
	defer stmt.Close()

	for _, e := range entries {
		if _, err := stmt.ExecContext(ctx, e.normName, e.displayName, e.part, e.vendor, e.product, e.confidence, e.source); err != nil {
			tx.Rollback()
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return len(entries), nil
}
