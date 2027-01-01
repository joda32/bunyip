package matcher

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"

	"bunyip/internal/cpe"
	"bunyip/internal/database"
	"bunyip/internal/identity"
	"bunyip/internal/version"
)

var cveLookupRe = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

// KEVInfo is the CISA KEV metadata attached to a CVE lookup.
type KEVInfo struct {
	VendorProject     string `json:"vendor_project,omitempty"`
	Product           string `json:"product,omitempty"`
	VulnerabilityName string `json:"vulnerability_name,omitempty"`
	DateAdded         string `json:"date_added,omitempty"`
	DueDate           string `json:"due_date,omitempty"`
	KnownRansomware   string `json:"known_ransomware,omitempty"`
	Notes             string `json:"notes,omitempty"`
}

// DistroAdvisorySummary is a compact distribution advisory entry for `bunyip cve`.
type DistroAdvisorySummary struct {
	Distro       string `json:"distro"`
	Release      string `json:"release"`
	Channel      string `json:"channel,omitempty"`
	Package      string `json:"package"`
	AdvisoryID   string `json:"advisory_id"`
	FixedVersion string `json:"fixed_version,omitempty"`
	Urgency      string `json:"urgency,omitempty"`
	Stream       string `json:"stream,omitempty"`
}

// CVERecord is the full offline intelligence record returned by `bunyip cve`.
type CVERecord struct {
	CVE                  string                     `json:"cve"`
	Found                bool                       `json:"found"`
	PublishedAt          string                     `json:"published_at,omitempty"`
	ModifiedAt           string                     `json:"modified_at,omitempty"`
	Description          string                     `json:"description,omitempty"`
	CVSS                 *float64                   `json:"cvss"`
	CVSSVersion          string                     `json:"cvss_version,omitempty"`
	CVSSVector           string                     `json:"cvss_vector,omitempty"`
	CVSSv3Score          *float64                   `json:"cvss_v3_score"`
	CVSSv4Score          *float64                   `json:"cvss_v4_score"`
	Severity             string                     `json:"severity,omitempty"`
	CWE                  string                     `json:"cwe,omitempty"`
	HasCPEConfigurations bool                       `json:"has_cpe_configurations"`
	KnownExploited       bool                       `json:"known_exploited"`
	KnownRansomware      bool                       `json:"known_ransomware"`
	KEV                  *KEVInfo                   `json:"kev,omitempty"`
	EPSSScore            *float64                   `json:"epss_score"`
	EPSSPercentile       *float64                   `json:"epss_percentile"`
	PublicExploit        bool                       `json:"public_exploit"`
	ExploitSources       []string                   `json:"exploit_sources"`
	ExploitEvidence      []Evidence                 `json:"exploit_evidence"`
	Priority             Priority                   `json:"priority,omitempty"`
	PriorityReason       string                     `json:"priority_reason,omitempty"`
	AttackVector         string                     `json:"attack_vector,omitempty"`
	AuthRequired         string                     `json:"auth_required,omitempty"`
	UserInteraction      string                     `json:"user_interaction,omitempty"`
	RemoteUnauth         bool                       `json:"remote_unauth,omitempty"`
	AttackClass          []string                   `json:"attack_class,omitempty"`
	ExploitMaturity      string                     `json:"exploit_maturity,omitempty"`
	DistroAdvisories     []DistroAdvisorySummary    `json:"distro_advisories,omitempty"`
	AffectedProducts     []database.AffectedProduct `json:"affected_products,omitempty"`
}

// LookupCVEs returns enriched offline intelligence for one or more CVE IDs.
// When withProducts is true it also summarizes vulnerable products from
// cve_matches (slower on large databases because cve_matches is not indexed by
// cve_id).
func (e *Engine) LookupCVEs(ctx context.Context, rawIDs []string, withProducts bool) ([]CVERecord, error) {
	if len(rawIDs) == 0 {
		return nil, fmt.Errorf("at least one CVE ID is required")
	}
	ids := make([]string, 0, len(rawIDs))
	seen := map[string]bool{}
	for _, raw := range rawIDs {
		id := strings.ToUpper(strings.TrimSpace(raw))
		if !cveLookupRe.MatchString(id) {
			return nil, fmt.Errorf("invalid CVE ID %q (expected CVE-YYYY-NNNN)", raw)
		}
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}

	cves, err := e.Store.CVEs(ctx, ids)
	if err != nil {
		return nil, err
	}
	kevs, err := e.Store.KEV(ctx, ids)
	if err != nil {
		return nil, err
	}
	epss, err := e.Store.EPSS(ctx, ids)
	if err != nil {
		return nil, err
	}
	exploits, err := e.Store.Exploits(ctx, ids)
	if err != nil {
		return nil, err
	}
	hasCfg, err := e.Store.HasConfigurations(ctx, ids)
	if err != nil {
		return nil, err
	}
	distros, err := e.Store.DistroAdvisoriesByCVE(ctx, ids)
	if err != nil {
		return nil, err
	}
	triage, err := e.Store.CVETriage(ctx, ids)
	if err != nil {
		return nil, err
	}
	var products map[string][]database.AffectedProduct
	if withProducts {
		if products, err = e.Store.AffectedProductsByCVE(ctx, ids); err != nil {
			return nil, err
		}
	}

	out := make([]CVERecord, 0, len(ids))
	for _, id := range ids {
		rec := CVERecord{
			CVE:             id,
			ExploitSources:  []string{},
			ExploitEvidence: []Evidence{},
		}
		c, ok := cves[id]
		if !ok {
			out = append(out, rec)
			continue
		}
		rec.Found = true
		rec.PublishedAt = c.PublishedAt
		rec.ModifiedAt = c.ModifiedAt
		rec.Description = c.Description
		rec.Severity = c.Severity
		rec.CWE = c.CWE
		rec.HasCPEConfigurations = hasCfg[id]
		if c.CVSSv3Score.Valid {
			v := c.CVSSv3Score.Float64
			rec.CVSSv3Score = &v
		}
		if c.CVSSv4Score.Valid {
			v := c.CVSSv4Score.Float64
			rec.CVSSv4Score = &v
		}
		switch {
		case rec.CVSSv3Score != nil:
			rec.CVSS, rec.CVSSVersion, rec.CVSSVector = rec.CVSSv3Score, "3", c.CVSSv3Vector
		case rec.CVSSv4Score != nil:
			rec.CVSS, rec.CVSSVersion, rec.CVSSVector = rec.CVSSv4Score, "4", c.CVSSv4Vector
		}
		if k, ok := kevs[id]; ok {
			rec.KnownExploited = true
			rec.KnownRansomware = strings.EqualFold(k.KnownRansomware, "known")
			rec.KEV = &KEVInfo{
				VendorProject: k.VendorProject, Product: k.Product, VulnerabilityName: k.VulnerabilityName,
				DateAdded: k.DateAdded, DueDate: k.DueDate, KnownRansomware: k.KnownRansomware, Notes: k.Notes,
			}
		}
		if ep, ok := epss[id]; ok {
			sc, pct := ep.Score, ep.Percentile
			rec.EPSSScore, rec.EPSSPercentile = &sc, &pct
		}
		ranked := slices.Clone(exploits[id])
		sort.SliceStable(ranked, func(i, j int) bool {
			a, b := ranked[i], ranked[j]
			if ra, rb := exploitSourceRank(a.Source), exploitSourceRank(b.Source); ra != rb {
				return ra < rb
			}
			if a.Verified != b.Verified {
				return a.Verified
			}
			return a.Reference < b.Reference
		})
		for _, ev := range ranked {
			var meta json.RawMessage
			if ev.MetadataJSON != "" && json.Valid([]byte(ev.MetadataJSON)) {
				meta = json.RawMessage(ev.MetadataJSON)
			}
			rec.ExploitEvidence = append(rec.ExploitEvidence, Evidence{
				Source: ev.Source, Reference: ev.Reference, ReferenceType: ev.ReferenceType,
				Verified: ev.Verified, Metadata: meta,
			})
			if !slices.Contains(rec.ExploitSources, ev.Source) {
				rec.ExploitSources = append(rec.ExploitSources, ev.Source)
			}
		}
		rec.PublicExploit = len(rec.ExploitEvidence) > 0

		// Derive the same explainable triage priority used for product queries.
		tmp := Vulnerability{
			VersionStatus:   version.Match,
			Applicability:   Unconditional,
			KnownExploited:  rec.KnownExploited,
			KnownRansomware: rec.KnownRansomware,
			PublicExploit:   rec.PublicExploit,
			EPSSScore:       rec.EPSSScore,
		}
		assignPriority(&tmp)
		rec.Priority, rec.PriorityReason = tmp.Priority, tmp.PriorityReason
		if tr, ok := triage[id]; ok {
			rec.AttackVector = tr.AttackVector
			rec.AuthRequired = tr.AuthRequired
			rec.UserInteraction = tr.UserInteraction
			rec.RemoteUnauth = tr.RemoteUnauth
			rec.AttackClass = tr.AttackClass
			rec.ExploitMaturity = tr.ExploitMaturity
		}

		for _, d := range distros[id] {
			rec.DistroAdvisories = append(rec.DistroAdvisories, DistroAdvisorySummary{
				Distro: d.Distro, Release: d.Release, Channel: d.Channel, Package: d.Package,
				AdvisoryID: d.AdvisoryID, FixedVersion: d.FixedVersion, Urgency: d.Urgency, Stream: d.Stream,
			})
		}
		if len(products[id]) > 0 {
			rec.AffectedProducts = products[id]
		}
		out = append(out, rec)
	}
	return out, nil
}

// QueryProduct resolves a human-readable product name (plus optional vendor
// and version) into canonical CPE identities using curated tables (http_tech,
// product_names, aliases) and runs the full version-range and distro matcher.
func (e *Engine) QueryProduct(ctx context.Context, product, vendor, ver string, in *DistroInput) (*Result, error) {
	product = strings.TrimSpace(product)
	vendor = strings.TrimSpace(vendor)
	ver = strings.TrimSpace(ver)
	if product == "" {
		return nil, fmt.Errorf("%w: product name is required", ErrInsufficientIdentity)
	}

	// Support "vendor:product" shorthand when --vendor is omitted.
	if vendor == "" && strings.Count(product, ":") == 1 && !strings.ContainsAny(product, " \t") {
		v, p, _ := strings.Cut(product, ":")
		if v != "" && p != "" {
			vendor, product = v, p
		}
	}

	cands, err := e.resolveProductCandidates(ctx, vendor, product, ver)
	if err != nil {
		return nil, err
	}
	if len(cands) == 0 {
		return nil, fmt.Errorf("%w: product %q could not be resolved to a known CPE vendor:product (try --vendor or --cpe)",
			ErrInsufficientIdentity, product)
	}
	res, err := e.Query(ctx, cands, in)
	if err != nil {
		return nil, err
	}
	if vendor != "" {
		res.Input = strings.TrimSpace(vendor + ":" + product + " " + ver)
	} else {
		res.Input = strings.TrimSpace(product + " " + ver)
	}
	return res, nil
}

func (e *Engine) resolveProductCandidates(ctx context.Context, vendor, product, ver string) ([]identity.Candidate, error) {
	var base []identity.Candidate
	seen := map[string]bool{}
	addCPE := func(v, p string, conf identity.Confidence, source, reason string) {
		c := cpe.CPE{
			Part: "a", Vendor: v, Product: p, Version: cpe.Any,
			Update: cpe.Any, Edition: cpe.Any, Language: cpe.Any,
			SWEdition: cpe.Any, TargetSW: cpe.Any, TargetHW: cpe.Any, Other: cpe.Any,
		}
		if ver != "" {
			c.Version = cpe.EscapeValue(ver)
		} else {
			conf = Low
		}
		for _, cand := range e.Resolver.ResolveCPE(c, source) {
			// Preserve the caller-supplied confidence/reason on the primary identity.
			if cand.Source == source {
				cand.Confidence = conf
				cand.Reason = reason
			} else if identity.Rank(conf) < identity.Rank(cand.Confidence) {
				cand.Confidence = conf
			}
			key := cand.CPE.String()
			if seen[key] {
				continue
			}
			seen[key] = true
			base = append(base, cand)
		}
	}

	// 1. Explicit vendor:product supplied directly.
	if vendor != "" {
		nv, np := normalizeCPEToken(vendor), normalizeCPEToken(product)
		addCPE(nv, np, High, "product-query",
			fmt.Sprintf("Supplied vendor/product %s:%s", vendor, product))
		return base, nil
	}

	// 1b. Fast O(1) indexed lookup in product_index (populated at build time).
	normProd := normalizeProductKey(product)
	if idxEntries, err := e.Store.ResolveProductIndex(ctx, normProd); err == nil && len(idxEntries) > 0 {
		for _, r := range idxEntries {
			addCPE(r.Vendor, r.Product, identity.Confidence(r.Confidence), "product-index:"+r.Source,
				fmt.Sprintf("Product name %q resolved via product_index -> %s:%s", product, r.Vendor, r.Product))
		}
	}

	// 2. Match against http_tech (exact case-insensitive first, then normalized token).
	techRows, err := e.Store.HTTPTech(ctx)
	if err != nil {
		return nil, err
	}
	lowerProd := strings.ToLower(product)
	var exactTech, normTech []database.HTTPTechEntry
	for _, r := range techRows {
		if strings.ToLower(r.Name) == lowerProd {
			exactTech = append(exactTech, r)
		} else if normalizeProductKey(r.Name) == normProd || normalizeProductKey(r.Product) == normProd {
			normTech = append(normTech, r)
		}
	}
	if len(exactTech) > 0 {
		for _, r := range exactTech {
			addCPE(r.Vendor, r.Product, High, "http-tech:"+r.Source,
				fmt.Sprintf("Product name %q resolved via http_tech -> %s:%s", product, r.Vendor, r.Product))
		}
	}

	// 3. Match against curated product_names (exact or regex).
	obsRes := e.Resolver.ResolveObservation(identity.Observation{Product: product, Version: ver}, "product-query")
	for _, c := range obsRes.Candidates {
		// Override version when the caller explicitly passed --version even if
		// the Nmap product_names rule marks Nmap's banner version as "none".
		if ver != "" && !cpe.IsSpecific(c.CPE.Version) {
			c.CPE.Version = cpe.EscapeValue(ver)
			if c.Confidence == Low {
				c.Confidence = High
			}
		}
		for _, exp := range e.Resolver.ResolveCPE(c.CPE, c.Source) {
			key := exp.CPE.String()
			if seen[key] {
				continue
			}
			seen[key] = true
			if exp.Source == c.Source {
				exp.Confidence, exp.Reason = c.Confidence, c.Reason
			}
			base = append(base, exp)
		}
	}

	// 4. Normalized http_tech fallback only when exact lookups found nothing.
	if len(base) == 0 && len(normTech) > 0 {
		for _, r := range normTech {
			addCPE(r.Vendor, r.Product, Medium, "http-tech:"+r.Source,
				fmt.Sprintf("Normalized product name %q resolved via http_tech -> %s:%s", product, r.Vendor, r.Product))
		}
	}

	// 5. Fallback to curated aliases whose observed or canonical product matches.
	if len(base) == 0 {
		aliases, err := e.Store.Aliases(ctx)
		if err != nil {
			return nil, err
		}
		for _, a := range aliases {
			if a.Part != "a" {
				continue
			}
			if normalizeProductKey(a.ObservedProduct) == normProd || normalizeProductKey(a.CanonicalProduct) == normProd {
				addCPE(a.CanonicalVendor, a.CanonicalProduct, Medium, "alias:"+a.Source,
					fmt.Sprintf("Product name %q resolved via alias -> %s:%s", product, a.CanonicalVendor, a.CanonicalProduct))
			}
		}
	}

	return base, nil
}

func normalizeCPEToken(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.ReplaceAll(s, " ", "_")
	return cpe.EscapeValue(s)
}

func normalizeProductKey(s string) string {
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

// ResolvedProduct is one candidate returned by `bunyip resolve`.
type ResolvedProduct struct {
	Part       string              `json:"part"`
	Vendor     string              `json:"vendor"`
	Product    string              `json:"product"`
	CPE        string              `json:"cpe"`
	Confidence identity.Confidence `json:"confidence"`
	Source     string              `json:"source"`
	Reason     string              `json:"reason"`
}

// ResolveProduct resolves a free-text product name into canonical CPE
// candidates without executing a vulnerability query.
func (e *Engine) ResolveProduct(ctx context.Context, product, vendor string) ([]ResolvedProduct, error) {
	product = strings.TrimSpace(product)
	vendor = strings.TrimSpace(vendor)
	if product == "" {
		return nil, fmt.Errorf("%w: product name is required", ErrInsufficientIdentity)
	}
	if vendor == "" && strings.Count(product, ":") == 1 && !strings.ContainsAny(product, " \t") {
		v, p, _ := strings.Cut(product, ":")
		if v != "" && p != "" {
			vendor, product = v, p
		}
	}
	cands, err := e.resolveProductCandidates(ctx, vendor, product, "")
	if err != nil {
		return nil, err
	}
	out := make([]ResolvedProduct, 0, len(cands))
	for _, c := range cands {
		out = append(out, ResolvedProduct{
			Part: c.CPE.Part, Vendor: cpe.Unescape(c.CPE.Vendor), Product: cpe.Unescape(c.CPE.Product),
			CPE: c.CPE.String(), Confidence: c.Confidence, Source: c.Source, Reason: c.Reason,
		})
	}
	return out, nil
}
