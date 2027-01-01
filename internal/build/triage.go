package build

import (
	"context"
	"database/sql"
	"encoding/json"
	"sort"
	"strings"
)

// cweClasses maps high-signal CWE identifiers to deterministic, explainable
// attack classes useful for security assessment triage.
var cweClasses = map[string][]string{
	"CWE-78":   {"command_injection", "rce"},
	"CWE-77":   {"command_injection", "rce"},
	"CWE-94":   {"rce"},
	"CWE-95":   {"rce"},
	"CWE-96":   {"rce"},
	"CWE-917":  {"rce"},
	"CWE-1336": {"rce"},
	"CWE-502":  {"deserialization", "rce"},
	"CWE-434":  {"file_upload", "rce"},
	"CWE-89":   {"sqli"},
	"CWE-287":  {"auth_bypass"},
	"CWE-288":  {"auth_bypass"},
	"CWE-290":  {"auth_bypass"},
	"CWE-305":  {"auth_bypass"},
	"CWE-306":  {"auth_bypass"},
	"CWE-862":  {"auth_bypass"},
	"CWE-863":  {"auth_bypass"},
	"CWE-798":  {"auth_bypass"},
	"CWE-918":  {"ssrf"},
	"CWE-611":  {"xxe"},
	"CWE-22":   {"path_traversal"},
	"CWE-23":   {"path_traversal"},
	"CWE-36":   {"path_traversal"},
	"CWE-98":   {"path_traversal", "rce"},
	"CWE-79":   {"xss"},
	"CWE-200":  {"info_disclosure"},
	"CWE-209":  {"info_disclosure"},
	"CWE-522":  {"info_disclosure"},
	"CWE-532":  {"info_disclosure"},
	"CWE-269":  {"privesc"},
	"CWE-266":  {"privesc"},
	"CWE-250":  {"privesc"},
	"CWE-119":  {"memory_corruption"},
	"CWE-120":  {"memory_corruption"},
	"CWE-121":  {"memory_corruption"},
	"CWE-122":  {"memory_corruption"},
	"CWE-125":  {"memory_corruption"},
	"CWE-416":  {"memory_corruption"},
	"CWE-787":  {"memory_corruption"},
	"CWE-400":  {"dos"},
	"CWE-770":  {"dos"},
	"CWE-835":  {"dos"},
}

// tagClasses maps Nuclei/Exploit-DB tags into the same canonical attack classes.
var tagClasses = map[string]string{
	"rce":               "rce",
	"cmdi":              "command_injection",
	"command-injection": "command_injection",
	"sqli":              "sqli",
	"auth-bypass":       "auth_bypass",
	"bypass":            "auth_bypass",
	"ssrf":              "ssrf",
	"xxe":               "xxe",
	"lfi":               "path_traversal",
	"traversal":         "path_traversal",
	"path-traversal":    "path_traversal",
	"file-upload":       "file_upload",
	"upload":            "file_upload",
	"deserialization":   "deserialization",
	"xss":               "xss",
	"disclosure":        "info_disclosure",
	"exposure":          "info_disclosure",
	"info-disclosure":   "info_disclosure",
	"privesc":           "privesc",
	"lpe":               "privesc",
	"dos":               "dos",
	"ssti":              "rce",
	"oast":              "ssrf",
}

// parseCVSSExposure parses CVSS v3.x or v4.0 vector strings for network
// reachability, privilege requirements, and user interaction.
func parseCVSSExposure(vec string) (av, pr, ui string, remoteUnauth bool) {
	if vec == "" {
		return "", "", "", false
	}
	metrics := map[string]string{}
	for _, part := range strings.Split(vec, "/") {
		k, v, ok := strings.Cut(part, ":")
		if ok {
			metrics[k] = v
		}
	}
	switch metrics["AV"] {
	case "N":
		av = "network"
	case "A":
		av = "adjacent"
	case "L":
		av = "local"
	case "P":
		av = "physical"
	}
	switch metrics["PR"] {
	case "N":
		pr = "none"
	case "L":
		pr = "low"
	case "H":
		pr = "high"
	}
	switch metrics["UI"] {
	case "N":
		ui = "none"
	case "R", "P", "A": // v3 R; v4 Passive/Active
		ui = "required"
	}
	remoteUnauth = av == "network" && pr == "none" && ui == "none"
	return av, pr, ui, remoteUnauth
}

type exploitSignal struct {
	maturity int // higher = stronger: 0=none, 1=reference, 2=poc, 3=weaponized, 4=template, 5=kev
	classes  map[string]bool
}

var maturityNames = []string{"none", "reference", "poc", "weaponized", "template", "kev"}

// populateCVETriage computes deterministic exposure and attack-class metadata
// for every CVE in the database from CVSS vectors, CWEs, KEV and exploit rows.
func populateCVETriage(ctx context.Context, db *sql.DB) (int, error) {
	signals := map[string]*exploitSignal{}
	getSig := func(cve string) *exploitSignal {
		s, ok := signals[cve]
		if !ok {
			s = &exploitSignal{}
			signals[cve] = s
		}
		return s
	}
	addClass := func(s *exploitSignal, cls string) {
		if cls == "" {
			return
		}
		if s.classes == nil {
			s.classes = map[string]bool{}
		}
		s.classes[cls] = true
	}

	// 1. KEV entries -> highest maturity ("kev").
	krows, err := db.QueryContext(ctx, `SELECT cve_id FROM kev`)
	if err != nil {
		return 0, err
	}
	for krows.Next() {
		var id string
		if err := krows.Scan(&id); err != nil {
			krows.Close()
			return 0, err
		}
		getSig(id).maturity = 5
	}
	krows.Close()
	if err := krows.Err(); err != nil {
		return 0, err
	}

	// 2. Exploit evidence -> maturity + tags/type attack-class hints.
	erows, err := db.QueryContext(ctx, `SELECT cve_id, source, verified, COALESCE(metadata_json, '') FROM exploit_evidence`)
	if err != nil {
		return 0, err
	}
	for erows.Next() {
		var cveID, src, meta string
		var verified bool
		if err := erows.Scan(&cveID, &src, &verified, &meta); err != nil {
			erows.Close()
			return 0, err
		}
		s := getSig(cveID)
		m := 1
		switch src {
		case nucleiSource:
			m = 4
		case msfSource:
			if verified {
				m = 3
			} else {
				m = 2
			}
		case edbSource, githubPoCSource:
			m = 2
		default:
			m = 1
		}
		if m > s.maturity {
			s.maturity = m
		}
		if meta != "" {
			var obj struct {
				ModuleType string   `json:"module_type"`
				Type       string   `json:"type"`
				Tags       []string `json:"tags"`
			}
			if json.Unmarshal([]byte(meta), &obj) == nil {
				if src == msfSource && obj.ModuleType == "exploit" && s.maturity < 3 {
					s.maturity = 3
				}
				if obj.Type == "dos" {
					addClass(s, "dos")
				} else if obj.Type == "local" {
					addClass(s, "privesc")
				}
				for _, t := range obj.Tags {
					if cls, ok := tagClasses[strings.ToLower(strings.TrimSpace(t))]; ok {
						addClass(s, cls)
					}
				}
			}
		}
	}
	erows.Close()
	if err := erows.Err(); err != nil {
		return 0, err
	}

	// 3. Stream cves and write cve_triage in one transaction.
	type cveRow struct {
		id, v3, v4, cwe string
	}
	crows, err := db.QueryContext(ctx, `SELECT cve_id, COALESCE(cvss_v3_vector, ''), COALESCE(cvss_v4_vector, ''), COALESCE(cwe, '') FROM cves`)
	if err != nil {
		return 0, err
	}
	var all []cveRow
	for crows.Next() {
		var r cveRow
		if err := crows.Scan(&r.id, &r.v3, &r.v4, &r.cwe); err != nil {
			crows.Close()
			return 0, err
		}
		all = append(all, r)
	}
	crows.Close()
	if err := crows.Err(); err != nil {
		return 0, err
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	stmt, err := tx.PrepareContext(ctx, `
INSERT OR REPLACE INTO cve_triage
  (cve_id, attack_vector, auth_required, user_interaction, remote_unauth, attack_class, exploit_maturity)
VALUES (?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		tx.Rollback()
		return 0, err
	}
	defer stmt.Close()

	for _, r := range all {
		vec := r.v3
		if vec == "" {
			vec = r.v4
		}
		av, pr, ui, remoteUnauth := parseCVSSExposure(vec)
		clsSet := map[string]bool{}
		if r.cwe != "" {
			for _, id := range strings.Split(r.cwe, ",") {
				for _, c := range cweClasses[strings.TrimSpace(id)] {
					clsSet[c] = true
				}
			}
		}
		mat := 0
		if sig, ok := signals[r.id]; ok {
			mat = sig.maturity
			for c := range sig.classes {
				clsSet[c] = true
			}
		}
		var clsList []string
		for c := range clsSet {
			clsList = append(clsList, c)
		}
		sort.Strings(clsList)
		if _, err := stmt.ExecContext(ctx, r.id, av, pr, ui, b2i(remoteUnauth),
			strings.Join(clsList, ","), maturityNames[mat]); err != nil {
			tx.Rollback()
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return len(all), nil
}
