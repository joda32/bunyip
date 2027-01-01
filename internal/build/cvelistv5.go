package build

import (
	"archive/zip"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strings"

	"bunyip/internal/cpe"
	"bunyip/internal/version"
)

// CVEListV5 fallback loader: fills applicability rules ONLY for CVEs that exist
// in `cves` and have zero NVD configurations (closing the post-2024 NVD CPE
// enrichment backlog without ever overriding NVD rules).
//
// Two precision tiers:
//   - cvelistv5-adp: formal CPE 2.3 strings from CISA ADP / CNA affected[].cpes
//   - cvelistv5-cna: CNA affected[] vendor/product/version blocks resolved
//     strictly through Bunyip's product_index and curated CNA vendor aliases.

const (
	ruleSourceNVD = "nvd"
	ruleSourceADP = "cvelistv5-adp"
	ruleSourceCNA = "cvelistv5-cna"
)

// cnaVendorAliases normalizes common CNA vendor names to canonical NVD vendors.
var cnaVendorAliases = map[string]string{
	"sap_se":                     "sap",
	"sap":                        "sap",
	"palo_alto_networks":         "paloaltonetworks",
	"f5_networks":                "f5",
	"f5_inc":                     "f5",
	"check_point_software":       "checkpoint",
	"check_point":                "checkpoint",
	"adobe_systems":              "adobe",
	"adobe_inc":                  "adobe",
	"oracle_corporation":         "oracle",
	"microsoft_corporation":      "microsoft",
	"apache_software_foundation": "apache",
	"cisco_systems":              "cisco",
	"cisco_systems_inc":          "cisco",
	"citrix_systems":             "citrix",
	"cloud_software_group":       "citrix",
	"ivanti":                     "ivanti",
	"fortinet":                   "fortinet",
	"fortinet_inc":               "fortinet",
	"atlassian":                  "atlassian",
	"vmware":                     "vmware",
	"broadcom":                   "broadcom",
	"gitlab":                     "gitlab",
	"jenkins_project":            "jenkins",
	"progress_software":          "progress",
	"connectwise":                "connectwise",
	"veeam":                      "veeam",
	"sonicwall":                  "sonicwall",
	"sophos":                     "sophos",
	"forgerock":                  "forgerock",
	"red_hat":                    "redhat",
	"red_hat_inc":                "redhat",
	"drupal":                     "drupal",
	"wordpress":                  "wordpress",
	"php_group":                  "php",
	"crushftp":                   "crushftp",
	"solarwinds":                 "solarwinds",
	"jetbrains":                  "jetbrains",
	"elastic":                    "elastic",
	"grafana_labs":               "grafana",
	"hashicorp":                  "hashicorp",
	"zohocorp":                   "zohocorp",
	"manageengine":               "zohocorp",
	"sitecore":                   "sitecore",
	"mulesoft":                   "mulesoft",
	"fortra":                     "fortra",
	"helpsystems":                "fortra",
	"eclipse_foundation":         "eclipse",
	"spring_by_vmware":           "vmware",
	"pivotal":                    "vmware",
	"juniper_networks":           "juniper",
	"juniper_networks_inc":       "juniper",
	"ibm":                        "ibm",
	"ibm_corporation":            "ibm",
	"dell":                       "dell",
	"dell_emc":                   "dell",
	"hp":                         "hp",
	"hp_inc":                     "hp",
	"hewlett_packard_enterprise": "hpe",
	"hpe":                        "hpe",
	"huawei":                     "huawei",
	"huawei_technologies":        "huawei",
	"netapp":                     "netapp",
	"aruba_networks":             "arubanetworks",
	"mikrotik":                   "mikrotik",
	"zyxel":                      "zyxel",
	"qnap":                       "qnap",
	"qnap_systems_inc":           "qnap",
	"synology":                   "synology",
	"ubiquiti":                   "ui",
	"ubiquiti_inc":               "ui",
	"siemens":                    "siemens",
	"schneider_electric":         "schneider-electric",
	"rockwell_automation":        "rockwellautomation",
	"honeywell":                  "honeywell",
	"moxa":                       "moxa",
	"canonical":                  "canonical",
	"suse":                       "suse",
	"mozilla":                    "mozilla",
	"google":                     "google",
	"apple":                      "apple",
	"zoom":                       "zoom",
	"zoom_video_communications":  "zoom",
	"okta":                       "okta",
	"servicenow":                 "servicenow",
	"splunk":                     "splunk",
	"cloudflare":                 "cloudflare",
	"nginx":                      "f5",
	"watchguard":                 "watchguard",
	"barracuda":                  "barracuda",
	"trellix":                    "trellix",
	"mcafee":                     "mcafee",
	"symantec":                   "symantec",
	"cyberark":                   "cyberark",
	"beyondtrust":                "beyondtrust",
	"nutanix":                    "nutanix",
	"proxmox":                    "proxmox",
	"rancher":                    "rancher",
	"keycloak":                   "keycloak",
	"kong":                       "konghq",
	"wso2":                       "wso2",
	"liferay":                    "liferay",
	"kentico":                    "kentico",
	"umbraco":                    "umbraco",
	"moodle":                     "moodle",
	"joomla":                     "joomla",
	"joomla_project":             "joomla",
	"prestashop":                 "prestashop",
	"shopware":                   "shopware",
	"typo3":                      "typo3",
	"nextcloud":                  "nextcloud",
	"owncloud":                   "owncloud",
	"zimbra":                     "synacor",
	"roundcube":                  "roundcube",
	"dovecot":                    "dovecot",
	"postfix":                    "postfix",
	"exim":                       "exim",
	"isc":                        "isc",
	"openbsd":                    "openbsd",
	"openssl":                    "openssl",
	"postgresql":                 "postgresql",
	"mariadb":                    "mariadb",
	"mongodb":                    "mongodb",
	"mongodb_inc":                "mongodb",
	"redis":                      "redis",
	"rabbitmq":                   "vmware",
	"zabbix":                     "zabbix",
	"nagios":                     "nagios",
	"paessler":                   "paessler",
	"gitea":                      "gitea",
	"sonarsource":                "sonarsource",
	"sonatype":                   "sonatype",
	"jfrog":                      "jfrog",
	"traefik":                    "traefik",
	"envoyproxy":                 "envoyproxy",
	"haproxy":                    "haproxy",
	"caddy":                      "caddyserver",
	"varnish":                    "varnish-cache",
	"squid":                      "squid-cache",
}

// cnaSpecialRules handles well-known CNA product phrases whose wording differs
// from NVD's product slug (e.g. SAP NetWeaver Visual Composer -> sap:netweaver).
type cnaProductHint struct {
	vendor   string
	contains string
	targets  [][2]string
}

var cnaSpecialHints = []cnaProductHint{
	{vendor: "sap", contains: "netweaver", targets: [][2]string{{"sap", "netweaver"}, {"sap", "netweaver_as_java"}, {"sap", "netweaver_application_server_java"}}},
	{vendor: "sap", contains: "web_dispatcher", targets: [][2]string{{"sap", "web_dispatcher"}}},
	{vendor: "sap", contains: "businessobjects", targets: [][2]string{{"sap", "businessobjects_business_intelligence_platform"}}},
	{vendor: "ivanti", contains: "connect_secure", targets: [][2]string{{"ivanti", "connect_secure"}}},
	{vendor: "ivanti", contains: "policy_secure", targets: [][2]string{{"ivanti", "policy_secure"}}},
	{vendor: "ivanti", contains: "endpoint_manager_mobile", targets: [][2]string{{"ivanti", "endpoint_manager_mobile"}}},
	{vendor: "ivanti", contains: "cloud_services_appliance", targets: [][2]string{{"ivanti", "cloud_services_appliance"}}},
	{vendor: "fortinet", contains: "fortios", targets: [][2]string{{"fortinet", "fortios"}}},
	{vendor: "fortinet", contains: "fortiproxy", targets: [][2]string{{"fortinet", "fortiproxy"}}},
	{vendor: "fortinet", contains: "fortimanager", targets: [][2]string{{"fortinet", "fortimanager"}}},
	{vendor: "fortinet", contains: "fortianalyzer", targets: [][2]string{{"fortinet", "fortianalyzer"}}},
	{vendor: "fortinet", contains: "fortiweb", targets: [][2]string{{"fortinet", "fortiweb"}}},
	{vendor: "paloaltonetworks", contains: "pan_os", targets: [][2]string{{"paloaltonetworks", "pan-os"}}},
	{vendor: "paloaltonetworks", contains: "expedition", targets: [][2]string{{"paloaltonetworks", "expedition"}}},
	{vendor: "citrix", contains: "netscaler", targets: [][2]string{{"citrix", "netscaler_adc"}, {"citrix", "netscaler_gateway"}}},
	{vendor: "f5", contains: "big_ip", targets: [][2]string{{"f5", "big-ip_local_traffic_manager"}, {"f5", "big-ip_access_policy_manager"}}},
	{vendor: "microsoft", contains: "sharepoint", targets: [][2]string{{"microsoft", "sharepoint_server"}}},
	{vendor: "microsoft", contains: "exchange_server", targets: [][2]string{{"microsoft", "exchange_server"}}},
	{vendor: "adobe", contains: "experience_manager", targets: [][2]string{{"adobe", "experience_manager"}}},
	{vendor: "adobe", contains: "coldfusion", targets: [][2]string{{"adobe", "coldfusion"}}},
	{vendor: "oracle", contains: "weblogic", targets: [][2]string{{"oracle", "weblogic_server"}}},
	{vendor: "atlassian", contains: "confluence", targets: [][2]string{{"atlassian", "confluence_server"}, {"atlassian", "confluence_data_center"}}},
	{vendor: "atlassian", contains: "jira", targets: [][2]string{{"atlassian", "jira_server"}, {"atlassian", "jira_data_center"}}},
	{vendor: "vmware", contains: "vcenter", targets: [][2]string{{"vmware", "vcenter_server"}, {"broadcom", "vcenter_server"}}},
	{vendor: "broadcom", contains: "vcenter", targets: [][2]string{{"vmware", "vcenter_server"}, {"broadcom", "vcenter_server"}}},
	{vendor: "vmware", contains: "esxi", targets: [][2]string{{"vmware", "esxi"}, {"broadcom", "esxi"}}},
	{vendor: "broadcom", contains: "esxi", targets: [][2]string{{"vmware", "esxi"}, {"broadcom", "esxi"}}},
}

type cve5Record struct {
	Metadata struct {
		CVEID string `json:"cveId"`
		State string `json:"state"`
	} `json:"cveMetadata"`
	Containers struct {
		CNA cve5Container   `json:"cna"`
		ADP []cve5Container `json:"adp"`
	} `json:"containers"`
}

type cve5Container struct {
	Affected []cve5Affected `json:"affected"`
}

type cve5Affected struct {
	Vendor        string        `json:"vendor"`
	Product       string        `json:"product"`
	CollectionURL string        `json:"collectionURL"`
	PackageName   string        `json:"packageName"`
	CPEs          []string      `json:"cpes"`
	DefaultStatus string        `json:"defaultStatus"`
	Versions      []cve5Version `json:"versions"`
}

type cve5Version struct {
	Version         string `json:"version"`
	Status          string `json:"status"`
	LessThan        string `json:"lessThan"`
	LessThanOrEqual string `json:"lessThanOrEqual"`
	VersionType     string `json:"versionType"`
}

type cve5Rule struct {
	match      Match
	ruleSource string
}

// CVEListV5Stats summarizes how much of the NVD configuration gap was filled.
type CVEListV5Stats struct {
	CVEsFilled      int
	RulesAdded      int
	PluginRowsAdded int
}

// loadCVEListV5Fallback fills cve_configurations / cve_config_nodes / cve_matches
// strictly for CVEs that have zero NVD configurations. Accepts either a double-
// zipped GitHub midnight bundle (*.zip.zip containing cves.zip) or a plain zip.
func loadCVEListV5Fallback(ctx context.Context, db *sql.DB, zipPath string, log func(string, ...any)) (CVEListV5Stats, error) {
	var stats CVEListV5Stats
	missing := map[string]bool{}
	rows, err := db.QueryContext(ctx,
		`SELECT cve_id FROM cves WHERE NOT EXISTS (SELECT 1 FROM cve_configurations c WHERE c.cve_id = cves.cve_id)`)
	if err != nil {
		return stats, err
	}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return stats, err
		}
		missing[id] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return stats, err
	}
	if len(missing) == 0 {
		return stats, nil
	}

	// Build in-memory product_index and NVD's own existing (vendor, product)
	// vocabulary for Tier 2 CNA resolution without inventing non-NVD CPEs.
	prodIdx, err := loadProductIndexMap(ctx, db)
	if err != nil {
		return stats, err
	}
	nvdVocab, err := loadNVDVocab(ctx, db)
	if err != nil {
		return stats, err
	}

	zr, cleanup, err := openCVEListZip(zipPath)
	if err != nil {
		return stats, err
	}
	defer cleanup()

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return stats, err
	}
	cfgStmt, err := tx.PrepareContext(ctx, `INSERT INTO cve_configurations (cve_id, operator) VALUES (?, 'OR')`)
	if err != nil {
		tx.Rollback()
		return stats, err
	}
	defer cfgStmt.Close()
	nodeStmt, err := tx.PrepareContext(ctx, `INSERT INTO cve_config_nodes (configuration_id, operator, negate) VALUES (?, 'OR', 0)`)
	if err != nil {
		tx.Rollback()
		return stats, err
	}
	defer nodeStmt.Close()
	matchStmt, err := tx.PrepareContext(ctx, `
INSERT INTO cve_matches
  (cve_id, node_id, criteria, criteria_part, criteria_vendor, criteria_product, vulnerable,
   version_start_including, version_start_excluding, version_end_including, version_end_excluding,
   node_operator, node_negate, config_operator, and_node_siblings, and_config_siblings, version_key, rule_source)
VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, 'OR', 0, 'OR', 0, 0, ?, ?)`)
	if err != nil {
		tx.Rollback()
		return stats, err
	}
	defer matchStmt.Close()
	pkgStmt, err := tx.PrepareContext(ctx, `
INSERT INTO osv_packages
  (advisory_id, cve_id, ecosystem, package, introduced, fixed, last_affected, severity, summary, modified_at)
VALUES (?, ?, ?, ?, ?, ?, ?, '', '', NULL)`)
	if err != nil {
		tx.Rollback()
		return stats, err
	}
	defer pkgStmt.Close()

	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		base := path.Base(f.Name)
		if !strings.HasSuffix(base, ".json") {
			continue
		}
		cveID := normCVE(strings.TrimSuffix(base, ".json"))
		if cveID == "" || !missing[cveID] {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			tx.Rollback()
			return stats, fmt.Errorf("%s: %s: %w", zipPath, f.Name, err)
		}
		data, err := io.ReadAll(io.LimitReader(rc, 4<<20))
		rc.Close()
		if err != nil {
			tx.Rollback()
			return stats, err
		}
		var rec cve5Record
		if err := json.Unmarshal(data, &rec); err != nil {
			continue
		}
		if rec.Metadata.State != "" && rec.Metadata.State != "PUBLISHED" {
			continue
		}
		// Extract WordPress plugin/theme and Drupal module advisories into osv_packages.
		for _, p := range extractPluginAdvisories(cveID, rec.Containers.CNA.Affected) {
			if _, err := pkgStmt.ExecContext(ctx, cveID, cveID, p.ecosystem, p.pkg,
				p.introduced, p.fixed, p.lastAffected); err != nil {
				tx.Rollback()
				return stats, err
			}
			stats.PluginRowsAdded++
		}
		rules := extractCVE5Rules(rec, prodIdx, nvdVocab)
		if len(rules) == 0 {
			continue
		}
		res, err := cfgStmt.ExecContext(ctx, cveID)
		if err != nil {
			tx.Rollback()
			return stats, err
		}
		cfgID, _ := res.LastInsertId()
		res, err = nodeStmt.ExecContext(ctx, cfgID)
		if err != nil {
			tx.Rollback()
			return stats, err
		}
		nodeID, _ := res.LastInsertId()
		for _, r := range rules {
			m := r.match
			if _, err := matchStmt.ExecContext(ctx,
				cveID, nodeID, m.Criteria, m.Part, m.Vendor, m.Product,
				nullStr(m.StartIncluding), nullStr(m.StartExcluding),
				nullStr(m.EndIncluding), nullStr(m.EndExcluding),
				m.VersionKey, r.ruleSource); err != nil {
				tx.Rollback()
				return stats, err
			}
			stats.RulesAdded++
		}
		stats.CVEsFilled++
		delete(missing, cveID)
	}

	if err := tx.Commit(); err != nil {
		return stats, err
	}
	if log != nil {
		log("  CVEListV5 fallback: filled %d config-less CVEs (%d match rules, %d WP/Drupal plugin rows)",
			stats.CVEsFilled, stats.RulesAdded, stats.PluginRowsAdded)
	}
	return stats, nil
}

// openCVEListZip opens either a direct CVE zip or GitHub's double-zipped
// *_all_CVEs_at_midnight.zip.zip (extracting the inner cves.zip to a temp file
// so memory stays bounded).
func openCVEListZip(zipPath string) (*zip.ReadCloser, func(), error) {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", zipPath, err)
	}
	for _, f := range zr.File {
		if strings.HasSuffix(strings.ToLower(f.Name), ".zip") && !f.FileInfo().IsDir() {
			rc, err := f.Open()
			if err != nil {
				zr.Close()
				return nil, nil, err
			}
			tmp, err := os.CreateTemp("", "bunyip-cvelist-*.zip")
			if err != nil {
				rc.Close()
				zr.Close()
				return nil, nil, err
			}
			tmpPath := tmp.Name()
			_, copyErr := io.Copy(tmp, rc)
			rc.Close()
			closeErr := tmp.Close()
			zr.Close()
			if copyErr != nil || closeErr != nil {
				os.Remove(tmpPath)
				if copyErr != nil {
					return nil, nil, copyErr
				}
				return nil, nil, closeErr
			}
			inner, err := zip.OpenReader(tmpPath)
			if err != nil {
				os.Remove(tmpPath)
				return nil, nil, err
			}
			return inner, func() { inner.Close(); os.Remove(tmpPath) }, nil
		}
	}
	return zr, func() { zr.Close() }, nil
}

type vpPair struct{ vendor, product string }

func loadProductIndexMap(ctx context.Context, db *sql.DB) (map[string][]vpPair, error) {
	out := map[string][]vpPair{}
	rows, err := db.QueryContext(ctx, `SELECT norm_name, cpe_vendor, cpe_product FROM product_index WHERE cpe_part = 'a'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var norm, v, p string
		if err := rows.Scan(&norm, &v, &p); err != nil {
			return nil, err
		}
		out[norm] = append(out[norm], vpPair{v, p})
	}
	return out, rows.Err()
}

func loadNVDVocab(ctx context.Context, db *sql.DB) (map[[2]string]bool, error) {
	out := map[[2]string]bool{}
	rows, err := db.QueryContext(ctx, `SELECT DISTINCT criteria_vendor, criteria_product FROM cve_matches WHERE criteria_part = 'a'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var v, p string
		if err := rows.Scan(&v, &p); err != nil {
			return nil, err
		}
		out[[2]string{v, p}] = true
	}
	return out, rows.Err()
}

type pluginAdvRow struct {
	ecosystem, pkg, introduced, fixed, lastAffected string
}

// extractPluginAdvisories converts CVEListV5 WordPress plugin/theme and Drupal
// module entries (e.g. Patchstack/WPScan/Wordfence CNAs) into osv_packages rows.
func extractPluginAdvisories(cveID string, affected []cve5Affected) []pluginAdvRow {
	var out []pluginAdvRow
	seen := map[[5]string]bool{}
	for _, aff := range affected {
		eco := pluginEcosystem(aff.CollectionURL)
		if eco == "" {
			continue
		}
		pkg := strings.ToLower(strings.TrimSpace(aff.PackageName))
		if pkg == "" {
			continue
		}
		for _, v := range aff.Versions {
			status := strings.ToLower(strings.TrimSpace(v.Status))
			if status == "" {
				status = strings.ToLower(strings.TrimSpace(aff.DefaultStatus))
			}
			if status != "affected" {
				continue
			}
			ver := cleanCNAVersion(v.Version)
			lt := cleanCNAVersion(v.LessThan)
			lte := cleanCNAVersion(v.LessThanOrEqual)
			intro, fixed, lastAff := "0", "", ""
			if ver != "" && ver != "*" && ver != "0" {
				if lt != "" || lte != "" {
					intro = ver
				} else {
					intro, lastAff = ver, ver
				}
			}
			if lt != "" && lt != "*" {
				fixed = lt
			} else if lte != "" && lte != "*" {
				lastAff = lte
			}
			if fixed == "" && lastAff == "" && intro == "0" {
				continue
			}
			k := [5]string{eco, pkg, intro, fixed, lastAff}
			if seen[k] {
				continue
			}
			seen[k] = true
			out = append(out, pluginAdvRow{eco, pkg, intro, fixed, lastAff})
		}
	}
	return out
}

func pluginEcosystem(collectionURL string) string {
	u := strings.ToLower(strings.TrimSpace(collectionURL))
	switch {
	case strings.Contains(u, "wordpress.org/plugins"):
		return "wordpress-plugin"
	case strings.Contains(u, "wordpress.org/themes"):
		return "wordpress-theme"
	case strings.Contains(u, "drupal.org/project"):
		return "drupal-module"
	default:
		return ""
	}
}

func extractCVE5Rules(rec cve5Record, prodIdx map[string][]vpPair, nvdVocab map[[2]string]bool) []cve5Rule {
	var out []cve5Rule
	seen := map[string]bool{}
	add := func(m Match, src string) {
		k := strings.Join([]string{m.Criteria, m.StartIncluding, m.StartExcluding, m.EndIncluding, m.EndExcluding}, "|")
		if seen[k] {
			return
		}
		seen[k] = true
		out = append(out, cve5Rule{match: m, ruleSource: src})
	}

	// Tier 1: explicit application CPEs from CISA ADP, then CNA.
	for _, adp := range rec.Containers.ADP {
		for _, aff := range adp.Affected {
			for _, m := range rulesFromExplicitCPEs(aff) {
				add(m, ruleSourceADP)
			}
		}
	}
	for _, aff := range rec.Containers.CNA.Affected {
		for _, m := range rulesFromExplicitCPEs(aff) {
			add(m, ruleSourceCNA)
		}
	}
	if len(out) > 0 {
		return out
	}

	// Tier 2: CNA affected[] vendor/product resolved via curated hints,
	// product_index, or exact existing NVD (vendor, product) vocabulary.
	for _, aff := range rec.Containers.CNA.Affected {
		targets := resolveCNAAffected(aff.Vendor, aff.Product, prodIdx, nvdVocab)
		if len(targets) == 0 {
			continue
		}
		for _, t := range targets {
			for _, m := range rulesFromVersions("a", t.vendor, t.product, aff.DefaultStatus, aff.Versions) {
				add(m, ruleSourceCNA)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].match.Criteria != out[j].match.Criteria {
			return out[i].match.Criteria < out[j].match.Criteria
		}
		return out[i].match.EndExcluding < out[j].match.EndExcluding
	})
	return out
}

func rulesFromExplicitCPEs(aff cve5Affected) []Match {
	var out []Match
	for _, raw := range aff.CPEs {
		raw = strings.TrimSpace(raw)
		if !strings.HasPrefix(raw, "cpe:2.3:a:") {
			continue
		}
		c, err := cpe.ParsePattern(raw)
		if err != nil || c.Part != "a" || !cpe.IsSpecific(c.Vendor) || !cpe.IsSpecific(c.Product) {
			continue
		}
		if len(aff.Versions) > 0 && !cpe.IsSpecific(c.Version) {
			out = append(out, rulesFromVersions(c.Part, c.Vendor, c.Product, aff.DefaultStatus, aff.Versions)...)
		} else {
			key := ""
			if cpe.IsSpecific(c.Version) {
				key = version.Key(cpe.Unescape(c.Version))
			}
			out = append(out, Match{
				Criteria: c.String(), Part: c.Part, Vendor: c.Vendor, Product: c.Product,
				Vulnerable: true, VersionKey: key,
			})
		}
	}
	return out
}

func resolveCNAAffected(vendor, product string, prodIdx map[string][]vpPair, nvdVocab map[[2]string]bool) []vpPair {
	nv := NormalizeProductKey(vendor)
	np := NormalizeProductKey(product)
	if np == "" || np == "n_a" || np == "unspecified" || np == "unknown" {
		return nil
	}
	if canon, ok := cnaVendorAliases[nv]; ok {
		nv = canon
	}
	// 1. Curated enterprise CNA hints (handles multi-word SAP/Ivanti/Citrix/F5/Adobe titles).
	for _, h := range cnaSpecialHints {
		if (nv == h.vendor || strings.HasPrefix(np, h.vendor+"_")) && strings.Contains(np, h.contains) {
			var out []vpPair
			for _, t := range h.targets {
				out = append(out, vpPair{t[0], t[1]})
			}
			return out
		}
	}
	// 2. Exact vendor+product lookup in product_index.
	if nv != "" {
		if hits := prodIdx[nv+"_"+np]; len(hits) > 0 {
			return hits
		}
	}
	// 3. Exact product lookup in product_index, requiring vendor agreement when vendor is known.
	if hits := prodIdx[np]; len(hits) > 0 {
		if nv == "" || nv == "n_a" || nv == "unspecified" {
			return hits
		}
		var matched []vpPair
		for _, h := range hits {
			if h.vendor == nv || strings.Contains(nv, h.vendor) || strings.Contains(h.vendor, nv) {
				matched = append(matched, h)
			}
		}
		if len(matched) > 0 {
			return matched
		}
	}
	// 4. Exact match against NVD's own existing (vendor, product) vocabulary
	// (only when vendor is known and exact pair already exists in NVD).
	if nv != "" && nv != "n_a" && nv != "unspecified" && len(nvdVocab) > 0 {
		candidates := []string{
			np,
			strings.ReplaceAll(strings.ToLower(strings.TrimSpace(product)), " ", "_"),
			strings.TrimPrefix(np, nv+"_"),
		}
		for _, cand := range candidates {
			if cand != "" && nvdVocab[[2]string{nv, cand}] {
				return []vpPair{{nv, cand}}
			}
		}
	}
	return nil
}

func rulesFromVersions(part, vendor, product, defaultStatus string, versions []cve5Version) []Match {
	var out []Match
	wildcardCriteria := fmt.Sprintf("cpe:2.3:%s:%s:%s:*:*:*:*:*:*:*:*", part, vendor, product)
	if _, err := cpe.ParsePattern(wildcardCriteria); err != nil {
		return nil
	}
	for _, v := range versions {
		status := strings.ToLower(strings.TrimSpace(v.Status))
		if status == "" {
			status = strings.ToLower(strings.TrimSpace(defaultStatus))
		}
		if status != "affected" {
			continue
		}
		ver := cleanCNAVersion(v.Version)
		lt := cleanCNAVersion(v.LessThan)
		lte := cleanCNAVersion(v.LessThanOrEqual)

		switch {
		case lt != "" || lte != "":
			m := Match{
				Criteria:   wildcardCriteria,
				Part:       part,
				Vendor:     vendor,
				Product:    product,
				Vulnerable: true,
			}
			if ver != "" && ver != "0" && ver != "*" {
				m.StartIncluding = ver
			}
			if lt != "" && lt != "*" {
				m.EndExcluding = lt
			} else if lte != "" && lte != "*" {
				m.EndIncluding = lte
			}
			if m.StartIncluding == "" && m.EndExcluding == "" && m.EndIncluding == "" {
				continue
			}
			out = append(out, m)

		case ver != "" && ver != "0" && ver != "*":
			crit := fmt.Sprintf("cpe:2.3:%s:%s:%s:%s:*:*:*:*:*:*:*", part, vendor, product, cpe.EscapeValue(ver))
			if _, err := cpe.ParsePattern(crit); err != nil {
				continue
			}
			out = append(out, Match{
				Criteria:   crit,
				Part:       part,
				Vendor:     vendor,
				Product:    product,
				Vulnerable: true,
				VersionKey: version.Key(ver),
			})
		}
	}
	return out
}

func cleanCNAVersion(s string) string {
	s = strings.TrimSpace(s)
	lower := strings.ToLower(s)
	if s == "" || lower == "n/a" || lower == "none" || lower == "unspecified" || lower == "unknown" || lower == "all" {
		return ""
	}
	// Reject prose descriptions ("all versions before 2.0", "prior to 1.2").
	if strings.ContainsAny(s, " \t\n\r,;") {
		return ""
	}
	return s
}
