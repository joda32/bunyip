package build

import (
	"archive/zip"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"bunyip/internal/database"
)

func makeZip(t *testing.T, files map[string][]byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "archive.zip")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadGitHubPoCs(t *testing.T) {
	z := makeZip(t, map[string][]byte{
		"PoC-in-GitHub-master/2025/CVE-2025-31324.json": []byte(`[
			{"full_name":"a/fork","html_url":"https://github.com/a/fork","fork":true,"stargazers_count":99},
			{"full_name":"u/low","html_url":"https://github.com/u/low","fork":false,"stargazers_count":2,"description":"low"},
			{"full_name":"u/top","html_url":"https://github.com/u/top","fork":false,"stargazers_count":50,"forks_count":10,"description":"SAP NetWeaver PoC"},
			{"full_name":"u/mid","html_url":"https://github.com/u/mid","fork":false,"stargazers_count":15,"description":"mid"},
			{"full_name":"u/fourth","html_url":"https://github.com/u/fourth","fork":false,"stargazers_count":1,"description":"fourth"}
		]`),
		"PoC-in-GitHub-master/2018/CVE-2018-0001.json": []byte(`[
			{"full_name":"spam/empty","html_url":"https://github.com/spam/empty","fork":false,"stargazers_count":0,"description":""}
		]`),
	})
	rows, err := LoadGitHubPoCs(z)
	if err != nil {
		t.Fatal(err)
	}
	// Fork excluded, capped at top 3 by stars, old 0-star spam excluded.
	if len(rows) != 3 {
		t.Fatalf("rows = %d: %+v", len(rows), rows)
	}
	for _, r := range rows {
		if r.Source != "github-poc" || r.ReferenceType != "poc" || r.Verified {
			t.Errorf("bad row: %+v", r)
		}
		if r.Reference == "https://github.com/u/fourth" || r.Reference == "https://github.com/a/fork" {
			t.Errorf("unexpected repo included: %s", r.Reference)
		}
	}
}

func TestLoadProductEOL(t *testing.T) {
	p := filepath.Join(t.TempDir(), "eol.json")
	os.WriteFile(p, []byte(`{
		"generated_at": "2027-01-01T00:00:00Z",
		"result": [
			{
				"name": "php",
				"label": "PHP",
				"identifiers": [{"type": "cpe", "id": "cpe:2.3:a:php:php"}, {"type": "cpe", "id": "cpe:/a:php:php"}],
				"releases": [
					{"name": "8.1", "releaseDate": "2021-11-25", "isLts": false, "isEol": true, "eolFrom": "2025-12-31", "latest": {"name": "8.1.33"}},
					{"name": "8.4", "releaseDate": "2024-11-21", "isLts": false, "isEol": false, "eolFrom": "2028-12-31", "latest": {"name": "8.4.5"}}
				]
			},
			{"name": "no-cpe", "label": "NoCPE", "identifiers": [], "releases": [{"name": "1"}]}
		]
	}`), 0o644)
	d, err := LoadProductEOL(p)
	if err != nil {
		t.Fatal(err)
	}
	if d.Products != 1 || len(d.Rows) != 2 {
		t.Fatalf("eol: %+v", d)
	}
	if d.Rows[0].Cycle != "8.1" || !d.Rows[0].IsEOL || d.Rows[0].Latest != "8.1.33" {
		t.Errorf("unexpected 8.1 row: %+v", d.Rows[0])
	}
}

func TestBuildV14EndToEnd(t *testing.T) {
	dir := t.TempDir()
	// CVE-2025-31324 has NO NVD configuration (must be filled by CVEListV5 CNA fallback).
	// CVE-2021-41773 has NVD configuration + CVSS v3 AV:N/PR:N/UI:N + CWE-22.
	apacheCfg := `,"cvssMetricV31":[{"type":"Primary","source":"nvd@nist.gov","cvssData":{"baseScore":9.8,"baseSeverity":"CRITICAL","vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]`
	_ = apacheCfg
	writeFeed(t, dir, "2021", []string{
		`{"cve":{"id":"CVE-2021-41773","lastModified":"2021-10-08T00:00:00.000","descriptions":[{"lang":"en","value":"Apache traversal"}],` +
			`"metrics":{"cvssMetricV31":[{"type":"Primary","source":"nvd@nist.gov","cvssData":{"baseScore":9.8,"baseSeverity":"CRITICAL","vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]},` +
			`"weaknesses":[{"description":[{"lang":"en","value":"CWE-22"}]}],` +
			`"configurations":[{"nodes":[{"cpeMatch":[{"criteria":"cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*","vulnerable":true}]}]}]}}`,
		`{"cve":{"id":"CVE-2025-31324","lastModified":"2025-04-25T00:00:00.000","descriptions":[{"lang":"en","value":"SAP NetWeaver unauth upload"}],` +
			`"metrics":{"cvssMetricV31":[{"type":"Primary","source":"nvd@nist.gov","cvssData":{"baseScore":10.0,"baseSeverity":"CRITICAL","vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}}]},` +
			`"weaknesses":[{"description":[{"lang":"en","value":"CWE-434"}]}]}}`,
	}, "2026-12-31T00:00:00Z")

	kev := filepath.Join(dir, "kev.json")
	os.WriteFile(kev, []byte(`{"catalogVersion":"TEST","dateReleased":"2026-12-31","vulnerabilities":[{"cveID":"CVE-2025-31324","vendorProject":"SAP","product":"NetWeaver"}]}`), 0o644)

	// Double-zipped CVEListV5 archive (matching GitHub's *.zip.zip layout).
	innerZipBytes, err := os.ReadFile(makeZip(t, map[string][]byte{
		"cves/2025/31xxx/CVE-2025-31324.json": []byte(`{
			"cveMetadata": {"cveId": "CVE-2025-31324", "state": "PUBLISHED"},
			"containers": {
				"cna": {
					"affected": [
						{
							"vendor": "SAP_SE",
							"product": "SAP NetWeaver Visual Composer",
							"versions": [{"version": "7.50", "status": "affected"}]
						},
						{
							"vendor": "Elementor",
							"product": "Elementor Website Builder",
							"collectionURL": "https://wordpress.org/plugins",
							"packageName": "elementor",
							"versions": [{"version": "0", "lessThan": "3.19.0", "status": "affected"}]
						}
					]
				}
			}
		}`),
	}))
	if err != nil {
		t.Fatal(err)
	}
	outerZip := makeZip(t, map[string][]byte{"cves.zip": innerZipBytes})

	// OSV npm package export (with one MAL-* malware entry that must be skipped).
	npmZip := makeZip(t, map[string][]byte{
		"GHSA-jf85-cpcp-j695.json": []byte(`{
			"id": "GHSA-jf85-cpcp-j695",
			"summary": "Prototype Pollution in lodash",
			"aliases": ["CVE-2021-41773"],
			"database_specific": {"severity": "HIGH"},
			"affected": [{
				"package": {"ecosystem": "npm", "name": "lodash"},
				"ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]
			}]
		}`),
		"MAL-2025-9999.json": []byte(`{"id":"MAL-2025-9999","summary":"malware","affected":[{"package":{"ecosystem":"npm","name":"evil"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}`),
	})

	curatedTech, err := LoadCuratedHTTPTech("embedded:http_tech_curated.json")
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "v14.sqlite")
	st, err := BuildNVDKEV(context.Background(), out,
		[]Feed{{Name: "2021", GzPath: filepath.Join(dir, "nvdcve-2.0-2021.json.gz")}},
		kev, Options{
			AllowSmall:       true,
			HTTPTech:         curatedTech,
			CVEListV5Path:    outerZip,
			CVEListV5Release: "cve_2027-01-01",
			OSVPackages:      []OSVPackageInput{{Ecosystem: "npm", ZipPath: npmZip}},
			ProductEOL:       []ProductEOLRow{{Part: "a", Vendor: "apache", Product: "http_server", Cycle: "2.4", ProductSlug: "apache-http-server", Label: "Apache HTTP Server", IsEOL: false, Latest: "2.4.63", Source: "endoflife.date"}},
		})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if st.CVEListV5.CVEsFilled != 1 || st.CVEListV5.RulesAdded < 1 {
		t.Errorf("cvelistv5 stats: %+v", st.CVEListV5)
	}
	if st.OSVPackageRows != 1 {
		t.Errorf("osv_packages rows = %d, want 1 (MAL-* skipped)", st.OSVPackageRows)
	}
	if st.TriageRows != 2 || st.ProductIndexRows == 0 {
		t.Errorf("triage=%d product_index=%d", st.TriageRows, st.ProductIndexRows)
	}

	store, err := database.Open(context.Background(), out)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	// Verify CVE-2025-31324 is now matchable under sap:netweaver:7.50 with rule_source=cvelistv5-cna!
	rules, err := store.CandidateRules(context.Background(), "a", "sap", "netweaver", "7.50")
	if err != nil || len(rules) != 1 || rules[0].CVEID != "CVE-2025-31324" || rules[0].RuleSource != "cvelistv5-cna" {
		t.Fatalf("sap netweaver rules: %v %+v", err, rules)
	}
	// Verify cve_triage populated accurately.
	tr, err := store.CVETriage(context.Background(), []string{"CVE-2025-31324", "CVE-2021-41773"})
	if err != nil {
		t.Fatal(err)
	}
	if !tr["CVE-2025-31324"].RemoteUnauth || tr["CVE-2025-31324"].ExploitMaturity != "kev" {
		t.Errorf("unexpected SAP triage: %+v", tr["CVE-2025-31324"])
	}
	// Verify product_index lookup.
	idx, err := store.ResolveProductIndex(context.Background(), "sap_netweaver")
	if err != nil || len(idx) == 0 {
		t.Errorf("product_index sap_netweaver: %v %+v", err, idx)
	}
	// Verify osv_packages lookup (both npm and WordPress plugin from CVEListV5).
	osvRows, err := store.OSVPackageAdvisories(context.Background(), "npm", "lodash")
	if err != nil || len(osvRows) != 1 || osvRows[0].Fixed != "4.17.21" {
		t.Errorf("osv_packages lodash: %v %+v", err, osvRows)
	}
	wpRows, err := store.OSVPackageAdvisories(context.Background(), "wordpress-plugin", "elementor")
	if err != nil || len(wpRows) != 1 || wpRows[0].Fixed != "3.19.0" || wpRows[0].CVEID != "CVE-2025-31324" {
		t.Errorf("osv_packages wordpress-plugin elementor: %v %+v", err, wpRows)
	}
	var _ = bytes.Buffer{}
}
