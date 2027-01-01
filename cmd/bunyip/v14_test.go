package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func initV14FixtureDB(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	fix := filepath.Join(dir, "v14.json")
	os.WriteFile(fix, []byte(`{
		"metadata": {"dataset": "synthetic-v14"},
		"cves": [{
			"cve_id": "CVE-2025-31324",
			"published_at": "2025-04-25T00:00:00Z",
			"description": "SAP NetWeaver unauthenticated file upload RCE",
			"cvss_v3_score": 10.0,
			"cvss_v3_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
			"severity": "CRITICAL",
			"cwe": "CWE-434",
			"configurations": [{"nodes": [{"cpe_match": [
				{"criteria": "cpe:2.3:a:sap:netweaver:7.50:*:*:*:*:*:*:*", "vulnerable": true}
			]}]}]
		}],
		"kev": [{"cve_id": "CVE-2025-31324", "vendor_project": "SAP", "product": "NetWeaver", "date_added": "2025-04-29", "known_ransomware": "Known"}],
		"epss": [{"cve_id": "CVE-2025-31324", "score": 0.94, "percentile": 0.999}],
		"exploit_evidence": [{
			"cve_id": "CVE-2025-31324",
			"source": "nuclei",
			"reference": "http/cves/2025/CVE-2025-31324.yaml",
			"reference_type": "template",
			"verified": true,
			"metadata": {"template_id": "CVE-2025-31324", "severity": "critical", "tags": ["cve", "rce"]}
		}],
		"cve_triage": [{
			"cve_id": "CVE-2025-31324",
			"attack_vector": "network",
			"auth_required": "none",
			"user_interaction": "none",
			"remote_unauth": true,
			"attack_class": "file_upload,rce",
			"exploit_maturity": "kev"
		}],
		"product_eol": [{
			"vendor": "sap",
			"product": "netweaver",
			"cycle": "7.50",
			"product_slug": "sap-netweaver",
			"label": "SAP NetWeaver",
			"eol": "2027-12-31",
			"is_eol": false,
			"latest": "7.50.30"
		}],
		"product_index": [{
			"norm_name": "sap_netweaver",
			"display_name": "SAP NetWeaver",
			"vendor": "sap",
			"product": "netweaver",
			"confidence": "HIGH"
		}],
		"osv_packages": [{
			"advisory_id": "GHSA-jf85-cpcp-j695",
			"cve_id": "CVE-2025-31324",
			"ecosystem": "npm",
			"package": "lodash",
			"introduced": "0",
			"fixed": "4.17.21",
			"severity": "HIGH",
			"summary": "Prototype pollution in lodash"
		}]
	}`), 0o644)
	db := filepath.Join(dir, "bunyip.sqlite")
	r := cli("--db", db, "db", "init", "--fixture", fix)
	if r.code != exitOK {
		t.Fatalf("init v14 db: %s", r.stderr)
	}
	return db
}

func TestResolveAndProductEOLAndTriage(t *testing.T) {
	db := initV14FixtureDB(t)

	// bunyip resolve
	r := cli("--db", db, "resolve", "SAP NetWeaver", "--format", "json")
	if r.code != exitOK || !strings.Contains(r.stdout, `"vendor": "sap"`) || !strings.Contains(r.stdout, `"product": "netweaver"`) {
		t.Fatalf("resolve json: exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	rt := cli("--db", db, "resolve", "SAP NetWeaver")
	if rt.code != exitOK || !strings.Contains(rt.stdout, "a:sap:netweaver") {
		t.Fatalf("resolve text: exit %d\n%s", rt.code, rt.stdout)
	}

	// bunyip query --product includes product_eol and cve_triage fields
	q := cli("--db", db, "query", "--product", "SAP NetWeaver", "--version", "7.50", "--format", "json")
	if q.code != exitOK {
		t.Fatalf("query product: exit %d %s", q.code, q.stderr)
	}
	for _, want := range []string{
		`"product_eol"`, `"cycle": "7.50"`, `"remote_unauth": true`,
		`"exploit_maturity": "kev"`, `"file_upload"`, `"rce"`,
	} {
		if !strings.Contains(q.stdout, want) {
			t.Errorf("query product JSON missing %s:\n%s", want, q.stdout)
		}
	}
}

func TestQueryPackageAndBatch(t *testing.T) {
	db := initV14FixtureDB(t)

	// Vulnerable version
	r := cli("--db", db, "query", "--ecosystem", "npm", "--package", "lodash", "--version", "4.17.20", "--format", "json")
	if r.code != exitOK || !strings.Contains(r.stdout, `"match_count": 1`) || !strings.Contains(r.stdout, `"GHSA-jf85-cpcp-j695"`) {
		t.Fatalf("query package vuln: exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	// Fixed version
	r2 := cli("--db", db, "query", "--ecosystem", "npm", "--package", "lodash", "--version", "4.17.21", "--format", "json")
	if r2.code != exitOK || !strings.Contains(r2.stdout, `"match_count": 0`) {
		t.Fatalf("query package fixed: exit %d\n%s", r2.code, r2.stdout)
	}

	// Batch JSONL mode
	batchIn := strings.Join([]string{
		`{"id":"1","product":"SAP NetWeaver","version":"7.50"}`,
		`{"id":"2","ecosystem":"npm","package":"lodash","version":"4.17.20"}`,
		`{"id":"3","cve":"CVE-2025-31324"}`,
	}, "\n") + "\n"
	var out, errOut bytes.Buffer
	code := runWithStdin([]string{"--db", db, "query", "--batch"}, strings.NewReader(batchIn), &out, &errOut)
	if code != exitOK {
		t.Fatalf("batch exit %d: %s", code, errOut.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("batch lines = %d:\n%s", len(lines), out.String())
	}
	for i, l := range lines {
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil || m["error"] != nil {
			t.Errorf("batch line %d bad: %v %s", i, err, l)
		}
	}
}

func TestIngestNucleiAndPackages(t *testing.T) {
	db := initV14FixtureDB(t)
	dir := t.TempDir()

	// Nuclei JSONL ingest
	nuc := filepath.Join(dir, "nuclei.jsonl")
	os.WriteFile(nuc, []byte(
		`{"template-id":"CVE-2025-31324","host":"https://sap.example.test","matched-at":"https://sap.example.test/developmentserver/metadatauploader","info":{"name":"SAP NetWeaver Upload","severity":"critical","classification":{"cve-id":["CVE-2025-31324"]}}}`+"\n"+
			`{"template-id":"tech-detect","host":"https://sap.example.test","info":{"name":"Tech Detect","severity":"info"}}`+"\n",
	), 0o644)
	rn := cli("--db", db, "ingest", "--from", "nuclei", "--format", "json", nuc)
	if rn.code != exitOK || !strings.Contains(rn.stdout, `"cve_findings": 1`) || !strings.Contains(rn.stdout, `"known_exploited": 1`) || !strings.Contains(rn.stdout, `"remote_unauth": 1`) {
		t.Fatalf("nuclei ingest: exit %d\n%s\n%s", rn.code, rn.stdout, rn.stderr)
	}

	// package.json ingest
	pkg := filepath.Join(dir, "package.json")
	os.WriteFile(pkg, []byte(`{"name":"app","dependencies":{"lodash":"^4.17.20","safe":"1.0.0"}}`), 0o644)
	rp := cli("--db", db, "ingest", "--from", "packages", "--format", "json", pkg)
	if rp.code != exitOK || !strings.Contains(rp.stdout, `"vulnerable_packages": 1`) || !strings.Contains(rp.stdout, `"GHSA-jf85-cpcp-j695"`) {
		t.Fatalf("packages ingest: exit %d\n%s\n%s", rp.code, rp.stdout, rp.stderr)
	}

	// CycloneDX SBOM ingest
	sbom := filepath.Join(dir, "bom.json")
	os.WriteFile(sbom, []byte(`{"bomFormat":"CycloneDX","components":[{"name":"lodash","version":"4.17.19","purl":"pkg:npm/lodash@4.17.19"}]}`), 0o644)
	rs := cli("--db", db, "ingest", "--from", "sbom", "--format", "json", sbom)
	if rs.code != exitOK || !strings.Contains(rs.stdout, `"version_matches": 1`) {
		t.Fatalf("sbom ingest: exit %d\n%s\n%s", rs.code, rs.stdout, rs.stderr)
	}
}

func TestQueryWindowsUBRAndAlpineDistro(t *testing.T) {
	wdb := filepath.Join(t.TempDir(), "win.sqlite")
	if r := cli("--db", wdb, "db", "init", "--fixture", "../../testdata/fixtures/windows.json"); r.code != exitOK {
		t.Fatalf("init: %s", r.stderr)
	}
	// Exact UBR query: Windows Server 2022 build 20348 at an exact patch level.
	r := cli("--db", wdb, "query", "--windows-build", "10.0.20348.2000", "--windows-kind", "server", "--format", "json")
	if r.code != exitOK || !strings.Contains(r.stdout, `"patch_evaluated": true`) || !strings.Contains(r.stdout, `"release": "Windows Server 2022"`) {
		t.Fatalf("windows UBR query: exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	// Batch mode with windows_build
	var out, errOut bytes.Buffer
	code := runWithStdin([]string{"--db", wdb, "query", "--batch"},
		strings.NewReader(`{"id":"w1","windows_build":"10.0.20348.2000","windows_kind":"server"}`+"\n"), &out, &errOut)
	if code != exitOK || !strings.Contains(out.String(), `"patch_evaluated":true`) {
		t.Fatalf("windows UBR batch: exit %d\n%s\n%s", code, out.String(), errOut.String())
	}
	// Alpine --distro + --package-version parses apk revision cleanly.
	ra := cli("--db", wdb, "query", "--cpe", "cpe:/a:apache:http_server:2.4.55", "--distro", "alpine", "--package-version", "2.4.55-r0", "--format", "json")
	if ra.code != exitOK {
		t.Fatalf("alpine distro query: exit %d\n%s\n%s", ra.code, ra.stdout, ra.stderr)
	}
}

func TestVersionUnknownWatchlistAndSAPAliases(t *testing.T) {
	dir := t.TempDir()
	fix := filepath.Join(dir, "watchlist.json")
	os.WriteFile(fix, []byte(`{
		"metadata": {"dataset": "synthetic-watchlist"},
		"cves": [
			{
				"cve_id": "CVE-2025-31324",
				"published_at": "2025-04-25T00:00:00Z",
				"description": "SAP NetWeaver unauthenticated file upload RCE",
				"cvss_v3_score": 10.0,
				"cvss_v3_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
				"severity": "CRITICAL",
				"configurations": [{"nodes": [{"cpe_match": [
					{"criteria": "cpe:2.3:a:sap:netweaver:7.50:*:*:*:*:*:*:*", "vulnerable": true}
				]}]}]
			},
			{
				"cve_id": "CVE-2024-99999",
				"published_at": "2024-05-01T00:00:00Z",
				"description": "SAP NetWeaver remote unauth Nuclei template issue",
				"cvss_v3_score": 9.1,
				"cvss_v3_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
				"severity": "CRITICAL",
				"configurations": [{"nodes": [{"cpe_match": [
					{"criteria": "cpe:2.3:a:sap:netweaver:7.50:*:*:*:*:*:*:*", "vulnerable": true}
				]}]}]
			},
			{
				"cve_id": "CVE-2023-11111",
				"published_at": "2023-01-01T00:00:00Z",
				"description": "Low-signal local auth-required issue (should NOT appear in watchlist)",
				"cvss_v3_score": 4.0,
				"cvss_v3_vector": "CVSS:3.1/AV:L/AC:L/PR:H/UI:R/S:U/C:L/I:N/A:N",
				"severity": "MEDIUM",
				"configurations": [{"nodes": [{"cpe_match": [
					{"criteria": "cpe:2.3:a:sap:netweaver:7.50:*:*:*:*:*:*:*", "vulnerable": true}
				]}]}]
			}
		],
		"kev": [{"cve_id": "CVE-2025-31324", "vendor_project": "SAP", "product": "NetWeaver", "date_added": "2025-04-29", "known_ransomware": "Known"}],
		"epss": [
			{"cve_id": "CVE-2025-31324", "score": 0.94, "percentile": 0.999},
			{"cve_id": "CVE-2024-99999", "score": 0.55, "percentile": 0.95}
		],
		"exploit_evidence": [
			{"cve_id": "CVE-2025-31324", "source": "nuclei", "reference": "http/cves/2025/CVE-2025-31324.yaml", "reference_type": "template", "verified": true},
			{"cve_id": "CVE-2024-99999", "source": "nuclei", "reference": "http/cves/2024/CVE-2024-99999.yaml", "reference_type": "template", "verified": true}
		],
		"cve_triage": [
			{"cve_id": "CVE-2025-31324", "attack_vector": "network", "auth_required": "none", "user_interaction": "none", "remote_unauth": true, "attack_class": "file_upload,rce", "exploit_maturity": "kev"},
			{"cve_id": "CVE-2024-99999", "attack_vector": "network", "auth_required": "none", "user_interaction": "none", "remote_unauth": true, "attack_class": "rce", "exploit_maturity": "template"},
			{"cve_id": "CVE-2023-11111", "attack_vector": "local", "auth_required": "high", "user_interaction": "required", "remote_unauth": false, "attack_class": "info_disclosure", "exploit_maturity": "none"}
		],
		"http_tech": [
			{"name": "SAP NetWeaver", "vendor": "sap", "product": "netweaver"},
			{"name": "SAP WebDispatcher", "vendor": "sap", "product": "web_dispatcher"}
		],
		"aliases": [
			{"observed_vendor": "sap", "observed_product": "web_dispatcher", "canonical_vendor": "sap", "canonical_product": "netweaver", "canonical_cpe_prefix": "cpe:2.3:a:sap:netweaver", "source": "fixture", "confidence": "MEDIUM"}
		]
	}`), 0o644)
	db := filepath.Join(dir, "bunyip.sqlite")
	if r := cli("--db", db, "db", "init", "--fixture", fix); r.code != exitOK {
		t.Fatalf("init watchlist db: %s", r.stderr)
	}

	// 1. Versionless query populates watchlist (KEV first, then remote_unauth template; excludes local low-signal CVE).
	q := cli("--db", db, "query", "--cpe", "cpe:/a:sap:netweaver", "--format", "json")
	if q.code != exitOK {
		t.Fatalf("versionless query: exit %d %s", q.code, q.stderr)
	}
	var qDoc struct {
		Result struct {
			MatchCount     int `json:"match_count"`
			UnknownCount   int `json:"unknown_count"`
			WatchlistCount int `json:"watchlist_count"`
			Watchlist      []struct {
				CVE            string `json:"cve"`
				KnownExploited bool   `json:"known_exploited"`
				VersionStatus  string `json:"version_status"`
				Reason         string `json:"watchlist_reason"`
			} `json:"watchlist"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(q.stdout), &qDoc); err != nil {
		t.Fatalf("parse versionless query json: %v\n%s", err, q.stdout)
	}
	if qDoc.Result.MatchCount != 0 || qDoc.Result.UnknownCount != 3 || qDoc.Result.WatchlistCount != 2 || len(qDoc.Result.Watchlist) != 2 {
		t.Fatalf("unexpected versionless counts: %+v", qDoc.Result)
	}
	if qDoc.Result.Watchlist[0].CVE != "CVE-2025-31324" || !qDoc.Result.Watchlist[0].KnownExploited || qDoc.Result.Watchlist[0].VersionStatus != "UNKNOWN" {
		t.Errorf("watchlist[0] = %+v, want CVE-2025-31324 KEV UNKNOWN", qDoc.Result.Watchlist[0])
	}
	if qDoc.Result.Watchlist[1].CVE != "CVE-2024-99999" || qDoc.Result.Watchlist[1].KnownExploited {
		t.Errorf("watchlist[1] = %+v, want CVE-2024-99999 non-KEV template", qDoc.Result.Watchlist[1])
	}

	// Text output shows Watchlist section.
	qt := cli("--db", db, "query", "--cpe", "cpe:/a:sap:netweaver")
	if qt.code != exitOK || !strings.Contains(qt.stdout, "Watchlist (version not detected") || !strings.Contains(qt.stdout, "CVE-2025-31324") {
		t.Fatalf("versionless query text:\n%s", qt.stdout)
	}

	// 2. Versioned query does NOT populate watchlist.
	qv := cli("--db", db, "query", "--cpe", "cpe:/a:sap:netweaver:7.50", "--format", "json")
	if qv.code != exitOK || strings.Contains(qv.stdout, `"watchlist"`) || !strings.Contains(qv.stdout, `"match_count": 3`) {
		t.Fatalf("versioned query should omit watchlist:\n%s", qv.stdout)
	}

	// 3. Versionless httpx ingest (SAP WebDispatcher via alias -> sap:netweaver) populates summary.watchlist_leads & watchlist_kev.
	httpxFile := filepath.Join(dir, "httpx.json")
	os.WriteFile(httpxFile, []byte(`{"url":"https://sap.example.test","host":"10.0.0.5","port":"443","scheme":"https","tech":["SAP WebDispatcher"]}`+"\n"), 0o644)
	ri := cli("--db", db, "ingest", "--from", "httpx", "--format", "json", httpxFile)
	if ri.code != exitOK {
		t.Fatalf("httpx ingest json: exit %d %s", ri.code, ri.stderr)
	}
	for _, want := range []string{`"watchlist_leads": 2`, `"watchlist_kev": 1`, `"CVE-2025-31324"`} {
		if !strings.Contains(ri.stdout, want) {
			t.Errorf("httpx ingest JSON missing %s:\n%s", want, ri.stdout)
		}
	}
	rit := cli("--db", db, "ingest", "--from", "httpx", httpxFile)
	if rit.code != exitOK || !strings.Contains(rit.stdout, "Watchlist (version unknown; verify applicability): 2 high-signal lead(s) (1 in CISA KEV)") {
		t.Fatalf("httpx ingest text:\n%s", rit.stdout)
	}
}
