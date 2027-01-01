# Wayfinder v2 Integration & Upgrade Reference (Bunyip v0.4.0 → v0.6.1, Schema v14)

> **Audience:** Wayfinder v2 developers and autonomous sessions integrating with Bunyip (`wf2-api` `researcher.py` and `wf2-worker` `network_recon.py`).
> This document details every capability added in **Bunyip v0.4.0, v0.5.0, v0.6.0, and v0.6.1**, the **schema v14** additive tables, exact CLI contracts, direct read-only SQLite query recipes, and nightly DB distribution mechanics.

---

## 1. Backward-Compatibility Contract

All existing Wayfinder v2 integration paths remain **100% backward-compatible**:

1. **Worker CLI (`network_recon.py`):**
   - `bunyip --db "$BUNYIP_DB" nmap --format json /path/to/nmap.xml`
   - `bunyip --db "$BUNYIP_DB" ingest --from httpx --format json /path/to/httpx.json`
   - Existing `output_version: "1"` JSON shape (`report.hosts[].windows[]`, `report.hosts[].services[].result`, distro `FIXED` verdicts) is preserved; all new fields are strictly additive (`omitempty`).
2. **Control-Plane Direct SQLite (`researcher.py`, `mode=ro`):**
   - Every table and column queried in schema v13 (`cves`, `kev`, `epss`, `exploit_evidence`, `cve_matches`, `http_tech`, `distro_*`, `aliases`, `product_names`, `http_apps`, `windows_builds`, `database_metadata`) is unchanged.
   - Schema version is now **`14`** (additive tables + additive `cve_matches.rule_source` column with default `'nvd'`).
   - **Zero-downtime concurrent reads during updates:** `bunyip pull` / `bunyip bundle import` now hardlinks `<db>.previous` before executing a **single atomic `os.Rename`** onto `<db>`, eliminating the brief `ENOENT` race window for concurrent `mode=ro` SQLite readers.
3. **Strictly offline at query time:** `query`, `cve`, `resolve`, `nmap`, `ingest`, `nse`, `info`, `db` never make outbound network calls. Only `update`, `build --cache`, and `pull` touch the network.

---

## 2. What Changed in v0.4.0 and v0.5.0

### 2.1 Enriched Exploit Intelligence (`exploit_evidence`)
Every `exploit_evidence` row now populates `verified` (`0`/`1`) and structured `metadata_json`, and Bunyip ranks exploit evidence deterministically by signal strength:

| Priority Rank | `source` | `reference_type` | `verified` Meaning | `metadata_json` Fields |
|---|---|---|---|---|
| 1 (highest) | `nuclei` | `template` | `1` (curated ProjectDiscovery template) | `template_id`, `protocol` (`http`/`network`), `name`, `severity`, `tags[]`, `cwe[]`, `methods[]` (`GET`/`POST`/…), `paths[]` (clean endpoint paths) |
| 2 | `metasploit` | `module` | `1` when MSF `rank >= 400` (Good/Great/Excellent) | `module_type`, `rank`, `rank_name`, `name`, `rport`, `services[]`, `disclosure_date`, `platform`, `check`, `post_auth`, `default_credential`, `needs_cleanup`, `stability[]` (e.g. `crash-safe`), `reliability[]`, `side_effects[]`, `aka[]` |
| 3 | `exploit-db` | `exploit` | `1` when EDB `verified == 1` | `type` (`webapps`/`remote`/`local`/`dos`), `platform`, `port`, `description`, `date_published`, `tags[]` |
| 4 | `github-poc` | `poc` | `0` (top 3 non-fork repos per CVE by stars from `nomi-sec/PoC-in-GitHub`) | `repo`, `stars`, `forks`, `description`, `pushed_at` |
| 5 | `nvd-reference` | `exploit-reference` | `0` | `reference_source`, `tags[]` |

> **Important semantic note:** `verified = 1` means **source-verified PoC/template** (e.g. Exploit-DB verified, Metasploit Good+ rank, or Nuclei template), never proof that a scanned target is exploitable.

**How Wayfinder's Tier 2a URL resolver can use new sources:**
- `source == "nuclei"` → `reference` is the relative template path (e.g. `http/cves/2025/CVE-2025-31324.yaml`) → resolve locally in the worker's Nuclei templates directory OR fetch `https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/{reference}`.
- `source == "github-poc"` → `reference` is already the direct `https://github.com/<owner>/<repo>` URL; `metadata_json.stars` and `metadata_json.description` let Tier 2a rank candidates before fetching.
- `source == "metasploit"` / `"exploit-db"` → `metadata_json.type` / `module_type` / `rport` lets Wayfinder immediately filter out `local` / `dos` entries before fetching raw code.

### 2.2 Closing the NVD Configuration Blind Spot (`CVEListV5` Fallback)
`bunyip update` now pulls `CVEProject/cvelistV5` (latest midnight release) and generates applicability rules **strictly for CVEs in `cves` that have zero NVD `cve_configurations`**:
- **Tier 1 (`rule_source = 'cvelistv5-adp'`):** Explicit application CPE 2.3 strings from CISA ADP / CNA `affected[].cpes` (confidence capped at `HIGH`).
- **Tier 2 (`rule_source = 'cvelistv5-cna'`):** CNA `affected[]` vendor/product/version blocks resolved strictly via Bunyip's `product_index`, curated enterprise CNA mappings, and NVD's own existing `(criteria_vendor, criteria_product)` vocabulary — confidence capped at `MEDIUM`, zero invented CPEs.
- **WordPress Plugins/Themes & Drupal Modules (v0.6.0):** Patchstack/WPScan/Wordfence CNA entries with `collectionURL` pointing to `wordpress.org/plugins`, `wordpress.org/themes`, or `drupal.org/project` are ingested directly into `osv_packages` under ecosystems **`wordpress-plugin`**, **`wordpress-theme`**, and **`drupal-module`** (queryable via `bunyip query --ecosystem wordpress-plugin --package <slug> --version <ver>`).
- NVD rules (`rule_source = 'nvd'`) are **never overwritten or diluted**.
- `database_metadata` tracks `cvelistv5_release`, `cvelistv5_cves_filled`, `cvelistv5_rules_added`, and `cvelistv5_plugin_advisories`.

### 2.3 Curated Enterprise Product Catalog & Multi-CPE Web Ingest
- Embedded first-party catalog (`data/http_tech_curated.json`) is merged with webappanalyzer into `http_tech` at build time (covering SAP NetWeaver, **SAP WebDispatcher / SAP Web Dispatcher**, **SAP J2EE Engine**, **SAP Web Application Server**, Oracle WebLogic/EBS/OAM, F5 BIG-IP / BIGIP, Citrix NetScaler/ADC, Ivanti/Pulse, Microsoft SharePoint/Exchange/IIS/Sitecore, Adobe AEM/ColdFusion, Atlassian, ForgeRock, MuleSoft, Keycloak, Spring Boot, Fortinet, PAN-OS, VMware, etc.).
- `bunyip ingest --from httpx|webanalyze` now supports **1-to-many** technology → CPE mappings (e.g. `SAP NetWeaver` queries `sap:netweaver`, `sap:netweaver_as_java`, `sap:netweaver_application_server_java`, `sap:netweaver_application_server_abap`; `SAP WebDispatcher` and `SAP Web Dispatcher` query `sap:web_dispatcher`, `sap:netweaver`, `sap:netweaver_internet_communication_manager`).
- `data/http_apps.json`, `data/aliases.json` (including `a:sap:web_dispatcher`, `a:sap:j2ee_engine`, `a:sap:netweaver`, `a:f5:big-ip`, `a:citrix:netscaler` cross-product aliases so Nmap `-sV` hits like `cpe:/a:sap:web_dispatcher` automatically pull SAP NetWeaver/ICM CVEs), and `data/windows_builds.json` (Windows 11 25H2 build `26200`) have been expanded.

### 2.3b Version-Unknown KEV & High-Signal Watchlist (`v0.6.1`)
When `httpx` or `nmap -sV` identifies a product **without** extracting a numeric version (e.g. `SAP NetWeaver`, `SAP WebDispatcher`, `F5 BIG-IP`, `Citrix NetScaler`), Bunyip preserves its zero-false-positive contract (`match_count: 0`, `version_status: "UNKNOWN"`), **and** now populates a bounded, ranked **`result.watchlist`** array on `bunyip query`, `bunyip nmap`, and `bunyip ingest --from httpx|webanalyze`:

- **When populated:** Strictly when the queried CPE has no specific version (`version` is `*`, `-`, or empty). Versioned queries omit `watchlist` and `watchlist_count` completely.
- **Inclusion & Ranking Rules (skipping `distro_fixed` and `PLATFORM_EXCLUDED`):**
  1. **Tier 1 — CISA KEV (`known_exploited: true`):** Included up to **25** KEVs, sorted newest `kev_date_added` descending → `remote_unauth` → `epss_score` descending → `cvss` descending → `cve` ascending.
  2. **Tier 2 — Remote-Unauth Verified Templates / Modules:** When Tier 1 produces fewer than **15** items, appends `remote_unauth == true` CVEs with `exploit_maturity` in `{"template", "weaponized"}` (verified Nuclei templates first, then Metasploit exploit modules, ranked by `epss_score` → `cvss`) up to **15** total entries.
- **Zero-False-Positive Semantics:** Every `watchlist[]` item explicitly carries `"version_status": "UNKNOWN"` and a human-readable `"watchlist_reason"` (e.g. `"CISA KEV (remote unauthenticated); version not detected — verify applicability"`). It is **never** counted in `match_count` or `summary.version_matches`.
- **Report Summary Counters (`bunyip nmap` & `bunyip ingest`):**
  - `report.summary.watchlist_leads` (`omitempty`): total watchlist leads across versionless services.
  - `report.summary.watchlist_kev` (`omitempty`): watchlist leads that are in CISA KEV.
- **JSON Shape (`result.watchlist[]`):**
```json
{
  "match_count": 0,
  "unknown_count": 42,
  "watchlist_count": 2,
  "watchlist": [
    {
      "cve": "CVE-2025-31324",
      "description": "SAP NetWeaver unauthenticated file upload RCE",
      "cvss": 10.0,
      "severity": "CRITICAL",
      "known_exploited": true,
      "known_ransomware": true,
      "kev_date_added": "2025-04-29",
      "epss_score": 0.94,
      "public_exploit": true,
      "exploit_sources": ["nuclei", "github-poc"],
      "exploit_evidence": [
        {
          "source": "nuclei",
          "reference": "http/cves/2025/CVE-2025-31324.yaml",
          "reference_type": "template",
          "verified": true,
          "metadata": { "template_id": "CVE-2025-31324", "severity": "critical", "tags": ["cve", "rce"] }
        }
      ],
      "attack_vector": "network",
      "auth_required": "none",
      "remote_unauth": true,
      "attack_class": ["file_upload", "rce"],
      "exploit_maturity": "kev",
      "priority": "act",
      "watchlist_reason": "CISA KEV (remote unauthenticated); version not detected — verify applicability",
      "matched_cpe": "cpe:2.3:a:sap:netweaver:*:*:*:*:*:*:*:*",
      "version_status": "UNKNOWN"
    }
  ]
}
```
- **Wayfinder v2 `parse_bunyip_report_json()` Integration Guidance:**
  - Continue reading confirmed matches from `service.result.vulnerabilities[]` where `version_status == "MATCH"`.
  - When `service.result.match_count == 0` and `service.result.watchlist` is non-empty, promote `service.result.watchlist[]` items as **unconfirmed, high-signal verification leads** (e.g., feed `exploit_evidence` Nuclei template IDs directly into targeted Nuclei verification or `researcher.py` PoC investigation, while preserving `version_status: "UNKNOWN"` so unverified watchlist leads are never reported as confirmed vulnerabilities without proof).

### 2.4 Schema v14 New Tables

#### `cve_triage` (`WITHOUT ROWID`, PK `cve_id`, indexed on `(remote_unauth, exploit_maturity)`)
Deterministic, explainable exposure and attack-class classification computed at build time from CVSS v3/v4 vectors, CWE IDs, KEV, and exploit metadata:
| Column | Values |
|---|---|
| `cve_id` | Primary key (`CVE-YYYY-NNNN`) |
| `attack_vector` | `network`, `adjacent`, `local`, `physical`, or `""` |
| `auth_required` | `none`, `low`, `high`, or `""` |
| `user_interaction` | `none`, `required`, or `""` |
| `remote_unauth` | `1` iff `AV:N` AND `PR:N` AND `UI:N`, else `0` |
| `attack_class` | Comma-separated canonical classes: `auth_bypass`, `command_injection`, `deserialization`, `dos`, `file_upload`, `info_disclosure`, `memory_corruption`, `path_traversal`, `privesc`, `rce`, `sqli`, `ssrf`, `xss`, `xxe` |
| `exploit_maturity` | Highest verified signal: `kev` > `template` (Nuclei) > `weaponized` (MSF exploit/verified) > `poc` (EDB / GitHub PoC / MSF aux) > `reference` (NVD) > `none` |

#### `product_eol` (`WITHOUT ROWID`, PK `(cpe_part, cpe_vendor, cpe_product, cycle)`)
Offline snapshot of `endoflife.date` (~293 CPE-mapped products: PHP, Apache httpd, Nginx, Tomcat, Node.js, PostgreSQL, MySQL, Redis, OpenSSL, WordPress, Drupal, Jenkins, GitLab, etc.).
- Columns: `cpe_part`, `cpe_vendor`, `cpe_product`, `cycle`, `product_slug`, `label`, `release_date`, `eol`, `is_eol`, `is_lts`, `latest`, `source`.
- Automatically attached to `result.product_eol` on `bunyip query`, `nmap`, and `ingest` when the queried version matches a release cycle (and emits an EOL warning when `is_eol == true`).

#### `product_index` (`WITHOUT ROWID`, PK `(norm_name, cpe_part, cpe_vendor, cpe_product)`)
Unified normalized product-name → canonical CPE lookup table derived from `http_tech`, `product_names`, `aliases`, and `product_eol`.
- Normalization rule (`NormalizeProductKey`): lowercase ASCII, collapse any non-`[a-z0-9]` run to `_`, strip leading/trailing `_` (e.g. `"SAP NetWeaver"` → `"sap_netweaver"`, `"F5 BIG-IP"` → `"f5_big_ip"`).
- Replaces ad-hoc `LIKE` fallbacks in `researcher.py` with O(1) indexed lookups.

#### `osv_packages` (indexed on `(ecosystem, package)` and `(cve_id)`)
Package-ecosystem vulnerability ranges from OSV.dev (**`npm`**, **`pypi`**, **`packagist`**, **`go`**, **`maven`**; malicious-package `MAL-*` spam excluded) plus CVEListV5 CMS plugin/theme ecosystems (**`wordpress-plugin`**, **`wordpress-theme`**, **`drupal-module`**).
- Columns: `id`, `advisory_id`, `cve_id`, `ecosystem`, `package`, `introduced`, `fixed`, `last_affected`, `severity`, `summary`, `modified_at`.
- Linked to `cves` via `cve_id` so KEV, EPSS, `exploit_evidence`, and `cve_triage` enrich every package hit automatically.

#### Linux Distro Advisories (Expanded in v0.6.0)
Backport-aware verdicts now cover **7 Linux distribution families**: `ubuntu`, `debian`, `redhat`, `rocky`, `almalinux` (+ `centos` via RHEL), **`alpine`** (native `apk` comparator), and **`suse`** (SLES RPM).

---

## 3. New & Updated CLI Commands for Wayfinder v2

### 3.1 Version-Aware Product Query (`wf2-api` Control Plane)
```bash
bunyip --db "$BUNYIP_DB" query --product "SAP NetWeaver" --version "7.50" --format json
bunyip --db "$BUNYIP_DB" query --product "apache:http_server" --version "2.4.49" --format json
bunyip --db "$BUNYIP_DB" query --product "PHP" --version "8.1.10" --distro ubuntu --format json
```
Returns the standard `output_version: "1"` JSON with `result.product_eol`, per-CVE `attack_vector`, `auth_required`, `remote_unauth`, `attack_class`, `exploit_maturity`, `priority`, `epss_score`, ranked `exploit_evidence[].metadata`, and `matched_rules[].rule_source`.

### 3.2 Fast Offline CVE Lookup (`<5ms`)
```bash
bunyip --db "$BUNYIP_DB" cve CVE-2025-31324 CVE-2020-6287 --format json
# Optional: include affected product summary (scans cve_matches; slower on full DB)
bunyip --db "$BUNYIP_DB" cve CVE-2020-6287 --with-products --format json
```
JSON envelope:
```json
{
  "output_version": "1",
  "database": { "path": "...", "schema_version": "14", "database_version": "..." },
  "cves": [
    {
      "cve": "CVE-2025-31324",
      "found": true,
      "cvss": 10.0,
      "severity": "CRITICAL",
      "has_cpe_configurations": true,
      "known_exploited": true,
      "known_ransomware": true,
      "epss_score": 0.94,
      "public_exploit": true,
      "exploit_sources": ["nuclei", "github-poc"],
      "exploit_evidence": [
        {
          "source": "nuclei",
          "reference": "http/cves/2025/CVE-2025-31324.yaml",
          "reference_type": "template",
          "verified": true,
          "metadata": { "template_id": "CVE-2025-31324", "severity": "critical", "tags": ["cve", "rce"] }
        }
      ],
      "priority": "act",
      "attack_vector": "network",
      "auth_required": "none",
      "user_interaction": "none",
      "remote_unauth": true,
      "attack_class": ["file_upload", "rce"],
      "exploit_maturity": "kev"
    }
  ]
}
```

### 3.3 Streaming Batch Query Mode (Zero Per-Query Startup Overhead)
Keep SQLite and compiled matchers warm in memory for high-volume `wf2-api` lookups:
```bash
printf '%s\n' \
  '{"id":"1","product":"SAP NetWeaver","version":"7.50"}' \
  '{"id":"2","ecosystem":"npm","package":"lodash","version":"4.17.20"}' \
  '{"id":"3","cve":"CVE-2025-31324"}' \
  | bunyip --db "$BUNYIP_DB" query --batch
```
Emits one JSON object per line (`{"id": "...", "result": ... | "package": ... | "cve": ... | "error": "..."}`).

### 3.4 Product Name Resolution Debug Helper
```bash
bunyip --db "$BUNYIP_DB" resolve "F5 BIG-IP" --format json
```
Returns `candidates[]` with `part`, `vendor`, `product`, `cpe`, `confidence`, `source`.

### 3.5 Package, WordPress Plugin & SBOM Queries / Ingest
```bash
# Single package or WordPress plugin lookup
bunyip --db "$BUNYIP_DB" query --ecosystem npm --package lodash --version 4.17.20 --format json
bunyip --db "$BUNYIP_DB" query --ecosystem wordpress-plugin --package elementor --version 3.18.0 --format json

# Manifest / lockfile / CycloneDX SBOM / JSONL ingest
bunyip --db "$BUNYIP_DB" ingest --from packages --format json package.json
bunyip --db "$BUNYIP_DB" ingest --from packages --format json requirements.txt
bunyip --db "$BUNYIP_DB" ingest --from packages --format json go.mod
bunyip --db "$BUNYIP_DB" ingest --from sbom --format json cyclonedx-bom.json
```

### 3.5b Authenticated Windows UBR Patch-Level Queries (v0.6.0)
When an authenticated check or banner exposes the exact 4-part Windows UBR patch level (`10.0.20348.2849`), evaluate it directly against NVD update ranges (excluding already-patched CVEs):
```bash
bunyip --db "$BUNYIP_DB" query --windows-build 10.0.20348.2849 --windows-kind server --format json
# Also supported in --batch mode:
echo '{"id":"w1","windows_build":"10.0.20348.2849","windows_kind":"server"}' | bunyip --db "$BUNYIP_DB" query --batch
```
Sets `"patch_evaluated": true` on the returned `assessments[]` entries. Passing a 3-part build (`10.0.20348`) falls back to unauthenticated release exposure.

### 3.6 Nuclei JSONL Ingest & Offline Enrichment
```bash
nuclei -l targets.txt -jsonl -o nuclei.jsonl
bunyip --db "$BUNYIP_DB" ingest --from nuclei --format json nuclei.jsonl
```
Deduplicates CVE hits per `(host, cve, template_id)` and enriches each with KEV, EPSS, ranked `exploit_evidence`, `cve_triage` (`remote_unauth`, `attack_class`, `exploit_maturity`), and `priority`.

### 3.7 Database Health & Freshness (`Settings UI`)
```bash
bunyip --db "$BUNYIP_DB" info --format json
```
Returns `schema_version`, `database_version`, `nvd_last_modified`, `data_age_days`, `stale`, `cves`, `cves_without_cpe_data`, `tables` (all table row counts), and `metadata` (including `exploit_nuclei`, `exploit_metasploit`, `exploit_exploitdb`, `exploit_github_poc`, `cvelistv5_cves_filled`, `osv_package_advisories`, `product_eol_cycles`, `cve_triage_rows`).

---

## 4. Direct Read-Only SQLite Recipes for `researcher.py`

If `researcher.py` continues querying `bunyip.sqlite` directly with `mode=ro`, here are the recommended schema v14 queries:

```sql
-- 1. O(1) normalized product lookup (replace LIKE fallbacks)
-- Python norm_name: re.sub(r'[^a-z0-9]+', '_', name.lower().strip()).strip('_')
SELECT cpe_vendor, cpe_product, confidence, source
FROM product_index
WHERE norm_name = ?
ORDER BY CASE confidence WHEN 'HIGH' THEN 0 ELSE 1 END;

-- 2. Ranked, verified-first exploit evidence with structured metadata
SELECT source, reference, reference_type, verified, metadata_json
FROM exploit_evidence
WHERE cve_id = ?
ORDER BY CASE source
    WHEN 'nuclei'        THEN 0
    WHEN 'metasploit'    THEN 1
    WHEN 'exploit-db'    THEN 2
    WHEN 'github-poc'    THEN 3
    WHEN 'nvd-reference' THEN 5
    ELSE 4
END, verified DESC, reference;

-- 3. High-signal remote-unauth CVEs for a resolved vendor:product
SELECT DISTINCT m.cve_id, c.cvss_v3_score, c.severity, t.attack_class,
       t.exploit_maturity, e.score AS epss, m.rule_source
FROM cve_matches m
JOIN cves c ON c.cve_id = m.cve_id
JOIN cve_triage t ON t.cve_id = m.cve_id
LEFT JOIN epss e ON e.cve_id = m.cve_id
WHERE m.criteria_part = 'a'
  AND m.criteria_vendor = ?
  AND m.criteria_product = ?
  AND m.vulnerable = 1
  AND t.remote_unauth = 1
ORDER BY CASE t.exploit_maturity
    WHEN 'kev'        THEN 0
    WHEN 'template'   THEN 1
    WHEN 'weaponized' THEN 2
    WHEN 'poc'        THEN 3
    ELSE 4
END, COALESCE(e.score, 0) DESC, COALESCE(c.cvss_v3_score, 0) DESC
LIMIT 50;

-- 4. Product EOL lookup
SELECT cycle, label, eol, is_eol, is_lts, latest
FROM product_eol
WHERE cpe_part = 'a' AND cpe_vendor = ? AND cpe_product = ?
ORDER BY cycle DESC;

-- 5. OSV package advisory lookup (npm, pypi, packagist, go, maven)
SELECT advisory_id, cve_id, introduced, fixed, last_affected, severity, summary
FROM osv_packages
WHERE ecosystem = ? AND package = ?;
```

---

## 5. Multi-Node Nightly Database Sync

Bunyip's GitHub Actions workflow ([`.github/workflows/build-db.yml`](../.github/workflows/build-db.yml)) rebuilds and signs the full schema v14 database every night at 06:00 UTC and publishes it to the rolling `db-latest` release.

On each Wayfinder node (`.10`, `.110`, `.93`), run on a daily cron/systemd timer:

```bash
bunyip --db /storage/bunyip/bunyip.sqlite pull --pubkey /etc/bunyip/bunyip-db.pub
```

- Skips immediately if already on the latest `database_version`.
- Verifies Ed25519 signature, SHA-256, schema compatibility, SQLite `quick_check`, and anti-rollback before touching `/storage/bunyip/bunyip.sqlite`.
- Swaps atomically via hardlink + single `rename(2)`, safe while `wf2-api` and worker containers hold concurrent `mode=ro` SQLite connections.
- Note: Upgrade the `bunyip` binary to **v0.6.1** (or at least **v0.5.0**) on Wayfinder workers/hosts before pulling a **schema v14** database (schema v14 databases require Bunyip v0.5.0+; `v0.6.1` adds `result.watchlist`, Windows UBR queries, Alpine/SUSE distros, and SAP WebDispatcher/NetWeaver aliases while remaining 100% compatible with schema v14; `bunyip pull` enforces schema compatibility automatically and refuses mismatched bundles).
