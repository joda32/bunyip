# Bunyip

Bunyip is a lightweight, offline vulnerability **correlation** engine for
isolated and restricted networks. Given a software identity — a CPE, a product
name, an Nmap service fingerprint, web technologies from httpx/webanalyze,
Nuclei findings, a package manifest / SBOM, or a Windows build/UBR — it looks up
**candidate CVEs** in a local SQLite database, evaluates affected version
ranges, and enriches each result with CISA KEV, EPSS, ranked exploit/template
intelligence, attack-class triage, product EOL, and distribution backport
verdicts. No Internet access is needed at query time, and it never touches a
target.

```text
  CPE 2.2/2.3 / --product ──┐
  Nmap -oX / NSE            │
  httpx / webanalyze        ├─▶ normalise & resolve identity ─▶ candidate rules (SQLite)
  Nuclei / packages / SBOM  │                                          │
  Windows build / UBR     ──┘                                          ▼
                                            version-range evaluation (MATCH / UNKNOWN)
                                                                       │
                  KEV + EPSS + exploits/templates + triage + EOL + distro + watchlist
                                                                       │
                                                                       ▼
                                                        text  |  JSON  |  JSONL  |  NSE
```

It ships as a **single static Go binary** (zero CGO, zero external runtime
dependencies) with its curated first-party data embedded. The same binary builds
the database (`bunyip update`, on an Internet-connected machine), pulls nightly
signed builds (`bunyip pull`), and answers queries (`bunyip query` / `cve` /
`resolve` / `nmap` / `ingest`, completely offline).

- Matching semantics: [`docs/matching.md`](docs/matching.md)
- Data-source coverage and decisions: [`docs/data-sources.md`](docs/data-sources.md)
- Build → signed bundle → offline import: [`docs/deployment.md`](docs/deployment.md)
- Wayfinder v2 integration & v0.4–v0.6.1 reference: [`docs/wayfinder-integration.md`](docs/wayfinder-integration.md)
- Original design specification: [`DESIGN.md`](DESIGN.md)

## What it is not

- **Not a scanner.** It never connects to a target; it reads observations
  collected by other tools (Nmap XML, httpx/webanalyze, Nuclei JSONL,
  manifests/SBOMs, or direct CLI queries).
- **Not proof of vulnerability.** A version/banner match is a *candidate*: the
  version only *appears* to fall in an affected range. Confirm before acting.
- **Not a full patch-state audit from banners alone.** Distribution backports
  are evaluated for Ubuntu, Debian, RHEL, Rocky Linux, AlmaLinux, CentOS,
  Alpine and SUSE only as far as the observation reveals the installed package.
  Unauthenticated Windows scans assess release exposure by build; exact patch
  levels can be evaluated when an authenticated check supplies a 4-part UBR via
  `bunyip query --windows-build`.
- **Never runs, downloads or ships exploit code.** It only records exploit,
  PoC, and detection-template *references and metadata*.
- **Not omniscient.** Even with NVD + CVEListV5 fallback, some recent CVEs lack
  structured version ranges (see [coverage](#a-note-on-nvd-coverage)), so an
  empty result is not proof of "no vulnerability".

## Features

- **Query engine (pure Go, schema v14).** CPE 2.2/2.3 parsing and
  normalisation; product-name resolution (`--product`, `bunyip resolve`);
  per-product version comparators (generic, OpenSSH, dpkg, RPM, Alpine APK,
  PEP 440); range evaluation (`MATCH` / `NO_MATCH` / `UNKNOWN`); awareness of
  NVD AND/OR configuration structure and host platform conditions; streaming
  JSONL batch mode (`query --batch`) and fast offline CVE lookup (`bunyip cve`).
- **Ranked exploit & triage intelligence.** Enriches CVEs with **CISA KEV**,
  **FIRST EPSS**, and ranked, source-verified exploit metadata from
  **ProjectDiscovery Nuclei templates** (including HTTP methods, paths, tags,
  CWEs), **Metasploit** (including rank, `post_auth`, `default_credential`,
  `stability`, `reliability`, `side_effects`), **Exploit-DB**, **nomi-sec
  PoC-in-GitHub**, and NVD references. Deterministic `cve_triage` classifies
  `attack_vector`, `auth_required`, `user_interaction`, `remote_unauth`,
  `attack_class`, and `exploit_maturity`, alongside an SSVC-inspired,
  explainable **triage priority** (`act` / `attend` / `track`).
- **Version-unknown KEV & high-signal watchlist.** When a product is detected
  without a numeric version (e.g. `SAP NetWeaver`, `SAP WebDispatcher`,
  `F5 BIG-IP`), Bunyip keeps `match_count: 0` / `version_status: UNKNOWN` and
  populates a bounded `result.watchlist[]` (CISA KEVs newest-first + remote
  unauthenticated CVEs with verified Nuclei templates or Metasploit modules) so
  operators get immediate, high-signal verification leads without false
  positives.
- **CVEListV5 fallback & package/CMS ecosystems.** Fills applicability rules
  from `CVEProject/cvelistV5` strictly for NVD CVEs that lack CPE
  configurations, without overwriting NVD data. Indexes **OSV.dev** package
  ecosystems (`npm`, `pypi`, `packagist`, `go`, `maven`) plus CVEListV5 CMS
  plugins/themes (`wordpress-plugin`, `wordpress-theme`, `drupal-module`) for
  `query --ecosystem` and `ingest --from packages|sbom`.
- **Product lifecycle (EOL).** Offline snapshot of **endoflife.date** (~290+
  CPE-mapped products) attached automatically as `result.product_eol` with EOL
  warnings.
- **Nmap & NSE integration.** `bunyip nmap scan.xml` assesses every open,
  fingerprinted service in Nmap `-oX` output. `nse/bunyip.nse` prints results
  inline during a scan (`nmap -sV --script bunyip`).
- **Multi-format ingest.** `bunyip ingest --from` supports `httpx` (`-td
  -json`), `webanalyze`, `nuclei` (JSONL deduplication + offline enrichment),
  `packages` (`package.json`, `package-lock.json`, `requirements.txt`,
  `composer.lock`, `go.mod`, `pom.xml`, JSONL), and `sbom` (CycloneDX JSON).
- **Curated identity resolution.** Embedded enterprise catalogs (`data/`)
  provide 1-to-many technology → CPE mappings (SAP NetWeaver/WebDispatcher/J2EE,
  Oracle WebLogic/EBS/OAM, F5 BIG-IP, Citrix NetScaler/ADC, Ivanti/Pulse,
  SharePoint/Exchange/IIS, Adobe AEM/ColdFusion, Atlassian, etc.), Nmap→NVD
  aliases, no-CPE product names, and HTTP application fingerprints.
- **Distribution security advisories** (7 Linux families: Ubuntu, Debian, RHEL,
  Rocky Linux, AlmaLinux, Alpine, SUSE; CentOS via RHEL). Evaluates candidate
  CVEs against each distribution's fix data (`FIXED` / `VULNERABLE` /
  `FIX_AVAILABLE` / `NO_FIX`), removing backport false positives and adding
  distro-only findings.
- **Windows build & UBR assessment.** `bunyip nmap` extracts unauthenticated
  Windows builds from `rdp-ntlm-info` / `smb-os-discovery` and lists release
  exposure with end-of-support status. When an exact 4-part UBR patch level is
  known (e.g. `10.0.20348.2849`), `bunyip query --windows-build` evaluates NVD
  update ranges directly (`patch_evaluated: true`).
- **Self-contained builder & nightly signed bundles.** `bunyip pull` downloads
  the daily GitHub Actions build with Ed25519 signature, SHA-256, schema,
  SQLite `quick_check`, and anti-rollback verification, swapping atomically via
  hardlink + single `rename(2)` so concurrent read-only readers see zero
  downtime.

## Architecture

The engine is a set of small, single-purpose Go packages. A query flows through
them in order; [`docs/matching.md`](docs/matching.md) documents each step.

```text
cmd/bunyip/          CLI, command dispatch, end-to-end tests
internal/cpe/        CPE 2.2/2.3 parsing, normalisation, attribute matching
internal/identity/   candidate identities: aliases, product names, HTTP apps, distro detection
internal/database/   SQLite access, schema v14 checks, candidate/package/triage/EOL queries, verify
internal/version/    comparators: generic, OpenSSH, dpkg, RPM, Alpine APK, PEP 440; range eval
internal/matcher/    rule evaluation, per-CVE aggregation, enrichment, watchlist, ordering, platforms
internal/distro/     distribution advisory verdicts (7 Linux families, dpkg/rpm/apk comparison)
internal/windows/    Windows build-level and exact UBR patch-level assessment
internal/nmap/       Nmap XML parser and whole-scan assessment
internal/ingest/     httpx, webanalyze, Nuclei JSONL, package manifests, and CycloneDX SBOM adapters
internal/output/     text, JSON, and streaming JSONL rendering
internal/build/      pure-Go database builder: fetch, NVD, CVEListV5, OSV, exploits, EOL, triage
internal/bundle/     signed transport bundles (Ed25519 create, verify, atomic import)
internal/release/    GitHub release downloader for `bunyip pull`
data/                curated first-party JSON, embedded via data/embed.go
schema/schema.sql    database schema v14 (embedded in the binary)
```

**How a single query is evaluated** (`internal/matcher`):

1. **Normalise** the input to a canonical CPE 2.3 (or resolve `--product` via
   `product_index` / `http_tech` / `aliases`) and derive its
   part/vendor/product (`internal/cpe`, `internal/identity`).
2. **Resolve identities** — the observed CPE plus any curated aliases, and, for
   a scan, product-name and HTTP-app identities (`internal/identity`).
3. **Look up candidate rules**: every `cve_match` whose part/vendor/product
   matches, scoped by indexed columns and version key (`internal/database`).
4. **Evaluate each rule's version range** with the comparator chosen for the
   product. The engine *never turns uncertainty into a match*: anything it can't
   decide is `UNKNOWN`, and `NO_MATCH` CVEs are dropped (`internal/version`).
5. **Aggregate per CVE**, take the strongest status, and **enrich** with KEV,
   EPSS, ranked exploit/template evidence, `cve_triage`, `product_eol`,
   distribution verdicts, and platform conditions (`internal/matcher`,
   `internal/distro`, `internal/windows`).
6. **Build watchlist (if version unknown)**: when no specific version was
   supplied, populate a bounded `result.watchlist[]` of CISA KEVs and
   remote-unauthenticated CVEs with verified Nuclei templates or Metasploit
   modules without altering `match_count`.
7. **Order and render**: KEV + exploit → KEV → exploit → EPSS → CVSS →
   confidence (`internal/output`).

**The database** is one SQLite file (~1.1 GB uncompressed / ~180 MB compressed
bundle for a full schema v14 build, ~437k CVEs). It is produced by
`internal/build` from public sources and opened strictly read-only at query
time.

## Install

### Release binary

Download the archive for your platform, verify it, and run it. Each release
archive contains the `bunyip` binary plus the licenses and this README, and
`SHA256SUMS` covers all archives.

```bash
sha256sum -c SHA256SUMS                         # verify the download
tar xzf bunyip_v0.6.1_linux_amd64.tar.gz
./bunyip_v0.6.1_linux_amd64/bunyip version      # bunyip v0.6.1 (linux/amd64, go1.27.4)
```

The binary is statically linked (no CGO, pure-Go SQLite) and self-contained.

### Build from source

Requires Go 1.27+.

```bash
make build          # -> bin/bunyip
make test           # go test ./...   (no network access needed)

# release archives into dist/ (override VERSION / PLATFORMS):
make release VERSION=v0.6.1 PLATFORMS="linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64"
```

`bunyip version` / `bunyip --version` prints the stamped version plus the
OS/arch and Go version.

## Updating the database

The database path is chosen as `--db PATH`, else `$BUNYIP_DB`, else
`./bunyip.sqlite`.

### Update from GitHub (recommended)

A fresh database is rebuilt from upstream sources **once a day** by GitHub
Actions and published to the rolling [`db-latest`](https://github.com/joda32/bunyip/releases/tag/db-latest)
release. Most users never need to run the full build themselves — just pull it:

```bash
bunyip pull                       # download the latest database and install it as --db
bunyip pull --db /opt/bunyip/bunyip.sqlite
```

`pull` downloads the published bundle over HTTPS, checks its SHA-256, schema
version and SQLite integrity, refuses to install a database older than the one
already in place (override with `--allow-downgrade`), and replaces the database
atomically via hardlink + single `rename(2)` — keeping the previous one as
`<db>.previous` with zero downtime for concurrent read-only SQLite readers. If
it is already current, it does nothing. Point it elsewhere (e.g. an internal
mirror) with `--url URL`; the same URL form works for `bunyip bundle import <https URL>`.

To also verify **provenance**, pin the project's public key once (from this
repository, [`keys/bunyip-db.pub`](keys/bunyip-db.pub), not from the release)
and pass it: `pull` then refuses any bundle that is unsigned or signed by
another key.

```bash
bunyip pull --pubkey /etc/bunyip/bunyip-db.pub
bunyip info --format json         # provenance as JSON: schema, table counts, NVD/KEV/EPSS dates, age
```

> The published database is rebuilt daily by [`.github/workflows/build-db.yml`](.github/workflows/build-db.yml)
> and can be regenerated at any time. If you need to pin or reproduce a specific
> build, or run fully offline, build it yourself as below.

### Build it on an Internet-connected machine

```bash
bunyip --db ./bunyip.sqlite update              # fetch everything, build ./bunyip.sqlite
make real-db                                    # same thing, caching sources in .cache/feeds
```

`bunyip update` fetches, over HTTPS from an allow-list of hosts only:

- **NVD CVE JSON 2.0 feeds** — every yearly feed plus the `modified` overlay,
  each verified against the sha256 in its `.meta` sidecar;
- the **CISA KEV** catalogue;
- **OSV.dev** distribution exports for **Ubuntu, Debian, Red Hat, Rocky Linux,
  AlmaLinux, Alpine, and SUSE**, each verified against its published MD5;
- the **webappanalyzer** technology corpus, merged with Bunyip's embedded
  curated enterprise catalog (`data/http_tech_curated.json`) into `http_tech`;
- the **FIRST EPSS** daily snapshot (`--no-epss` or `--epss FILE`);
- exploit/PoC/template metadata from **Metasploit** (`modules_metadata_base.json`),
  **Exploit-DB** (`files_exploits.csv`), **ProjectDiscovery Nuclei Templates**
  (index + YAML HTTP/network metadata), and **nomi-sec/PoC-in-GitHub** (top
  non-fork PoC repositories per CVE by stars) — references and metadata only,
  never exploit code (`--no-exploits`, `--no-github-pocs`, or local file flags);
- **endoflife.date** product release-cycle EOL data (`--no-eol` / `--eol FILE`);
- **CVEListV5** (`CVEProject/cvelistV5`) fallback applicability rules for NVD
  CVEs lacking CPE configurations, plus WordPress plugin/theme and Drupal module
  advisories (`--no-cvelistv5` / `--cvelistv5 FILE`);
- **OSV.dev** package-ecosystem advisories (`npm`, `PyPI`, `Packagist`, `Go`,
  `Maven`; `--no-osv-packages` to skip).

Curated first-party data (aliases, enterprise HTTP tech mappings, distro package
maps and release lifecycles, Windows builds, product names, HTTP app
fingerprints) is embedded in the binary, so nothing else is needed on the build
machine.

Useful flags:

```bash
bunyip update --cache DIR         # cache downloads in DIR (default: ~/.cache/bunyip);
                                  #   unchanged feeds are not re-downloaded
bunyip update --out FILE          # write to FILE instead of --db
bunyip build --offline-from DIR   # build from files already downloaded into DIR (no network)
bunyip build --no-distro          # skip distribution advisories
bunyip build --webappanalyzer DIR # use a local webappanalyzer checkout instead of fetching
```

The build is atomic: it writes to a temporary file, runs integrity and
completeness self-checks, and only then renames over the target. Downloads are
cached per feed, so an interrupted `update` resumes where it left off.

> **Note on NVD throttling.** NVD rate-limits its feed host aggressively; a full
> first build can take a long time (mostly download time). This is server-side
> and not fixable client-side; an NVD API key does not help because the feeds
> are static files, not the rate-limited REST API. The fetcher aborts an attempt
> only if a download *stalls*, never because it is merely slow, and re-runs
> resume from cache.

### First-run auto-bootstrap

If you run a query-facing command (`query`, `cve`, `resolve`, `nmap`, `ingest`,
`info`) and the **default** database does not exist yet, the binary runs
`update` automatically to create it. Pointing `--db` at an explicit path that is
missing is an error instead, so scripts fail loudly rather than silently
downloading hundreds of MB.

### Deploy into an air-gapped network

Build on the connected side, sign a bundle, carry it across, and import it. The
import verifies the Ed25519 signature, checksum, schema version and SQLite
integrity, refuses downgrades, and replaces the database atomically.

```bash
make keygen         # once: bunyip-signing.key (keep secret) + bunyip-signing.pub (copy across)
make bundle         # bunyip-YYYY-MM-DD.tar.gz (a ~1.1 GB database compresses to ~180 MB)

# on the offline side:
bunyip --db /opt/bunyip/bunyip.sqlite bundle import bunyip-2027-01-01.tar.gz --pubkey bunyip-signing.pub
```

See [`docs/deployment.md`](docs/deployment.md) for the full procedure.

### Check freshness

```bash
bunyip info               # schema/data versions, NVD data age (warns after 7 days), KEV/EPSS,
                          # exploit-source counts, CVEListV5 fill counts, and CPE coverage
bunyip info --format json # machine-readable provenance + table row counts
```

### A note on NVD coverage

Since April 2026 NIST fully enriches only a minority of new CVEs (KEV, US
federal-use and EO 14028 "critical software"). Bunyip mitigates part of this
gap using **CVEListV5** fallback rules (filling ~22k+ config-less CVEs without
modifying NVD rules), but many recent CVEs still lack structured CPE/version
data and cannot match a query. `bunyip info` reports the exact remaining share,
and query output carries a warning. See
[`docs/data-sources.md`](docs/data-sources.md) for measurements.

### Synthetic fixture (development only)

```bash
make fixture-db     # builds ./bunyip.sqlite from a small SYNTHETIC fixture
```

Its CVE IDs (`CVE-0000-*`), scores and KEV/exploit entries are invented so tests
are deterministic. They are not real vulnerabilities, and the CLI warns whenever
this data is loaded.

## Usage

### Query a CPE, product, package, Windows UBR, or batch stream

```bash
# CPE 2.3 or Nmap-style CPE 2.2
bunyip query --cpe 'cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*'
bunyip query --cpe 'cpe:/a:apache:http_server:2.4.49' --format json

# Product name resolution (uses product_index, http_tech, aliases)
bunyip query --product 'SAP NetWeaver' --version '7.50' --format json
bunyip query --product 'SAP NetWeaver' --format json                  # versionless -> populates result.watchlist[]
bunyip resolve 'F5 BIG-IP' --format json                              # inspect candidate CPEs

# Package ecosystems & CMS plugins/themes
bunyip query --ecosystem npm --package lodash --version 4.17.20 --format json
bunyip query --ecosystem wordpress-plugin --package elementor --version 3.18.0 --format json

# Authenticated Windows UBR patch-level query (exact 4-part UBR or 3-part build)
bunyip query --windows-build 10.0.20348.2849 --windows-kind server --format json

# Direct offline CVE lookup (<5ms)
bunyip cve CVE-2025-31324 CVE-2021-41773 --format json
bunyip cve CVE-2021-41773 --with-products --format json

# Streaming JSONL batch queries (keeps SQLite and matchers warm)
printf '%s\n' \
  '{"id":"1","product":"SAP NetWeaver","version":"7.50"}' \
  '{"id":"2","ecosystem":"npm","package":"lodash","version":"4.17.20"}' \
  '{"id":"3","windows_build":"10.0.20348.2849","windows_kind":"server"}' \
  '{"id":"4","cve":"CVE-2025-31324"}' \
  | bunyip query --batch

# Rule-by-rule trace on stderr
bunyip --debug query --cpe 'cpe:/a:openbsd:openssh:8.9p1'
```

```text
Product:             apache http_server
Version:             2.4.49
Normalized CPE:      cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*
Identity confidence: EXACT

Candidate vulnerabilities: 88 version match, 0 undetermined

CVE-2021-41773   CRITICAL  CVSS 9.8 (v3)
  Priority:       ACT - Listed in CISA KEV (confirmed exploited in the wild); known ransomware use.
  Public exploit: YES (nuclei, metasploit, exploit-db, nvd-reference)
  CISA KEV:       YES (added 2021-11-03; known ransomware use)
  EPSS:           94.3% probability of exploitation (99th percentile)
  Version status: MATCH
  Confidence:     EXACT
  Match reason:   Exact supplied CPE matched vulnerability criteria
                  cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:* and detected version 2.4.49
                  equals affected version 2.4.49.
...
```

The JSON form (`--format json`) is a stable document — `output_version` only
changes on a breaking layout change — carrying every field below plus CVSS
vectors, CWEs, ranked exploit evidence with metadata, triage attributes, EOL
lifecycle, and matched rules. With `--debug` a rule-by-rule trace goes to stderr
and the JSON gains a `rule_evaluations` array; stdout stays valid JSON.

**Result fields that matter:**

- `version_status` — `MATCH` (version inside the affected range) or `UNKNOWN`
  (could not decide: no version, unparseable version, or criteria more specific
  than the input). `UNKNOWN` is never promoted to a match; `NO_MATCH` CVEs are
  not returned.
- `watchlist` / `watchlist_count` — populated **only** when no specific version
  was supplied (`version_status == UNKNOWN`). Lists bounded, high-signal
  investigation leads (CISA KEVs newest-first up to 25, then `remote_unauth`
  CVEs with verified Nuclei templates or Metasploit modules up to 15 total),
  never counted as `match_count`.
- `applicability: CONDITIONAL` — NVD says the CVE applies only with another
  condition (typically a specific OS) that was not evaluated.
- `identity_confidence` / `match_confidence` — `EXACT` (concrete version),
  `HIGH` / `MEDIUM` (via curated alias, product name, or CVEListV5 fallback),
  `LOW` (product only, no version).
- `epss_score` / `epss_percentile` — FIRST EPSS probability of exploitation in
  the next 30 days and its percentile rank (both 0–1); `null` when absent. Used
  first after KEV/exploit to rank results.
- `attack_vector`, `auth_required`, `user_interaction`, `remote_unauth`,
  `attack_class`, `exploit_maturity` — deterministic exposure and attack-class
  triage computed from CVSS vectors, CWEs, KEV, and exploit metadata.
- `product_eol` — release-cycle lifecycle from `endoflife.date` (`cycle`,
  `eol`, `is_eol`, `is_lts`, `latest`) when the queried version matches a
  tracked cycle.
- `priority` / `priority_reason` — an SSVC-inspired triage bucket with its
  rationale: **act** (in CISA KEV), **attend** (a public exploit exists, or EPSS
  ≥ 50%), or **track** (no exploitation signal, undetermined, or already fixed in
  the installed package).
- `match_reason` — a human-readable explanation, always present.

For a distribution-packaged service, pass the distro (`ubuntu`, `debian`,
`redhat`, `rocky`, `almalinux`, `centos`, `alpine`, `suse`) and installed
package version to get a backport-aware verdict:

```bash
bunyip query --cpe cpe:/a:openbsd:openssh:9.6p1 --distro ubuntu --package-version 1:9.6p1-3ubuntu13.18
bunyip query --cpe cpe:/a:openbsd:openssh:9.2p1 --distro debian --package-version 1:9.2p1-2+deb12u3
bunyip query --cpe cpe:/a:openbsd:openssh:8.7p1 --distro redhat --package-version 0:8.7p1-34.el9_3
bunyip query --cpe cpe:/a:apache:http_server:2.4.55 --distro alpine --package-version 2.4.55-r0
```

### Assess an Nmap scan

`-sV` (service/version detection) is required. Add `-sC` (or
`--script rdp-ntlm-info,smb-os-discovery`) to enable Windows build assessment
and HTTP app fingerprinting.

```bash
nmap -sV -oX scan.xml 10.0.0.0/24
bunyip nmap scan.xml                   # compact per-host/per-port report
bunyip nmap scan.xml --format json     # full structured report
nmap -sV -oX - 10.0.0.5 | bunyip nmap - # read from stdin
```

```text
Nmap scan: nmap -sV -O -oX sample.xml 192.0.2.0/29
Hosts up 2, down 1 | open ports 6: assessed 4, unidentified 1, not probed 1
Candidate vulnerabilities: 8 version matches (2 in CISA KEV, 4 with public exploit evidence), 1 undetermined

192.0.2.20 (web01.example.test)
  22/tcp ssh OpenSSH 8.9p1 Ubuntu 3ubuntu0.10
    Identity: cpe:2.3:a:openbsd:openssh:8.9p1:*:*:*:*:*:*:* [EXACT]
    Note: Distribution package detected (Ubuntu package 3ubuntu0.10): the vendor may have
          backported security fixes without changing the upstream version, ...
    CVE-0000-0201    HIGH      CVSS 8.1  exploit:YES KEV:NO  MATCH
  443/tcp http nginx 1.20.1 (ssl)
    Identity: cpe:2.3:a:f5:nginx:1.20.1:*:*:*:*:*:*:* [HIGH] (curated alias)
    CVE-0000-0101    HIGH      CVSS 7.7  exploit:YES KEV:NO  MATCH  [via alias, HIGH]
  8080/tcp http Mystery httpd 1.2
    Note: No application CPE reported for "Mystery httpd 1.2"; ... not assessed.
```

Each open port is `ASSESSED`, `OS_COMPONENT` (a Windows built-in, covered by the
build assessment), `UNIDENTIFIED` (fingerprinted but no CPE and not in the
curated map), or `NOT_PROBED` (guessed from the port number). Services assessed
without a numeric version surface high-signal KEV/template leads under
`Watchlist (version unknown; verify applicability)` (and `summary.watchlist_leads`
/ `summary.watchlist_kev` in JSON). OS and hardware CPEs are listed but never
queried as if they were the service.

Windows hosts are assessed at build level when the scan includes NTLM/SMB OS
evidence:

```text
192.0.2.10 (dc01.example.test)
  Windows: Windows Server 2022 (build 10.0.20348) [HIGH]
    Evidence: rdp-ntlm-info on 3389/tcp Product_Version 10.0.20348
    Support: mainstream support until 2026-10-13; extended support until 2031-10-14
    3957 CVEs apply unless patched: 107 in CISA KEV, 29 with public exploit evidence, 129 critical
    CVE-2026-85880   HIGH      CVSS 7.8  KEV added 2026-09-08
    ...
```

The patch level is invisible to an unauthenticated scan, so these are the
release's CVEs that apply *unless patched*, not findings. (When an authenticated
check obtains the exact 4-part UBR, use `bunyip query --windows-build`.)

#### Distribution-packaged hosts

For a distro-packaged service, candidate CVEs are checked against the
distribution's own advisory data. Example from a real Ubuntu 24.04 host
(`OpenSSH 9.6p1 Ubuntu 3ubuntu13.18`):

```text
  22/tcp ssh OpenSSH 9.6p1 Ubuntu 3ubuntu13.18
    Distribution: Ubuntu: RESOLVED (openssh 24.04, installed 1:9.6p1-3ubuntu13.18)
    CVE-2026-73282   MEDIUM    CVSS 4.8  exploit:NO  KEV:NO  MATCH  [Ubuntu: VULNERABLE]
    + 16 fixed in the Ubuntu package: CVE-2024-6387, CVE-2026-60002, ...
```

Upstream matching alone reported 22 CVEs; Ubuntu's data shows 16 of them fixed
in the installed package. Debian works the same way (a revision like `2+deb12u3`
pins the release). Red Hat-family and SUSE hosts evaluate RPM versions (with
RHEL AppStream module streams judged per stream), and Alpine hosts use native
APK version ordering.

#### Inline in Nmap (NSE)

```bash
nmap -sV --script /opt/bunyip/bunyip.nse \
     --script-args bunyip.bin=/opt/bunyip/bunyip,bunyip.db=/opt/bunyip/bunyip.sqlite 10.0.0.0/24
```

```text
22/tcp open  ssh     OpenSSH 9.6p1 Ubuntu 3ubuntu13.18 (Ubuntu Linux; protocol 2.0)
| bunyip:
|   6 candidate CVEs (0 in CISA KEV, 0 with public exploit evidence)
|   Distribution: Ubuntu 24.04 installed 1:9.6p1-3ubuntu13.18; 16 more fixed in the package
|   CVE-2023-51767   HIGH      CVSS 7.0
|   CVE-2026-73282   MEDIUM    CVSS 4.8  Ubuntu: VULNERABLE
```

The script is a thin adapter: per port it writes the fingerprint and the host's
other open ports to a temp file, runs `bunyip nse --request FILE`, and prints the
answer. Target-controlled banner text never reaches a command line. Script args:
`bunyip.bin`, `bunyip.db`, `bunyip.max` (CVEs per port, default 10),
`bunyip.mincvss`, `bunyip.showall`. Unix-like systems only.

### Ingest web fingerprints, Nuclei findings, packages, and SBOMs

**httpx / webanalyze** — map detected web technologies to one or more CPEs via
`http_tech` (curated enterprise catalog + webappanalyzer) and assess them
through the scan pipeline:

```bash
httpx -l hosts.txt -td -json -o httpx.jsonl
bunyip ingest --from httpx httpx.jsonl
httpx -l hosts.txt -td -json | bunyip ingest --from httpx -

webanalyze -hosts hosts.txt -output json > webanalyze.json
bunyip ingest --from webanalyze webanalyze.json
```

Versionless technologies resolve to a product-only (`LOW`) identity and populate
`result.watchlist[]` with high-signal KEVs and remote-unauthenticated
templates/exploits; technologies with no CPE mapping are skipped and counted.

**Nuclei JSONL** — deduplicate CVE hits per `(host, cve, template_id)` and
enrich offline with KEV, EPSS, ranked exploit evidence, `cve_triage`, and
`priority`:

```bash
nuclei -l targets.txt -jsonl -o nuclei.jsonl
bunyip ingest --from nuclei --format json nuclei.jsonl
```

**Packages & CycloneDX SBOMs** — assess application dependencies against
`osv_packages`:

```bash
bunyip ingest --from packages --format json package.json
bunyip ingest --from packages --format json requirements.txt
bunyip ingest --from packages --format json go.mod
bunyip ingest --from sbom --format json cyclonedx-bom.json
```

### Utility commands

```bash
bunyip info      # versions, NVD data age, KEV/EPSS, coverage; warns if stale or synthetic
bunyip db verify # SQLite integrity, foreign keys, every criterion re-parsed vs its index columns
bunyip db stats  # row counts and file size
bunyip bundle keygen|create|verify|import   # signed transport bundles (docs/deployment.md)
bunyip version   # version, OS/arch, Go version
```

**Exit codes:** `0` success (including "no results"); `1` runtime error (missing
or corrupt database, incompatible schema, malformed CPE, insufficient identity,
failed verify); `2` usage error (unknown command/flag, unsupported `--format`).

## Current limitations

- **Coverage.** NVD + CVEListV5 fallback still leave some recent CVEs without
  structured version applicability data (reported honestly by `bunyip info`). An
  empty result is not proof of "no vulnerability".
- **Version comparison.** OpenSSH, dpkg, RPM, Alpine APK, and PEP 440 have
  dedicated comparators; other schemes use a conservative generic comparator and
  give `UNKNOWN` rather than guessing.
- **NVD configurations.** AND/negated configurations are flagged, not evaluated
  (one CPE can't satisfy several conditions). The exception is "running on"
  platform conditions on hosts with a known Windows build or Linux distribution.
- **Distro scope.** Backport-aware verdicts cover Ubuntu, Debian, RHEL, Rocky
  Linux, AlmaLinux, CentOS, Alpine, and SUSE only as far as the scan reveals the
  installed package. Only OpenSSH on Debian/Ubuntu exposes its package revision
  in the banner; other services show only the distro name, so their verdicts are
  about the release. End-of-life releases (e.g. Debian 11) no longer publish
  advisory data and are flagged.
- **Windows.** Unauthenticated `bunyip nmap` assesses per build, not per patch
  level ("applies unless patched"), requires `-sC`, and does not run in the NSE
  adapter. Exact patch levels require an authenticated UBR passed to
  `bunyip query --windows-build`. Windows built-ins (SMB, RDP, LDAP) are
  reported as `OS_COMPONENT`.
- **OS-attributed components.** Vulnerabilities NVD files against an OS CPE are
  invisible to a product CPE (e.g. recent IIS CVEs are listed against Windows,
  so `cpe:/a:microsoft:internet_information_services:10.0` finds none).
- **Exploit evidence** comes from Nuclei templates, Metasploit modules,
  Exploit-DB, curated GitHub PoCs, and NVD references — `verified: true` denotes
  a source-verified PoC/template, never proof that a scanned target is
  exploitable. EPSS is a modelled probability, not an observation.
- **Large rule sets** are slower: a `linux_kernel` query reads tens of thousands
  of rules (~0.7 s) versus a few ms for typical services.
- **Upstream data quirks.** A handful of NVD criteria are malformed (e.g.
  unescaped parentheses in Cisco IOS versions); they are skipped and counted in
  `nvd_rules_skipped`.

## Acknowledgements — third-party data sources

Bunyip is a correlation layer over public vulnerability data. All of the
following is **fetched at build/update time** and is **not** redistributed in
this source tree. With gratitude to the maintainers of these datasets:

| Source | Used for | License / terms |
|---|---|---|
| [**NVD** CVE JSON 2.0 feeds](https://nvd.nist.gov/vuln/data-feeds) (NIST) | CVEs, CPE applicability, CVSS, CWE, exploit references | U.S. Government work — public domain |
| [**CISA KEV** catalogue](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Known-exploited / ransomware flags | U.S. Government work — public domain |
| [**FIRST EPSS**](https://www.first.org/epss/) | Exploitation-probability scores for prioritisation | Free public use, attribution requested |
| [**Metasploit Framework**](https://github.com/rapid7/metasploit-framework) | Exploit-module references & RoE metadata per CVE | BSD-3-Clause; module metadata only, no code |
| [**Exploit-DB**](https://gitlab.com/exploit-database/exploitdb) | Public exploit/PoC references and metadata per CVE | GPL-2.0; the index is read at build time and **not** shipped |
| [**Nuclei Templates**](https://github.com/projectdiscovery/nuclei-templates) | CVE detection template references & YAML HTTP/network metadata | MIT; fetched at build time, metadata only |
| [**PoC-in-GitHub**](https://github.com/nomi-sec/PoC-in-GitHub) | Curated GitHub PoC repository references and star counts | Fetched at build time, references/metadata only |
| [**endoflife.date**](https://endoflife.date) | Product release-cycle EOL dates (290+ CPE-mapped products) | MIT / CC-BY-SA; fetched at build time |
| [**CVEListV5**](https://github.com/CVEProject/cvelistV5) | Fallback applicability for config-less NVD CVEs + WordPress/Drupal plugin/theme advisories | CVE Terms of Use; fetched at build time |
| [**OSV.dev**](https://osv.dev) distribution exports (Ubuntu, Debian, Red Hat, Rocky, AlmaLinux, Alpine, SUSE) | Distribution backport / fix verdicts | Each advisory under its upstream distribution's license |
| [**OSV.dev**](https://osv.dev) package ecosystems (`npm`, `PyPI`, `Packagist`, `Go`, `Maven`) | Package & SBOM vulnerability ranges (`osv_packages`) | Each advisory under its upstream ecosystem's license |
| [**webappanalyzer**](https://github.com/enthec/webappanalyzer) | Web technology → CPE map (`http_tech`), merged with curated catalog | **GPL-3.0** — derived at build time and **not** shipped in this repo (gitignored) |

These tools pair naturally with Bunyip and are acknowledged with thanks:
[Nmap](https://nmap.org) (service/version detection and the NSE adapter),
[httpx](https://github.com/projectdiscovery/httpx),
[Nuclei](https://github.com/projectdiscovery/nuclei), and
[webanalyze](https://github.com/rverton/webanalyze).

The curated first-party data in `data/` (aliases, enterprise HTTP tech mappings,
distro package map and release lifecycle, Windows builds, product names, HTTP
app fingerprints) is part of this project and embedded in the binary. See
[NOTICE](NOTICE) for the authoritative attribution.

## License

Dual-licensed under either of

- MIT license ([LICENSE-MIT](LICENSE-MIT))
- Apache License 2.0 ([LICENSE-APACHE](LICENSE-APACHE))

at your option. Unless you state otherwise, any contribution you submit for
inclusion is dual-licensed as above, without additional terms.

Vulnerability and fingerprint **data** is fetched under its own license and is
not part of this source tree — see [NOTICE](NOTICE) and
[Acknowledgements](#acknowledgements--third-party-data-sources). In particular,
the web technology → CPE map derived from the GPL-3.0
[webappanalyzer](https://github.com/enthec/webappanalyzer) corpus is generated
at build time, never committed.
