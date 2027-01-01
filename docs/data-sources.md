# Data sources

> **Current status (v0.6.1 / schema v14, 2027-01-01):** Several datasets
> evaluated below have since shipped in the pure-Go builder (`internal/build`,
> replacing the retired Python `bunyip-update` prototype):
> - **Alpine & SUSE** OSV.dev distribution exports are now **in use** (7 Linux
>   distribution families total, with native `apk` and `rpm` comparators).
> - **CVEListV5** (`CVEProject/cvelistV5`) is now **in use** as a strictly
>   additive fallback for config-less NVD CVEs (`cvelistv5-adp` +
>   `cvelistv5-cna` resolved against `product_index` and NVD's existing
>   vocabulary), filling **22,422 CVEs / 75,482 rules** plus **14,826**
>   WordPress plugin/theme and Drupal module advisories in `osv_packages`.
> - **ProjectDiscovery Nuclei Templates** (index + YAML HTTP/network metadata),
>   **nomi-sec/PoC-in-GitHub** (top non-fork PoCs per CVE by stars),
>   **endoflife.date** (~293 CPE-mapped products), and **OSV.dev package
>   ecosystems** (`npm`, `PyPI`, `Packagist`, `Go`, `Maven`; ~93k rows total
>   with WordPress/Drupal) are all **in use**.
>
> The sections below preserve the original 2026-10-06/09 measurements and
> curation rationale for reference.

Measurements from 2026-10-06 against the full NVD dataset and the CVE List
snapshot of the same day. Re-measure before making a source decision; these
numbers change quickly.

## NVD CVE JSON 2.0 feeds (in use)

- 383,102 published CVEs; 3.23M CPE match rules; 770k configurations, 58% of
  them AND ("X running on Y").
- Refresh: the yearly feeds daily; the `modified` feed (last 8 days) about every
  2 hours.
- **Coverage gap.** Since April 2026 NIST fully enriches only KEV, US
  federal-use and EO 14028 "critical software" CVEs. CVEs with no CPE
  applicability data (they can never match a query):

  | Published | Without applicability data |
  |---|---|
  | 2020–2023 | 0% |
  | 2024 | 19.4% |
  | 2025 | 37.3% |
  | 2026 | 51.9% |
  | KEV CVEs | 0% (all 1,734 have data) |

- Upstream data quality: 4 rules in the build had unescaped `(` in Cisco IOS
  versions (e.g. `15.2(7)e13`). They are skipped and counted.

## CISA KEV (in use)

- 1,734 entries (catalogue `2026.10.04`); 361 marked "Known" ransomware use.
- The JSON is updated when CISA adds entries (typically several times a week).
  New fields appear over time (e.g. `forensicTriage`); unknown fields are
  ignored.

## Ubuntu security tracker via OSV.dev (in use)

Export: `osv-vulnerabilities.storage.googleapis.com/Ubuntu/all.zip`.
- 770 MB; 7.8 GB uncompressed; MD5 published in `x-goog-hash`.
- 69,712 records: 61,497 per-CVE (`UBUNTU-CVE-*`) covering 60,912 CVEs, plus
  per-USN records; 3,648 withdrawn.

Ecosystems:
- standard releases `Ubuntu:<rel>:LTS` and interim releases `Ubuntu:25.10`;
- `Ubuntu:Pro:<rel>:LTS` (ESM);
- FIPS, Realtime and Nvidia-BlueField streams, which are not used.

Semantics:
- One `fixed` event per release, or none: affected, no fix released.
- `versions` lists the affected package versions.
- About 80% of affected entries have no fix. These are dominated by kernel
  packages, and also include not-yet-triaged CVEs, because OSV does not
  distinguish "needed" from "needs-triage".
- Releases that are not affected are absent.

Network-visible packages: of Nmap's probes, **only OpenSSH exposes the
distribution package revision** (`9.6p1 Ubuntu 3ubuntu13.18`). Apache, nginx,
BIND, Postfix, ProFTPD, Dovecot and others expose only "(Ubuntu)".

In the build: 16,547 rows for the 75 mapped packages that have data; about 5 MB
of database.

Real result on an Ubuntu 24.04 host (OpenSSH `3ubuntu13.18`): 22 upstream
matches became 6.
- 16 are fixed in the installed package, including CVE-2024-6387.
- 3 are VULNERABLE: fixed in `3ubuntu13.19`, which `apt` on the host confirmed
  as the pending update.

## Debian security tracker via OSV.dev (in use)

Export: `osv-vulnerabilities.storage.googleapis.com/Debian/all.zip`.
- 240 MB uncompressed.
- 69,801 records: 58,357 `DEBIAN-CVE-*`, 6,246 DSA, 4,701 DLA, 207 DTSA,
  290 `CVE-*`; 657 withdrawn.

Coverage of `DEBIAN-CVE-*` by release:
- Debian 12 (bookworm), 13 (trixie) and 14 (testing): about 57k entries each;
- Debian 11 (bullseye, LTS): only 1,198. Bullseye fixes are mainly in DLA
  (684) and DSA (706) records, which are used to fill the gaps.

Quirks found in real data:
- `versions` on no-fix entries spans the whole archive. For example, bookworm
  lists `10.0p1` and backports versions, but bookworm ships OpenSSH 9.2p1.
- A fixed version can be an unstable upload that predates the release. For
  example, trixie's fix for CVE-2024-6387 is `1:9.7p1-7`, with no affected
  trixie versions.
- 3 `affected` entries have no `package`, only git ranges.
- `ecosystem_specific.urgency`: `not yet assigned`, `unimportant` (4,607 no-fix
  entries), `low`, `medium`, `high`, `end-of-life`.

Revisions encode the release (`+deb12u3`), which pins Debian hosts even when
the exact package version is absent from the data.

## Red Hat, Rocky Linux, AlmaLinux via OSV.dev (in use)

| Export | Size (unzipped) | Records |
|---|---|---|
| Red Hat | 27 MB (266 MB) | 23,571 (RHSA 23,129, RHBA 345, RHEA 97) |
| Rocky Linux | 5 MB (14 MB) | 4,362 (RLSA, RXSA) |
| AlmaLinux | 6.5 MB (34 MB) | 6,022 (ALSA, ALBA, ALEA) |

Common to all three:
- Per-advisory records only: one record lists several CVEs (in `upstream`; in
  `related` for AlmaLinux).
- Only `fixed` events, no affected-version lists, so there is no "affected, no
  fix" information.
- Package names are binary RPMs (`openssh`, `openssh-server`, …).

Red Hat's ecosystems mix several things:
- standard RHEL (`Red Hat:enterprise_linux:9::baseos`, `::appstream`,
  RHEL 7's `::server`/`::workstation`/…, and `enterprise_linux:10.2`);
- extended-support minor streams (`rhel_eus`, `rhel_aus`, `rhel_tus`,
  `rhel_e4s`, `rhel_els`);
- other products (OpenShift, JBoss, Satellite).

Only standard RHEL is used. Rocky (`Rocky Linux:8`) and AlmaLinux
(`AlmaLinux:9`) are plain major releases.

Quirks found in real data:
- AppStream module builds: 82,275 of 629,267 Red Hat fixed versions contain
  `.module`. CVE-2021-23017 (nginx) was fixed on RHEL 8 in three streams
  (1.16, 1.18, 1.20).
- Later advisories re-list old CVEs. AlmaLinux `ALSA-2026:69266` lists
  CVE-2023-38408, fixed in `ALSA-2023:4419`.
- Coverage differs: Rocky's export has no RHEL 9 regreSSHion advisory, while
  Red Hat's and AlmaLinux's do.

Network visibility: RHEL-family OpenSSH banners carry no distribution
(`OpenSSH_8.7`). Apache shows `(Red Hat Enterprise Linux)` / `(Rocky Linux)` /
`(AlmaLinux)`. Package releases (`38.el9_4.1`) are never visible.

Other OSV.dev exports in the same format — **Alpine** (using Bunyip's native
`apk` comparator, `internal/version/apk.go`) and **SUSE** (SLES RPM) — were
added in v0.6.0 and are now active in `bunyip update`.

## CVE List V5 / CISA Vulnrichment (historical 2026-10 evaluation; shipped in v0.5.0 / deepened in v0.6.0)

Source: `github.com/CVEProject/cvelistV5` releases. There is a daily
`*_all_CVEs_at_midnight.zip.zip` (620 MB) plus hourly delta zips; downloads
redirect to `release-assets.githubusercontent.com`.

How much of the NVD gap it fills (64,367 CVEs without NVD applicability data):

| | CVEs |
|---|---|
| Gap filled by any CVE List CPE | 8,267 (12.8%) |
| … by CISA ADP CPEs | 3,407 |
| … by CNA-provided CPEs | 4,862 (many are Red Hat platform CPEs without versions) |
| … whose vendor:product already exists in NVD | 2,583 |
| 2025 gap filled | 276 of 17,478 (1.6%) |
| 2026 gap filled | 4,398 of 34,668 (12.7%) |

Where NVD and CISA ADP both describe a CVE, they **disagree on vendor:product
for 38%** of them (6,485 of 16,770).

Version data: `versionType` is mostly `custom` or absent (others: rpm, semver,
git). Ranges are `version` (often `"0"`) plus `lessThan` or `lessThanOrEqual`,
with `defaultStatus` affected, unaffected or unknown.

The 2025–2026 gap is mostly not software that network scanning sees:

| Kind | CVEs |
|---|---|
| Package-ecosystem libraries | 13,261 |
| Linux kernel (`Linux / Linux`, git and semver versions with backport "unaffected" entries) | 5,547 |
| WordPress plugins and other web applications | most of the remaining ~40,000 |
| Recognisably network/service products | ~1,800 |

**Decision (2026-10-06):** defer. For Nmap-driven use, identity resolution gave
far more (see below). Revisit for the Linux kernel CNA data (needs a
`Linux/Linux` → `linux:linux_kernel` mapping and git/semver/backport
semantics), or if CISA ADP coverage grows.

**Re-verified 2026-10-09** against the cached CVE List, scoped to the 2025–26
gap (52,146 CVEs with no NVD applicability, rejections excluded): CVE List
adds any application CPE for 3,424 (6.6%), and only 963 are for a
vendor:product this database already has rules for. Those 963 are dominated by
web applications and libraries (gpac, assimp, erlang/otp, dedecms, bagisto,
and a long tail of PHP web apps) — not services `nmap -sV` identifies by
product. The Nmap-fingerprintable network services among them are a handful
(WebSphere, IBM MQ, open5gs). Conclusion stands: a full ingest yields well
under ~100 matchable network-service CVEs, and most of the latent value needs
[[HTTP app fingerprinting]] first (headers/title → product) before a web-app
CPE is matchable at all. Deferred again; revisit after HTTP app
fingerprinting, or for the Linux-kernel CNA data specifically.

## Nmap identities vs NVD names (`bunyip-update review-aliases`)

Nmap 7.94 `nmap-service-probes`: 11,917 match lines and 2,052 distinct CPE
vendor:product templates.
- 701 match NVD exactly; 957 are not in NVD at all; 234 are templated.
- 160 have the product in NVD under a different vendor. About a third of those
  are different software with a similar name, which is why aliases are
  curated by hand.
- A worse class: Nmap's vendor exists in NVD only for **old** CVEs. For example,
  `mysql:mysql` has 92 CVEs up to 2017, while `oracle:mysql` has 1,328 up to
  2026.

Effect of the 74 curated aliases on real queries:

| Nmap reports | Matches before | Matches after |
|---|---|---|
| `mysql:mysql:8.0.30` | 0 | 147 |
| `igor_sysoev:nginx:1.20.0` | 0 | 4 (1 KEV) |
| `redislabs:redis:6.0.5` | 4 | 33 |
| `mortbay:jetty:9.4.30` | 0 | 26 (1 KEV) |

IIS is a special case. NVD has recorded IIS vulnerabilities against Windows
CPEs since about 2017, so an IIS CPE cannot find them. This is reported as a
note rather than "solved" with a mapping, since an IIS version does not
identify a Windows build.

## Nmap services without CPEs (evaluated 2026-10-07; curated, not automated)

Nmap 7.94 has 7,352 match lines with a product name but no application CPE
(6,069 distinct names, 471 templated).
- Only 44 of those names appear elsewhere in Nmap's database with a CPE, and
  at least one of those is wrong (`Trend Micro InterScan` → `postfix:postfix`).
- Matching names against NVD's product vocabulary mostly finds the wrong
  software: `1C:Enterprise` → Gradle, `Adabas D database` → Oracle,
  `Aperio Algorithm Framework` → Silverstripe.

Genuine matches exist (3CX, Apache ActiveMQ, Arkeia), but each needs a human
decision. The products are a long tail of niche and embedded software; common
internal-network services already carry CPEs.

**Curation (2026-10-07).** `bunyip-update review-products` lists no-CPE names
whose normalised form (optionally without a trailing role word such as
`smtpd`) is an NVD product. The first pass reviewed the 154 exact
candidates plus the enterprise-relevant role-word ones; it gave:
- 56 product entries (29 where Nmap's version is the product version), e.g.
  ClamAV, CouchDB, cPanel, Apache JAMES, Kamailio, OpenSMTPD, hMailServer,
  monit, nostromo, libupnp;
- 62 rejected: different software of the same name, generic names (`Web`,
  `telnet`), protocol rather than product (`NTP`, whose version field is the
  NTP version), and Citrix NetScaler, whose NVD product (`citrix:netscaler`)
  lacks the ADC CVEs, so a match would understate exposure;
- 17 Windows built-in patterns, which NVD covers only through Windows OS
  CPEs and are now `OS_COMPONENT`.

Nmap's version field needs its own check per entry: SLURM's is the API
version, MOVEit DMZ's the SSH library's, WhatsUp Gold's and McAfee Agent's
belong to an embedded HTTP server. Those entries use the name only, so their
CVEs are reported as "version not detected" rather than matched. The review
still lists about 300 unreviewed candidates, mostly small Windows FTP/mail
servers from the 2000s.

## Field trial: Windows-heavy lab (2026-10-07)

An unauthenticated `nmap -sV --top-ports 1000` of a Ludus lab (5 Windows hosts,
3 Linux hosts) took 119 s with the `bunyip` NSE script enabled.

- **Windows (Server 2016/2022, Windows 11): per-service, nothing assessable.**
  - SMB, RDP, RPC, LDAP and Kerberos carry only `cpe:/o:microsoft:windows` or
    no CPE. Nmap did not identify OpenSSH for Windows, Simple DNS Plus had no
    version, and IIS shows the "recorded against Windows" caveat.
  - Exact OS builds are visible through `rdp-ntlm-info` / `smb-os-discovery`
    (10.0.14393, 10.0.20348, 10.0.22621), but the patch level is not. NVD
    Windows rules key on build + revision (e.g. `10.0.20348.2340`), so an
    unauthenticated scan can say "this build has N CVEs, patch level unknown",
    not "vulnerable".
  - That is what the build-level assessment now reports (`bunyip nmap`, same
    scan, 1.3 s for 8 hosts; docs/matching.md section 10):

    | Host | Evidence | Release | Applies unless patched | KEV | Undetermined |
    |---|---|---|---|---|---|
    | DC | RDP build + AD services | Windows Server 2022 [HIGH] | 3,957 | 107 | 11 |
    | WSUS | RDP build (server-only build) | Windows Server 2022 [HIGH] | 3,957 | 107 | 11 |
    | WEB01 | RDP build + SMB OS string | Windows Server 2016 [HIGH] | 5,226 | 154 | 47 |
    | SQL01 | RDP build only | Server 2016 or Windows 10 1607 [MEDIUM] | 5,226 / 4,970 | 154 / 147 | 47 / 2 |
    | WKSTN01 | RDP build (client-only build) | Windows 11 22H2 [HIGH], end of support | 1,695 | 74 | 0 |

    Undetermined CVEs are almost all rules that name an edition (`sw_edition`
    `-` or `datacenter:_azure`). Before range rules were left to the build
    query alone, Windows 11 22H2 also showed 74 undetermined CVEs from NVD
    ranges that end at 21H2 builds (`< 10.0.22000.1413`).
  - The workstation runs Windows 11 22H2, out of support since 2025-10-14
    (Enterprise), which the report flags.
  - With the product-name map, the scan's 19 `UNIDENTIFIED` ports became 18
    `OS_COMPONENT` (RPC, LDAP, SMB, RDP, …) and 1 genuinely unidentified
    (an SSH service Nmap could not name).
- **Debian 11 routers: the release is end of life.** OpenSSH
  `8.4p1 Debian 5+deb11u7` resolved to Debian 11, which reached end of LTS on
  2026-08-31. Neither Debian's OSV export nor its Security Tracker covers it
  any more. Only DLA-covered CVEs get verdicts; the rest are now flagged as
  end-of-life rather than looking like ordinary gaps.
- **Debian 12 (fully updated, `+deb12u10`):** 26 upstream matches became 12
  fixed in the package, 9 Debian NO_FIX (mostly untriaged 2026 CVEs) and 5
  without data.
- **Services without a version** (Unbound) produce "version not detected" rather
  than dozens of undetermined CVEs.
