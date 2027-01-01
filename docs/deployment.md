# Deploying into a restricted network

Bunyip ships as a **single static Go binary** that handles both building/signing
databases on an Internet-connected machine and verifying/importing/querying them
on an offline machine.

- **Build machine (or GitHub Actions nightly job):** runs `bunyip update` to
  build `bunyip.sqlite` from upstream feeds and `bunyip bundle create` to sign
  and package it.
- **Offline machine (restricted network):** has only the static `bunyip` binary,
  the pinned public key (`keys/bunyip-db.pub`), and the installed database. It
  verifies and imports bundles, then answers queries completely offline.

```text
 build machine / CI                                offline machine
 ──────────────────                                ───────────────
 bunyip update        ──> bunyip.sqlite
 bunyip bundle create ──> bunyip-YYYY-MM-DD.tar.gz ──(media or HTTPS pull)──> bunyip bundle import
            ▲ signing key (stays here)                            ▲ public key (installed once)
```

For connected nodes syncing from the daily GitHub Actions release
([`.github/workflows/build-db.yml`](../.github/workflows/build-db.yml)), use
`bunyip pull --pubkey /etc/bunyip/bunyip-db.pub` directly instead of building
locally.

## One-time setup

On the build machine:

```bash
bin/bunyip bundle keygen --key bunyip-signing.key --pub bunyip-signing.pub
```

- The private key (`bunyip-signing.key`, mode 0600) never leaves the build
  machine.
- Copy `bunyip-signing.pub` to the offline machine through a separate trusted
  channel, not in the same transfer as the bundles it will verify. Note the key
  ID printed at creation, and confirm it on the offline side.

On the offline machine, copy `bin/bunyip` (one static binary, zero runtime
dependencies) and the public key. To see results inline in Nmap scans, also copy
`nse/bunyip.nse` (see README, "Inline in Nmap").

## Each update

On the build machine:

```bash
make real-db                                    # NVD + KEV + EPSS + exploits + CVEListV5 + OSV + EOL -> bunyip.sqlite
bin/bunyip --db bunyip.sqlite bundle create --key bunyip-signing.key \
    --out bunyip-$(date -u +%F).tar.gz
```

On the offline machine:

```bash
bunyip bundle verify bunyip-2027-01-01.tar.gz --pubkey bunyip-signing.pub     # optional dry run
bunyip --db /opt/bunyip/bunyip.sqlite bundle import bunyip-2027-01-01.tar.gz --pubkey bunyip-signing.pub
bunyip --db /opt/bunyip/bunyip.sqlite info                                   # data age, sources, table counts
```

## What import checks

Nothing replaces the installed database until every check passes:

1. **Layout.** The archive must contain exactly `manifest.json`, then
   optionally `manifest.sig`, then `bunyip.sqlite`, all regular files with
   exactly these names. Anything else (extra members, links, other paths,
   another order) is rejected. Nothing is written outside the target directory.
2. **Signature.** `manifest.sig` must be a valid Ed25519 signature of
   `manifest.json` by the trusted key. This is checked before the database is
   extracted. Unsigned bundles need `--allow-unsigned`.
3. **Content.** The database streams to a temporary file next to the target,
   and its size and SHA-256 must match the signed manifest.
4. **Usability.** The schema version must be one this binary supports (schema
   v14 for Bunyip v0.5.0+), SQLite's `quick_check` must pass, and the database
   metadata must match the manifest.
5. **No rollback.** A bundle older than the installed database is refused
   unless `--allow-downgrade` is given, so an old, validly signed bundle cannot
   silently reintroduce stale data. Re-importing the installed version is
   verified, then reported as "nothing to do".

The installed database is then backed up via hardlink (`<db>.previous`) and
replaced atomically with a **single `rename(2)`**, so concurrent `mode=ro`
SQLite readers experience zero `ENOENT` downtime during swaps.

## Sizes and times (schema v14, all sources)

| | |
|---|---|
| Database (uncompressed) | ~1.1 GB (~437k CVEs, ~3.4M+ rules, 7 Linux distributions, 93k OSV/CMS advisories, 5k Nuclei templates, 14k GitHub PoCs) |
| Bundle (gzip) | ~180 MB |
| GitHub Actions full build (`build-db.yml`) | ~7 min |
| `bundle create` / `verify` / `import` | ~10–20 s, <25 MB memory |

Verified on real data:
- A bundle corrupted in transit is rejected ("flate: corrupt input"), with the
  installed database untouched.
- An older, validly signed bundle is refused as a rollback.

## Staleness

`bunyip info` (and `bunyip info --format json`) reports the NVD data date and
warns after 7 days. How old the data is on the offline side depends only on how
often bundles are built and carried in.
