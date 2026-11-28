# Release signing key

`bunyip-db.pub` is the Ed25519 public key that signs the daily `db-latest`
bundle. Pin this copy (from the repository), then `bunyip pull --pubkey
bunyip-db.pub`.

Setting it up (the maintainer, once):

```bash
make keygen KEY=bunyip-db.key PUB=keys/bunyip-db.pub   # keep bunyip-db.key off the repo
gh secret set BUNYIP_SIGNING_KEY < bunyip-db.key
git add keys/bunyip-db.pub && git commit -m "keys: release signing public key"
```

Until the public key is committed and the secret is set, the daily bundle is
published unsigned, and `pull --pubkey` will refuse it.
