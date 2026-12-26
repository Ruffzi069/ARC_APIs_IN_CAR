# OTA Command Quick Reference

The web OTA verifier is available under the **OTA Integrity** page. These commands let you inspect the same packages offline.

## Download the package and trusted public key

```bash
curl -OJ http://127.0.0.1:8000/api/ota/packages/valid-update/download
curl -OJ http://127.0.0.1:8000/api/ota/public-key
```

## Extract and inspect

```bash
mkdir -p ota-review
cd ota-review
unzip ../valid-update.arcota
ls -l
cat manifest.json
sha256sum firmware.bin
```

## Verify the signed manifest

```bash
openssl dgst -sha256 \
  -verify ../arc_ota_trusted_public.pem \
  -signature signature.sig \
  manifest.canonical.json
```

## Inspect all five training cases

Repeat with these package IDs using the OTA page or download route:

- `valid-update`
- `tampered-update`
- `wrong-target`
- `downgrade-update`
- `untrusted-signer`

Remember: signature verification and installation policy are distinct. The package can have a valid signature but still fail the firmware digest, target or anti-rollback policy.
