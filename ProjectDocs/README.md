# KSF Encryption (ksfraser/ksf-encryption)

## Purpose

Standalone, packagist-published two-layer encryption library consumed by both the
FrontAccounting advisor portal (`ksfii_FA_PRO`) and the WordPress customer portal
(`ksfii_WP_PRO`) via the shared `ksfraser/ksfii-pro` Business Logic package.

## Design (LUKS-style for database records)

- **Layer 1:** each record/field is encrypted with a random AES-256-CBC data key
- **Layer 2:** that data key is wrapped (RSA-OAEP 2048-bit) with each authorized
  recipient's public key, including the app-owner master (master-master) key so the
  owner can always decrypt in an emergency
- If a user has no wrapped data key for a field, they cannot decrypt it — access is
  granted solely by adding their wrapped key

## Namespace

`Ksfraser\Encryption\` (PSR-4, maps to `src/`)

## Packagist

`ksfraser/ksf-encryption`

## Platform wiring

- Pure OpenSSL — no database, no framework, no GPG dependency
- `KeyManagementInterface` is the stable contract; platforms implement it:
  - FA advisor portal: GPG-backed key management (delegates to `ksf_FA_GPG`)
  - WP customer portal: native OpenSSL key management
- DB persistence of wrapped keys lives in `ksfraser/ksfii-pro` (`DbConnectionInterface`)
