# Changelog

## 0.4.0 (2026-12-18)

### Added

- Server-side Apple App Attest verification for attestations, assertions, and fraud receipts.
- Pinned Apple certificate roots, bounded CBOR/ASN.1 parsing, atomic persistence guidance, and receipt refresh support.
- Positive Apple test-vector coverage, negative verification tests, and mocked receipt-refresh tests.
- Enforce a 16-byte minimum challenge and check the extension flag by default. Document the explicit compatibility settings for Apple's published example.

## 0.3.1 (2026-12-18)

### Security

- Raise the minimum Req, JOSE, Mint and HPAX versions to exclude releases with known advisories.

## 0.3.0 (2026-06-10)

### Changed
- JWTs are now always signed locally with JOSE, regardless of `token_ttl_seconds`.
  Previously a TTL of exactly 3600 used the `apple` package's token builder.
- Removed the `apple` dependency.
- Narrowed token-generation `rescue` to expected error types so programmer errors propagate.

## 0.2.0 (2026-06-09)

- Coordinated version bump across all packages; added missing documentation

## 0.1.0 (2025-04-13)

- Initial release
- DeviceCheck API client
- Token validation and bit management
