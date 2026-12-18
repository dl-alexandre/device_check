# DeviceCheck

Elixir client for [Apple DeviceCheck](https://developer.apple.com/documentation/devicecheck)
and server-side [App Attest](#server-side-app-attest).

- Verify App Attest attestations and signed assertions locally.
- Verify fraud assessment receipts and refresh them with Apple.
- Validate a `DCDevice` token and query or update its two fraud bits.

## Installation

Add to your `mix.exs`:

```elixir
defp deps do
  [
    {:device_check, "~> 0.4.0"}
  ]
end
```

## Configuration

```elixir
config :device_check,
  team_id: System.get_env("APPLE_TEAM_ID"),
  key_id: System.get_env("DEVICE_CHECK_KEY_ID"),
  private_key_path: System.get_env("DEVICE_CHECK_PRIVATE_KEY_PATH"),
  development: true
```

Supported options:

- `team_id` - Apple Developer Team ID
- `key_id` - DeviceCheck key ID
- `private_key` - inline `.p8` contents
- `private_key_path` - path to the `.p8` file
- `development` - `true` for `api.development.devicecheck.apple.com`
- `token_ttl_seconds` - defaults to `3600`

## Quick Start

```elixir
# Generate the JWT used for DeviceCheck requests
{:ok, token} = DeviceCheck.token()

# Validate a device token from the client app
{:ok, _} = DeviceCheck.validate_token(device_token)

# Query current bit state
{:ok, result} = DeviceCheck.query_bits(device_token)

# Update one or both bits
{:ok, _} = DeviceCheck.update_bits(device_token, bit0: true, bit1: false)
```

## Request Metadata

The client automatically generates:

- `transaction_id`
- `timestamp` in milliseconds

You can override them when needed:

```elixir
DeviceCheck.validate_token(device_token,
  transaction_id: "123e4567-e89b-12d3-a456-426614174000",
  timestamp: 1_700_000_000_000
)
```

## Server-Side App Attest

`DeviceCheck.AppAttest` follows Apple's
[server validation guide](https://developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server)
to verify App Attest attestations and assertions locally. Receipt refresh and
fraud metrics follow Apple's
[fraud assessment guide](https://developer.apple.com/documentation/devicecheck/assessing-fraud-risk).
The module also verifies App Attest fraud receipts and can refresh them with
Apple's development or production service. Existing `DCDevice` calls above
remain available.

The server must issue and remember a random, one-time challenge before asking
the app to attest a key or sign an assertion. The verifier accepts 16 to 4,096
bytes. Use at least 16 bytes of cryptographic randomness before any encoding.
A base64url-encoded 32-byte random value is convenient
because the same ASCII challenge can be embedded in assertion `clientData`:

```elixir
challenge = :crypto.strong_rand_bytes(32) |> Base.url_encode64(padding: false)
```

The app passes `SHA256(challenge)` as
`clientDataHash` to `DCAppAttestService.attestKey`. Send the resulting
attestation object and key identifier to the server, then verify them against
the exact challenge and an app identifier configured by the server:

```elixir
{:ok, attestation} =
  DeviceCheck.AppAttest.verify_attestation(attestation_object, key_id, challenge,
    app_id: "TEAMID1234.com.example.myapp",
    environment: :production,
    allowed_validation_categories: [4],
    allowed_bundle_versions: ["42"]
  )

# Persist the verified record with this user's device association.
```

The app identifier is the App ID prefix followed by a period and the bundle
identifier. Use the signing identifier for macOS. Keep development and
production keys separate. For macOS, pass `platform: :macos`; verification then
requires Apple's documented access-control extension value.

Both verification functions require a nonempty `:allowed_bundle_versions` list.
Use your actual build numbers as strings. The examples accept only category
`4` (App Store distribution). By default the verifier accepts categories 1
through 6. Category 10 requires explicit opt-in. Choose categories appropriate
for the distribution channels you support, following
[Apple's validation categories](https://developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server).

For subsequent sensitive requests, have the app build `clientData` containing
the outstanding challenge, hash that exact byte string for
`generateAssertion`, and send both `clientData` and the assertion to the
server:

```elixir
{:ok, %{counter: next_counter}} =
  DeviceCheck.AppAttest.verify_assertion(
    assertion_object,
    client_data,
    stored_attestation,
    challenge,
    stored_attestation.counter,
    app_id: "TEAMID1234.com.example.myapp",
    environment: :production,
    allowed_validation_categories: [4],
    allowed_bundle_versions: ["42"]
  )

# Atomically consume the challenge and store next_counter before accepting the request.
```

The signed `client_data` must be the original JSON bytes. Include a string
`challenge` and bind the action and parameters to the request you intend to
authorize. Verify those fields on the server before acting. Keep verification
options under server control. The incoming counter must exceed both the stored
record's counter and the previous counter argument.

The verifier has no persistence layer. Store the public key, original receipt,
environment, and latest assertion counter with the user/device association.
Do not associate one attested key with multiple users.

Perform challenge consumption and counter advancement in one database
transaction. Consume only an unexpired, unused challenge, and advance a counter
with a conditional update matching the previously stored counter. Abort if
either conditional update affects no row.

App Attest roots are bundled at pinned Apple certificate fingerprints. The
SHA-256 fingerprints of the DER certificates are:

- [Apple App Attestation Root CA](https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem): `1cb9823ba28ba6ad2d33a006941de2ae4f513ef1d4e831b9f7e0fa7b6242c932`
- [Apple Root CA G3](https://www.apple.com/certificateauthority/AppleRootCA-G3.cer): `63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179`

There is no option to add a caller-supplied trust root. CBOR, certificate,
assertion, receipt, challenge, and Apple response sizes are bounded.

### Receipt refresh

The attestation receipt is verified before it is returned. To refresh its fraud
metric, configure the same DeviceCheck-enabled team ID, key ID, and `.p8` private
key used for JWT signing:

```elixir
{:ok, refreshed_der} =
  DeviceCheck.AppAttest.refresh_receipt(attestation.receipt,
    team_id: "TEAMID1234",
    key_id: "DEVICEKEYID",
    private_key_path: "/secure/path/AuthKey_DEVICEKEYID.p8",
    environment: :production
  )

{:ok, receipt} =
  DeviceCheck.AppAttest.verify_receipt(refreshed_der,
    app_id: attestation.app_id,
    public_key: attestation.public_key,
    expected_type: "RECEIPT"
  )

receipt.risk_metric
```

`refresh_receipt/2` returns decoded DER but does not trust it; call
`verify_receipt/2` before using a refreshed metric. Pass `expected_client_hash`
to `verify_receipt/2` when your server has retained the exact bytes the client
passed as `clientDataHash` and wants to bind the receipt to them (normally
`SHA256(challenge)`). Apple may return `304` when a refresh is too early; use
receipt fields `not_before` and `expires_at` to schedule refreshes. The JWT is
sent as the raw `Authorization` value, and the request body is Base64 receipt
data. A non-200 response returns `{:error, {:apple_receipt_http_error, status}}`
without exposing the upstream body.

For a refreshed `RECEIPT`, verification requires the risk metric and both
refresh-window dates. For the initial `ATTEST` receipt, only the fields Apple
provides in that receipt are required.

### Apple test-vector note

Apple's current validation guide says to hash the one-time challenge before
appending it to `authData`, and the default verifier follows that procedure.
The [published sample](https://developer.apple.com/documentation/devicecheck/attestation-object-validation-guide)
produces a nonce and receipt client-hash that
match the raw `example_server_challenge` instead. Set
`challenge_hash_mode: :raw` only when the app actually passed the raw challenge
as `clientDataHash`; this option is needed to reproduce Apple's sample vector.
The verifier never silently tries both interpretations.

App Attest requires signed extension data for the validation category and build
number. Both verifiers require the WebAuthn extension data flag by default.
Apple's example has flag byte `0x40` with extension data present. To reproduce
it, also set `allow_unflagged_extensions: true`. This only permits the missing
flag. Extension contents, app identity, signature, and policy checks still apply.
Enable this option only for a verified Apple client format that needs it.

Historical fixture tests
set `:now` to an instant during the sample's validity period. Omit this option
in production. Never take the server clock or verification policy from a client.

The receipt verifier supports Apple's published ECDSA/SHA-256 receipt format
without authenticated attributes and pins Apple Root CA G3. It does not perform
OCSP or CRL revocation checks. Refresh tests use a mocked HTTP transport; no live
Apple receipt refresh is claimed by this release.

## Live Testing

Run the included smoke test:

```bash
cd device_check
elixir test_live.exs
```

To exercise Apple’s live endpoints, set a real device token in `.env`:

```bash
export DEVICE_CHECK_TEST_DEVICE_TOKEN="base64-token-from-dcdevice"
```

## Notes

- `query_bits/2` returns `{:ok, :bit_state_not_found}` when Apple has no stored bit state yet.
- `update_bits/2` requires at least one of `bit0` or `bit1`.
- Device tokens come from the client app via `DCDevice`, not from this library.

## License

MIT
