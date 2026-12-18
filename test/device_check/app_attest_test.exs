defmodule DeviceCheck.AppAttestTest do
  use ExUnit.Case, async: true

  alias CBOR, as: Cbor
  alias DeviceCheck.AppAttest
  alias DeviceCheck.AppAttest.Attestation
  alias DeviceCheck.AppAttest.CBOR, as: SafeCBOR
  alias DeviceCheck.AppAttest.ReceiptVerifier
  alias Elixir.CBOR.Tag

  @app_id "1234567890.com.example.myapp"
  @key_id "zgSY9YSD+7TaDXssY6WlOPVS1K3Lmk+pFhlcSWE+ZV0="
  @challenge "example_server_challenge"
  @now ~U[2026-04-21 18:14:00Z]

  test "verifies Apple's published production attestation and receipt vector" do
    assert {:ok, attestation} = verify_vector()

    assert attestation.key_id == @key_id
    assert attestation.app_id == @app_id
    assert attestation.environment == :production
    assert attestation.validation_category == 1
    assert attestation.bundle_version == "1"
    assert attestation.counter == 0
    assert attestation.receipt_info.receipt_type == "ATTEST"
    assert attestation.receipt_info.client_hash == @challenge
  end

  test "uses the documented SHA256 challenge mode and does not fall back to Apple's inconsistent vector" do
    assert {:error, :attestation_nonce_mismatch} =
             verify_vector(challenge_hash_mode: :sha256)
  end

  test "rejects an invalid key identifier, app identity, environment, challenge, and bundle version" do
    attestation = attestation_object()

    assert {:error, :invalid_key_id} =
             AppAttest.verify_attestation(attestation, "not-base64", @challenge, vector_options())

    assert {:error, :invalid_key_id} =
             AppAttest.verify_attestation(
               attestation,
               String.trim_trailing(@key_id, "="),
               @challenge,
               vector_options()
             )

    assert {:error, :rp_id_hash_mismatch} =
             AppAttest.verify_attestation(
               attestation,
               @key_id,
               @challenge,
               vector_options(app_id: "1234567890.com.example.other")
             )

    assert {:error, :app_attest_environment_mismatch} =
             AppAttest.verify_attestation(
               attestation,
               @key_id,
               @challenge,
               vector_options(environment: :development)
             )

    assert {:error, :attestation_nonce_mismatch} =
             AppAttest.verify_attestation(
               attestation,
               @key_id,
               "wrong test challenge",
               vector_options()
             )

    assert {:error, :bundle_version_not_allowed} =
             AppAttest.verify_attestation(
               attestation,
               @key_id,
               @challenge,
               vector_options(allowed_bundle_versions: ["2"])
             )
  end

  test "historical verification still enforces certificate validity and never accepts a custom root" do
    assert {:error, {:invalid_certificate_chain, _}} =
             verify_vector(now: ~U[2020-01-01 00:00:00Z])

    assert {:error, :invalid_verification_options} = verify_vector(root_der: <<1>>)
    assert {:ok, attestation} = verify_vector()
    refute inspect(attestation.receipt_info) =~ "attributes:"
    refute inspect(attestation) =~ "receipt:"
  end

  test "rejects a receipt whose signed bytes have been changed" do
    object = decode_attestation()
    statement = object["attStmt"]
    receipt = bytes!(statement["receipt"])
    <<prefix::binary-size(byte_size(^receipt) - 1), last>> = receipt

    tampered =
      object
      |> Map.put(
        "attStmt",
        Map.put(statement, "receipt", %Tag{
          tag: :bytes,
          value: prefix <> <<Bitwise.bxor(last, 1)>>
        })
      )
      |> Cbor.encode()

    assert {:error, _reason} =
             AppAttest.verify_attestation(tampered, @key_id, @challenge, vector_options())
  end

  test "independently verifies the attestation receipt and binds its client hash when requested" do
    assert {:ok, attestation} = verify_vector()
    receipt = attestation.receipt

    assert {:ok, verified} =
             AppAttest.verify_receipt(receipt,
               app_id: @app_id,
               public_key: attestation.public_key,
               expected_type: "ATTEST",
               expected_client_hash: @challenge,
               now: @now
             )

    assert verified.attested_public_key == attestation.public_key
    assert verified.client_hash == @challenge

    assert {:error, :receipt_client_hash_mismatch} =
             AppAttest.verify_receipt(receipt,
               app_id: @app_id,
               public_key: attestation.public_key,
               expected_type: "ATTEST",
               expected_client_hash: "different challenge",
               now: @now
             )

    assert {:error, :receipt_app_id_mismatch} =
             AppAttest.verify_receipt(receipt,
               app_id: "1234567890.com.example.other",
               public_key: attestation.public_key,
               expected_type: "ATTEST",
               now: @now
             )

    {other_public_key, _private_key} = :crypto.generate_key(:ecdh, :secp256r1)

    assert {:error, :receipt_public_key_mismatch} =
             AppAttest.verify_receipt(receipt,
               app_id: @app_id,
               public_key: other_public_key,
               expected_type: "ATTEST",
               now: @now
             )

    assert {:error, :receipt_creation_time_invalid} =
             AppAttest.verify_receipt(receipt,
               app_id: @app_id,
               public_key: attestation.public_key,
               expected_type: "ATTEST",
               now: ~U[2026-04-21 18:20:00Z]
             )
  end

  test "parses refreshed receipt risk fields and requires a metric for RECEIPT type" do
    assert {:ok, attestation} = verify_vector()

    refreshed_attributes =
      attestation.receipt_info.attributes
      |> Map.merge(%{
        6 => "RECEIPT",
        17 => "5",
        19 => "2026-07-20T18:13:12.153Z",
        21 => "2026-08-20T18:13:12.153Z"
      })

    assert {:ok, receipt} =
             ReceiptVerifier.decode_attributes(
               refreshed_attributes,
               @app_id,
               attestation.public_key,
               "RECEIPT",
               @challenge
             )

    assert receipt.receipt_type == "RECEIPT"
    assert receipt.risk_metric == 5
    assert receipt.not_before == ~U[2026-07-20 18:13:12.153Z]
    assert receipt.expires_at == ~U[2026-08-20 18:13:12.153Z]

    assert {:error, :missing_receipt_risk_metric} =
             ReceiptVerifier.decode_attributes(
               Map.delete(refreshed_attributes, 17),
               @app_id,
               attestation.public_key,
               "RECEIPT",
               @challenge
             )

    assert {:error, :missing_receipt_validity_window} =
             ReceiptVerifier.decode_attributes(
               Map.delete(refreshed_attributes, 19),
               @app_id,
               attestation.public_key,
               "RECEIPT",
               @challenge
             )
  end

  test "verifies a signed assertion and rejects replayed counters and altered signatures" do
    {attestation, assertion, client_data, challenge, _private_key} = signed_assertion(3)

    assert {:ok, %{counter: 3, validation_category: 1, bundle_version: "1"}} =
             AppAttest.verify_assertion(assertion, client_data, attestation, challenge, 2,
               allowed_bundle_versions: ["1"]
             )

    assert {:error, :assertion_counter_replayed} =
             AppAttest.verify_assertion(assertion, client_data, attestation, challenge, 3,
               allowed_bundle_versions: ["1"]
             )

    assert {:error, :client_data_challenge_mismatch} =
             AppAttest.verify_assertion(
               assertion,
               client_data,
               attestation,
               "other test challenge",
               2,
               allowed_bundle_versions: ["1"]
             )

    tampered = flip_assertion_signature(assertion)

    assert {:error, :invalid_assertion_signature} =
             AppAttest.verify_assertion(tampered, client_data, attestation, challenge, 2,
               allowed_bundle_versions: ["1"]
             )
  end

  test "signed assertions enforce the persisted counter, app ID and environment" do
    {key, assertion, data, challenge, _} = signed_assertion(5)
    stored = %{key | environment: :development, counter: 5}

    check = fn record, opts ->
      AppAttest.verify_assertion(
        assertion,
        data,
        record,
        challenge,
        0,
        [allowed_bundle_versions: ["1"]] ++ opts
      )
    end

    assert {:error, :assertion_counter_replayed} = check.(stored, [])
    assert {:error, :app_attest_environment_mismatch} = check.(stored, environment: :production)
    assert {:error, :rp_id_hash_mismatch} = check.(stored, app_id: "another.app")

    assert {:error, :invalid_verification_options} =
             check.(stored, allowed_validaton_categories: [4])
  end

  test "checks both assertion field names and rejects ambiguous category values" do
    fields = %{"validationCategory" => 4, "bundleVersion" => "1"}

    verify = fn extensions ->
      {key, assertion, data, challenge, _} = signed_assertion(5, extensions)

      AppAttest.verify_assertion(assertion, data, key, challenge, 4,
        allowed_bundle_versions: ["1"],
        allowed_validation_categories: [4]
      )
    end

    assert {:ok, %{counter: 5, validation_category: 4}} = verify.(fields)
    assert {:error, :invalid_validation_category} = verify.(%{fields | "validationCategory" => 3})

    assert {:error, :invalid_app_attest_extensions} =
             verify.(Map.put(fields, "apple_validation_category_01", 3))
  end

  test "requires ED for extension data unless explicitly accepting the Apple sample format" do
    strict = Keyword.delete(vector_options(), :allow_unflagged_extensions)

    assert {:error, :invalid_authenticator_flags} =
             AppAttest.verify_attestation(attestation_object(), @key_id, @challenge, strict)

    {key, assertion, data, challenge, _} = signed_assertion(5, nil, 0)
    opts = [allowed_bundle_versions: ["1"]]

    assert {:error, :invalid_authenticator_flags} =
             AppAttest.verify_assertion(assertion, data, key, challenge, 4, opts)

    assert {:ok, %{counter: 5}} =
             AppAttest.verify_assertion(
               assertion,
               data,
               key,
               challenge,
               4,
               [allow_unflagged_extensions: true] ++ opts
             )

    assert {:error, :bundle_version_not_allowed} =
             AppAttest.verify_assertion(assertion, data, key, challenge, 4,
               allow_unflagged_extensions: true,
               allowed_bundle_versions: ["2"]
             )
  end

  test "rejects short challenges for both attestation and assertion" do
    short = :binary.copy("a", 15)

    assert {:error, :invalid_verification_options} =
             AppAttest.verify_attestation(attestation_object(), @key_id, short, vector_options())

    {key, assertion, data, _, _} = signed_assertion(5)

    assert {:error, :invalid_client_data} =
             AppAttest.verify_assertion(assertion, data, key, short, 4,
               allowed_bundle_versions: ["1"]
             )
  end

  test "rejects truncated and oversized attestation input" do
    object = attestation_object()

    assert {:error, :invalid_cbor} =
             AppAttest.verify_attestation(
               binary_part(object, 0, byte_size(object) - 1),
               @key_id,
               @challenge,
               vector_options()
             )

    assert {:error, :attestation_object_too_large} =
             AppAttest.verify_attestation(
               :binary.copy(<<0>>, 131_073),
               @key_id,
               @challenge,
               vector_options()
             )
  end

  defp verify_vector(extra_options \\ []) do
    AppAttest.verify_attestation(
      attestation_object(),
      @key_id,
      @challenge,
      vector_options(extra_options)
    )
  end

  defp vector_options(extra_options \\ []) do
    [
      app_id: @app_id,
      environment: :production,
      challenge_hash_mode: :raw,
      allow_unflagged_extensions: true,
      allowed_bundle_versions: ["1"],
      now: @now
    ]
    |> Keyword.merge(extra_options)
  end

  defp attestation_object do
    "test/fixtures/apple_attestation_object.b64"
    |> File.read!()
    |> String.trim()
    |> Base.decode64!()
  end

  defp decode_attestation do
    attestation_object() |> SafeCBOR.decode_exact() |> elem(1)
  end

  defp bytes!(%Tag{tag: :bytes, value: value}), do: value

  defp signed_assertion(counter, extra_fields \\ nil, flags \\ 0x80) do
    app_id = @app_id
    challenge = "login-challenge-#{counter}"
    client_data = Jason.encode!(%{"challenge" => challenge, "operation" => "login"})
    {public_key, private_key} = :crypto.generate_key(:ecdh, :secp256r1)

    extensions =
      extra_fields ||
        %{
          "apple_validation_category_01" => %Tag{tag: :bytes, value: <<1::unsigned-little-32>>},
          "apple_bundle_version_01" => "1"
        }

    authenticator_data =
      :crypto.hash(:sha256, app_id) <>
        <<flags, counter::unsigned-big-32>> <> Cbor.encode(extensions)

    signed_data = authenticator_data <> :crypto.hash(:sha256, client_data)
    signature = :crypto.sign(:ecdsa, :sha256, signed_data, [private_key, :secp256r1])

    assertion =
      Cbor.encode(%{
        "authenticatorData" => %Tag{tag: :bytes, value: authenticator_data},
        "signature" => %Tag{tag: :bytes, value: signature}
      })

    attestation = %Attestation{key_id: "test-key", app_id: app_id, public_key: public_key}
    {attestation, assertion, client_data, challenge, private_key}
  end

  defp flip_assertion_signature(assertion) do
    {:ok, object} = SafeCBOR.decode_exact(assertion)
    %Tag{value: <<first, rest::binary>>} = object["signature"]
    signature = %Tag{tag: :bytes, value: <<Bitwise.bxor(first, 1), rest::binary>>}
    assertion = Map.put(object, "signature", signature)
    Cbor.encode(assertion)
  end
end
