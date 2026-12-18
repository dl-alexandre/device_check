defmodule DeviceCheck.AppAttest.Attestation do
  @moduledoc """
  Verified App Attest key metadata returned by `DeviceCheck.AppAttest.verify_attestation/4`.

  Persist this record with the caller's account/device association. The `receipt`
  is retained as raw DER so the caller can refresh it with Apple later.
  """

  @derive {Inspect, except: [:receipt, :receipt_info, :public_key]}
  defstruct [
    :key_id,
    :app_id,
    :environment,
    :public_key,
    :receipt,
    :receipt_info,
    :validation_category,
    :bundle_version,
    counter: 0
  ]

  @type t :: %__MODULE__{
          key_id: String.t(),
          app_id: String.t(),
          environment: :development | :production,
          public_key: binary(),
          receipt: binary(),
          receipt_info: DeviceCheck.AppAttest.Receipt.t(),
          validation_category: non_neg_integer(),
          bundle_version: String.t(),
          counter: non_neg_integer()
        }
end

defmodule DeviceCheck.AppAttest do
  @moduledoc """
  Verify Apple App Attest attestations and assertions on a server.

  Verification is stateless: the caller owns the one-time challenge store,
  device/key association, environment separation, and assertion counter. The
  verifier pins Apple's published certificate roots and never accepts a caller
  supplied trust root. App Attest attestation extensions and receipts are
  checked against server-provided app identity, environment, challenge, and
  allowlists.

  Both verification paths require the authenticator extension flag by default.
  Set `:allow_unflagged_extensions` only for Apple data like the published
  sample that contains the extension map with the flag unset. The extensions
  must still be present, signed, and valid. Challenges must be 16–4,096 bytes.

  See the README for integration examples and the transaction requirements for
  consuming challenges and persisting assertion counters.
  """

  alias DeviceCheck.{AppAttest, Token}
  alias DeviceCheck.AppAttest.{Attestation, CBOR, Certificate, ReceiptVerifier}
  alias Elixir.CBOR.Tag, as: CborTag

  @max_attestation_size 131_072
  @max_assertion_size 65_536
  @max_client_data_size 65_536
  @challenge_sizes 16..4_096
  @max_certificate_size 16_384
  @max_receipt_size 65_536
  @category_key "apple_validation_category_01"
  @bundle_version_key "apple_bundle_version_01"
  @development_aaguid "appattestdevelop"
  @production_aaguid "appattest" <> <<0::56>>
  @default_categories [1, 2, 3, 4, 5, 6]
  @app_options [
    :allow_unflagged_extensions,
    :app_id,
    :environment,
    :allowed_bundle_versions,
    :allowed_validation_categories
  ]
  @attestation_options @app_options ++ [:challenge_hash_mode, :now, :platform]
  @assertion_options @app_options ++ [:challenge_field]
  @receipt_options [:app_id, :public_key, :expected_type, :expected_client_hash, :now]

  @doc """
  Verify a CBOR App Attest attestation object.

  `key_id` is the Base64 key identifier returned by `DCAppAttestService` and
  `challenge` is the exact one-time binary challenge issued by your server (16 to 4,096 bytes).

  Required options are `:app_id` (`"TEAMID.bundle.identifier"`),
  `:environment` (`:development` or `:production`), and a nonempty
  `:allowed_bundle_versions` list of build strings. `:platform` defaults to
  `:ios`; use `:macos` to enforce Apple's macOS access-control extension check.
  `:challenge_hash_mode` defaults to `:sha256`, matching Apple's validation
  steps. The published Apple test vector uses `:raw`; select it only when the
  client passes the raw server challenge as `clientDataHash` to `attestKey`.
  Apple’s current guide's prose and sample vector disagree on this input; the
  verifier never retries with a second interpretation. `:now` is available for
  deterministic historical tests; omit it in production to use the server clock.
  """
  @spec verify_attestation(binary(), String.t(), binary(), keyword()) ::
          {:ok, Attestation.t()} | {:error, term()}
  def verify_attestation(attestation_object, key_id, challenge, opts \\ [])

  def verify_attestation(attestation_object, key_id, challenge, opts)
      when is_binary(attestation_object) and is_binary(key_id) and is_binary(challenge) and
             is_list(opts) do
    app_id = Keyword.get(opts, :app_id)
    environment = Keyword.get(opts, :environment)
    platform = Keyword.get(opts, :platform, :ios)
    now = Keyword.get(opts, :now, DateTime.utc_now())

    with :ok <- known_options(opts, @attestation_options),
         :ok <- validate_common(app_id, environment, challenge, now),
         true <- platform in [:ios, :macos] || {:error, :invalid_platform},
         true <-
           byte_size(attestation_object) in 1..@max_attestation_size ||
             {:error, :attestation_object_too_large},
         {:ok, key_id_bytes} <- decode_key_id(key_id),
         {:ok, object} <- CBOR.decode_exact(attestation_object, max_bytes: @max_attestation_size),
         {:ok, auth_data, att_stmt} <- attestation_fields(object),
         {:ok, x5c} <- decode_x5c(Map.get(att_stmt, "x5c")),
         {:ok, leaf_der, intermediate_der} <- attestation_chain(x5c),
         :ok <- Certificate.verify_chain(:attestation, [intermediate_der, leaf_der], now),
         {:ok, public_key} <- Certificate.public_key_point(leaf_der),
         {:ok, parsed_auth_data} <-
           parse_attestation_auth_data(
             auth_data,
             public_key,
             app_id,
             key_id_bytes,
             environment,
             opts
           ),
         {:ok, challenge_hash} <- attestation_challenge_hash(challenge, opts),
         nonce <- :crypto.hash(:sha256, auth_data <> challenge_hash),
         :ok <- Certificate.verify_attestation_extensions(leaf_der, nonce, platform),
         {:ok, receipt} <- receipt_from_statement(att_stmt),
         true <- byte_size(receipt) <= @max_receipt_size || {:error, :receipt_too_large},
         {:ok, receipt_info} <-
           ReceiptVerifier.verify(receipt,
             app_id: app_id,
             public_key: public_key,
             expected_client_hash: challenge_hash,
             expected_type: "ATTEST",
             now: now
           ) do
      {:ok,
       %Attestation{
         key_id: key_id,
         app_id: app_id,
         environment: environment,
         public_key: public_key,
         receipt: receipt,
         receipt_info: receipt_info,
         validation_category: parsed_auth_data.validation_category,
         bundle_version: parsed_auth_data.bundle_version,
         counter: 0
       }}
    end
  rescue
    _ -> {:error, :invalid_attestation}
  end

  def verify_attestation(_, _, _, _), do: {:error, :invalid_attestation}

  @doc """
  Verify an App Attest assertion against a previously verified key record.

  `client_data` must be the exact binary signed by the client and must decode
  as a JSON object with a top-level `"challenge"` string. The value is checked
  against the server's one-time `challenge` before the signature is accepted.
  `previous_counter` is the last counter committed for this key. Supply the
  permitted builds in `:allowed_bundle_versions` and optionally constrain
  `:app_id` and `:environment` to the server's current policy.
  """
  @spec verify_assertion(
          binary(),
          binary(),
          Attestation.t(),
          binary(),
          non_neg_integer(),
          keyword()
        ) ::
          {:ok, map()} | {:error, term()}
  def verify_assertion(
        assertion_object,
        client_data,
        attestation,
        challenge,
        previous_counter,
        opts \\ []
      )

  def verify_assertion(
        assertion_object,
        client_data,
        %Attestation{} = attestation,
        challenge,
        previous_counter,
        opts
      )
      when is_binary(assertion_object) and is_binary(client_data) and is_binary(challenge) and
             is_integer(previous_counter) and previous_counter >= 0 and
             previous_counter <= 0xFFFFFFFF and
             is_list(opts) do
    with :ok <- known_options(opts, @assertion_options),
         :ok <- check_stored_identity(attestation, opts),
         :ok <- validate_client_data(client_data, challenge, opts),
         true <-
           byte_size(assertion_object) in 1..@max_assertion_size ||
             {:error, :assertion_object_too_large},
         {:ok, object} <- CBOR.decode_exact(assertion_object),
         {:ok, authenticator_data, signature} <- assertion_fields(object),
         {:ok, parsed_auth_data} <-
           parse_assertion_auth_data(authenticator_data, attestation.app_id, opts),
         true <-
           parsed_auth_data.counter > max(previous_counter, attestation.counter) ||
             {:error, :assertion_counter_replayed},
         signed_data <- authenticator_data <> :crypto.hash(:sha256, client_data),
         true <-
           verify_es256(signed_data, signature, attestation.public_key) ||
             {:error, :invalid_assertion_signature} do
      {:ok,
       %{
         counter: parsed_auth_data.counter,
         validation_category: parsed_auth_data.validation_category,
         bundle_version: parsed_auth_data.bundle_version
       }}
    else
      {:error, _} = error -> error
      _ -> {:error, :invalid_assertion}
    end
  rescue
    _ -> {:error, :invalid_assertion}
  end

  def verify_assertion(_, _, _, _, _, _), do: {:error, :invalid_assertion}

  @doc """
  Independently verify an App Attest receipt or a refreshed receipt.

  Required options: `:app_id` and `:public_key` (the 65-byte uncompressed P-256
  point stored after attestation). `:expected_type` defaults to `"ATTEST"`; use
  `"RECEIPT"` for a refreshed receipt. Receipt creation time must be within five
  minutes of `:now`.
  Optionally pass `:expected_client_hash` to bind field 4 to the exact bytes the
  client supplied as `clientDataHash` (normally `SHA256(challenge)`). Omit `:now`
  in production so the verifier uses the server clock.
  """
  @spec verify_receipt(binary(), keyword()) :: {:ok, AppAttest.Receipt.t()} | {:error, term()}
  def verify_receipt(receipt, opts) when is_binary(receipt) and is_list(opts) do
    with :ok <- known_options(opts, @receipt_options) do
      ReceiptVerifier.verify(receipt, opts)
    end
  end

  def verify_receipt(_, _), do: {:error, :invalid_receipt}

  @doc """
  Request a refreshed fraud receipt from Apple's App Attest service.

  The response is returned as raw DER. Pass it to `verify_receipt/2` before
  using its metric. `:environment` selects one of Apple's fixed development or
  production hosts; arbitrary host/root overrides are not accepted. For mocked
  tests, `:req_options` may contain a Req `:plug`.
  """
  @spec refresh_receipt(binary(), keyword()) :: {:ok, binary()} | {:error, term()}
  def refresh_receipt(receipt, opts \\ [])

  def refresh_receipt(receipt, opts) when is_binary(receipt) and is_list(opts) do
    environment = Keyword.get(opts, :environment)
    req_options = Keyword.get(opts, :req_options, [])

    with true <- byte_size(receipt) in 1..@max_receipt_size || {:error, :receipt_too_large},
         :ok <- validate_req_options(req_options),
         {:ok, base_url} <- receipt_base_url(environment),
         {:ok, jwt} <- Token.generate_jwt(opts),
         {:ok, response} <- request_receipt_refresh(base_url, receipt, jwt, req_options),
         {:ok, refreshed} <- decode_refreshed_receipt(response) do
      {:ok, refreshed}
    else
      {:error, _} = error -> error
      false -> {:error, :receipt_too_large}
      _ -> {:error, :receipt_refresh_failed}
    end
  end

  def refresh_receipt(_, _), do: {:error, :invalid_receipt}

  defp known_options(opts, keys) do
    if Keyword.keyword?(opts) and Keyword.keys(opts) -- keys == [],
      do: :ok,
      else: {:error, :invalid_verification_options}
  end

  defp check_stored_identity(attestation, opts) do
    cond do
      Keyword.get(opts, :app_id, attestation.app_id) != attestation.app_id ->
        {:error, :rp_id_hash_mismatch}

      Keyword.get(opts, :environment, attestation.environment) != attestation.environment ->
        {:error, :app_attest_environment_mismatch}

      not is_integer(attestation.counter) or attestation.counter not in 0..0xFFFFFFFF ->
        {:error, :invalid_assertion_counter}

      true ->
        :ok
    end
  end

  defp validate_common(app_id, environment, challenge, %DateTime{})
       when is_binary(app_id) and byte_size(app_id) in 3..255 and is_binary(challenge) and
              byte_size(challenge) in @challenge_sizes and
              environment in [:development, :production] do
    if String.valid?(app_id) and String.contains?(app_id, "."),
      do: :ok,
      else: {:error, :invalid_app_id}
  end

  defp validate_common(_, _, _, _), do: {:error, :invalid_verification_options}

  defp validate_req_options(options) when is_list(options) do
    if length(options) <= 1 and Keyword.keyword?(options) and
         Enum.all?(options, fn {key, _value} -> key == :plug end),
       do: :ok,
       else: {:error, :invalid_req_options}
  end

  defp validate_req_options(_), do: {:error, :invalid_req_options}

  defp attestation_challenge_hash(challenge, opts) do
    case Keyword.get(opts, :challenge_hash_mode, :sha256) do
      :sha256 -> {:ok, :crypto.hash(:sha256, challenge)}
      :raw -> {:ok, challenge}
      _ -> {:error, :invalid_challenge_hash_mode}
    end
  end

  defp attestation_fields(
         %{"fmt" => "apple-appattest", "authData" => auth_data_tag, "attStmt" => att_stmt} =
           object
       )
       when map_size(object) == 3 and is_map(att_stmt) do
    with {:ok, auth_data} <- CBOR.bytes(auth_data_tag),
         true <- byte_size(auth_data) in 37..65_536 || {:error, :invalid_authenticator_data},
         true <-
           Map.keys(att_stmt) |> Enum.sort() == ["receipt", "x5c"] ||
             {:error, :invalid_attestation_statement} do
      {:ok, auth_data, att_stmt}
    else
      {:error, _} = error -> error
    end
  end

  defp attestation_fields(_), do: {:error, :invalid_attestation_format}

  defp decode_x5c(certificates) when is_list(certificates) and length(certificates) in 2..3 do
    Enum.reduce_while(certificates, {:ok, []}, fn certificate, {:ok, acc} ->
      with {:ok, der} <- CBOR.bytes(certificate),
           true <- byte_size(der) in 1..@max_certificate_size do
        {:cont, {:ok, [der | acc]}}
      else
        _ -> {:halt, {:error, :invalid_attestation_certificate}}
      end
    end)
    |> case do
      {:ok, reversed} -> {:ok, Enum.reverse(reversed)}
      {:error, _} = error -> error
    end
  end

  defp decode_x5c(_), do: {:error, :invalid_attestation_certificate_chain}

  defp attestation_chain([leaf_der, intermediate_der]), do: {:ok, leaf_der, intermediate_der}

  defp attestation_chain([leaf_der, intermediate_der, root_der]) do
    with {:ok, pinned_root} <- Certificate.pinned_root(:attestation),
         true <-
           Certificate.equal?(root_der, pinned_root) || {:error, :untrusted_attestation_root} do
      {:ok, leaf_der, intermediate_der}
    else
      {:error, _} = error -> error
    end
  end

  defp decode_key_id(key_id) when byte_size(key_id) <= 64 do
    case Base.decode64(key_id) do
      {:ok, bytes} when byte_size(bytes) == 32 ->
        if Base.encode64(bytes) == key_id, do: {:ok, bytes}, else: {:error, :invalid_key_id}

      _ ->
        {:error, :invalid_key_id}
    end
  end

  defp decode_key_id(_), do: {:error, :invalid_key_id}

  defp parse_attestation_auth_data(
         <<rp_id_hash::binary-size(32), flags, counter::unsigned-big-32, aaguid::binary-size(16),
           credential_id_length::unsigned-big-16, tail::binary>>,
         public_key,
         app_id,
         key_id,
         environment,
         opts
       ) do
    with true <-
           flags_valid?(flags, :attestation, opts) ||
             {:error, :invalid_authenticator_flags},
         true <- counter == 0 || {:error, :invalid_attestation_counter},
         true <-
           aaguid == expected_aaguid(environment) || {:error, :app_attest_environment_mismatch},
         true <-
           (credential_id_length == 32 and byte_size(tail) >= credential_id_length) ||
             {:error, :invalid_credential_id},
         <<credential_id::binary-size(^credential_id_length), cose_data::binary>> <- tail,
         true <- Certificate.equal?(credential_id, key_id) || {:error, :credential_id_mismatch},
         true <-
           Certificate.equal?(:crypto.hash(:sha256, public_key), key_id) ||
             {:error, :key_id_mismatch},
         true <-
           Certificate.equal?(:crypto.hash(:sha256, app_id), rp_id_hash) ||
             {:error, :rp_id_hash_mismatch},
         {:ok, cose_key, extension_data} <- CBOR.decode_one(cose_data),
         {:ok, cose_public_key} <- cose_p256_key(cose_key),
         true <-
           Certificate.equal?(cose_public_key, public_key) ||
             {:error, :credential_public_key_mismatch},
         {:ok, extensions} <- CBOR.decode_exact(extension_data),
         {:ok, category, bundle_version} <- app_extensions(extensions, opts) do
      {:ok, %{validation_category: category, bundle_version: bundle_version}}
    else
      {:error, _} = error -> error
      _ -> {:error, :invalid_authenticator_data}
    end
  end

  defp parse_attestation_auth_data(_, _, _, _, _, _), do: {:error, :invalid_authenticator_data}

  defp parse_assertion_auth_data(
         <<rp_id_hash::binary-size(32), flags, counter::unsigned-big-32, extension_data::binary>>,
         app_id,
         opts
       ) do
    with true <-
           flags_valid?(flags, :assertion, opts) ||
             {:error, :invalid_authenticator_flags},
         true <- counter > 0 || {:error, :invalid_assertion_counter},
         true <-
           Certificate.equal?(:crypto.hash(:sha256, app_id), rp_id_hash) ||
             {:error, :rp_id_hash_mismatch},
         {:ok, extensions} <- CBOR.decode_exact(extension_data),
         {:ok, category, bundle_version} <- assertion_extensions(extensions, opts) do
      {:ok, %{counter: counter, validation_category: category, bundle_version: bundle_version}}
    else
      {:error, _} = error -> error
      _ -> {:error, :invalid_authenticator_data}
    end
  end

  defp parse_assertion_auth_data(_, _, _), do: {:error, :invalid_authenticator_data}

  # Apple names the assertion fields separately from the attestation fields.
  # Accept either complete pair, rejecting conflicting or mixed representations.
  defp assertion_extensions(extensions, opts) when is_map(extensions) do
    case Map.take(extensions, [
           "validationCategory",
           "bundleVersion",
           @category_key,
           @bundle_version_key
         ]) do
      %{"validationCategory" => category, "bundleVersion" => version} = pair
      when map_size(pair) == 2 ->
        app_extensions(%{@category_key => category, @bundle_version_key => version}, opts)

      %{@category_key => _, @bundle_version_key => _} = pair when map_size(pair) == 2 ->
        app_extensions(pair, opts)

      _ ->
        {:error, :invalid_app_attest_extensions}
    end
  end

  defp assertion_extensions(_, _), do: {:error, :invalid_app_attest_extensions}

  defp cose_p256_key(cose_key) when is_map(cose_key) and map_size(cose_key) == 5 do
    with true <- cose_key[1] == 2 and cose_key[3] == -7 and cose_key[-1] == 1,
         {:ok, x} <- CBOR.bytes(cose_key[-2]),
         {:ok, y} <- CBOR.bytes(cose_key[-3]),
         true <- byte_size(x) == 32 and byte_size(y) == 32 do
      {:ok, <<4, x::binary, y::binary>>}
    else
      _ -> {:error, :invalid_cose_key}
    end
  end

  defp cose_p256_key(_), do: {:error, :invalid_cose_key}

  defp app_extensions(extensions, opts) when is_map(extensions) do
    encoded_category = Map.get(extensions, @category_key)
    bundle_version = Map.get(extensions, @bundle_version_key)

    with {:ok, category} <- decode_validation_category(encoded_category),
         true <-
           valid_validation_category?(category, opts) || {:error, :invalid_validation_category},
         true <-
           is_binary(bundle_version) and byte_size(bundle_version) in 1..64 and
             String.valid?(bundle_version),
         true <-
           allowed_bundle_version?(bundle_version, opts) || {:error, :bundle_version_not_allowed} do
      {:ok, category, bundle_version}
    else
      {:error, _} = error -> error
      _ -> {:error, :invalid_app_attest_extensions}
    end
  end

  defp app_extensions(_, _), do: {:error, :invalid_app_attest_extensions}

  defp valid_validation_category?(category, opts) when is_integer(category) do
    allowed = Keyword.get(opts, :allowed_validation_categories, @default_categories)
    is_list(allowed) and category in allowed and category in [10 | @default_categories]
  end

  defp decode_validation_category(%CborTag{tag: :bytes, value: <<category::unsigned-little-32>>}),
    do: {:ok, category}

  defp decode_validation_category(category) when is_integer(category), do: {:ok, category}
  defp decode_validation_category(_), do: {:error, :invalid_validation_category}

  defp allowed_bundle_version?(bundle_version, opts) do
    case Keyword.get(opts, :allowed_bundle_versions) do
      versions when is_list(versions) and versions != [] -> bundle_version in versions
      _ -> false
    end
  end

  defp flags_valid?(flags, kind, opts) do
    attested_data? = Bitwise.band(flags, 0x40) != 0
    extensions? = Bitwise.band(flags, 0x80) != 0

    Bitwise.band(flags, 0x22) == 0 and attested_data? == (kind == :attestation) and
      (extensions? or Keyword.get(opts, :allow_unflagged_extensions, false) === true)
  end

  defp expected_aaguid(:development), do: @development_aaguid
  defp expected_aaguid(:production), do: @production_aaguid

  defp receipt_from_statement(%{"receipt" => receipt}) do
    CBOR.bytes(receipt)
  end

  defp receipt_from_statement(_), do: {:error, :missing_attestation_receipt}

  defp assertion_fields(%{"authenticatorData" => auth_data, "signature" => signature} = object)
       when map_size(object) == 2 do
    with {:ok, authenticator_data} <- CBOR.bytes(auth_data),
         {:ok, signature} <- CBOR.bytes(signature),
         true <- byte_size(authenticator_data) in 37..65_536 and byte_size(signature) in 1..512 do
      {:ok, authenticator_data, signature}
    else
      _ -> {:error, :invalid_assertion_format}
    end
  end

  defp assertion_fields(_), do: {:error, :invalid_assertion_format}

  defp validate_client_data(client_data, challenge, opts)
       when byte_size(client_data) in 1..@max_client_data_size and
              byte_size(challenge) in @challenge_sizes do
    challenge_field = Keyword.get(opts, :challenge_field, "challenge")

    with true <- is_binary(challenge_field) and byte_size(challenge_field) in 1..64,
         {:ok, data} <- Jason.decode(client_data),
         true <- is_map(data),
         value when is_binary(value) <- Map.get(data, challenge_field),
         true <- Certificate.equal?(value, challenge) do
      :ok
    else
      _ -> {:error, :client_data_challenge_mismatch}
    end
  end

  defp validate_client_data(_, _, _), do: {:error, :invalid_client_data}

  defp verify_es256(signed_data, signature, public_key)
       when is_binary(public_key) and byte_size(public_key) == 65 do
    :crypto.verify(:ecdsa, :sha256, signed_data, signature, [public_key, :secp256r1])
  rescue
    _ -> false
  end

  defp verify_es256(_, _, _), do: false

  defp receipt_base_url(:development), do: {:ok, "https://data-development.appattest.apple.com"}
  defp receipt_base_url(:production), do: {:ok, "https://data.appattest.apple.com"}
  defp receipt_base_url(_), do: {:error, :invalid_app_attest_environment}

  defp request_receipt_refresh(base_url, receipt, jwt, req_options) do
    request = Req.new(req_options)

    Req.post(request,
      url: base_url <> "/v1/attestationData",
      headers: [
        {"accept", "application/octet-stream"},
        {"content-type", "application/octet-stream"},
        {"authorization", jwt}
      ],
      body: Base.encode64(receipt),
      compressed: false,
      retry: false,
      redirect: false,
      receive_timeout: 15_000,
      into: bounded_body_collector()
    )
  end

  defp bounded_body_collector do
    fn {:data, chunk}, {request, response} ->
      body = response.body || <<>>

      if is_binary(body) and byte_size(body) + byte_size(chunk) <= @max_receipt_size * 2 do
        {:cont, {request, %{response | body: body <> chunk}}}
      else
        {:halt, {request, %{response | body: :response_too_large}}}
      end
    end
  end

  defp decode_refreshed_receipt(%Req.Response{status: 200, body: body}) when is_binary(body) do
    with {:ok, decoded} <- Base.decode64(body),
         true <- byte_size(decoded) in 1..@max_receipt_size do
      {:ok, decoded}
    else
      _ -> {:error, :invalid_apple_receipt_response}
    end
  end

  defp decode_refreshed_receipt(%Req.Response{status: 200}),
    do: {:error, :invalid_apple_receipt_response}

  defp decode_refreshed_receipt(%Req.Response{status: status}),
    do: {:error, {:apple_receipt_http_error, status}}
end
