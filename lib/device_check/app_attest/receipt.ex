defmodule DeviceCheck.AppAttest.Receipt do
  @moduledoc """
  Verified metadata from an Apple App Attest fraud assessment receipt.

  The `attributes` map contains Apple's integer-keyed ASN.1 receipt fields as
  raw binaries. Use `risk_metric` only for the application's own risk policy.
  """

  @derive {Inspect, except: [:attested_public_key, :token, :client_hash, :attributes]}
  defstruct [
    :app_id,
    :attested_public_key,
    :client_hash,
    :token,
    :receipt_type,
    :created_at,
    :risk_metric,
    :not_before,
    :expires_at,
    :attributes
  ]

  @type t :: %__MODULE__{
          app_id: String.t(),
          attested_public_key: binary(),
          client_hash: binary(),
          token: binary(),
          receipt_type: String.t(),
          created_at: DateTime.t(),
          risk_metric: non_neg_integer() | nil,
          not_before: DateTime.t() | nil,
          expires_at: DateTime.t() | nil,
          attributes: %{optional(non_neg_integer()) => binary()}
        }
end

defmodule DeviceCheck.AppAttest.ReceiptVerifier do
  @moduledoc false

  alias DeviceCheck.AppAttest.{ASN1, Certificate, Receipt}

  @max_receipt_size 65_536
  @signed_data_oid {1, 2, 840, 113_549, 1, 7, 2}
  @data_oid {1, 2, 840, 113_549, 1, 7, 1}
  @sha256_oid {2, 16, 840, 1, 101, 3, 4, 2, 1}
  @ecdsa_sha256_oid {1, 2, 840, 10_045, 4, 3, 2}

  @doc false
  def verify(receipt_der, opts)
      when is_binary(receipt_der) and byte_size(receipt_der) <= @max_receipt_size do
    app_id = Keyword.get(opts, :app_id)
    expected_public_key = Keyword.get(opts, :public_key)
    expected_type = Keyword.get(opts, :expected_type, "ATTEST")
    expected_client_hash = Keyword.get(opts, :expected_client_hash)
    now = Keyword.get(opts, :now, DateTime.utc_now())

    with :ok <-
           validate_options(app_id, expected_public_key, expected_type, expected_client_hash, now),
         {:ok, content} <- verify_pkcs7(receipt_der, now),
         {:ok, attributes} <- ASN1.decode_receipt_attributes(content),
         {:ok, verified} <-
           decode_attributes(
             attributes,
             app_id,
             expected_public_key,
             expected_type,
             expected_client_hash
           ),
         :ok <- validate_creation_time(verified.created_at, now) do
      {:ok, %{verified | attributes: attributes}}
    end
  rescue
    _ -> {:error, :invalid_receipt}
  end

  def verify(_, _), do: {:error, :receipt_too_large_or_invalid}

  defguardp valid_client_hash(value)
            when is_nil(value) or (is_binary(value) and byte_size(value) in 1..4_096)

  defp validate_options(app_id, public_key, expected_type, expected_client_hash, %DateTime{})
       when is_binary(app_id) and byte_size(app_id) in 1..255 and is_binary(public_key) and
              byte_size(public_key) == 65 and expected_type in ["ATTEST", "RECEIPT"] and
              valid_client_hash(expected_client_hash) do
    if String.valid?(app_id) and String.contains?(app_id, "."),
      do: :ok,
      else: {:error, :invalid_receipt_verification_options}
  end

  defp validate_options(_, _, _, _, _), do: {:error, :invalid_receipt_verification_options}

  defp verify_pkcs7(receipt_der, now) do
    with {:ContentInfo, @signed_data_oid,
          {:SignedData, :sdVer1, digest_algorithms, {:ContentInfo, @data_oid, content},
           certificates, :asn1_NOVALUE,
           {:siSet,
            [{:SignerInfo, :siVer1, _, _, :asn1_NOVALUE, _, _, :asn1_NOVALUE} = signer_info]}}}
         when is_binary(content) <- decode_signed_receipt(receipt_der),
         :ok <- verify_algorithms(digest_algorithms, signer_info),
         {:ok, signer_der, intermediate_der} <- signer_chain(certificates, signer_info),
         :ok <- Certificate.verify_chain(:receipt, [intermediate_der, signer_der], now),
         {:ok, signer_point} <- Certificate.public_key_point(signer_der),
         {:ok, true} <- verify_signature(content, signer_info, signer_point) do
      {:ok, content}
    else
      {:error, _} = error -> error
      _ -> {:error, :invalid_pkcs7_receipt}
    end
  rescue
    _ -> {:error, :invalid_pkcs7_receipt}
  end

  # OTP 28+ decodes CMS 2009 instead of PKCS #7 records. Adapt only
  # the record layout. Keep the embedded signed bytes and native certificates.
  defp decode_signed_receipt(der) do
    case :public_key.der_decode(:ContentInfo, der) do
      {:ContentInfo, @signed_data_oid,
       {:SignedData, :v1, digests, {:EncapsulatedContentInfo, @data_oid, content}, certs,
        :asn1_NOVALUE,
        [
          {:SignerInfo, :v1, {:issuerAndSerialNumber, issuer}, digest, :asn1_NOVALUE,
           {:SignatureAlgorithmIdentifier, oid, params}, signature, :asn1_NOVALUE}
        ]}} ->
        signer =
          {:SignerInfo, :siVer1, issuer, digest, :asn1_NOVALUE,
           {:DigestEncryptionAlgorithmIdentifier, oid, params}, signature, :asn1_NOVALUE}

        {:ContentInfo, @signed_data_oid,
         {:SignedData, :sdVer1, {:daSet, digests}, {:ContentInfo, @data_oid, content},
          {:certSet, certs}, :asn1_NOVALUE, {:siSet, [signer]}}}

      other ->
        other
    end
  end

  defp verify_algorithms(
         {:daSet, [{:DigestAlgorithmIdentifier, @sha256_oid, digest_parameters}]},
         signer_info
       ) do
    case {elem(signer_info, 3), elem(signer_info, 5)} do
      {{:DigestAlgorithmIdentifier, @sha256_oid, signer_digest_parameters},
       {:DigestEncryptionAlgorithmIdentifier, @ecdsa_sha256_oid, :asn1_NOVALUE}}
      when signer_digest_parameters == digest_parameters ->
        if valid_sha256_parameters?(digest_parameters),
          do: :ok,
          else: {:error, :unsupported_pkcs7_algorithm}

      _ ->
        {:error, :unsupported_pkcs7_algorithm}
    end
  end

  defp verify_algorithms(_, _), do: {:error, :unsupported_pkcs7_algorithm}

  defp valid_sha256_parameters?(:asn1_NOVALUE), do: true
  defp valid_sha256_parameters?({:asn1_OPENTYPE, <<5, 0>>}), do: true
  defp valid_sha256_parameters?(_), do: false

  defp signer_chain({choice, certificates}, signer_info)
       when choice in [:certSet, :certSequence] do
    with true <- is_list(certificates) and length(certificates) in 2..4,
         {:ok, decoded} <- decode_certificates(certificates),
         {:ok, signer_der, signer_tbs} <- find_signer(decoded, elem(signer_info, 2)),
         signer_issuer <- elem(signer_tbs, 4),
         intermediates <-
           Enum.filter(decoded, fn {_der, certificate} ->
             elem(elem(certificate, 1), 6) == signer_issuer
           end),
         [{intermediate_der, _intermediate_tbs}] <-
           Enum.filter(intermediates, fn {der, _certificate} -> der != signer_der end) do
      {:ok, signer_der, intermediate_der}
    else
      _ -> {:error, :invalid_pkcs7_certificate_set}
    end
  end

  defp signer_chain(_, _), do: {:error, :invalid_pkcs7_certificate_set}

  defp decode_certificates(certificates) do
    Enum.reduce_while(certificates, {:ok, []}, fn
      {:certificate, certificate}, {:ok, acc} ->
        with der when is_binary(der) <- :public_key.der_encode(:Certificate, certificate),
             {:OTPCertificate, _, _, _} <- :public_key.pkix_decode_cert(der, :otp) do
          {:cont, {:ok, [{der, certificate} | acc]}}
        else
          _ -> {:halt, {:error, :invalid_pkcs7_certificate}}
        end

      _, _ ->
        {:halt, {:error, :invalid_pkcs7_certificate}}
    end)
    |> case do
      {:ok, decoded} -> {:ok, Enum.reverse(decoded)}
      {:error, _} = error -> error
    end
  rescue
    _ -> {:error, :invalid_pkcs7_certificate}
  end

  defp find_signer(certificates, {:IssuerAndSerialNumber, issuer, serial}) do
    matches =
      Enum.filter(certificates, fn {_der, certificate} ->
        tbs = elem(certificate, 1)
        elem(tbs, 4) == issuer and elem(tbs, 2) == serial
      end)

    case matches do
      [{der, certificate}] -> {:ok, der, elem(certificate, 1)}
      _ -> {:error, :pkcs7_signer_not_found}
    end
  end

  defp find_signer(_, _), do: {:error, :pkcs7_signer_not_found}

  defp verify_signature(content, signer_info, signer_point) do
    signature = elem(signer_info, 6)
    {:ok, :crypto.verify(:ecdsa, :sha256, content, signature, [signer_point, :secp256r1])}
  rescue
    _ -> {:error, :invalid_receipt_signature}
  end

  @doc false
  def decode_attributes(
        attributes,
        app_id,
        expected_public_key,
        expected_type,
        expected_client_hash
      ) do
    with {:ok, app_id_value} <- required_string(attributes, 2),
         true <- app_id_value == app_id || {:error, :receipt_app_id_mismatch},
         {:ok, attested_key_der} <- required_binary(attributes, 3),
         {:ok, attested_public_key} <- Certificate.public_key_point(attested_key_der),
         true <-
           Certificate.equal?(attested_public_key, expected_public_key) ||
             {:error, :receipt_public_key_mismatch},
         {:ok, client_hash} <- required_binary(attributes, 4),
         true <- byte_size(client_hash) <= 4_096 || {:error, :invalid_receipt_client_hash},
         :ok <- validate_client_hash(client_hash, expected_client_hash),
         {:ok, token} <- required_binary(attributes, 5),
         {:ok, receipt_type} <- required_string(attributes, 6),
         true <- receipt_type == expected_type || {:error, :receipt_type_mismatch},
         {:ok, created_at} <- required_date(attributes, 12),
         {:ok, risk_metric} <- optional_metric(attributes, 17),
         {:ok, not_before} <- optional_date(attributes, 19),
         {:ok, expires_at} <- optional_date(attributes, 21),
         :ok <- validate_expiration_fields(not_before, expires_at),
         :ok <- require_refresh_window(expected_type, not_before, expires_at),
         :ok <- require_metric_for_refreshed_receipt(expected_type, risk_metric) do
      {:ok,
       %Receipt{
         app_id: app_id_value,
         attested_public_key: attested_public_key,
         client_hash: client_hash,
         token: token,
         receipt_type: receipt_type,
         created_at: created_at,
         risk_metric: risk_metric,
         not_before: not_before,
         expires_at: expires_at,
         attributes: nil
       }}
    else
      {:error, _} = error -> error
      _ -> {:error, :invalid_receipt_payload}
    end
  end

  defp validate_client_hash(_client_hash, nil), do: :ok

  defp validate_client_hash(client_hash, expected_client_hash) do
    if Certificate.equal?(client_hash, expected_client_hash),
      do: :ok,
      else: {:error, :receipt_client_hash_mismatch}
  end

  defp validate_creation_time(%DateTime{} = created_at, %DateTime{} = now) do
    age_ms = DateTime.diff(now, created_at, :millisecond)
    if age_ms in 0..300_000, do: :ok, else: {:error, :receipt_creation_time_invalid}
  end

  defp validate_creation_time(_, _), do: {:error, :receipt_creation_time_invalid}

  defp required_binary(attributes, key) do
    case Map.fetch(attributes, key) do
      {:ok, value} when is_binary(value) and byte_size(value) in 1..65_536 -> {:ok, value}
      _ -> {:error, {:missing_or_invalid_receipt_field, key}}
    end
  end

  defp required_string(attributes, key) do
    with {:ok, value} <- required_binary(attributes, key),
         true <- String.valid?(value) do
      {:ok, value}
    else
      _ -> {:error, {:missing_or_invalid_receipt_field, key}}
    end
  end

  defp required_date(attributes, key) do
    with {:ok, value} <- required_string(attributes, key),
         {:ok, date, 0} <- DateTime.from_iso8601(value) do
      {:ok, date}
    else
      _ -> {:error, {:missing_or_invalid_receipt_field, key}}
    end
  end

  defp optional_date(attributes, key) do
    case Map.fetch(attributes, key) do
      :error ->
        {:ok, nil}

      {:ok, value} ->
        with true <- String.valid?(value),
             {:ok, date, 0} <- DateTime.from_iso8601(value) do
          {:ok, date}
        else
          _ -> {:error, {:invalid_receipt_field, key}}
        end
    end
  end

  defp optional_metric(attributes, key) do
    case Map.fetch(attributes, key) do
      :error ->
        {:ok, nil}

      {:ok, value} when is_binary(value) and byte_size(value) in 1..10 ->
        case Integer.parse(value) do
          {metric, ""} when metric >= 0 -> {:ok, metric}
          _ -> {:error, :invalid_receipt_risk_metric}
        end

      _ ->
        {:error, :invalid_receipt_risk_metric}
    end
  end

  defp validate_expiration_fields(%DateTime{} = not_before, %DateTime{} = expires_at) do
    if DateTime.compare(not_before, expires_at) == :lt,
      do: :ok,
      else: {:error, :invalid_receipt_validity_window}
  end

  defp validate_expiration_fields(nil, _), do: :ok
  defp validate_expiration_fields(_, nil), do: :ok

  defp require_metric_for_refreshed_receipt("RECEIPT", metric) when is_integer(metric), do: :ok

  defp require_metric_for_refreshed_receipt("RECEIPT", _),
    do: {:error, :missing_receipt_risk_metric}

  defp require_metric_for_refreshed_receipt(_, _), do: :ok

  defp require_refresh_window("RECEIPT", %DateTime{}, %DateTime{}), do: :ok
  defp require_refresh_window("RECEIPT", _, _), do: {:error, :missing_receipt_validity_window}
  defp require_refresh_window(_, _, _), do: :ok
end
