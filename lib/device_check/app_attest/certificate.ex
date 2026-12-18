defmodule DeviceCheck.AppAttest.Certificate do
  @moduledoc false

  @ec_public_key_oid {1, 2, 840, 10_045, 2, 1}
  @p256_oid {1, 2, 840, 10_045, 3, 1, 7}
  @nonce_oid {1, 2, 840, 113_635, 100, 8, 2}
  @acl_blob_oid {1, 2, 840, 113_635, 100, 8, 6}
  @expected_acl_blob Base.decode64!(
                       "MEAMAjExMDowCQwCb2uhAwEB/zAJDAJvYaEDAQH/MAsMBG9kZWyhAwEB/zAVDARvc2duoAYMBHJzZWMwBaYDAgEB"
                     )

  @roots %{
    attestation: {
      "apple_app_attestation_root_ca.pem",
      "1cb9823ba28ba6ad2d33a006941de2ae4f513ef1d4e831b9f7e0fa7b6242c932",
      :pem
    },
    receipt: {
      "apple_root_ca_g3.cer",
      "63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179",
      :der
    }
  }

  @doc false
  def public_key_point(certificate_der) when is_binary(certificate_der) do
    with {:OTPCertificate, tbs, _, _} <- :public_key.pkix_decode_cert(certificate_der, :otp),
         spki <- elem(tbs, 7),
         {:OTPSubjectPublicKeyInfo,
          {:PublicKeyAlgorithm, @ec_public_key_oid, {:namedCurve, @p256_oid}},
          {:ECPoint, <<4, _::binary-size(64)>> = point}} <- spki do
      {:ok, point}
    else
      _ -> {:error, :unsupported_attestation_public_key}
    end
  rescue
    _ -> {:error, :invalid_certificate}
  end

  def public_key_point(_), do: {:error, :invalid_certificate}

  @doc false
  def extension(certificate_der, oid) do
    with {:OTPCertificate, tbs, _, _} <- :public_key.pkix_decode_cert(certificate_der, :otp),
         extensions when is_list(extensions) <- elem(tbs, 10),
         [{:Extension, ^oid, _critical, value}] <-
           Enum.filter(extensions, &extension_with_oid?(&1, oid)),
         value when is_binary(value) <- value do
      {:ok, value}
    else
      [] -> {:error, :certificate_extension_missing}
      _ -> {:error, :invalid_certificate_extension}
    end
  rescue
    _ -> {:error, :invalid_certificate}
  end

  @doc false
  def verify_attestation_extensions(certificate_der, nonce, platform)
      when is_binary(nonce) and platform in [:ios, :macos] do
    with {:ok, encoded_nonce} <- extension(certificate_der, @nonce_oid),
         {:ok, nonce_value} <- decode_wrapped_octet_string(encoded_nonce, 0xA1),
         true <- secure_equal?(nonce_value, nonce) || {:error, :attestation_nonce_mismatch},
         :ok <- verify_acl_extension(certificate_der, platform) do
      :ok
    else
      {:error, _} = error -> error
      _ -> {:error, :invalid_attestation_extension}
    end
  end

  @doc false
  def verify_chain(root_kind, chain, %DateTime{} = now) when is_list(chain) do
    with {:ok, root_der} <- pinned_root(root_kind),
         {:ok, _} <-
           :public_key.pkix_path_validation(root_der, chain,
             max_path_length: max(length(chain) - 1, 0),
             verify_fun: {&verify_event/3, now}
           ) do
      :ok
    else
      {:error, {:bad_cert, reason}} -> {:error, {:invalid_certificate_chain, reason}}
      {:error, reason} -> {:error, {:invalid_certificate_chain, reason}}
      _ -> {:error, :invalid_certificate_chain}
    end
  rescue
    _ -> {:error, :invalid_certificate_chain}
  end

  @doc false
  def pinned_root(root_kind) do
    with {filename, expected_fingerprint, encoding} <- Map.get(@roots, root_kind),
         path <- Path.join(Application.app_dir(:device_check, "priv"), filename),
         {:ok, encoded} <- File.read(path),
         {:ok, der} <- decode_root(encoded, encoding),
         fingerprint <- :crypto.hash(:sha256, der) |> Base.encode16(case: :lower),
         true <-
           fingerprint == expected_fingerprint || {:error, :pinned_root_fingerprint_mismatch} do
      {:ok, der}
    else
      nil -> {:error, :unknown_root}
      {:error, _} = error -> error
      _ -> {:error, :pinned_root_unavailable}
    end
  rescue
    _ -> {:error, :pinned_root_unavailable}
  end

  @doc false
  def equal?(left, right), do: secure_equal?(left, right)

  @doc false
  def decode_wrapped_octet_string(<<0x30, _::binary>> = der, explicit_tag) do
    with {:ok, 0x30, sequence, <<>>} <- read_tlv(der),
         {:ok, ^explicit_tag, explicit, <<>>} <- read_tlv(sequence),
         {:ok, 0x04, octets, <<>>} <- read_tlv(explicit) do
      {:ok, octets}
    else
      _ -> {:error, :invalid_asn1_sequence}
    end
  rescue
    _ -> {:error, :invalid_asn1_sequence}
  end

  def decode_wrapped_octet_string(_, _), do: {:error, :invalid_asn1_sequence}

  defp verify_acl_extension(certificate_der, :ios) do
    case extension(certificate_der, @acl_blob_oid) do
      {:ok, _value} -> :ok
      {:error, :certificate_extension_missing} -> :ok
      {:error, _} = error -> error
    end
  end

  defp verify_acl_extension(certificate_der, :macos) do
    with {:ok, encoded_acl} <- extension(certificate_der, @acl_blob_oid),
         {:ok, acl_blob} <- decode_wrapped_octet_string(encoded_acl, 0xA3),
         true <- secure_equal?(acl_blob, @expected_acl_blob) || {:error, :macos_acl_blob_mismatch} do
      :ok
    else
      {:error, _} = error -> error
      _ -> {:error, :invalid_macos_acl_blob}
    end
  end

  defp decode_root(encoded, :der), do: {:ok, encoded}

  defp decode_root(encoded, :pem) do
    case :public_key.pem_decode(encoded) do
      [{:Certificate, der, :not_encrypted}] -> {:ok, der}
      _ -> {:error, :invalid_pinned_root}
    end
  end

  defp extension_with_oid?({:Extension, extension_oid, _, _}, oid), do: extension_oid == oid
  defp extension_with_oid?(_, _), do: false

  defp verify_event(_certificate, {:extension, _extension}, state), do: {:unknown, state}

  # OTP evaluates against its wall clock. Also enforce the verification
  # instant when the caller explicitly supplies a historical clock.
  defp verify_event(certificate, event, now) when event in [:valid, :valid_peer] do
    if valid_at?(certificate, now),
      do: {:valid, now},
      else: {:fail, {:bad_cert, :invalid_validity_window}}
  end

  defp verify_event(certificate, {:bad_cert, reason}, now)
       when reason in [:cert_expired, :cert_not_yet_valid] do
    if valid_at?(certificate, now), do: {:valid, now}, else: {:fail, {:bad_cert, reason}}
  end

  defp verify_event(_certificate, {:bad_cert, reason}, _state), do: {:fail, {:bad_cert, reason}}

  defp verify_event(_certificate, event, _state),
    do: {:fail, {:unexpected_certificate_event, event}}

  defp valid_at?({:OTPCertificate, tbs, _, _}, %DateTime{} = now) do
    case elem(tbs, 5) do
      {:Validity, not_before, not_after} ->
        with {:ok, not_before} <- asn1_time(not_before),
             {:ok, not_after} <- asn1_time(not_after) do
          DateTime.compare(now, not_before) in [:eq, :gt] and
            DateTime.compare(now, not_after) in [:eq, :lt]
        else
          _ -> false
        end

      _ ->
        false
    end
  rescue
    _ -> false
  end

  defp valid_at?(_, _), do: false

  defp asn1_time({:utcTime, value}) do
    value = to_string(value)

    case Regex.run(~r/^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?Z$/, value) do
      [_, year, month, day, hour, minute] ->
        make_datetime(utc_year(year), month, day, hour, minute, "0")

      [_, year, month, day, hour, minute, second] ->
        make_datetime(utc_year(year), month, day, hour, minute, second)

      _ ->
        {:error, :invalid_certificate_time}
    end
  end

  defp asn1_time({:generalTime, value}) do
    value = to_string(value)

    case Regex.run(~r/^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/, value) do
      [_, year, month, day, hour, minute, second] ->
        make_datetime(year, month, day, hour, minute, second)

      _ ->
        {:error, :invalid_certificate_time}
    end
  end

  defp asn1_time(_), do: {:error, :invalid_certificate_time}

  defp utc_year(year) do
    short_year = String.to_integer(year)
    Integer.to_string(if(short_year >= 50, do: short_year + 1900, else: short_year + 2000))
  end

  defp make_datetime(year, month, day, hour, minute, second) do
    DateTime.new(
      Date.new!(String.to_integer(year), String.to_integer(month), String.to_integer(day)),
      Time.new!(String.to_integer(hour), String.to_integer(minute), String.to_integer(second)),
      "Etc/UTC"
    )
  rescue
    _ -> {:error, :invalid_certificate_time}
  end

  defp read_tlv(<<tag, length_byte, rest::binary>>) do
    with {:ok, length, body} <- read_length(length_byte, rest),
         true <- length <= 65_536 and byte_size(body) >= length do
      <<value::binary-size(^length), tail::binary>> = body
      {:ok, tag, value, tail}
    else
      _ -> {:error, :invalid_asn1}
    end
  end

  defp read_tlv(_), do: {:error, :invalid_asn1}

  defp read_length(length, rest) when length < 0x80, do: {:ok, length, rest}

  defp read_length(length_byte, rest) do
    count = Bitwise.band(length_byte, 0x7F)

    if count in 1..4 and byte_size(rest) >= count do
      <<encoded_length::binary-size(^count), tail::binary>> = rest
      length = :binary.decode_unsigned(encoded_length)

      if hd(:binary.bin_to_list(encoded_length)) == 0 or length < 0x80,
        do: {:error, :noncanonical_asn1_length},
        else: {:ok, length, tail}
    else
      {:error, :invalid_asn1_length}
    end
  end

  defp secure_equal?(left, right) when is_binary(left) and is_binary(right) do
    byte_size(left) == byte_size(right) and :crypto.hash_equals(left, right)
  rescue
    _ -> false
  end

  defp secure_equal?(_, _), do: false
end
