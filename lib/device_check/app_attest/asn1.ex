defmodule DeviceCheck.AppAttest.ASN1 do
  @moduledoc false

  @max_length 65_536

  @doc false
  def decode_receipt_attributes(binary)
      when is_binary(binary) and byte_size(binary) <= @max_length do
    with {:ok, 0x31, set, <<>>} <- read_tlv(binary),
         {:ok, attributes} <- read_attributes(set, [], MapSet.new()) do
      {:ok, Map.new(attributes)}
    else
      _ -> {:error, :invalid_receipt_payload}
    end
  rescue
    _ -> {:error, :invalid_receipt_payload}
  end

  def decode_receipt_attributes(_), do: {:error, :invalid_receipt_payload}

  defp read_attributes(<<>>, acc, _seen), do: {:ok, Enum.reverse(acc)}

  defp read_attributes(binary, acc, seen) when length(acc) < 128 do
    with {:ok, 0x30, attribute, rest} <- read_tlv(binary),
         {:ok, type, value} <- read_attribute(attribute),
         false <- MapSet.member?(seen, type) do
      read_attributes(rest, [{type, value} | acc], MapSet.put(seen, type))
    else
      _ -> {:error, :invalid_receipt_payload}
    end
  end

  defp read_attributes(_, _, _), do: {:error, :too_many_receipt_attributes}

  defp read_attribute(binary) do
    with {:ok, 0x02, type_der, rest} <- read_tlv(binary),
         {:ok, type} <- decode_nonnegative_integer(type_der),
         {:ok, 0x02, version_der, rest} <- read_tlv(rest),
         {:ok, 1} <- decode_nonnegative_integer(version_der),
         {:ok, 0x04, value, <<>>} <- read_tlv(rest) do
      {:ok, type, value}
    else
      _ -> {:error, :invalid_receipt_attribute}
    end
  end

  defp decode_nonnegative_integer(<<first, rest::binary>> = encoded)
       when byte_size(encoded) in 1..5 do
    cond do
      first >= 0x80 ->
        {:error, :invalid_integer}

      first == 0 and rest != <<>> and :binary.at(rest, 0) >= 0x80 ->
        {:ok, :binary.decode_unsigned(rest)}

      first == 0 and rest != <<>> ->
        {:error, :invalid_integer}

      first == 0 ->
        {:ok, 0}

      true ->
        {:ok, :binary.decode_unsigned(encoded)}
    end
  end

  defp decode_nonnegative_integer(_), do: {:error, :invalid_integer}

  defp read_tlv(<<tag, length_byte, rest::binary>>) do
    with {:ok, length, value_and_tail} <- read_length(length_byte, rest),
         true <- length <= @max_length || {:error, :asn1_value_too_large},
         true <- byte_size(value_and_tail) >= length || {:error, :truncated_asn1} do
      <<value::binary-size(length), tail::binary>> = value_and_tail
      {:ok, tag, value, tail}
    else
      {:error, _} = error -> error
      _ -> {:error, :invalid_asn1}
    end
  end

  defp read_tlv(_), do: {:error, :truncated_asn1}

  defp read_length(length, rest) when length < 0x80, do: {:ok, length, rest}

  defp read_length(length_byte, rest) do
    count = Bitwise.band(length_byte, 0x7F)

    cond do
      count == 0 ->
        {:error, :indefinite_asn1_not_supported}

      count > 4 ->
        {:error, :asn1_value_too_large}

      byte_size(rest) < count ->
        {:error, :truncated_asn1}

      true ->
        <<length_der::binary-size(count), tail::binary>> = rest
        length = :binary.decode_unsigned(length_der)

        if hd(:binary.bin_to_list(length_der)) == 0 or length < 0x80,
          do: {:error, :noncanonical_asn1_length},
          else: {:ok, length, tail}
    end
  end
end
