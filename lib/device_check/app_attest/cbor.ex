defmodule DeviceCheck.AppAttest.CBOR do
  @moduledoc false

  import Bitwise

  @max_bytes 65_536
  @max_depth 16
  @max_items 4_096

  @doc false
  def decode_one(binary, opts \\ [])

  def decode_one(binary, opts) when is_binary(binary) do
    max_bytes = Keyword.get(opts, :max_bytes, @max_bytes)

    with true <- byte_size(binary) <= max_bytes || {:error, :cbor_too_large},
         {:ok, rest, _items} <- scan_item(binary, 0, 0),
         {:ok, _decoded, decoded_rest} <- CBOR.decode(binary),
         true <- decoded_rest == rest || {:error, :invalid_cbor} do
      consumed = byte_size(binary) - byte_size(rest)
      decoded_binary = binary_part(binary, 0, consumed)

      with {:ok, value, <<>>} <- CBOR.decode(decoded_binary) do
        {:ok, value, rest}
      else
        _ -> {:error, :invalid_cbor}
      end
    else
      {:error, _} = error -> error
      false -> {:error, :invalid_cbor}
      _ -> {:error, :invalid_cbor}
    end
  rescue
    _ -> {:error, :invalid_cbor}
  end

  def decode_one(_value, _opts), do: {:error, :invalid_cbor}

  @doc false
  def decode_exact(binary, opts \\ []) do
    case decode_one(binary, opts) do
      {:ok, value, <<>>} -> {:ok, value}
      {:ok, _value, _rest} -> {:error, :trailing_cbor_data}
      {:error, _} = error -> error
    end
  end

  def bytes(%CBOR.Tag{tag: :bytes, value: value}) when is_binary(value), do: {:ok, value}
  def bytes(_), do: {:error, :expected_cbor_bytes}

  defp scan_item(_binary, depth, _items) when depth > @max_depth, do: {:error, :cbor_too_deep}
  defp scan_item(_binary, _depth, items) when items >= @max_items, do: {:error, :cbor_too_complex}

  defp scan_item(<<header, rest::binary>>, depth, items) do
    major = header >>> 5
    additional = header &&& 0x1F

    with {:ok, argument, body} <- read_argument(additional, rest) do
      scan_major(major, argument, body, depth, items + 1)
    end
  end

  defp scan_item(_, _depth, _items), do: {:error, :invalid_cbor}

  defp scan_major(major, _argument, rest, _depth, items) when major in [0, 1],
    do: {:ok, rest, items}

  defp scan_major(major, length, rest, _depth, items) when major in [2, 3] do
    if length <= byte_size(rest) do
      <<_value::binary-size(length), tail::binary>> = rest
      {:ok, tail, items}
    else
      {:error, :invalid_cbor}
    end
  end

  defp scan_major(4, length, rest, depth, items),
    do: scan_children(length, rest, depth + 1, items)

  defp scan_major(5, length, rest, depth, items),
    do: scan_map(length, rest, depth + 1, items, MapSet.new())

  # App Attest objects have no semantic need for CBOR tags. Rejecting them also
  # avoids automatic conversions (for example, date-time and URI tags).
  defp scan_major(6, _argument, _rest, _depth, _items), do: {:error, :unsupported_cbor_tag}

  defp scan_major(7, _value, rest, _depth, items), do: {:ok, rest, items}
  defp scan_major(_, _, _, _, _), do: {:error, :invalid_cbor}

  defp scan_children(0, rest, _depth, items), do: {:ok, rest, items}

  defp scan_children(count, rest, depth, items) when count > 0 do
    with {:ok, tail, next_items} <- scan_item(rest, depth, items) do
      scan_children(count - 1, tail, depth, next_items)
    end
  end

  defp scan_children(_, _, _, _), do: {:error, :cbor_too_complex}

  defp scan_map(0, rest, _depth, items, _keys), do: {:ok, rest, items}

  defp scan_map(count, rest, depth, items, keys) when count > 0 do
    key_source = rest

    with {:ok, after_key, key_items} <- scan_item(rest, depth, items),
         key_size when key_size > 0 <- byte_size(key_source) - byte_size(after_key),
         key_binary <- binary_part(key_source, 0, key_size),
         {:ok, key, <<>>} <- CBOR.decode(key_binary),
         true <- map_key?(key) || {:error, :invalid_cbor_map_key},
         true <- not MapSet.member?(keys, key) || {:error, :duplicate_cbor_map_key},
         {:ok, after_value, value_items} <- scan_item(after_key, depth, key_items) do
      scan_map(count - 1, after_value, depth, value_items, MapSet.put(keys, key))
    else
      {:error, _} = error -> error
      _ -> {:error, :invalid_cbor}
    end
  end

  defp scan_map(_, _, _, _, _), do: {:error, :cbor_too_complex}

  defp read_argument(additional, rest) when additional < 24, do: {:ok, additional, rest}

  defp read_argument(24, <<value, rest::binary>>), do: {:ok, value, rest}

  defp read_argument(25, <<value::unsigned-big-16, rest::binary>>), do: {:ok, value, rest}

  defp read_argument(26, <<value::unsigned-big-32, rest::binary>>), do: {:ok, value, rest}

  defp read_argument(27, <<value::unsigned-big-64, rest::binary>>), do: {:ok, value, rest}

  defp read_argument(_, _), do: {:error, :indefinite_or_invalid_cbor}

  defp map_key?(key) when is_binary(key), do: String.valid?(key)
  defp map_key?(key) when is_integer(key), do: true
  defp map_key?(%CBOR.Tag{tag: :bytes, value: value}) when is_binary(value), do: true
  defp map_key?(_), do: false
end
