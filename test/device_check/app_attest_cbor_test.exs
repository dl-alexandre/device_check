defmodule DeviceCheck.AppAttestCBORTest do
  use ExUnit.Case, async: true

  alias DeviceCheck.AppAttest.CBOR

  test "rejects duplicate map keys, trailing values, tags, and indefinite-length items" do
    duplicate_keys = <<0xA2, 0x61, ?a, 0x01, 0x61, ?a, 0x02>>

    assert {:error, :duplicate_cbor_map_key} = CBOR.decode_exact(duplicate_keys)
    assert {:error, :trailing_cbor_data} = CBOR.decode_exact(<<0x00, 0x00>>)
    assert {:error, :unsupported_cbor_tag} = CBOR.decode_exact(<<0xC0, 0x00>>)
    assert {:error, :indefinite_or_invalid_cbor} = CBOR.decode_exact(<<0x5F, 0xFF>>)
  end

  test "enforces size and nesting bounds before decoding" do
    oversized = <<0x00, :binary.copy(<<0>>, 65_536)::binary>>
    too_deep = :binary.copy(<<0x81>>, 17) <> <<0x00>>

    assert {:error, :cbor_too_large} = CBOR.decode_exact(oversized)
    assert {:error, :cbor_too_deep} = CBOR.decode_exact(too_deep)
  end
end
