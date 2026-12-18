defmodule DeviceCheck.AppAttestReceiptRefreshTest do
  use ExUnit.Case, async: true

  alias DeviceCheck.AppAttest

  @receipt "test receipt DER"

  setup do
    private_key = DeviceCheck.TestKey.generate_private_key()

    {:ok,
     opts: [
       team_id: "TEAMID1234",
       key_id: "KEYID56789",
       private_key: private_key
     ]}
  end

  test "posts a Base64 receipt and raw DeviceCheck JWT to Apple's development host", %{opts: opts} do
    expect_refresh("data-development.appattest.apple.com", @receipt)

    assert {:ok, "refreshed receipt DER"} =
             AppAttest.refresh_receipt(
               @receipt,
               Keyword.merge(opts,
                 environment: :development,
                 req_options: [plug: {Req.Test, __MODULE__}]
               )
             )
  end

  test "uses Apple's production host and reports a non-200 response", %{opts: opts} do
    Req.Test.expect(__MODULE__, fn conn ->
      assert conn.host == "data.appattest.apple.com"
      assert conn.request_path == "/v1/attestationData"
      Plug.Conn.resp(conn, 304, "Not Modified")
    end)

    assert {:error, {:apple_receipt_http_error, 304, "Not Modified"}} =
             AppAttest.refresh_receipt(
               @receipt,
               Keyword.merge(opts,
                 environment: :production,
                 req_options: [plug: {Req.Test, __MODULE__}]
               )
             )
  end

  test "rejects malformed base64 responses", %{opts: opts} do
    Req.Test.expect(__MODULE__, fn conn -> Plug.Conn.resp(conn, 200, "not base64!") end)

    assert {:error, :invalid_apple_receipt_response} =
             AppAttest.refresh_receipt(
               @receipt,
               Keyword.merge(opts,
                 environment: :development,
                 req_options: [plug: {Req.Test, __MODULE__}]
               )
             )
  end

  test "bounds the body returned by Apple", %{opts: opts} do
    Req.Test.expect(__MODULE__, fn conn ->
      Plug.Conn.resp(conn, 200, :binary.copy("A", 131_073))
    end)

    assert {:error, :invalid_apple_receipt_response} =
             AppAttest.refresh_receipt(
               @receipt,
               Keyword.merge(opts,
                 environment: :development,
                 req_options: [plug: {Req.Test, __MODULE__}]
               )
             )
  end

  test "rejects unknown environments before making a request", %{opts: opts} do
    assert {:error, :invalid_app_attest_environment} =
             AppAttest.refresh_receipt(@receipt, Keyword.put(opts, :environment, :staging))
  end

  test "rejects request options that could override the fixed Apple request", %{opts: opts} do
    assert {:error, :invalid_req_options} =
             AppAttest.refresh_receipt(
               @receipt,
               Keyword.merge(opts,
                 environment: :development,
                 req_options: [connect_options: [transport_opts: [verify: :verify_none]]]
               )
             )
  end

  defp expect_refresh(host, receipt) do
    Req.Test.expect(__MODULE__, fn conn ->
      assert conn.scheme == :https
      assert conn.host == host
      assert conn.request_path == "/v1/attestationData"
      assert conn.method == "POST"
      assert [authorization] = Plug.Conn.get_req_header(conn, "authorization")
      assert Regex.match?(~r/^[^.]+\.[^.]+\.[^.]+$/, authorization)
      assert not String.starts_with?(authorization, "Bearer ")
      assert ["application/octet-stream"] = Plug.Conn.get_req_header(conn, "content-type")

      assert {:ok, body, conn} = Plug.Conn.read_body(conn)
      assert body == Base.encode64(receipt)

      response = "refreshed receipt DER" |> Base.encode64()
      Plug.Conn.resp(conn, 200, response)
    end)
  end
end
