defmodule Sippet.Transports.TLS.TestErrorSink do
  def handle_transport_message(_sippet, raw, from, source_transport) do
    send(Process.whereis(:sippet_tls_transport_test), {:received, raw, from, source_transport})
    :ok
  end

  def receive_transport_error(_sippet, key, reason) do
    send(Process.whereis(:sippet_tls_transport_test), {:transport_error, key, reason})
    :ok
  end
end

defmodule Sippet.Transports.TLSTest do
  use ExUnit.Case, async: false

  alias Sippet.Message
  alias Sippet.Transports.TLS

  setup_all do
    cert_dir = Path.join(System.tmp_dir!(), "sippet-tls-#{System.unique_integer([:positive])}")
    File.mkdir_p!(cert_dir)
    ca_certfile = Path.join(cert_dir, "ca.pem")
    ca_keyfile = Path.join(cert_dir, "ca-key.pem")
    request_file = Path.join(cert_dir, "server.csr")
    certfile = Path.join(cert_dir, "cert.pem")
    keyfile = Path.join(cert_dir, "key.pem")
    extensions_file = Path.join(cert_dir, "server-extensions.cnf")

    {_output, 0} =
      System.cmd(
        "openssl",
        [
          "req",
          "-x509",
          "-newkey",
          "rsa:2048",
          "-nodes",
          "-keyout",
          ca_keyfile,
          "-out",
          ca_certfile,
          "-days",
          "1",
          "-subj",
          "/CN=Sippet Test CA",
          "-addext",
          "basicConstraints=critical,CA:TRUE",
          "-addext",
          "keyUsage=critical,keyCertSign,cRLSign"
        ],
        stderr_to_stdout: true
      )

    {_output, 0} =
      System.cmd(
        "openssl",
        [
          "req",
          "-new",
          "-newkey",
          "rsa:2048",
          "-nodes",
          "-keyout",
          keyfile,
          "-out",
          request_file,
          "-subj",
          "/CN=localhost"
        ],
        stderr_to_stdout: true
      )

    File.write!(
      extensions_file,
      "basicConstraints=critical,CA:FALSE\n" <>
        "keyUsage=critical,digitalSignature,keyEncipherment\n" <>
        "extendedKeyUsage=serverAuth\n" <>
        "subjectAltName=DNS:localhost\n"
    )

    {_output, 0} =
      System.cmd(
        "openssl",
        [
          "x509",
          "-req",
          "-in",
          request_file,
          "-CA",
          ca_certfile,
          "-CAkey",
          ca_keyfile,
          "-CAcreateserial",
          "-out",
          certfile,
          "-days",
          "1",
          "-extfile",
          extensions_file
        ],
        stderr_to_stdout: true
      )

    on_exit(fn -> File.rm_rf!(cert_dir) end)
    {:ok, certfile: certfile, keyfile: keyfile, ca_certfile: ca_certfile}
  end

  setup do
    Process.register(self(), :sippet_tls_transport_test)

    previous =
      {Application.get_env(:sip, :use_sharded_transactions),
       Application.get_env(:sip, :sharded_handler)}

    Application.put_env(:sip, :use_sharded_transactions, true)
    Application.put_env(:sip, :sharded_handler, Sippet.Transports.TLS.TestErrorSink)

    sippet = :"sippet_tls_#{System.unique_integer([:positive])}"
    start_supervised!({Sippet, name: sippet})

    on_exit(fn ->
      restore_env(:use_sharded_transactions, elem(previous, 0))
      restore_env(:sharded_handler, elem(previous, 1))
    end)

    %{sippet: sippet}
  end

  defp restore_env(key, nil), do: Application.delete_env(:sip, key)
  defp restore_env(key, value), do: Application.put_env(:sip, key, value)

  defp free_port do
    {:ok, socket} = :gen_tcp.listen(0, [:binary, {:reuseaddr, true}])
    {:ok, port} = :inet.port(socket)
    :gen_tcp.close(socket)
    port
  end

  defp request(server_name) do
    message =
      Message.parse!(
        "OPTIONS sip:example.com SIP/2.0\r\n" <>
          "Via: SIP/2.0/TLS client.example.com:5061;branch=z9hG4bKtls-test\r\n" <>
          "Max-Forwards: 70\r\n" <>
          "From: <sip:alice@example.com>;tag=a\r\n" <>
          "To: <sip:bob@example.com>\r\n" <>
          "Call-ID: tls-test\r\n" <>
          "CSeq: 1 OPTIONS\r\n" <>
          "Content-Length: 0\r\n\r\n"
      )

    %{message | tls_server_name: server_name}
  end

  defp start_server(sippet, port, certfile, keyfile, extra \\ []) do
    start_supervised!(%{
      id: :tls_server,
      start:
        {TLS, :start_link,
         [
           [
             name: sippet,
             address: {"127.0.0.1", :inet},
             port: port,
             transport_name: :tls_server,
             idle_timeout: Keyword.get(extra, :idle_timeout, 120_000),
             tls_server_options: [
               certfile: String.to_charlist(certfile),
               keyfile: String.to_charlist(keyfile),
               versions: [:"tlsv1.3"],
               verify: :verify_none
             ]
           ]
         ]}
    })
  end

  defp start_client(sippet, ca_certfile, extra \\ []) do
    start_supervised!(%{
      id: :tls_client,
      start:
        {TLS, :start_link,
         [
           [
             name: sippet,
             address: {"127.0.0.1", :inet},
             transport_name: :tls_client,
             egress_only: true,
             idle_timeout: Keyword.get(extra, :idle_timeout, 120_000),
             tls_client_options: [
               verify: :verify_peer,
               cacertfile: String.to_charlist(ca_certfile),
               versions: [:"tlsv1.3"],
               customize_hostname_check: [
                 match_fun: :public_key.pkix_verify_hostname_match_fun(:https)
               ]
             ]
           ]
         ]}
    })
  end

  test "TLS listener receives SIP over a verified, reusable connection", %{
    sippet: sippet,
    certfile: certfile,
    keyfile: keyfile,
    ca_certfile: ca_certfile
  } do
    port = free_port()
    start_server(sippet, port, certfile, keyfile)
    client = start_client(sippet, ca_certfile)

    :ok = GenServer.call(client, {:send_message, request("localhost"), "127.0.0.1", port, nil})
    assert_receive {:received, raw, {:tls, {127, 0, 0, 1}, _source_port, nil}, :tls_server}, 3_000
    assert raw =~ "Call-ID: tls-test"

    :ok = GenServer.call(client, {:send_message, request("localhost"), "127.0.0.1", port, nil})

    assert_receive {:received, _raw, {:tls, {127, 0, 0, 1}, _source_port, nil}, :tls_server},
                   3_000

    assert Sippet.Transports.TCP.connection_count(client) == 1

    :ok =
      GenServer.call(
        client,
        {:send_message, request("wrong.example"), "127.0.0.1", port, :wrong_hostname}
      )

    assert_receive {:transport_error, :wrong_hostname, _reason}, 3_000
    refute_receive {:received, _raw, _from, _transport}, 100
    assert Sippet.Transports.TCP.connection_count(client) == 1
  end

  for {timeout, open} <- [{150, 0}, {:infinity, 1}, {0, 1}] do
    test "an idle connection with idle_timeout #{inspect(timeout)} stays open: #{open == 1}", %{
      sippet: sippet,
      certfile: certfile,
      keyfile: keyfile,
      ca_certfile: ca_certfile
    } do
      port = free_port()
      start_server(sippet, port, certfile, keyfile, idle_timeout: unquote(timeout))
      client = start_client(sippet, ca_certfile, idle_timeout: unquote(timeout))

      :ok = GenServer.call(client, {:send_message, request("localhost"), "127.0.0.1", port, nil})
      assert_receive {:received, _raw, _from, :tls_server}, 3_000

      Process.sleep(500)
      assert Sippet.Transports.TCP.connection_count(client) == unquote(open)
    end
  end

  test "an IP-literal peer is verified against the certificate IP addresses", %{
    sippet: sippet,
    certfile: certfile,
    keyfile: keyfile,
    ca_certfile: ca_certfile
  } do
    port = free_port()
    start_server(sippet, port, certfile, keyfile)
    client = start_client(sippet, ca_certfile)

    for server_name <- [nil, "127.0.0.1"] do
      :ok =
        GenServer.call(
          client,
          {:send_message, request(server_name), "127.0.0.1", port, {:ip_literal, server_name}}
        )

      assert_receive {:transport_error, {:ip_literal, ^server_name}, _reason}, 3_000
    end

    refute_receive {:received, _raw, _from, _transport}, 100
    assert Sippet.Transports.TCP.connection_count(client) == 0
  end
end
