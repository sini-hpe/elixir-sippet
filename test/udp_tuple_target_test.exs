defmodule Sippet.Transports.UDP.TupleTargetTest do
  use ExUnit.Case, async: false

  alias Sippet.Message
  alias Sippet.Transports.UDP

  defmodule TestCore do
    @behaviour Sippet.Core

    @impl true
    def receive_request(_request, _key), do: :ok

    @impl true
    def receive_response(_response, _key), do: :ok

    @impl true
    def receive_error(_reason, _key), do: :ok
  end

  setup do
    sippet = :"sippet_udp_tuple_#{System.unique_integer([:positive])}"
    start_supervised!({Sippet, name: sippet})
    Sippet.register_core(sippet, TestCore)

    transport = :"udp_tuple_#{System.unique_integer([:positive])}"
    local_port = 25_000 + rem(System.unique_integer([:positive]), 2000)

    {:ok, pid} =
      start_supervised(%{
        id: {UDP, transport},
        start:
          {UDP, :start_link,
           [
             [
               name: sippet,
               address: {"127.0.0.1", :inet},
               port: local_port,
               transport_name: transport
             ]
           ]}
      })

    {:ok, receiver} = :gen_udp.open(0, [:binary, {:active, false}, {:ip, {127, 0, 0, 1}}])
    {:ok, port} = :inet.port(receiver)
    on_exit(fn -> :gen_udp.close(receiver) end)

    %{sippet: sippet, transport: transport, pid: pid, receiver: receiver, port: port}
  end

  defp request do
    Message.build_request(:options, "sip:peer@127.0.0.1")
    |> Message.put_header(:cseq, {1, :options})
    |> Message.put_header(:content_length, 0)
  end

  test "the router sends to a target whose host is an address tuple", ctx do
    message = %{request() | target: {ctx.transport, {127, 0, 0, 1}, ctx.port}}

    Sippet.Router.send_transport_message(ctx.sippet, message, nil)

    assert {:ok, {_ip, _port, data}} = :gen_udp.recv(ctx.receiver, 0, 1_000)
    assert data =~ "OPTIONS sip:peer@127.0.0.1"
  end

  test "the UDP transport sends to an address tuple host", ctx do
    GenServer.cast(ctx.pid, {:send_message, request(), {127, 0, 0, 1}, ctx.port, nil})

    assert {:ok, {_ip, _port, data}} = :gen_udp.recv(ctx.receiver, 0, 1_000)
    assert data =~ "OPTIONS sip:peer@127.0.0.1"
  end
end
