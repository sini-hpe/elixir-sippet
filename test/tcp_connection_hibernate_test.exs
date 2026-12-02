defmodule Sippet.Transports.TCP.ConnectionHibernateTest do
  use ExUnit.Case, async: true

  alias Sippet.Transports.TCP.Connection

  defp connected_pair(opts) do
    {:ok, listen} = :gen_tcp.listen(0, [:binary, {:active, false}, {:ip, {127, 0, 0, 1}}])
    {:ok, port} = :inet.port(listen)
    {:ok, client} = :gen_tcp.connect({127, 0, 0, 1}, port, [:binary, {:active, false}])
    {:ok, server} = :gen_tcp.accept(listen)
    :gen_tcp.close(listen)

    {:ok, conn} =
      Connection.start_link(
        [
          socket: server,
          sippet: :test_sippet,
          transport_name: :tcp_test,
          peer: {{127, 0, 0, 1}, 12_345}
        ] ++ opts
      )

    :ok = Connection.activate(conn, server)
    on_exit(fn -> :gen_tcp.close(client) end)
    {conn, client}
  end

  # A NOTIFY-sized message as iodata of many small parts, as the serializer
  # produces; copying it into the connection grows the process heap.
  defp message, do: for(i <- 1..300, do: ["Header-#{i}: ", "value", "\r\n"])

  # Only hibernation shrinks a heap below the default minimum heap size
  # (233 words); the function shown while hibernating differs across OTP
  # releases.
  defp hibernating?(pid) do
    {:total_heap_size, words} = Process.info(pid, :total_heap_size)
    words < 233
  end

  test "an idle connection hibernates after a send and keeps working" do
    {conn, client} = connected_pair(hibernate_after: 50)

    :ok = Connection.send_message(conn, message())
    {:memory, after_send} = Process.info(conn, :memory)
    Process.sleep(200)

    assert hibernating?(conn)
    {:memory, idle} = Process.info(conn, :memory)
    assert idle < after_send

    :ok = Connection.send_message(conn, "ping")
    expected = IO.iodata_length(message()) + 4
    assert {:ok, data} = :gen_tcp.recv(client, expected, 1_000)
    assert byte_size(data) == expected
  end

  test "hibernate_after: :infinity keeps an idle connection awake" do
    {conn, _client} = connected_pair(hibernate_after: :infinity)

    :ok = Connection.send_message(conn, message())
    Process.sleep(200)

    refute hibernating?(conn)
  end
end
