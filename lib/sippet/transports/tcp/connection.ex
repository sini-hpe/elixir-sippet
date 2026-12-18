defmodule Sippet.Transports.TCP.Connection do
  @moduledoc false

  use GenServer

  alias Sippet.Router

  require Logger

  @default_idle_timeout 120_000
  @default_hibernate_after 1_000
  @default_message_timeout 10_000
  @default_keepalive_interval 0

  defstruct socket: nil,
            socket_module: :gen_tcp,
            protocol: :tcp,
            sippet: nil,
            transport_name: nil,
            peer: nil,
            server_name: nil,
            buffer: <<>>,
            parse_state: :idle,
            timer: nil,
            keepalive_timer: nil,
            idle_timeout: @default_idle_timeout,
            abortive_tcp_close: false,
            message_timeout: @default_message_timeout,
            keepalive_interval: @default_keepalive_interval,
            active_n: 100

  # An idle connection hibernates, so the heap grown while copying in a sent
  # message is released instead of being held until the idle timeout.
  def start_link(opts) do
    GenServer.start_link(__MODULE__, opts,
      hibernate_after: Keyword.get(opts, :hibernate_after, @default_hibernate_after)
    )
  end

  @doc """
  Transfers socket ownership to this process and activates it.
  Must be called by the process that currently owns the socket.
  """
  def activate(pid, socket) do
    :gen_tcp.controlling_process(socket, pid)
    GenServer.cast(pid, :activate)
  end

  def activate(pid, socket, :ssl) do
    :ssl.controlling_process(socket, pid)
    GenServer.cast(pid, :activate)
  end

  @doc """
  Sends a SIP message (as iodata) over this connection.
  """
  def send_message(pid, iodata) do
    GenServer.call(pid, {:send, iodata}, 10_000)
  end

  @doc """
  Force-closes the connection with an abortive (RST) close.

  Sets `SO_LINGER = {true, 0}` before stopping so that `:gen_tcp.close/1`
  (called from `terminate/2`) emits a TCP **RST** instead of a FIN. The local
  socket is then freed immediately (→ CLOSED) instead of lingering in
  `FIN_WAIT` — which matters when the peer is unreachable (e.g. the IPSec SA
  carrying this connection has been torn down), where a clean FIN would never
  be acknowledged.
  """
  def force_close(pid) do
    GenServer.cast(pid, :force_close)
  end

  @impl true
  def init(opts) do
    state = %__MODULE__{
      socket: Keyword.fetch!(opts, :socket),
      socket_module: Keyword.get(opts, :socket_module, :gen_tcp),
      protocol: Keyword.get(opts, :protocol, :tcp),
      sippet: Keyword.fetch!(opts, :sippet),
      transport_name: Keyword.fetch!(opts, :transport_name),
      peer: Keyword.fetch!(opts, :peer),
      server_name: Keyword.get(opts, :server_name),
      idle_timeout: Keyword.get(opts, :idle_timeout, @default_idle_timeout),
      abortive_tcp_close: Keyword.get(opts, :abortive_tcp_close, false),
      message_timeout: Keyword.get(opts, :message_timeout, @default_message_timeout),
      keepalive_interval: Keyword.get(opts, :keepalive_interval, @default_keepalive_interval)
    }

    {:ok, state}
  end

  @impl true
  def handle_cast(:activate, state) do
    activate_socket(state)
    {:noreply, state |> set_idle_timer() |> maybe_start_keepalive()}
  end

  def handle_cast(:force_close, state) do
    # Abortive close: RST instead of FIN so the socket is freed immediately,
    # even if the peer is unreachable. terminate/2 performs the actual close.
    {ip, port} = state.peer

    Logger.debug(
      "#{String.upcase(to_string(state.protocol))} connection to #{stringify(ip, port)} force-closed"
    )

    case if(state.socket_module == :gen_tcp,
           do: :inet.setopts(state.socket, [{:linger, {true, 0}}]),
           else: :ok
         ) do
      :ok ->
        :ok

      {:error, reason} ->
        Logger.error(
          "#{String.upcase(to_string(state.protocol))} abortive close failed for #{stringify(ip, port)}: #{inspect(reason)}"
        )
    end

    {:stop, :normal, state}
  end

  @impl true
  def handle_call({:send, iodata}, _from, state) do
    case state.socket_module.send(state.socket, iodata) do
      :ok ->
        {:reply, :ok, set_idle_timer(state)}

      {:error, reason} ->
        {:stop, :normal, {:error, reason}, state}
    end
  end

  @impl true
  def handle_info({:tcp, _socket, data}, state) do
    new_buffer = <<state.buffer::binary, data::binary>>
    parse(%{state | buffer: new_buffer})
  end

  def handle_info({:ssl, _socket, data}, state) do
    activate_socket(state)
    new_buffer = <<state.buffer::binary, data::binary>>
    parse(%{state | buffer: new_buffer})
  end

  def handle_info({:tcp_closed, _socket}, state) do
    {:stop, :normal, state}
  end

  def handle_info({:tcp_error, _socket, _reason}, state) do
    {:stop, :normal, state}
  end

  def handle_info({:tcp_passive, _socket}, state) do
    activate_socket(state)
    {:noreply, state}
  end

  def handle_info({:ssl_closed, _socket}, state), do: {:stop, :normal, state}
  def handle_info({:ssl_error, _socket, _reason}, state), do: {:stop, :normal, state}

  def handle_info({:ssl_passive, _socket}, state) do
    activate_socket(state)
    {:noreply, state}
  end

  def handle_info(:idle_timeout, state) do
    {ip, port} = state.peer

    Logger.debug(
      "#{String.upcase(to_string(state.protocol))} connection to #{stringify(ip, port)} idle timeout"
    )

    if state.abortive_tcp_close do
      handle_cast(:force_close, state)
    else
      {:stop, :normal, state}
    end
  end

  def handle_info(:message_timeout, state) do
    {ip, port} = state.peer

    Logger.debug(
      "#{String.upcase(to_string(state.protocol))} connection to #{stringify(ip, port)} message timeout"
    )

    {:stop, :normal, state}
  end

  def handle_info(:keepalive, state) do
    case state.socket_module.send(state.socket, "\r\n\r\n") do
      :ok ->
        {:noreply, schedule_keepalive(state)}

      {:error, _reason} ->
        {:stop, :normal, state}
    end
  end

  @impl true
  def terminate(_reason, %{socket: socket, socket_module: socket_module}) do
    socket_module.close(socket)
  end

  # -- SIP message parsing from TCP stream --

  # Empty buffer in idle state: wait for more data
  defp parse(%{buffer: <<>>, parse_state: :idle} = state) do
    {:noreply, set_idle_timer(state)}
  end

  # Strip CRLF keep-alive pings in idle state
  defp parse(%{buffer: <<"\r\n", rest::binary>>, parse_state: :idle} = state) do
    # Per RFC 5626 §3.5.1, respond with CRLF for keep-alive
    state.socket_module.send(state.socket, "\r\n")
    parse(%{state | buffer: rest})
  end

  defp parse(%{buffer: <<"\n", rest::binary>>, parse_state: :idle} = state) do
    parse(%{state | buffer: rest})
  end

  # Transition from idle to reading header
  defp parse(%{parse_state: :idle} = state) do
    parse(%{state | parse_state: :read_header} |> set_message_timer())
  end

  # Read header: look for double CRLF separator
  defp parse(%{parse_state: :read_header, buffer: buffer} = state) do
    case find_header_end(buffer) do
      :nomatch ->
        {:noreply, state}

      {pos, len} ->
        header = :binary.part(buffer, 0, pos + len)
        rest = :binary.part(buffer, pos + len, byte_size(buffer) - pos - len)

        case extract_content_length(header) do
          {:ok, clen} ->
            parse(%{state | buffer: rest, parse_state: {:read_body, header, clen}})

          :error ->
            # No Content-Length header: assume empty body
            deliver_message(header, <<>>, state)
            parse(%{state | buffer: rest, parse_state: :idle})
        end
    end
  end

  # Read body: accumulate until Content-Length bytes received
  defp parse(%{parse_state: {:read_body, header, clen}, buffer: buffer} = state) do
    if byte_size(buffer) >= clen do
      <<body::binary-size(clen), rest::binary>> = buffer
      deliver_message(header, body, state)
      parse(%{state | buffer: rest, parse_state: :idle})
    else
      {:noreply, state}
    end
  end

  defp find_header_end(buffer) do
    case :binary.match(buffer, "\r\n\r\n") do
      {pos, 4} -> {pos, 4}
      :nomatch -> :binary.match(buffer, "\n\n")
    end
  end

  # Only a header line named Content-Length or l is considered; text that
  # merely ends in those names or appears in other header values (e.g.
  # "To: tel:5551234") no longer matches, unlike the former unanchored regex.
  defp extract_content_length(header), do: Sippet.Message.Syntax.content_length(header)

  defp deliver_message(
         header,
         body,
         %{
           sippet: sippet,
           peer: {ip, port},
           transport_name: tname,
           protocol: protocol,
           server_name: server_name
         }
       ) do
    message = header <> body

    from =
      if protocol == :tls,
        do: {protocol, ip, port, server_name},
        else: {protocol, ip, port}

    Router.handle_transport_message(sippet, message, from, tname)
  end

  defp activate_socket(%{socket_module: :ssl, socket: socket}),
    do: :ssl.setopts(socket, active: :once)

  defp activate_socket(%{socket: socket, active_n: active_n}),
    do: :inet.setopts(socket, active: active_n)

  # -- Timer management --

  # An idle timeout of :infinity (or 0) keeps an idle connection open.
  defp set_idle_timer(%{idle_timeout: timeout} = state) when timeout in [:infinity, 0],
    do: cancel_timer(state)

  defp set_idle_timer(state) do
    cancel_timer(state)
    ref = Process.send_after(self(), :idle_timeout, state.idle_timeout)
    %{state | timer: ref}
  end

  defp set_message_timer(state) do
    cancel_timer(state)
    ref = Process.send_after(self(), :message_timeout, state.message_timeout)
    %{state | timer: ref}
  end

  defp cancel_timer(%{timer: nil} = state), do: state

  defp cancel_timer(%{timer: ref} = state) do
    Process.cancel_timer(ref)

    receive do
      :idle_timeout -> :ok
      :message_timeout -> :ok
    after
      0 -> :ok
    end

    %{state | timer: nil}
  end

  # -- Keep-alive management --

  defp maybe_start_keepalive(%{keepalive_interval: interval} = state)
       when is_integer(interval) and interval > 0 do
    schedule_keepalive(state)
  end

  defp maybe_start_keepalive(state), do: state

  defp schedule_keepalive(%{keepalive_interval: interval} = state)
       when is_integer(interval) and interval > 0 do
    cancel_keepalive(state)
    ref = Process.send_after(self(), :keepalive, interval)
    %{state | keepalive_timer: ref}
  end

  defp schedule_keepalive(state), do: state

  defp cancel_keepalive(%{keepalive_timer: nil} = state), do: state

  defp cancel_keepalive(%{keepalive_timer: ref} = state) do
    Process.cancel_timer(ref)

    receive do
      :keepalive -> :ok
    after
      0 -> :ok
    end

    %{state | keepalive_timer: nil}
  end

  defp stringify(ip, port) when is_tuple(ip) do
    addr = ip |> :inet_parse.ntoa() |> to_string()
    "#{addr}:#{port}"
  end

  defp stringify(ip, port), do: "#{ip}:#{port}"
end
