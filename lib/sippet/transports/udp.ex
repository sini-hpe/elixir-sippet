defmodule Sippet.Transports.UDP do
  @moduledoc """
  Implements an UDP transport.

  The UDP transport consists basically in a single listening and sending
  process, this implementation itself.

  This process creates an UDP socket and keeps listening for datagrams in
  active mode. Its job is to forward the datagrams to the processing receiver
  defined in `Sippet.Transports.Receiver`.
  """

  use GenServer

  alias Sippet.Message
  alias Sippet.Transports.SocketPolicy

  require Logger

  defstruct socket: nil,
            family: :inet,
            sippet: nil,
            transport_name: nil,
            dev: nil

  @doc """
  Starts the UDP transport.
  """
  def start_link(options) when is_list(options) do
    name =
      case Keyword.fetch(options, :name) do
        {:ok, name} when is_atom(name) ->
          name

        {:ok, other} ->
          raise ArgumentError, "expected :name to be an atom, got: #{inspect(other)}"

        :error ->
          raise ArgumentError, "expected :name option to be present"
      end

    port =
      case Keyword.fetch(options, :port) do
        {:ok, port} when is_integer(port) and port > 0 and port < 65536 ->
          port

        {:ok, other} ->
          raise ArgumentError,
                "expected :port to be an integer between 1 and 65535, got: #{inspect(other)}"

        :error ->
          5060
      end

    {address, family} =
      case Keyword.fetch(options, :address) do
        {:ok, {address, family}} when family in [:inet, :inet6] and is_binary(address) ->
          {address, family}

        {:ok, address} when is_binary(address) ->
          {address, :inet}

        {:ok, other} ->
          raise ArgumentError,
                "expected :address to be an address or {address, family} tuple, got: " <>
                  "#{inspect(other)}"

        :error ->
          {"0.0.0.0", :inet}
      end

    transport_name =
      case Keyword.fetch(options, :transport_name) do
        {:ok, tn} when is_atom(tn) -> tn
        _ -> :udp
      end

    dev =
      case Keyword.fetch(options, :dev) do
        {:ok, dev} when is_binary(dev) and dev != "" -> dev
        _ -> nil
      end

    security_protected =
      case Keyword.fetch(options, :security_protected) do
        {:ok, true} -> true
        _ -> false
      end

    dscp =
      case Keyword.fetch(options, :dscp) do
        {:ok, v} when is_integer(v) and v >= 0 and v <= 63 -> v
        _ -> nil
      end

    ip =
      case resolve_name(address, family) do
        {:ok, ip} ->
          ip

        {:error, reason} ->
          raise ArgumentError,
                ":address contains an invalid IP or DNS name, got: #{inspect(reason)}"
      end

    GenServer.start_link(
      __MODULE__,
      {name, ip, port, family, transport_name, dev, security_protected, dscp}
    )
  end

  @impl true
  def init({name, ip, port, family, transport_name, dev, security_protected, dscp}) do
    # Bind synchronously so start_link only returns {:ok, pid} once the socket
    # is actually open. A bind failure stops the transport with {:open_failed,
    # reason} and surfaces to the supervisor instead of being silently retried
    # every 10s while the transport falsely reports a healthy status.
    sock_opts =
      [:binary, {:active, true}, {:ip, ip}, family] ++
        SocketPolicy.bind_to_device_opts(dev) ++ SocketPolicy.dscp_opts(dscp)

    case :gen_udp.open(port, sock_opts) do
      {:ok, socket} ->
        if security_protected do
          SocketPolicy.apply_xfrm_policy(socket, family, :udp)
        end

        # Register only after the socket is bound, so the router never routes
        # to a transport whose socket is not ready.
        Sippet.register_transport(name, transport_name, :udp, false)

        # Expose socket + family so any process can send directly (bypass GenServer)
        Registry.put_meta(name, {:udp_socket, transport_name}, {socket, family})

        Logger.debug(
          "#{inspect(self())} started transport " <>
            "#{stringify_sockname(socket)}/udp (#{transport_name})"
        )

        state = %__MODULE__{
          socket: socket,
          family: family,
          sippet: name,
          transport_name: transport_name,
          dev: dev
        }

        {:ok, state}

      {:error, reason} ->
        Logger.error(
          "#{inspect(self())} failed to bind #{stringify_ip(ip)}:#{port}/udp " <>
            "(#{transport_name}): #{inspect(reason)}"
        )

        {:stop, {:open_failed, reason}}
    end
  end

  @impl true
  def handle_info(
        {:udp, _socket, from_ip, from_port, packet},
        %{sippet: sippet, transport_name: transport_name} = state
      ) do
    Sippet.Router.handle_transport_message(
      sippet,
      packet,
      {:udp, from_ip, from_port},
      transport_name
    )

    {:noreply, state}
  end

  @impl true
  def handle_cast(
        {:send_message, message, to_host, to_port, key},
        %{socket: socket, family: family, sippet: sippet} = state
      ) do
    result =
      with {:ok, to_ip} <- resolve_name(to_host, family),
           iodata <- Message.to_iodata(message),
           :ok <- :gen_udp.send(socket, {to_ip, to_port}, iodata) do
        :ok
      end

    # Log the actual outcome so a logged send always reflects a real result.
    case result do
      :ok ->
        Logger.debug([
          "[#{state.sippet}][#{transport_label(state)}] sent message to #{stringify_hostport(to_host, to_port)}/udp",
          ", #{inspect(key)}"
        ])

      {:error, reason} ->
        Logger.log(Sippet.Router.send_error_level(reason), [
          "[#{state.sippet}][#{transport_label(state)}] failed to send message to #{stringify_hostport(to_host, to_port)}/udp",
          ", #{inspect(key)}: #{inspect(reason)}"
        ])

        if key != nil do
          Sippet.Router.receive_transport_error(sippet, key, reason)
        end
    end

    {:noreply, state}
  end

  @impl true
  def terminate(reason, %{socket: socket}) do
    Logger.debug(
      "stopped transport #{stringify_sockname(socket)}/udp, reason: #{inspect(reason)}"
    )

    :gen_udp.close(socket)
  end

  defp resolve_name(host, _family) when is_tuple(host), do: {:ok, host}

  defp resolve_name(host, family) do
    host
    |> String.to_charlist()
    |> :inet.getaddr(family)
  end

  defp stringify_sockname(socket) do
    {:ok, {ip, port}} = :inet.sockname(socket)

    address =
      ip
      |> :inet_parse.ntoa()
      |> to_string()

    "#{address}:#{port}"
  end

  defp stringify_ip(ip) do
    ip
    |> :inet_parse.ntoa()
    |> to_string()
  end

  defp stringify_hostport(host, port) when is_tuple(host),
    do: stringify_hostport(stringify_ip(host), port)

  defp stringify_hostport(host, port) do
    "#{host}:#{port}"
  end

  defp transport_label(%{sippet: sippet, transport_name: tn}) do
    prefix = Atom.to_string(sippet) <> "_"
    full = Atom.to_string(tn)

    case String.split(full, prefix, parts: 2) do
      ["", local] -> local
      _ -> full
    end
  end
end
