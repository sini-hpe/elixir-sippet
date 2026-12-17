defmodule Sippet.Transports.TLS do
  @moduledoc """
  Implements a TLS transport using the pooled stream connection engine.

  TLS connections use OTP's SSL sockets for listening, handshaking, connecting,
  sending, and receiving. The stream engine retains the TCP transport's async
  connection setup, per-peer pooling, queue limits, and SIP framing.
  """

  @doc """
  Starts a TLS transport.

  Required options are the same as `Sippet.Transports.TCP.start_link/1`, with
  `:tls_server_options` and `:tls_client_options` providing OTP SSL options.
  """
  def start_link(options) when is_list(options) do
    options
    |> Keyword.put(:protocol, :tls)
    |> Sippet.Transports.TCP.start_link()
  end

  def child_spec(options) do
    %{
      id: {__MODULE__, Keyword.get(options, :transport_name, :tls)},
      start: {__MODULE__, :start_link, [options]},
      restart: :permanent
    }
  end
end
