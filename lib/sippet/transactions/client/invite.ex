defmodule Sippet.Transactions.Client.Invite do
  @moduledoc false

  use Sippet.Transactions.Client, initial_state: :calling

  alias Sippet.Message
  alias Sippet.Message.StatusLine
  alias Sippet.Transactions.Client.State

  # RFC 3261 §17.1.1 defaults (overridable via data.timers)
  @default_timer_a 500
  @default_timer_b 64 * @default_timer_a
  @default_timer_d 32_000

  defp timer(data, name, default), do: Map.get(data.timers, name, default)

  defp retry({past_wait, passed_time}, %State{request: request} = data) do
    send_request(request, data)
    new_delay = past_wait * 2

    {new_delay, passed_time} =
      if data.extras[:udp_fallback] do
        elapsed = System.monotonic_time(:millisecond) - data.extras.started_at
        remaining = max(timer(data, :timer_b, @default_timer_b) - elapsed, 0)
        {min(new_delay, remaining), elapsed}
      else
        {new_delay, passed_time}
      end

    {:keep_state_and_data, [{:state_timeout, new_delay, {new_delay, passed_time + new_delay}}]}
  end

  defp build_ack(request, last_response) do
    ack =
      :ack
      |> Message.build_request(request.start_line.request_uri)
      |> Message.put_header(:via, Message.get_header(request, :via))
      |> Message.put_header(:max_forwards, 70)
      |> Message.put_header(:from, Message.get_header(request, :from))
      |> Message.put_header(:to, Message.get_header(request, :to))
      |> Message.put_header(:call_id, Message.get_header(request, :call_id))

    {sequence, _method} = request.headers.cseq
    ack = ack |> Message.put_header(:cseq, {sequence, :ack})

    ack =
      if Message.has_header?(request, :route) do
        ack |> Message.put_header(:route, Message.get_header(request, :route))
      else
        ack
      end

    ack =
      case last_response.headers.to do
        {_, _, %{"tag" => to_tag}} ->
          ack
          |> Message.update_header(:to, nil, fn {display_name, uri, params} ->
            {display_name, uri, params |> Map.put("tag", to_tag)}
          end)

        _otherwise ->
          ack
      end

    %{ack | target: request.target}
  end

  def calling(:enter, _old_state, %State{request: request} = data) do
    send_request(request, data)

    timer_a = timer(data, :timer_a, @default_timer_a)
    timer_b = timer(data, :timer_b, @default_timer_b)

    actions =
      if reliable?(request, data) do
        [{:state_timeout, timer_b, {timer_b, timer_b}}]
      else
        [{:state_timeout, timer_a, {timer_a, timer_a}}]
      end

    data = put_in(data.extras[:started_at], System.monotonic_time(:millisecond))
    {:keep_state, data, actions}
  end

  def calling(:state_timeout, {_past_wait, passed_time} = time_event, data) do
    timer_b = timer(data, :timer_b, @default_timer_b)

    if passed_time >= timer_b do
      timeout(data)
    else
      retry(time_event, data)
    end
  end

  def calling(:cast, {:incoming_response, response}, data) do
    receive_response(response, data)

    case StatusLine.status_code_class(response.start_line) do
      1 ->
        {:next_state, :proceeding, data}

      2 ->
        {:stop, :normal, data}

      _ ->
        {:next_state, :completed, put_in(data.extras[:last_response], response)}
    end
  end

  def calling(:cast, {:error, {:tcp_connect_failed, :eaddrnotavail}}, data) do
    case Message.to_udp_fallback(data.request) do
      nil ->
        shutdown(:eaddrnotavail, data)

      request ->
        Logger.warning(
          "SIP UDP fallback #{inspect(data.key)} after TCP connect failed: :eaddrnotavail"
        )

        data = %{data | request: request, extras: Map.put(data.extras, :udp_fallback, true)}
        send_request(request, data)
        timer_a = timer(data, :timer_a, @default_timer_a)
        elapsed = System.monotonic_time(:millisecond) - data.extras.started_at
        remaining = max(timer(data, :timer_b, @default_timer_b) - elapsed, 0)
        wait = min(timer_a, remaining)
        {:keep_state, data, [{:state_timeout, wait, {timer_a, elapsed + wait}}]}
    end
  end

  def calling(:cast, {:error, reason}, data),
    do: shutdown(reason, data)

  def calling(event_type, event_content, data),
    do: unhandled_event(event_type, event_content, data)

  def proceeding(:enter, _old_state, _data),
    do: :keep_state_and_data

  def proceeding(:cast, {:incoming_response, response}, data) do
    receive_response(response, data)

    case StatusLine.status_code_class(response.start_line) do
      1 ->
        {:keep_state, data}

      2 ->
        {:stop, :normal, data}

      _ ->
        {:next_state, :completed, put_in(data.extras[:last_response], response)}
    end
  end

  def proceeding(:cast, {:error, reason}, data),
    do: shutdown(reason, data)

  def proceeding(event_type, event_content, data),
    do: unhandled_event(event_type, event_content, data)

  def completed(:enter, _old_state, %State{request: request, extras: extras} = data) do
    ack = build_ack(request, extras.last_response)
    send_request(ack, data)
    data = %State{data | extras: extras |> Map.put(:ack, ack)}

    if reliable?(request, data) do
      {:stop, :normal, data}
    else
      timer_d = timer(data, :timer_d, @default_timer_d)
      {:keep_state, data, [{:state_timeout, timer_d, nil}]}
    end
  end

  def completed(:state_timeout, _nil, data),
    do: {:stop, :normal, data}

  def completed(:cast, {:incoming_response, response}, %State{extras: %{ack: ack}} = data) do
    if StatusLine.status_code_class(response.start_line) >= 3 do
      send_request(ack, data)
    end

    :keep_state_and_data
  end

  def completed(:cast, {:error, _reason}, _data),
    do: :keep_state_and_data

  def completed(event_type, event_content, data),
    do: unhandled_event(event_type, event_content, data)
end
