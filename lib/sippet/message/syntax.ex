defmodule Sippet.Message.Syntax do
  @moduledoc false

  # Binary-matching helpers for per-message SIP syntax checks.
  #
  # On OTP 28.1+ a regex literal in a function body is rebuilt on every call,
  # so the hot paths below avoid regexes. Each function documents the
  # expression it replaces; the test suite compares both implementations.

  @separator_key {__MODULE__, :header_body_separator}

  @doc """
  Splits a message into its header and body at the first empty line.

  Same result as `String.split(data, ~r{\\r?\\n\\r?\\n}, parts: 2)`: the
  leftmost separator wins and, at the same position, the longest one.
  """
  @spec split_header_body(binary) :: [binary]
  def split_header_body(data) when is_binary(data),
    do: :binary.split(data, separator_pattern())

  defp separator_pattern() do
    case :persistent_term.get(@separator_key, nil) do
      nil ->
        pattern = :binary.compile_pattern(["\r\n\r\n", "\n\r\n", "\r\n\n", "\n\n"])
        :persistent_term.put(@separator_key, pattern)
        pattern

      pattern ->
        pattern
    end
  end

  defguardp is_token_char(c)
            when c in ?a..?z or c in ?A..?Z or c in ?0..?9 or c in ~c"-.!%*_+`'~"

  @doc """
  Checks whether `value` is a non-empty RFC 3261 token.

  Same result as `Regex.match?(~r/\\A[A-Za-z0-9\\-.!%*_+`'~]+\\z/, value)`.
  """
  @spec token?(binary) :: boolean
  def token?(""), do: false
  def token?(value) when is_binary(value), do: token_chars?(value)

  defp token_chars?(<<c, rest::binary>>) when is_token_char(c), do: token_chars?(rest)
  defp token_chars?(<<>>), do: true
  defp token_chars?(_), do: false

  @doc """
  Checks whether `value` is a non-empty token or host, which can be sent as
  a parameter value without quoting.

  Same result as `Regex.match?(~r/\\A[A-Za-z0-9\\-.!%*_+`'~:\\[\\]]+\\z/, value)`.
  """
  @spec token_or_host?(binary) :: boolean
  def token_or_host?(""), do: false
  def token_or_host?(value) when is_binary(value), do: token_or_host_chars?(value)

  defp token_or_host_chars?(<<c, rest::binary>>)
       when is_token_char(c) or c == ?: or c == ?[ or c == ?],
       do: token_or_host_chars?(rest)

  defp token_or_host_chars?(<<>>), do: true
  defp token_or_host_chars?(_), do: false

  @doc """
  Checks whether `value` contains a colon, such as an IPv6 literal host.

  Same result as `String.contains?(value, ":")`, which compiles a search
  pattern on every call.
  """
  @spec has_colon?(binary) :: boolean
  def has_colon?(<<?:, _::binary>>), do: true
  def has_colon?(<<_, rest::binary>>), do: has_colon?(rest)
  def has_colon?(<<>>), do: false

  @known_atoms ~w(ack bye cancel info invite message notify options prack publish
                  refer register subscribe update udp tcp tls sctp ws wss)a

  @doc """
  Returns the uppercase string of an atom, such as a method or a protocol.

  Same result as `String.upcase(Atom.to_string(atom))`.
  """
  @spec upcase_atom(atom) :: binary
  def upcase_atom(atom)

  for atom <- @known_atoms do
    def upcase_atom(unquote(atom)),
      do: unquote(atom |> Atom.to_string() |> String.upcase())
  end

  def upcase_atom(atom) when is_atom(atom), do: String.upcase(Atom.to_string(atom))

  @doc """
  Extracts the Content-Length value from a header block.

  Looks for the first line whose header name, compared case-insensitively,
  is `Content-Length` or its compact form `l`, followed by optional
  whitespace, `:`, optional whitespace (possibly folded onto continuation
  lines) and digits.

  This replaces `Regex.run(~r/(?:Content-Length|l)\\s*:\\s*(\\d+)/i, header)`,
  which was not anchored to the header name: it also matched names merely
  ending in `l` or `Content-Length` (such as `Url: 5` or
  `XContent-Length: 5`) and text inside header values (such as
  `To: tel:5551234`). Such matches are no longer accepted.
  """
  @spec content_length(binary) :: {:ok, non_neg_integer} | :error
  def content_length(header) when is_binary(header),
    do: header |> :binary.split("\n", [:global]) |> content_length_lines()

  defp content_length_lines([]), do: :error

  defp content_length_lines([line | rest]) do
    with {:ok, value} <- content_length_value(skip_ws(line)),
         {:ok, length} <- content_length_digits(skip_ws(value), rest) do
      {:ok, length}
    else
      _ -> content_length_lines(rest)
    end
  end

  defp content_length_value(<<c, rest::binary>>) when c in ~c"cC" do
    case ci_prefix(rest, "ontent-length") do
      {:ok, rest} -> header_colon(skip_ws(rest))
      :error -> :error
    end
  end

  defp content_length_value(<<c, rest::binary>>) when c in ~c"lL",
    do: header_colon(skip_ws(rest))

  defp content_length_value(_), do: :error

  defp header_colon(<<?:, rest::binary>>), do: {:ok, rest}
  defp header_colon(_), do: :error

  # The value continues on the next line if it is folded (RFC 3261, 7.3.1).
  defp content_length_digits(value, rest) when value in ["", "\r"] do
    case rest do
      [<<c, _::binary>> = line | rest] when c in ~c" \t" ->
        content_length_digits(skip_ws(line), rest)

      _ ->
        :error
    end
  end

  defp content_length_digits(value, _rest) do
    case digits_length(value, 0) do
      0 -> :error
      length -> {:ok, String.to_integer(binary_part(value, 0, length))}
    end
  end

  defp digits_length(<<c, rest::binary>>, length) when c in ?0..?9,
    do: digits_length(rest, length + 1)

  defp digits_length(_, length), do: length

  defp skip_ws(<<c, rest::binary>>) when c in ~c" \t", do: skip_ws(rest)
  defp skip_ws(rest), do: rest

  # Matches a lowercase ASCII prefix case-insensitively.
  defp ci_prefix(rest, <<>>), do: {:ok, rest}

  defp ci_prefix(<<c, rest::binary>>, <<c, expected::binary>>),
    do: ci_prefix(rest, expected)

  defp ci_prefix(<<c, rest::binary>>, <<e, expected::binary>>) when c in ?A..?Z and c + 32 == e,
    do: ci_prefix(rest, expected)

  defp ci_prefix(_, _), do: :error
end
