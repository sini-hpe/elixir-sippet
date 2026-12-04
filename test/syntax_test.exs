defmodule Sippet.Message.SyntaxRegexReference do
  # The regex-based code replaced by `Sippet.Message.Syntax`, kept verbatim
  # as a differential reference.

  def split_header_body(data), do: String.split(data, ~r{\r?\n\r?\n}, parts: 2)

  def token?(value), do: Regex.match?(~r/\A[A-Za-z0-9\-.!%*_+`'~]+\z/, value)

  def token_or_host?(value), do: Regex.match?(~r/\A[A-Za-z0-9\-.!%*_+`'~:\[\]]+\z/, value)

  def content_length(header) do
    case Regex.run(~r/(?:Content-Length|l)\s*:\s*(\d+)/i, header) do
      [_, length] -> {:ok, String.to_integer(length)}
      nil -> :error
    end
  end

  def upcase_atom(atom), do: String.upcase(Atom.to_string(atom))

  def has_colon?(value), do: String.contains?(value, ":")

  def to_protocol(string) do
    string = String.upcase(string)

    if string in Sippet.Message.known_protocols(),
      do: string |> String.downcase() |> String.to_atom(),
      else: string
  end
end

defmodule Sippet.Message.SyntaxTest do
  use ExUnit.Case, async: true

  alias Sippet.Message
  alias Sippet.Message.Syntax
  alias Sippet.Message.SyntaxRegexReference, as: Reference

  @random_cases 100_000

  defp outcome(fun, input) do
    {:returned, fun.(input)}
  rescue
    exception -> {:raised, exception.__struct__}
  end

  defp mismatches(inputs, new, old) do
    Enum.flat_map(inputs, fn input ->
      expected = outcome(old, input)
      actual = outcome(new, input)
      if expected == actual, do: [], else: [{input, expected: expected, actual: actual}]
    end)
  end

  defp random_strings(alphabet, max_length, count) do
    alphabet = List.to_tuple(alphabet)

    for _ <- 1..count do
      for _ <- 1..(:rand.uniform(max_length + 1) - 1)//1, into: "" do
        <<elem(alphabet, :rand.uniform(tuple_size(alphabet)) - 1)>>
      end
    end
  end

  describe "split_header_body/1" do
    @split_corpus [
      "",
      "\n",
      "\r\n",
      "\n\n",
      "\r\n\r\n",
      "\n\r\n",
      "\r\n\n",
      "\r\r\n\n",
      "\n\n\n",
      "\r\n\r\n\r\n\r\n",
      "a\r\n\r",
      "a\r\nb\r\n\r\nbody",
      "a\nb\n\nbody",
      "a\r\nb\n\r\nbody\r\n\r\nmore",
      "a\r\nb\r\n\nbody",
      "a\r\r\n\r\nbody",
      "INVITE sip:bob@biloxi.com SIP/2.0\r\nVia: SIP/2.0/UDP pc33\r\nContent-Length: 4\r\n\r\nv=0\r\n",
      "SIP/2.0 200 OK\r\nContent-Length: 0\r\n\r\n",
      "SIP/2.0 200 OK\nContent-Length: 0\n\n",
      "no separator at all",
      "trailing\r\n"
    ]

    test "corpus results are identical to the regex implementation" do
      assert mismatches(
               @split_corpus,
               &Syntax.split_header_body/1,
               &Reference.split_header_body/1
             ) ==
               []
    end

    @tag timeout: :infinity
    test "random results are identical to the regex implementation" do
      :rand.seed(:exsss, {1, 2, 3})
      strings = random_strings(~c"\r\n\r\n\r\n\r\nab: " ++ [0, 0xFF], 24, @random_cases)

      assert length(strings) == @random_cases

      assert strings
             |> mismatches(&Syntax.split_header_body/1, &Reference.split_header_body/1)
             |> Enum.take(10) == []
    end
  end

  describe "token?/1 and token_or_host?/1" do
    @token_corpus [
      "",
      "udp",
      "z9hG4bK776asdhds",
      "a-b.c!d%e*f_g+h`i'j~k",
      "[2001:db8::1]",
      "10.0.0.1:5060",
      "with space",
      "quote\"d",
      "semi;colon",
      "new\nline",
      "trailing\n",
      "\n",
      "tab\t",
      "comma,",
      "slash/",
      "at@",
      "equal=",
      "non-ascii-é",
      <<0>>,
      <<255>>
    ]

    @token_alphabet ~c"aZ09-.!%*_+`'~:[]:[]\"; \t\n\r,/@=(){}<>?\\" ++ [0, 0xC3, 0xA9, 0xFF]

    test "corpus results are identical to the regex implementation" do
      assert mismatches(@token_corpus, &Syntax.token?/1, &Reference.token?/1) == []

      assert mismatches(@token_corpus, &Syntax.token_or_host?/1, &Reference.token_or_host?/1) ==
               []
    end

    @tag timeout: :infinity
    test "random results are identical to the regex implementation" do
      :rand.seed(:exsss, {1, 2, 3})
      strings = random_strings(@token_alphabet, 8, @random_cases)

      assert length(strings) == @random_cases
      assert strings |> mismatches(&Syntax.token?/1, &Reference.token?/1) |> Enum.take(10) == []

      assert strings
             |> mismatches(&Syntax.token_or_host?/1, &Reference.token_or_host?/1)
             |> Enum.take(10) == []
    end
  end

  describe "has_colon?/1" do
    test "results are identical to String.contains?/2" do
      :rand.seed(:exsss, {1, 2, 3})

      inputs =
        ["", ":", "a:", ":a", "2001:db8::1", "[::1]", "10.0.0.1", "example.com"] ++
          random_strings(~c"a1.:[]", 12, 10_000)

      assert mismatches(inputs, &Syntax.has_colon?/1, &Reference.has_colon?/1) == []
    end
  end

  describe "content_length/1" do
    @start_lines [
      "INVITE sip:bob@biloxi.example.com SIP/2.0",
      "SIP/2.0 200 OK",
      "REGISTER sip:ims.mnc001.mcc001.3gppnetwork.org SIP/2.0"
    ]

    @header_lines [
      "Via: SIP/2.0/TCP 100.201.6.159:5100;branch=z9hG4bK776asdhds;rport",
      "Max-Forwards: 70",
      "To: <sip:+6669001694@ims.mnc001.mcc001.3gppnetwork.org>",
      "From: <tel:+6669001694>;tag=1928301774",
      "Call-ID: a84b4c76e66710@pc33.atlanta.example.com",
      "CSeq: 314159 INVITE",
      "Contact: <sip:001010000001694@100.201.6.159:5100;transport=tcp>;expires=600000",
      "Contact: <sip:alice@[fd00::1]:5062>;+sip.instance=\"<urn:gsma:imei:35209900-176148-1>\"",
      "Route: <sip:pcscf.ims.mnc001.mcc001.3gppnetwork.org:5060;lr>",
      "P-Asserted-Identity: <sip:+123;phone-context=ims.example@host;user=phone>",
      "P-Access-Network-Info: 3GPP-E-UTRAN-FDD; utran-cell-id-3gpp=0010100010019B01",
      "Content-Type: application/sdp",
      "Supported: path, gruu, sec-agree",
      "Allow: INVITE, ACK, CANCEL, BYE, UPDATE",
      "Expires: 600000",
      "Subject: hello",
      "User-Agent: Test UA 1.0"
    ]

    @content_length_lines [
      "Content-Length: 0",
      "Content-Length: 142",
      "Content-Length:142",
      "Content-Length :  142",
      "content-length: 7",
      "CONTENT-LENGTH:\t9",
      "Content-length:\t \t31",
      "l: 12",
      "L:5",
      "l :\t8",
      "Content-Length:\r\n 77",
      "Content-Length: \r\n\t42",
      "l:\r\n  \r\n 3",
      "Content-Length: 123456789012345678901234567890"
    ]

    @content_length_corpus [
                             "",
                             "\r\n\r\n",
                             "SIP/2.0 200 OK\r\n\r\n",
                             "SIP/2.0 200 OK\r\nContent-Length: abc\r\n\r\n",
                             "SIP/2.0 200 OK\r\nContent-Length: abc\r\nl: 4\r\n\r\n",
                             "SIP/2.0 200 OK\r\nContent-Length: 5\r\nl: 7\r\n\r\n",
                             "SIP/2.0 200 OK\r\nl: 7\r\nContent-Length: 5\r\n\r\n",
                             "SIP/2.0 200 OK\nContent-Length: 5\n\n",
                             "SIP/2.0 200 OK\r\nContent-Length:\r\n\r\n"
                           ] ++
                             for(
                               start <- @start_lines,
                               line <- @content_length_lines,
                               eol <- ["\r\n", "\n"],
                               do:
                                 Enum.join(
                                   [start | Enum.take(@header_lines, 6)] ++
                                     [line | Enum.drop(@header_lines, 6)],
                                   eol
                                 ) <> eol <> eol
                             ) ++
                             for(
                               start <- @start_lines,
                               do: Enum.join([start | @header_lines], "\r\n") <> "\r\n\r\n"
                             )

    test "corpus results are identical to the regex implementation" do
      assert mismatches(
               @content_length_corpus,
               &Syntax.content_length/1,
               &Reference.content_length/1
             ) ==
               []
    end

    @tag timeout: :infinity
    test "random header blocks give results identical to the regex implementation" do
      :rand.seed(:exsss, {1, 2, 3})

      headers =
        for _ <- 1..20_000 do
          pick = fn list -> Enum.at(list, :rand.uniform(length(list)) - 1) end
          eol = pick.(["\r\n", "\n"])
          lines = Enum.take_random(@header_lines, :rand.uniform(length(@header_lines)))

          lines =
            case :rand.uniform(3) do
              1 ->
                lines

              2 ->
                List.insert_at(
                  lines,
                  :rand.uniform(length(lines) + 1) - 1,
                  pick.(@content_length_lines)
                )

              3 ->
                lines ++ [pick.(@content_length_lines), pick.(@content_length_lines)]
            end

          Enum.join([pick.(@start_lines) | lines], eol) <> eol <> eol
        end

      assert headers
             |> mismatches(&Syntax.content_length/1, &Reference.content_length/1)
             |> Enum.take(10) == []
    end

    test "only header names Content-Length and l are accepted (deviation from the regex)" do
      for header <- [
            "SIP/2.0 200 OK\r\nUrl: 5\r\n\r\n",
            "SIP/2.0 200 OK\r\nXContent-Length: 5\r\n\r\n",
            "SIP/2.0 200 OK\r\nTo: tel:5551234\r\n\r\n"
          ] do
        assert {:ok, _} = Reference.content_length(header)
        assert Syntax.content_length(header) == :error
      end

      header = "SIP/2.0 200 OK\r\nTo: tel:5551234\r\nContent-Length: 10\r\n\r\n"
      assert Reference.content_length(header) == {:ok, 5_551_234}
      assert Syntax.content_length(header) == {:ok, 10}
    end
  end

  describe "upcase_atom/1 and Message.to_protocol/1" do
    @atoms ~w(ack bye cancel info invite message notify options prack publish refer register
              subscribe update pull push store udp tcp tls sctp ws wss dtls dccp amqp stomp
              foo Mixed nil true é)a

    test "upcase_atom/1 results are identical to String.upcase/1" do
      assert mismatches(@atoms, &Syntax.upcase_atom/1, &Reference.upcase_atom/1) == []
    end

    test "to_protocol/1 results are identical to the String.upcase/1 implementation" do
      strings =
        Enum.flat_map(Message.known_protocols(), fn p ->
          [p, String.downcase(p), String.capitalize(p), p <> "x"]
        end) ++ ["", "aaa", "uDp", "é", "ß", "ws "]

      assert mismatches(strings, &Message.to_protocol/1, &Reference.to_protocol/1) == []
    end
  end
end
