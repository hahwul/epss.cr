require "json"
require "./score"
require "./response"

# JSON serialization for `EPSS::Score` and the FIRST API envelope.
#
# A `Score` round-trips through the same row shape the FIRST EPSS API
# returns:
#
# ```json
# {
#   "cve": "CVE-2022-27225",
#   "epss": "0.001870000",
#   "percentile": "0.401290000",
#   "date": "2026-05-18"
# }
# ```
#
# Numeric fields are emitted as strings (matching the upstream API), so a
# `Score#to_json` payload can be replayed against any consumer that
# already parses the FIRST format. `EPSS.from_json` accepts both bare-row
# JSON and full-envelope JSON so a serialized stream from either source
# is consumable.
module EPSS
  struct Score
    def to_json(json : ::JSON::Builder) : Nil
      json.object do
        json.field "cve", @cve
        json_fields(json)
      end
    end

    # :nodoc:
    # The row fields other than `cve`: the shape of a FIRST `time-series`
    # entry, which inherits its CVE from the parent row.
    def json_fields(json : ::JSON::Builder) : Nil
      json.field "epss", format_probability(@epss)
      json.field "percentile", format_probability(@percentile)
      if d = @date
        json.field "date", d.to_s("%Y-%m-%d")
      end
    end

    # Parse a single bare-row JSON object (`{"cve": ..., "epss": ...}`)
    # into one `Score`. For full envelope payloads use `Response.from_json`.
    def self.from_json(input : String | IO) : Score
      scores = EPSS.from_json(input)
      raise ParseError.new("expected one score, got #{scores.size}") if scores.size != 1
      scores.first
    end

    def self.from_json?(input : String | IO) : Score?
      from_json(input)
    rescue Error | ::JSON::ParseException
      nil
    end

    # Keep FIRST's usual nine-decimal API format when it preserves the
    # value. Historical CSV percentiles can carry more precision.
    private def format_probability(value : Float64) : String
      # Scores are bounded to [0, 1]. Each nine-digit decimal has an
      # exact integer numerator, so check the round trip before formatting.
      return value.sign_bit < 0 ? "-0.000000000" : "0.000000000" if value.zero?
      return "1.000000000" if value == 1.0
      units = (value * 1_000_000_000).round.to_i
      return value.to_s unless units / 1_000_000_000.0 == value
      String.build(11) do |io|
        io << "0."
        units.to_s(io, precision: 9)
      end
    end
  end

  struct Response
    # Serialize this response back into the FIRST EPSS envelope shape.
    # Symmetric with `Response.from_json` — capture an API payload,
    # write it to disk for fixture use, then replay it through the same
    # parser and get the same scores, paging fields and `row_count`.
    #
    # A `scope=time-series` response is written back nested: each row's
    # flattened daily entries go into its `time-series` array again, so
    # `data.size` is `row_count` (which drives `more?`).
    def to_json(json : ::JSON::Builder) : Nil
      json.object do
        json.field "status", @status
        json.field "status-code", @status_code
        json.field "version", @version
        json.field "access", @access
        json.field "total", @total
        json.field "offset", @offset
        json.field "limit", @limit
        json.field "data" do
          json.array do
            each_data_row do |start, stop, time_series|
              row = @scores[start]
              json.object do
                json.field "cve", row.cve
                row.json_fields(json)
                if time_series
                  json.field "time-series" do
                    json.array do
                      (start + 1...stop).each { |i| json.object { @scores[i].json_fields(json) } }
                    end
                  end
                end
              end
            end
          end
        end
      end
    end

    # Yield half-open ranges into the flat score array. Validate the complete
    # layout before emitting any rows because callers can edit the scores.
    private def each_data_row(&) : Nil
      if (layout = @row_layout) && valid_layout?(layout)
        start = 0
        layout.each do |entry|
          stop = start + entry[:size]
          yield start, stop, entry[:time_series]
          start = stop
        end
      elsif @row_count < @scores.size && cve_run_count == @row_count
        # Hand-built responses may only have the count of adjacent CVE runs.
        start = 0
        while start < @scores.size
          stop = start + 1
          while stop < @scores.size && @scores[stop].cve == @scores[start].cve
            stop += 1
          end
          yield start, stop, stop - start > 1
          start = stop
        end
      else
        @scores.each_index { |i| yield i, i + 1, false }
      end
    end

    private def valid_layout?(layout : Array(RowLayout)) : Bool
      start = 0
      layout.each do |entry|
        stop = start + entry[:size]
        return false if stop > @scores.size
        (start + 1...stop).each { |i| return false if @scores[i].cve != @scores[start].cve }
        start = stop
      end
      start == @scores.size
    end

    private def cve_run_count : Int32
      return 0 if @scores.empty?
      1 + (1...@scores.size).count { |i| @scores[i].cve != @scores[i - 1].cve }
    end
  end

  # Parse a bare row (`{"cve": ..., "epss": ..., "percentile": ...}`), a bare
  # row array (what `envelope=false` returns), or a full API envelope
  # (`{"status": "OK", "data": [...]}`). Returns an `Array(Score)` in every
  # case.
  def self.from_json(input : String | IO) : Array(Score)
    # Parse exactly once and dispatch on the decoded document: an `IO` is
    # drained by the first pass, so re-reading it downstream would fail with
    # a raw `JSON::ParseException` on an empty stream.
    json = ::JSON.parse(input)
    body = input.is_a?(String) ? input : nil

    return Response.from_json(json, body: body).scores if json.as_a?

    obj = json.as_h? || raise ParseError.new("expected JSON object")

    if obj.has_key?("data") || (obj.has_key?("status") && obj.has_key?("status-code"))
      Response.from_json(json, body: body).scores
    elsif obj.has_key?("cve")
      Response.from_json(::JSON::Any.new([json])).scores
    else
      raise ParseError.new("JSON has neither a 'data' envelope nor a 'cve' key")
    end
  end

  # Parse a non-raising form. Returns `nil` for any malformed input.
  def self.from_json?(input : String | IO) : Array(Score)?
    from_json(input)
  rescue Error | ::JSON::ParseException
    nil
  end
end
