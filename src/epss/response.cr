require "json"
require "./score"
require "./query"

module EPSS
  # Decoded envelope from a single FIRST EPSS API call.
  #
  # ```
  # resp = client.fetch(Query.new(cves: ["CVE-2022-27225"]))
  # resp.total     # => 1
  # resp.scores[0] # => EPSS::Score
  # ```
  #
  # `Response` is also `Enumerable(Score)`, so it can be iterated and
  # filtered directly without first reading `#scores`.
  struct Response
    include Enumerable(Score)

    private alias RowLayout = NamedTuple(size: Int32, time_series: Bool)

    @row_layout : Array(RowLayout)? = nil

    getter status : String
    getter status_code : Int32
    getter version : String
    getter access : String
    getter total : Int32
    getter offset : Int32
    getter limit : Int32
    getter scores : Array(Score)
    # Number of rows the server returned in `data` *before* any
    # time-series flattening. This is what advances pagination — the
    # flattened `scores` array can be much larger than `data.size` when
    # `scope=time-series` expands each row into ~30 daily entries.
    getter row_count : Int32

    def initialize(
      @status : String,
      @status_code : Int32,
      @version : String,
      @access : String,
      @total : Int32,
      @offset : Int32,
      @limit : Int32,
      @scores : Array(Score),
      @row_count : Int32 = scores.size,
    )
    end

    delegate :each, :size, :[], to: @scores

    # Whether the API reported the request as successful. Mirrors the
    # FIRST envelope's `status: "OK"` convention.
    def ok? : Bool
      @status == "OK" && @status_code == 200
    end

    # Whether more pages exist beyond this response. Compares the
    # server-reported `offset + row_count` against `total`, so this stays
    # correct even when time-series flattening inflates `scores`.
    # An empty or count-only page cannot advance the offset.
    def more? : Bool
      # Int64: `offset` is any Int32 a payload carries, so the Int32 sum
      # can overflow.
      @limit != 0 && @row_count > 0 && @offset.to_i64 + @row_count < @total
    end

    # Decode a FIRST EPSS API JSON payload. Raises `EPSS::APIError` if the
    # envelope reports an error, or `EPSS::ParseError` if the JSON is
    # missing required fields.
    def self.from_json(input : String | IO) : Response
      from_json(::JSON.parse(input), body: input.is_a?(String) ? input : nil)
    end

    # Decode an already-parsed payload. Used by `EPSS.from_json`, which has
    # to inspect the document's shape before dispatching and must not parse
    # the same input twice — an `IO` is consumed by the first pass.
    #
    # `body` is carried into `APIError#body`. The client supplies paging
    # defaults from its headers and request for metadata absent in the JSON.
    def self.from_json(
      json : ::JSON::Any,
      *,
      body : String? = nil,
      default_offset : Int32 = 0,
      default_limit : Int32? = nil,
      bare_total : Int32? = nil,
      bare_version : String? = nil,
      bare_access : String? = nil,
    ) : Response
      # `envelope=false` asks the API for the bare data array instead of the
      # status wrapper. Use client-supplied metadata when available.
      if rows = json.as_a?
        scores, layout = decode_rows(rows)
        return new(
          status: "OK",
          status_code: 200,
          version: bare_version || "1.0",
          access: bare_access || "public",
          total: nonnegative(bare_total || rows.size, "total"),
          offset: nonnegative(default_offset, "offset"),
          limit: nonnegative(default_limit || rows.size, "limit"),
          row_count: rows.size,
          scores: scores,
        ).with_row_layout(layout)
      end

      obj = json.as_h? || raise ParseError.new("expected JSON object at top level")

      status = string(obj, "status")
      status_code = int(obj, "status-code")

      if status != "OK" || status_code != 200
        message = message_of(obj) || "EPSS API error"
        raise APIError.new(message, status: status_code, body: body)
      end

      data_node = obj["data"]? || raise ParseError.new("missing data array in EPSS response")
      data = data_node.as_a? || raise ParseError.new("data field is not an array")

      scores, layout = decode_rows(data)
      row_count = data.size

      new(
        status: status,
        status_code: status_code,
        version: string(obj, "version", default: "1.0"),
        access: string(obj, "access", default: "public"),
        total: nonnegative(int(obj, "total", default: row_count), "total"),
        offset: nonnegative(int(obj, "offset", default: default_offset), "offset"),
        limit: nonnegative(int(obj, "limit", default: default_limit || row_count), "limit"),
        row_count: row_count,
        scores: scores,
      ).with_row_layout(layout)
    end

    protected def with_row_layout(layout : Array(RowLayout)?) : self
      @row_layout = layout
      self
    end

    private def self.nonnegative(value : Int32, key : String) : Int32
      raise ParseError.new("negative '#{key}' in EPSS response: #{value}") if value < 0
      value
    end

    # :nodoc:
    # The `message` of a FIRST error envelope in `body`, or `nil` when `body`
    # is not one. FIRST sends `message` as an array of strings (e.g.
    # `["listNoResults"]` with HTTP 422), so both shapes are accepted. With
    # `envelope=false` the same error arrives as `{"error":["listNoResults"]}`.
    def self.error_message(body : String) : String?
      ::JSON.parse(body).as_h?.try { |obj| message_of(obj) }
    rescue ::JSON::ParseException
      nil
    end

    private def self.message_of(obj : Hash(String, ::JSON::Any)) : String?
      node = obj["message"]? || obj["error"]?
      return unless node
      if list = node.as_a?
        list.compact_map(&.as_s?).join(", ").presence
      else
        node.as_s?.presence
      end
    end

    private def self.decode_rows(rows : Array(::JSON::Any)) : {Array(Score), Array(RowLayout)?}
      # An input array can exceed one API page, even if its first row is
      # invalid. Reserve at most one page after validating the first score.
      capacity = Math.min(rows.size, Query::MAX_PAGE_LIMIT)
      scores = nil
      layout = nil
      rows.each do |node|
        row = node.as_h? || raise ParseError.new("expected object in data array, got #{node}")
        cve = row["cve"]?.try(&.as_s?) || raise ParseError.new("missing cve in data row")
        score = build_score(cve, row)
        scores ||= Array(Score).new(capacity)
        start = scores.size
        scores << score

        time_series = row["time-series"]?
        if time_series
          entries = time_series.as_a? || raise ParseError.new("time-series field is not an array")
          # Flat responses need no layout. Until the first series each
          # earlier row contributed exactly one score.
          unless layout
            layout = Array(RowLayout).new(capacity)
            start.times { layout << {size: 1, time_series: false} }
          end
          entries.each do |entry|
            day = entry.as_h? || raise ParseError.new("expected object in time-series array")
            scores << build_score(cve, day)
          end
        end
        layout << {size: scores.size - start, time_series: !time_series.nil?} if layout
      end
      {scores || [] of Score, layout}
    end

    private def self.build_score(cve : String, h : Hash(String, ::JSON::Any)) : Score
      Score.from_row(
        cve: cve,
        epss: h["epss"]?.try(&.raw) || raise(ParseError.new("missing epss in data row")),
        percentile: h["percentile"]?.try(&.raw) || raise(ParseError.new("missing percentile in data row")),
        date: h["date"]?.try(&.raw),
      )
    end

    private def self.string(obj : Hash(String, ::JSON::Any), key : String, *, default : String? = nil) : String
      if v = obj[key]?
        v.as_s? || v.to_s
      else
        default || raise ParseError.new("missing string field '#{key}' in EPSS response")
      end
    end

    # Int32 range expressed as Int64 / Float64 bounds so we can guard the
    # numeric branches below *before* attempting a conversion that would
    # otherwise raise a raw `OverflowError` (e.g. a JSON value of
    # 2147483648). Out-of-range values surface as the library's
    # `ParseError`, consistent with every other malformed-field path here.
    INT32_RANGE_I64 = Int32::MIN.to_i64..Int32::MAX.to_i64
    INT32_MIN_F64   = Int32::MIN.to_f64
    INT32_MAX_F64   = Int32::MAX.to_f64

    private def self.int(obj : Hash(String, ::JSON::Any), key : String, *, default : Int32? = nil) : Int32
      if v = obj[key]?
        case raw = v.raw
        when Int64
          INT32_RANGE_I64.includes?(raw) ? raw.to_i32 : raise ParseError.new("integer value out of range for '#{key}': #{raw}")
        when Int32  then raw
        when String then raw.to_i32? || raise ParseError.new("non-integer value for '#{key}': #{raw}")
        when Float
          if raw < INT32_MIN_F64 || raw > INT32_MAX_F64
            raise ParseError.new("integer value out of range for '#{key}': #{raw}")
          elsif raw.to_i32.to_f == raw
            raw.to_i32
          else
            raise ParseError.new("non-integer value for '#{key}': #{raw}")
          end
        else
          raise ParseError.new("non-integer value for '#{key}': #{raw}")
        end
      else
        default || raise ParseError.new("missing integer field '#{key}' in EPSS response")
      end
    end
  end
end
