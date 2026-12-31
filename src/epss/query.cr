require "uri"
require "time"

module EPSS
  # A pure value object describing one query to the FIRST EPSS API.
  #
  # All filter fields are optional. The struct is immutable; use `with`
  # methods to derive a new query (`q.with_date(...)`, `q.with_cves(...)`).
  #
  # Encode to a query-string fragment with `#to_params`. The `EPSS::Client`
  # uses this internally and is the usual caller — but the struct is
  # exposed publicly so consumers can build URLs without going through
  # the HTTP client (useful for caching layers and offline tooling).
  struct Query
    # CVE IDs to filter on. Stripped and upper-cased at construction so
    # comparisons against `query.cves` are predictable; the FIRST API
    # itself is case-insensitive on CVE ids but matches nothing for an id
    # with leading whitespace. The list is joined with `,` at request time.
    # FIRST caps the joined value at `MAX_CVE_PARAM` characters.
    def cves : Array(String)
      @cves.dup
    end

    # FIRST's documented ceiling for the `cve` parameter, commas included.
    # A longer value is not rejected by the server — it silently matches
    # nothing — so `Query` refuses to build one.
    MAX_CVE_PARAM = 2000

    # FIRST's maximum row count for one request.
    MAX_PAGE_LIMIT = 10_000

    # Specific publication date to query historical scores for.
    getter date : Time?

    # Only CVEs added to the EPSS dataset within the last `days` days
    # (FIRST's `days` parameter, starting at 1).
    getter days : Int32?

    # Lower-bound thresholds (`epss >= x` / `percentile >= x`, inclusive).
    getter epss_gt : Float64?
    getter percentile_gt : Float64?

    # Upper-bound thresholds (`epss <= x` / `percentile <= x`, inclusive).
    getter epss_lt : Float64?
    getter percentile_lt : Float64?

    # Free-text search on the CVE ID (FIRST's `q`, partial matches allowed —
    # e.g. `"CVE-2024-3"`). It does not search descriptions.
    getter q : String?

    # Scope: `"time-series"` enables the 30-day series view.
    getter scope : String?

    # Sort order — e.g. `"!epss"` (or `"-epss"`) for descending by EPSS,
    # `"epss"` for ascending. Sent as FIRST's global `sort` parameter, whose
    # descending prefix is `-`: the API silently ignores an `order`
    # parameter and a `!` prefix, so a leading `!` is translated to `-`.
    getter order : String?

    # Pagination. Zero requests only the count of matching CVEs. A limit
    # above `MAX_PAGE_LIMIT` is a total budget for paginated iteration.
    getter offset : Int32?
    getter limit : Int32?

    # Comma-separated list of fields to return. Use `Client#fetch_raw`
    # when the projection omits a field required by `Score`.
    def fields : Array(String)?
      @fields.try(&.dup)
    end

    # Request pretty-printed JSON. Off by default (extra whitespace is
    # wasted bandwidth for programmatic consumers); set when capturing
    # API responses to disk for human review.
    getter pretty : Bool?

    # Force the FIRST envelope wrapper. The EPSS endpoint already wraps
    # responses by default, but `envelope=false` can be requested to
    # receive a bare data array — set this explicitly when you want to
    # override the server's default behavior.
    getter envelope : Bool?

    # Callback function name for FIRST's JSONP representation. Use with
    # `Client#fetch_raw`.
    getter callback : String?

    def initialize(
      @cves : Array(String) = [] of String,
      @date : Time? = nil,
      @days : Int32? = nil,
      @epss_gt : Float64? = nil,
      @percentile_gt : Float64? = nil,
      @epss_lt : Float64? = nil,
      @percentile_lt : Float64? = nil,
      @q : String? = nil,
      @scope : String? = nil,
      @order : String? = nil,
      @offset : Int32? = nil,
      @limit : Int32? = nil,
      @fields : Array(String)? = nil,
      @pretty : Bool? = nil,
      @envelope : Bool? = nil,
      @callback : String? = nil,
    )
      @cves = @cves.map(&.strip.upcase)
      @fields = @fields.try(&.dup)
      validate!
    end

    # Build a query that filters by a single CVE id. Sugar for the
    # common case where `with_cves([cve])` would otherwise be required.
    #
    # ```
    # EPSS::Query.for_cve("CVE-2022-27225")
    # ```
    def self.for_cve(cve : String) : Query
      new(cves: [cve])
    end

    # Build a query that filters by multiple CVE ids.
    def self.for_cves(cves : Enumerable(String)) : Query
      new(cves: cves.to_a)
    end

    # Highest-EPSS-first query bounded by `n` rows. Use as a starting
    # point for "top-N" dashboards.
    #
    # ```
    # EPSS::Client.new.fetch(EPSS::Query.top(10)).scores
    # ```
    def self.top(n : Int32) : Query
      new(order: "!epss", limit: n)
    end

    # CVEs whose EPSS probability is at or above `threshold`. Defaults
    # to the 0.95 cutoff commonly used by tier-1 triage policies.
    def self.above(threshold : Float64 = 0.95) : Query
      new(epss_gt: threshold, order: "!epss")
    end

    # CVEs whose EPSS probability is at or below `threshold`. Pair
    # with `above` for inverse filters.
    def self.below(threshold : Float64) : Query
      new(epss_lt: threshold)
    end

    # Partial CVE-ID search, sorted by EPSS descending.
    #
    # ```
    # EPSS::Query.search("CVE-2024-3")
    # ```
    def self.search(text : String) : Query
      new(q: text, order: "!epss")
    end

    # Restrict results to CVEs added to the EPSS dataset in the last
    # `days` days. Maps to the FIRST `days` parameter rather than
    # client-side filtering.
    def self.recent(days : Int32) : Query
      new(days: days)
    end

    def with_cves(cves : Array(String) | String) : Query
      list = cves.is_a?(String) ? [cves] : cves
      copy(cves: list)
    end

    # Singular form of `with_cves`. Mirrors `Query.for_cve` for fluent
    # chains where a `Query` already exists.
    def with_cve(cve : String) : Query
      copy(cves: [cve])
    end

    def with_offset(offset : Int32) : Query
      copy(offset: offset)
    end

    def with_limit(limit : Int32) : Query
      copy(limit: limit)
    end

    def with_date(date : Time) : Query
      copy(date: date)
    end

    def with_days(days : Int32) : Query
      copy(days: days)
    end

    def with_epss_gt(value : Float64) : Query
      copy(epss_gt: value)
    end

    def with_epss_lt(value : Float64) : Query
      copy(epss_lt: value)
    end

    def with_percentile_gt(value : Float64) : Query
      copy(percentile_gt: value)
    end

    def with_percentile_lt(value : Float64) : Query
      copy(percentile_lt: value)
    end

    def with_q(value : String) : Query
      copy(q: value)
    end

    def with_scope(value : String) : Query
      copy(scope: value)
    end

    def with_order(value : String) : Query
      copy(order: value)
    end

    def with_fields(value : Array(String) | String) : Query
      return copy(fields: value) if value.is_a?(Array)

      list = [] of String
      value.split(',') do |field|
        name = field.strip
        list << name unless name.empty?
      end
      copy(fields: list)
    end

    def with_pretty(value : Bool) : Query
      copy(pretty: value)
    end

    def with_envelope(value : Bool) : Query
      copy(envelope: value)
    end

    def with_callback(value : String) : Query
      copy(callback: value)
    end

    # Encode this query as an array of `{key, value}` URL parameter pairs,
    # ready to be passed to `URI::Params.encode`. Returns only the fields
    # that are set — never emits a parameter with an empty value.
    def to_params : Array({String, String})
      params = [] of {String, String}
      each_param { |key, value| params << {key, value} }
      params
    end

    private def each_param(& : String, String ->) : Nil
      unless @cves.empty?
        yield "cve", @cves.size == 1 ? @cves.first : @cves.join(',')
      end
      if d = @date
        yield "date", d.to_s("%Y-%m-%d")
      end
      if days = @days
        yield "days", days.to_s
      end
      if v = @epss_gt
        yield "epss-gt", format_float(v)
      end
      if v = @epss_lt
        yield "epss-lt", format_float(v)
      end
      if v = @percentile_gt
        yield "percentile-gt", format_float(v)
      end
      if v = @percentile_lt
        yield "percentile-lt", format_float(v)
      end
      if v = @q
        yield "q", v
      end
      if v = @scope
        yield "scope", v
      end
      if v = @order
        yield "sort", v.gsub(/(\A|,)!/, "\\1-")
      end
      if v = @offset
        yield "offset", v.to_s
      end
      if v = @limit
        yield "limit", v.to_s
      end
      if f = @fields
        yield "fields", f.join(',') unless f.empty?
      end
      yield "pretty", "true" if @pretty == true
      unless (e = @envelope).nil?
        yield "envelope", e ? "true" : "false"
      end
      if callback = @callback
        yield "callback", callback
      end
    end

    # Compose this query into a URL path + query string suitable for the
    # FIRST API endpoint (relative form). The host is supplied by `Client`.
    def to_query_string : String
      # Each comma in the CVE list expands to %2C. Allow room for the
      # other parameters without repeatedly growing a long request.
      capacity = 64 + @cves.sum(&.bytesize) + 3 * @cves.size
      String.build(capacity) do |io|
        URI::Params.build(io) do |form|
          each_param { |key, value| form.add(key, value) }
        end
      end
    end

    private def validate_cves! : Nil
      # FIRST treats an empty `cve=` as "no filter" and returns the whole
      # population, so a blank id must never reach the wire.
      raise ParseError.new("blank CVE id") if @cves.any?(&.empty?)
      if @cves.any?(&.includes?(','))
        raise ParseError.new("each CVE id must be a separate list element")
      end
      cve_param = @cves.sum(0_i64, &.size) + Math.max(@cves.size - 1, 0)
      if cve_param > MAX_CVE_PARAM
        raise ParseError.new("cve parameter is #{cve_param} characters; FIRST accepts at most #{MAX_CVE_PARAM}")
      end
    end

    private def validate!(check_cves : Bool = true) : Nil
      validate_cves! if check_cves
      validate_probability("epss_gt", @epss_gt)
      validate_probability("epss_lt", @epss_lt)
      validate_probability("percentile_gt", @percentile_gt)
      validate_probability("percentile_lt", @percentile_lt)
      if (v = @offset) && v < 0
        raise ParseError.new("offset must be non-negative")
      end
      if (v = @limit) && v < 0
        raise ParseError.new("limit must be non-negative")
      end
      if (v = @days) && v <= 0
        raise ParseError.new("days must be positive")
      end
      if (v = @callback) && (v.empty? || !v.each_byte.all?(&.chr.ascii_alphanumeric?))
        raise ParseError.new("callback must contain only ASCII letters and digits")
      end
    end

    private def validate_probability(name : String, value : Float64?) : Nil
      if value && !value.in?(0.0..1.0)
        raise ParseError.new("#{name} out of range: #{value}")
      end
    end

    # Preserve the float's decimal precision. Expand scientific notation for
    # small values because FIRST expects a fixed-point decimal.
    private def format_float(value : Float64) : String
      return "0" if value.zero?
      mantissa, marker, exponent = value.to_s.partition('e')
      return mantissa.rchop(".0") if marker.empty?

      # In the probability range, only small positive values use an exponent.
      zeros = -exponent.to_i - 1
      digits = mantissa.delete('.').rstrip('0')
      "0.#{"0" * zeros}#{digits}"
    end

    # Returns a new `Query` with the given fields overridden, falling back to
    # the receiver's current value for any argument left `nil`.
    #
    # KNOWN LIMITATION (by design): for the nilable scalar/collection fields
    # the override uses `arg || @field`, so passing `nil` means "keep the
    # existing value" rather than "clear it". This is exactly what the public
    # `with_*` builders need — they are strictly additive and always pass a
    # concrete value, so a field can never be cleared back to `nil` through
    # this path. There is intentionally no `without_*` API. `pretty` and
    # `envelope` use an explicit `.nil?` check instead because `false` is a
    # meaningful (non-clearing) override for a `Bool?` field. Do not migrate
    # the other fields to the sentinel style without first adding a clearing
    # API and tests, as the additive `with_*` contract depends on this.
    private def copy(**changes) : Query
      Query.new(self, **changes)
    end

    # The public constructor and accessors isolate both arrays. Derived
    # queries can therefore share them until the caller replaces one.
    protected def initialize(
      source : Query,
      cves : Array(String)? = nil,
      date : Time? = nil,
      days : Int32? = nil,
      epss_gt : Float64? = nil,
      percentile_gt : Float64? = nil,
      epss_lt : Float64? = nil,
      percentile_lt : Float64? = nil,
      q : String? = nil,
      scope : String? = nil,
      order : String? = nil,
      offset : Int32? = nil,
      limit : Int32? = nil,
      fields : Array(String)? = nil,
      pretty : Bool? = nil,
      envelope : Bool? = nil,
      callback : String? = nil,
    )
      @cves = cves.try(&.map(&.strip.upcase)) || source.@cves
      @date = date || source.@date
      @days = days || source.@days
      @epss_gt = epss_gt || source.@epss_gt
      @percentile_gt = percentile_gt || source.@percentile_gt
      @epss_lt = epss_lt || source.@epss_lt
      @percentile_lt = percentile_lt || source.@percentile_lt
      @q = q || source.@q
      @scope = scope || source.@scope
      @order = order || source.@order
      @offset = offset || source.@offset
      @limit = limit || source.@limit
      @fields = fields.try(&.dup) || source.@fields
      @pretty = pretty.nil? ? source.@pretty : pretty
      @envelope = envelope.nil? ? source.@envelope : envelope
      @callback = callback || source.@callback
      validate!(check_cves: !cves.nil?)
    end
  end
end
