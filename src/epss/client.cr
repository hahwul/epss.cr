require "http/client"
require "openssl"
require "socket"
require "uri"
require "./csv"
require "./query"
require "./response"
require "./version"

module EPSS
  # Pluggable transport seam for the EPSS HTTP client. Production code uses
  # `HTTPTransport`; tests can substitute an in-memory implementation to
  # exercise the client without hitting the network.
  abstract class Transport
    abstract def get(uri : URI, headers : HTTP::Headers) : HTTP::Client::Response
  end

  # Default `Transport` that drives a real `HTTP::Client`. Connection
  # parameters are configurable; the transport opens a fresh client for
  # each request, so it's safe to share across fibers.
  class HTTPTransport < Transport
    getter connect_timeout : Time::Span
    getter read_timeout : Time::Span

    def initialize(
      @connect_timeout : Time::Span = 10.seconds,
      @read_timeout : Time::Span = 30.seconds,
    )
      raise ArgumentError.new("connect_timeout must be non-negative") if @connect_timeout.negative?
      raise ArgumentError.new("read_timeout must be non-negative") if @read_timeout.negative?
    end

    def get(uri : URI, headers : HTTP::Headers) : HTTP::Client::Response
      client = HTTP::Client.new(uri)
      client.connect_timeout = @connect_timeout
      client.read_timeout = @read_timeout
      path = uri.request_target
      client.get(path, headers: headers)
    ensure
      client.try &.close
    end
  end

  # High-level client for the FIRST EPSS REST API
  # (`https://api.first.org/data/v1/epss`).
  #
  # ```
  # client = EPSS::Client.new
  # resp = client.fetch(EPSS::Query.new(cves: ["CVE-2022-27225"]))
  # resp.scores.first.epss # => 0.001870
  # ```
  #
  # Convenience helpers cover the common cases without constructing a
  # `Query`:
  #
  # ```
  # client.score("CVE-2022-27225")       # => EPSS::Score?
  # client.scores(["CVE-1", "CVE-2"])    # => Array(EPSS::Score)
  # client.each_score(query) { |s| ... } # paginated stream
  # ```
  class Client
    DEFAULT_BASE_URI   = URI.parse("https://api.first.org/data/v1/epss")
    DEFAULT_USER_AGENT = "epss.cr/#{EPSS::VERSION} (+https://github.com/hahwul/epss.cr)"

    # Upper bound for a single exponential-backoff sleep. Without a cap the
    # doubling delay grows unbounded and can strand a fiber for minutes; 30s
    # is plenty to let a transient outage clear.
    MAX_BACKOFF = 30.seconds

    # How many redirect hops a single request may follow. The legacy feed
    # host (`epss.cyentia.com`) answers with a 301 to the current host, so a
    # client that refuses to redirect cannot download the feed there at all.
    # One hop is what the real hosts need; the extra headroom covers a
    # future host move without allowing a redirect loop to spin forever.
    MAX_REDIRECTS = 5

    # Returns a copy so the endpoint and paging defaults stay stable.
    def base_uri : URI
      @base_uri.dup
    end

    getter user_agent : String
    getter max_retries : Int32
    getter retry_backoff : Time::Span
    getter transport : Transport

    def initialize(
      @base_uri : URI = DEFAULT_BASE_URI,
      @user_agent : String = DEFAULT_USER_AGENT,
      @max_retries : Int32 = 3,
      @retry_backoff : Time::Span = 500.milliseconds,
      @transport : Transport = HTTPTransport.new,
    )
      @base_uri = @base_uri.dup
      raise ArgumentError.new("max_retries must be non-negative") if @max_retries < 0
      raise ArgumentError.new("retry_backoff must be non-negative") if @retry_backoff.negative?
      unless HTTP::Headers.new.valid_value?(@user_agent)
        raise ArgumentError.new("invalid User-Agent header value")
      end
    end

    # Issue a single request and return the decoded `Response`. Does not
    # iterate pages — use `#each_score` or `#all_scores` for that.
    #
    # FIRST answers a `date` it has no scores for (before EPSS began, or a
    # day not yet published) with HTTP 422 `"message":["listNoResults"]`
    # instead of an empty page. That one case is returned as an empty
    # `Response` with `total == 0`; every other 422 still raises `APIError`.
    def fetch(query : Query = Query.new) : Response
      uri = build_uri(query)
      params = uri.query_params
      limit = params["limit"]?.try(&.to_i32?)
      offset = params["offset"]?.try(&.to_i32?)
      http = begin
        get_page(uri, limit)
      rescue ex : APIError
        raise ex unless ex.status == 422 && ex.body.try { |b| Response.error_message(b) } == "listNoResults"
        return Response.new(
          status: "OK",
          status_code: 200,
          version: "1.0",
          access: "public",
          total: 0,
          offset: offset || 0,
          # 100 is the page size FIRST reports when `limit` is not sent.
          limit: limit || 100,
          row_count: 0,
          scores: [] of Score,
        )
      end
      body = http.body
      json = begin
        ::JSON.parse(body)
      rescue ex : ::JSON::ParseException
        raise ParseError.new("EPSS API returned a non-JSON body: #{ex.message}", cause: ex)
      end
      Response.from_json(
        json,
        body: body,
        default_offset: header_int(http.headers, "X-Offset") || offset || 0,
        default_limit: header_int(http.headers, "X-Limit") || limit,
        bare_total: header_int(http.headers, "X-Total"),
        bare_version: http.headers["X-Version"]?.presence,
        bare_access: http.headers["X-Access"]?.presence,
      )
    end

    # Return the HTTP response without decoding it into `Score` objects.
    # Use this for field projections or to request another FIRST API
    # representation with its media type (e.g. `accept: "text/csv"`).
    # HTTP failures still raise `APIError` with the original body.
    def fetch_raw(query : Query = Query.new, *, accept : String = "application/json") : HTTP::Client::Response
      uri = build_uri(query)
      get_page(uri, uri.query_params["limit"]?.try(&.to_i32?), accept: accept)
    end

    # Return the (at most one) score for a single CVE on the latest day,
    # or `nil` if FIRST has no published score for it.
    def score(cve : String, *, date : Time? = nil) : Score?
      query = Query.new(cves: [cve], date: date)
      fetch(query).scores.first?
    end

    # Fetch the full 30-day EPSS time-series for one CVE. Returns a flat
    # list of `Score`s — one per day, sorted oldest-first.
    #
    # ```
    # series = client.time_series("CVE-2022-27225")
    # series.first.date # => 30 days ago
    # series.last.date  # => today (or most recent publication)
    # ```
    def time_series(cve : String) : Array(Score)
      query = Query.new(cves: [cve], scope: "time-series")
      scores = fetch(query).scores
      scores.sort_by { |s| s.date || Time.unix(0) }
    end

    # Look up multiple CVEs in one call. FIRST caps the `cve` parameter at
    # `Query::MAX_CVE_PARAM` characters, so this helper batches into chunks
    # of at most `batch_size` ids (default 100) that also fit that cap, and
    # concatenates the results.
    def scores(cves : Enumerable(String), *, date : Time? = nil, batch_size : Int32 = 100) : Array(Score)
      raise ArgumentError.new("batch_size must be positive") if batch_size <= 0
      result = [] of Score
      batch = [] of String
      id_chars = 0_i64
      cves.each do |cve|
        id = cve.strip
        # Joined length of `batch` plus `id`: the ids and one comma each.
        joined = id_chars + batch.size + id.size
        if !batch.empty? && (batch.size >= batch_size || joined > Query::MAX_CVE_PARAM)
          result.concat(fetch(Query.new(cves: batch, date: date, limit: batch.size)).scores)
          batch.clear
          id_chars = 0_i64
        end
        batch << id
        id_chars += id.size
      end
      result.concat(fetch(Query.new(cves: batch, date: date, limit: batch.size)).scores) unless batch.empty?
      result
    end

    # Iterate every score matching `query`, transparently fetching
    # subsequent pages while results remain. Uses the API's `limit` /
    # `offset` parameters; the iteration order matches the server's
    # response order (controlled by `query.order`).
    #
    # `page_size` is the per-request page granularity. A `limit` set on the
    # query is the *total* row budget for the whole iteration — pagination
    # stops once it is exhausted, so `all_scores(Query.top(10))` yields ten
    # rows rather than the entire population. With `limit: 0`, no rows
    # are requested. Use `fetch` to get the count of matching CVEs.
    # Raises ParseError before yielding a nonempty page with an unexpected offset or
    # more rows than requested. A time-series row may yield multiple scores.
    def each_score(query : Query = Query.new, *, page_size : Int32 = 1000, & : Score ->) : Nil
      raise ArgumentError.new("page_size must be positive") if page_size <= 0
      defaults = @base_uri.query_params
      remaining = query.limit || defaults["limit"]?.try(&.to_i32?)
      return if remaining == 0
      page_size = Math.min(page_size, Query::MAX_PAGE_LIMIT)
      offset = query.offset || defaults["offset"]?.try(&.to_i32?) || 0
      loop do
        size = remaining ? Math.min(page_size, remaining) : page_size
        # Force the envelope: with `envelope=false` FIRST moves `total` /
        # `offset` into response headers, and `fetch` can only recover them
        # when a proxy has not stripped those headers.
        page_query = query.with_offset(offset).with_limit(size).with_envelope(true)
        resp = fetch(page_query)
        break if resp.row_count == 0
        if resp.offset != offset
          raise ParseError.new("EPSS API returned offset #{resp.offset} for requested offset #{offset}")
        end
        if resp.row_count > size
          raise ParseError.new("EPSS API returned #{resp.row_count} rows for requested limit #{size}")
        end
        resp.scores.each { |score| yield score }
        # Advance by the *server-reported* row count, not the flattened
        # score count — `scope=time-series` inflates each row into ~30
        # daily entries, which would otherwise skip pages.
        if left = remaining
          left -= resp.row_count
          remaining = left
          break if left <= 0
        end
        break unless resp.more?
        offset += resp.row_count
      end
    end

    # Materialize every result matching `query` into a single Array.
    # Convenience wrapper around `#each_score` — be aware that an
    # unfiltered query can be hundreds of thousands of rows.
    def all_scores(query : Query = Query.new, *, page_size : Int32 = 1000) : Array(Score)
      result = [] of Score
      each_score(query, page_size: page_size) { |score| result << score }
      result
    end

    # Download and parse the daily EPSS feed for `date` using this client's
    # transport, retry policy, User-Agent, and timeouts. The feed is the
    # second canonical EPSS distribution channel; routing it through the
    # same pipeline as the JSON API means a slow network surfaces as
    # `APIError` instead of an unbounded hang.
    #
    # ```
    # feed = client.fetch_feed(Time.utc(2026, 5, 18))
    # feed.scores.size # => 240000+
    # ```
    def fetch_feed(date : Time, *, host : String = CSV::FEED_HOST) : CSV::Feed
      uri = CSV.feed_url(date, host: host)
      # Feeds before 2022-02-04 have no `#model_version` line to date the
      # rows, so fall back to the day that was asked for.
      CSV.parse(IO::Memory.new(perform_get(uri).body), date: date)
    end

    # Download the current feed via FIRST's stable, redirecting URL.
    def fetch_feed(*, host : String = CSV::FEED_HOST) : CSV::Feed
      CSV.parse(IO::Memory.new(perform_get(CSV.feed_url(host: host)).body))
    end

    # Compose the absolute URI, overriding base parameters explicitly set by
    # the query and preserving the other defaults.
    def build_uri(query : Query) : URI
      uri = @base_uri.dup
      qs = query.to_query_string
      if uri.query.presence
        params = uri.query_params
        pretty_override = query.pretty == false && params.has_key?("pretty")
        clear_fields = params.has_key?("fields") && query.fields.try(&.empty?)
        return uri if qs.empty? && !pretty_override && !clear_fields

        params["pretty"] = "false" if pretty_override
        params.delete_all("fields") if clear_fields
        uri.query_params = params.merge!(URI::Params.parse(qs))
      elsif !qs.empty?
        uri.query = qs
      end
      uri
    end

    private def get_page(uri : URI, limit : Int32?, *, accept : String = "application/json") : HTTP::Client::Response
      if limit && limit > Query::MAX_PAGE_LIMIT
        raise ParseError.new("limit exceeds FIRST's per-request maximum of #{Query::MAX_PAGE_LIMIT}")
      end
      perform_get(uri, accept: accept)
    end

    # FIRST answers some requests (e.g. a `date` with no published scores,
    # HTTP 422) with an error envelope whose `message` says why.
    private def failure_message(response : HTTP::Client::Response) : String
      detail = Response.error_message(response.body).try { |m| ": #{m}" }
      "EPSS API request failed: HTTP #{response.status_code}#{detail}"
    end

    private def header_int(headers : HTTP::Headers, name : String) : Int32?
      headers[name]?.try(&.strip.to_i32?).try { |v| v >= 0 ? v : nil }
    end

    private def perform_get(uri : URI, *, accept : String = "application/json") : HTTP::Client::Response
      headers = HTTP::Headers{
        "User-Agent" => @user_agent,
        "Accept"     => accept,
      }

      attempt = 0
      redirects = 0
      target = uri

      loop do
        attempt += 1
        begin
          response = @transport.get(target, headers)
          case response.status_code
          when 200
            check_complete_body(response)
            return response
          when 301, 302, 303, 307, 308
            redirects += 1
            if redirects > MAX_REDIRECTS
              raise APIError.new(
                "EPSS API request failed: more than #{MAX_REDIRECTS} redirects",
                status: response.status_code,
              )
            end
            target = redirect_target(target, response)
            # A redirect hop is not a failed attempt — it must not consume
            # the retry budget reserved for transient failures.
            attempt -= 1
          when 429, 500, 502, 503, 504
            if attempt > @max_retries
              raise APIError.new(
                failure_message(response),
                status: response.status_code,
                body: response.body,
              )
            end
            # 429 / 503 may include a `Retry-After` header; honor it
            # instead of our exponential backoff when present.
            if hint = retry_after_delay(response.headers)
              sleep hint
            else
              sleep_backoff(attempt)
            end
          else
            raise APIError.new(
              failure_message(response),
              status: response.status_code,
              body: response.body,
            )
          end
        rescue ex : APIError
          raise ex
        rescue ex : IO::Error | Socket::Error | OpenSSL::SSL::Error | Compress::Gzip::Error | Compress::Deflate::Error
          # IO::TimeoutError descends from IO::Error, so it's covered here.
          if attempt > @max_retries
            raise APIError.new("EPSS API request failed: #{ex.message}", cause: ex)
          end
          sleep_backoff(attempt)
        end
      end
    end

    # A disconnected peer can leave a syntactically valid, partial feed.
    # Length applies only when the body was not transformed in transit.
    private def check_complete_body(response : HTTP::Client::Response) : Nil
      headers = response.headers
      # HTTP::Client removes Content-Length on decompression. An identity
      # encoding still carries the actual wire length.
      return if headers.has_key?("Transfer-Encoding")
      expected = headers.get?("Content-Length").try(&.first.to_u64?) || return
      actual = response.body.bytesize
      if actual < expected
        raise IO::EOFError.new("response truncated: got #{actual} of #{expected} bytes")
      end
    end

    # Resolve the `Location` of a redirect response against the URI that
    # produced it. Relative targets are supported, and the scheme is
    # restricted to HTTP(S) so a hostile redirect cannot push the transport
    # at, say, a `file://` URI.
    private def redirect_target(from : URI, response : HTTP::Client::Response) : URI
      location = response.headers["Location"]?.presence
      unless location
        raise APIError.new(
          "EPSS API request failed: HTTP #{response.status_code} without a Location header",
          status: response.status_code,
        )
      end

      target = URI.parse(location)
      target = from.resolve(target) unless target.absolute?
      unless target.scheme == "https" || target.scheme == "http"
        raise APIError.new(
          "EPSS API redirected to an unsupported scheme: #{location.inspect}",
          status: response.status_code,
        )
      end
      target
    rescue ex : URI::Error | OverflowError
      raise APIError.new("EPSS API returned an invalid redirect target", status: response.status_code, cause: ex)
    end

    # Parse a Retry-After response header. Supports both the seconds form
    # (`Retry-After: 30`) and the HTTP-date form (`Retry-After: Wed, 21 Oct
    # 2015 07:28:00 GMT`). Returns nil if absent, unparseable, or negative.
    private def retry_after_delay(headers : HTTP::Headers) : Time::Span?
      raw = headers["Retry-After"]?
      return unless raw
      raw = raw.strip
      if !raw.empty? && raw.each_byte.all? { |byte| 48 <= byte <= 57 }
        # Retry-After delay-seconds is a sequence of digits. An integer
        # too large to parse is also above the one-minute cap.
        return (raw.to_i64? || 60_i64).clamp(0_i64, 60_i64).seconds
      end
      begin
        target = HTTP.parse_time(raw)
        return unless target
        delta = target - Time.utc
        return if delta.negative?
        delta < 60.seconds ? delta : 60.seconds
      rescue
        nil
      end
    end

    private def sleep_backoff(attempt : Int32) : Nil
      sleep backoff_delay(attempt)
    end

    # Exponential backoff with a hard cap and decorrelated jitter:
    #   base * 2^(attempt-1), clamped to MAX_BACKOFF, plus up to 10% jitter.
    #
    # The cap keeps a long retry chain from sleeping for minutes, and the
    # jitter spreads concurrent retries so they don't all wake at once. This
    # is library runtime code (not a deterministic workflow script), so a
    # random source is acceptable here.
    #
    # Public so the cap/jitter bounds can be unit-tested without sleeping.
    def backoff_delay(attempt : Int32) : Time::Span
      raise ArgumentError.new("attempt must be positive") unless attempt > 0
      return Time::Span.zero if @retry_backoff.zero?

      # Saturate before doubling. Even a one-nanosecond delay reaches
      # the cap within 35 iterations, regardless of the attempt count.
      capped = Math.min(@retry_backoff, MAX_BACKOFF)
      (attempt - 1).times do
        break if capped == MAX_BACKOFF
        capped = Math.min(capped * 2, MAX_BACKOFF)
      end
      jitter = capped * (rand * 0.1)
      capped + jitter
    end
  end
end
