require "./spec_helper"

describe EPSS::Client do
  describe "#fetch" do
    it "issues a GET against the configured base URI" do
      payload = fixture_envelope([
        {cve: "CVE-2022-27225", epss: "0.001870000", percentile: "0.401290000", date: "2026-05-18"},
      ])
      stub = StubTransport.from_body(payload)
      client = EPSS::Client.new(transport: stub)

      resp = client.fetch(EPSS::Query.new(cves: ["CVE-2022-27225"]))
      resp.scores.size.should eq(1)
      resp.scores.first.cve.should eq("CVE-2022-27225")

      stub.requests.size.should eq(1)
      stub.requests.first[0].host.should eq("api.first.org")
      stub.requests.first[0].path.should eq("/data/v1/epss")
      stub.requests.first[0].query.not_nil!.should contain("cve=CVE-2022-27225")
    end

    it "sets Accept and User-Agent headers" do
      stub = StubTransport.from_body(fixture_envelope([] of NamedTuple(cve: String, epss: String, percentile: String, date: String)))
      client = EPSS::Client.new(transport: stub)
      client.fetch

      headers = stub.requests.first[1]
      headers["Accept"].should eq("application/json")
      headers["User-Agent"].should match(/epss\.cr/)
    end

    it "raises APIError on a non-2xx response with status + body populated" do
      stub = StubTransport.from_body("bad request", status: 400)
      client = EPSS::Client.new(transport: stub, max_retries: 0)
      begin
        client.fetch
        fail "should have raised"
      rescue ex : EPSS::APIError
        ex.status.should eq(400)
        ex.body.should eq("bad request")
        ex.message.not_nil!.should contain("400")
      end
    end

    it "surfaces the error envelope's message on a non-2xx response" do
      body = %({"status":"Unprocessable Entity","status-code":422,"version":"1.0","access":"public","message":["somethingElse"]})
      client = EPSS::Client.new(transport: StubTransport.from_body(body, status: 422), max_retries: 0)
      ex = expect_raises(EPSS::APIError, "EPSS API request failed: HTTP 422: somethingElse") do
        client.fetch
      end
      ex.status.should eq(422)
      ex.body.should eq(body)
    end

    # Live FIRST answers a `date` with no published scores (before EPSS began,
    # or today before publication) with HTTP 422 `listNoResults`.
    it "returns an empty response for a 422 listNoResults" do
      body = %({"status":"Unprocessable Entity","status-code":422,"version":"1.0","access":"public","message":["listNoResults"],"data":{"error":["listNoResults"]}})
      client = EPSS::Client.new(transport: StubTransport.from_body(body, status: 422), max_retries: 0)
      resp = client.fetch(EPSS::Query.new(date: Time.utc(2020, 1, 1), offset: 20, limit: 5))
      resp.ok?.should be_true
      resp.total.should eq(0)
      resp.offset.should eq(20)
      resp.limit.should eq(5)
      resp.scores.should be_empty
      resp.more?.should be_false
      client.all_scores(EPSS::Query.new(date: Time.utc(2020, 1, 1))).should be_empty
      client.scores(["CVE-1", "CVE-2"], date: Time.utc(2020, 1, 1)).should be_empty
    end

    it "returns an empty response for the envelope=false listNoResults body" do
      client = EPSS::Client.new(transport: StubTransport.from_body(%({"error":["listNoResults"]}), status: 422), max_retries: 0)
      client.fetch(EPSS::Query.new(date: Time.utc(2020, 1, 1), envelope: false)).total.should eq(0)
    end

    it "still raises on a 422 that is not exactly listNoResults" do
      body = %({"status":"Unprocessable Entity","status-code":422,"message":["listNoResults","other"]})
      client = EPSS::Client.new(transport: StubTransport.from_body(body, status: 422), max_retries: 0)
      expect_raises(EPSS::APIError) { client.fetch }
      # listNoResults on another status is not the no-data case either.
      client = EPSS::Client.new(transport: StubTransport.from_body(%({"message":["listNoResults"]}), status: 400), max_retries: 0)
      expect_raises(EPSS::APIError) { client.fetch }
    end

    it "raises ParseError (not JSON::ParseException) on a non-JSON 200 body" do
      client = EPSS::Client.new(transport: StubTransport.from_body("<html>portal</html>"))
      expect_raises(EPSS::ParseError, /non-JSON/) { client.fetch }
    end

    it "keeps the envelope message when retries run out" do
      body = %({"status":"Too Many Requests","status-code":429,"message":["rateLimited"]})
      client = EPSS::Client.new(transport: StubTransport.from_body(body, status: 429), max_retries: 0)
      expect_raises(EPSS::APIError, "HTTP 429: rateLimited") { client.fetch }
    end

    # Live `envelope=false` returns a bare array and puts the paging fields
    # in `x-total` / `x-offset` / `x-limit`; the body alone reports
    # `total == rows`, hiding every later page.
    it "reads total/offset/limit from headers when envelope=false" do
      body = %([{"cve":"CVE-1","epss":"0.1","percentile":"0.5","date":"2026-11-10"},{"cve":"CVE-2","epss":"0.1","percentile":"0.5","date":"2026-11-10"}])
      headers = HTTP::Headers{
        "X-Total" => "402773", "X-Offset" => "10", "X-Limit" => "2",
        "X-Version" => "1.1", "X-Access" => "private, no-cache",
      }
      stub = StubTransport.new ->(_uri : URI, _headers : HTTP::Headers) {
        HTTP::Client::Response.new(200, body: body, headers: headers)
      }
      resp = EPSS::Client.new(transport: stub).fetch(EPSS::Query.new(offset: 10, limit: 2, envelope: false))
      {resp.total, resp.offset, resp.limit, resp.size}.should eq({402773, 10, 2, 2})
      {resp.version, resp.access}.should eq({"1.1", "private, no-cache"})
      resp.more?.should be_true
    end

    it "returns the match count without rows for limit zero" do
      stub = paging_stub(42)
      resp = EPSS::Client.new(transport: stub).fetch(EPSS::Query.above(0.5).with_limit(0))

      params = URI::Params.parse(stub.requests.first[0].query.not_nil!)
      {params["limit"], params["epss-gt"]}.should eq({"0", "0.5"})
      {resp.total, resp.limit, resp.row_count}.should eq({42, 0, 0})
      resp.scores.should be_empty
      resp.more?.should be_false
    end

    it "retains the requested limit when a bare count response lacks X-Limit" do
      stub = StubTransport.new ->(_uri : URI, _headers : HTTP::Headers) {
        HTTP::Client::Response.new(200, body: "[]", headers: HTTP::Headers{"X-Total" => "42"})
      }
      resp = EPSS::Client.new(transport: stub).fetch(EPSS::Query.new(limit: 0, envelope: false))
      {resp.total, resp.limit, resp.row_count}.should eq({42, 0, 0})
      resp.more?.should be_false
    end

    it "uses inherited envelope and pagination parameters to decode a bare response" do
      stub = StubTransport.new ->(_uri : URI, _headers : HTTP::Headers) {
        HTTP::Client::Response.new(200, body: "[]", headers: HTTP::Headers{"X-Total" => "42"})
      }
      base = URI.parse("https://example.test/epss?envelope=0&offset=12&limit=0")
      resp = EPSS::Client.new(base_uri: base, transport: stub).fetch(EPSS::Query.above(0.5))

      {resp.total, resp.offset, resp.limit}.should eq({42, 12, 0})
      resp.more?.should be_false
    end

    it "preserves row layout and paging headers when a mirror returns a bare array" do
      rows = %([{"cve":"CVE-1","epss":"0.2","percentile":"0.5","time-series":[]},{"cve":"CVE-1","epss":"0.3","percentile":"0.6","time-series":[{"epss":"0.1","percentile":"0.4"}]}])
      headers = HTTP::Headers{"X-Total" => "42", "X-Offset" => "2", "X-Limit" => "2"}
      stub = StubTransport.new ->(_uri : URI, _headers : HTTP::Headers) {
        HTTP::Client::Response.new(200, body: rows, headers: headers)
      }

      resp = EPSS::Client.new(transport: stub).fetch
      {resp.total, resp.offset, resp.limit, resp.row_count}.should eq({42, 2, 2, 2})
      data = JSON.parse(resp.to_json)["data"].as_a
      data.map(&.["time-series"].as_a.size).should eq([0, 1])
    end

    it "honors Retry-After header (seconds) on 429" do
      attempts = 0
      slept = false
      stub = StubTransport.new ->(_uri : URI, _headers : HTTP::Headers) {
        attempts += 1
        if attempts == 1
          slept = false
          headers = HTTP::Headers{"Retry-After" => "1"}
          HTTP::Client::Response.new(429, body: "", headers: headers)
        else
          HTTP::Client::Response.new(200, body: fixture_envelope(
            [{cve: "CVE-1", epss: "0.1", percentile: "0.5", date: "2026-05-18"}]
          ))
        end
      }
      client = EPSS::Client.new(transport: stub, max_retries: 2, retry_backoff: 10.seconds)
      start = Time.instant
      client.fetch
      elapsed = Time.instant - start
      # Retry-After=1 should have been used (≤2s) instead of 10s base backoff.
      elapsed.should be < 5.seconds
      attempts.should eq(2)
    end

    it "retries 429 (rate-limit) like 5xx" do
      attempts = 0
      stub = StubTransport.new ->(_uri : URI, _headers : HTTP::Headers) {
        attempts += 1
        if attempts < 3
          HTTP::Client::Response.new(429, body: "slow down")
        else
          HTTP::Client::Response.new(200, body: fixture_envelope([
            {cve: "CVE-1", epss: "0.1", percentile: "0.5", date: "2026-05-18"},
          ]))
        end
      }
      client = EPSS::Client.new(transport: stub, max_retries: 5, retry_backoff: 1.millisecond)
      client.fetch.scores.first.cve.should eq("CVE-1")
      attempts.should eq(3)
    end

    it "retries transport IO errors then surfaces APIError preserving cause" do
      attempts = 0
      cause_ex = IO::TimeoutError.new("read timeout")
      stub = StubTransport.new ->(_uri : URI, _headers : HTTP::Headers) {
        attempts += 1
        raise cause_ex
      }
      client = EPSS::Client.new(transport: stub, max_retries: 2, retry_backoff: 1.millisecond)
      begin
        client.fetch
        fail "should have raised"
      rescue ex : EPSS::APIError
        ex.cause.should eq(cause_ex)
        ex.message.not_nil!.should contain("read timeout")
      end
      attempts.should eq(3)
    end

    it "retries on 5xx responses then surfaces APIError" do
      attempts = 0
      stub = StubTransport.new ->(_uri : URI, _headers : HTTP::Headers) {
        attempts += 1
        HTTP::Client::Response.new(503, body: "down")
      }
      client = EPSS::Client.new(
        transport: stub,
        max_retries: 2,
        retry_backoff: 1.millisecond,
      )
      expect_raises(EPSS::APIError, /503/) do
        client.fetch
      end
      attempts.should eq(3) # 1 initial + 2 retries
    end

    # Regression: the legacy feed host answers with a 301 to the current
    # host, so a client that treats 3xx as a hard failure cannot download
    # the feed the README advertises.
    it "follows a redirect to another host" do
      payload = fixture_envelope([
        {cve: "CVE-1", epss: "0.1", percentile: "0.5", date: "2026-05-18"},
      ])
      stub = StubTransport.new ->(uri : URI, _headers : HTTP::Headers) {
        if uri.host == "api.first.org"
          HTTP::Client::Response.new(301, body: "", headers: HTTP::Headers{
            "Location" => "https://api2.first.org#{uri.request_target}",
          })
        else
          HTTP::Client::Response.new(200, body: payload)
        end
      }
      client = EPSS::Client.new(transport: stub, max_retries: 0)

      client.fetch(EPSS::Query.new(cves: ["CVE-1"])).scores.first.cve.should eq("CVE-1")
      stub.requests.map(&.[0].host).should eq(["api.first.org", "api2.first.org"])
      # The redirected request keeps the original query string.
      stub.requests.last[0].query.not_nil!.should contain("cve=CVE-1")
    end

    it "resolves a relative redirect Location against the current URI" do
      stub = StubTransport.new ->(uri : URI, _headers : HTTP::Headers) {
        if uri.path == "/data/v1/epss"
          HTTP::Client::Response.new(302, body: "", headers: HTTP::Headers{"Location" => "/data/v2/epss"})
        else
          HTTP::Client::Response.new(200, body: fixture_envelope(
            [{cve: "CVE-1", epss: "0.1", percentile: "0.5", date: "2026-05-18"}]
          ))
        end
      }
      EPSS::Client.new(transport: stub, max_retries: 0).fetch
      stub.requests.last[0].path.should eq("/data/v2/epss")
      stub.requests.last[0].host.should eq("api.first.org")
    end

    it "gives up after MAX_REDIRECTS hops instead of looping forever" do
      stub = StubTransport.new ->(_uri : URI, _headers : HTTP::Headers) {
        HTTP::Client::Response.new(302, body: "", headers: HTTP::Headers{"Location" => "/loop"})
      }
      client = EPSS::Client.new(transport: stub, max_retries: 0)
      expect_raises(EPSS::APIError, /redirect/) { client.fetch }
      stub.requests.size.should eq(EPSS::Client::MAX_REDIRECTS + 1)
    end

    it "raises APIError on a redirect without a Location header" do
      stub = StubTransport.from_body("", status: 301)
      client = EPSS::Client.new(transport: stub, max_retries: 0)
      expect_raises(EPSS::APIError, /Location/) { client.fetch }
    end

    it "reports a redirect with an oversized port as an API error" do
      stub = StubTransport.new ->(_uri : URI, _headers : HTTP::Headers) {
        HTTP::Client::Response.new(302, body: "", headers: HTTP::Headers{"Location" => "https://example.invalid:9999999999/epss"})
      }
      client = EPSS::Client.new(transport: stub, max_retries: 0)
      error = expect_raises(EPSS::APIError, /invalid redirect target/) { client.fetch }
      error.status.should eq(302)
      stub.requests.size.should eq(1)
    end

    it "refuses to follow a redirect to a non-HTTP scheme" do
      stub = StubTransport.new ->(_uri : URI, _headers : HTTP::Headers) {
        HTTP::Client::Response.new(302, body: "", headers: HTTP::Headers{"Location" => "file:///etc/passwd"})
      }
      client = EPSS::Client.new(transport: stub, max_retries: 0)
      expect_raises(EPSS::APIError, /unsupported scheme/) { client.fetch }
      stub.requests.size.should eq(1)
    end

    it "retries 503 then succeeds" do
      payload = fixture_envelope([
        {cve: "CVE-1", epss: "0.1", percentile: "0.5", date: "2026-05-18"},
      ])
      responses = [
        HTTP::Client::Response.new(503, body: "down"),
        HTTP::Client::Response.new(200, body: payload),
      ]
      stub = StubTransport.from_queue(responses)
      client = EPSS::Client.new(transport: stub, max_retries: 3, retry_backoff: 1.millisecond)

      resp = client.fetch
      resp.scores.first.cve.should eq("CVE-1")
      stub.requests.size.should eq(2)
    end
  end

  describe "#score" do
    it "returns nil for a date FIRST has no scores for (422 listNoResults)" do
      body = %({"status":"Unprocessable Entity","status-code":422,"version":"1.0","access":"public","message":["listNoResults"],"data":{"error":["listNoResults"]}})
      client = EPSS::Client.new(transport: StubTransport.from_body(body, status: 422), max_retries: 0)
      client.score("CVE-2022-27225", date: Time.utc(2020, 1, 1)).should be_nil
    end

    it "returns the single score or nil" do
      payload = fixture_envelope([
        {cve: "CVE-1", epss: "0.5", percentile: "0.9", date: "2026-05-18"},
      ])
      client = EPSS::Client.new(transport: StubTransport.from_body(payload))
      s = client.score("CVE-1")
      s.should_not be_nil
      s.not_nil!.epss.should eq(0.5)
    end

    it "returns nil when the API has no rows" do
      empty = fixture_envelope([] of NamedTuple(cve: String, epss: String, percentile: String, date: String))
      client = EPSS::Client.new(transport: StubTransport.from_body(empty))
      client.score("CVE-NONE").should be_nil
    end

    # Regression: `score("")` sent `cve=`, which FIRST answers with the
    # unfiltered population, so it returned an unrelated CVE's score.
    it "raises on a blank CVE id instead of issuing an unfiltered request" do
      stub = StubTransport.from_body("")
      client = EPSS::Client.new(transport: stub)
      expect_raises(EPSS::ParseError, "blank CVE id") { client.score("") }
      stub.requests.should be_empty
    end
  end

  describe "#scores" do
    it "batches large CVE lists into multiple requests" do
      cves = (1..150).map { |i| "CVE-2024-#{i}" }
      counter = 0
      stub = StubTransport.new ->(uri : URI, _h : HTTP::Headers) {
        counter += 1
        query = uri.query.not_nil!
        cve_param = URI::Params.parse(query)["cve"]
        rows = cve_param.split(",").map do |c|
          {cve: c, epss: "0.1", percentile: "0.5", date: "2026-05-18"}
        end
        HTTP::Client::Response.new(200, body: fixture_envelope(rows))
      }
      client = EPSS::Client.new(transport: stub)
      result = client.scores(cves, batch_size: 100)
      result.size.should eq(150)
      counter.should eq(2)
    end
  end

  describe "#fetch_raw" do
    it "returns arbitrary projections with the original body and headers" do
      body = %([{"cve":"CVE-1"}])
      stub = StubTransport.new ->(_uri : URI, _headers : HTTP::Headers) {
        HTTP::Client::Response.new(200, body: body, headers: HTTP::Headers{"X-Total" => "402773"})
      }
      query = EPSS::Query.new(limit: 1, envelope: false).with_fields("cve")
      response = EPSS::Client.new(transport: stub).fetch_raw(query)

      response.body.should eq(body)
      response.headers["X-Total"].should eq("402773")
      URI::Params.parse(stub.requests.first[0].query.not_nil!)["fields"].should eq("cve")
    end

    it "honors a requested output media type" do
      stub = StubTransport.from_body("cve\nCVE-1\n")
      query = EPSS::Query.new(limit: 1).with_fields("cve")
      response = EPSS::Client.new(transport: stub).fetch_raw(query, accept: "text/csv")

      stub.requests.first[1]["Accept"].should eq("text/csv")
      response.body.should eq("cve\nCVE-1\n")
    end

    it "accepts the single-page maximum and rejects a larger request" do
      stub = StubTransport.from_body("[]")
      client = EPSS::Client.new(transport: stub)
      client.fetch_raw(EPSS::Query.new(limit: 10_000))
      expect_raises(EPSS::ParseError, /10000/) do
        client.fetch(EPSS::Query.new(limit: 10_001))
      end
      stub.requests.size.should eq(1)
      URI::Params.parse(stub.requests.first[0].query.not_nil!)["limit"].should eq("10000")
    end
  end

  describe "#time_series" do
    it "flattens the nested time-series array into one Score per day" do
      payload = <<-JSON
        {
          "status": "OK", "status-code": 200, "version": "1.0", "access": "public",
          "total": 1, "offset": 0, "limit": 100,
          "data": [{
            "cve": "CVE-2022-27225",
            "epss": "0.001870000",
            "percentile": "0.401290000",
            "date": "2026-05-18",
            "time-series": [
              {"epss": "0.001870000", "percentile": "0.401770000", "date": "2026-05-17"},
              {"epss": "0.001870000", "percentile": "0.401890000", "date": "2026-05-16"}
            ]
          }]
        }
        JSON
      client = EPSS::Client.new(transport: StubTransport.from_body(payload))
      series = client.time_series("CVE-2022-27225")
      series.size.should eq(3)
      series.map(&.date.not_nil!.to_s("%Y-%m-%d")).should eq([
        "2026-05-16", "2026-05-17", "2026-05-18",
      ])
      series.all? { |s| s.cve == "CVE-2022-27225" }.should be_true
    end

    it "sends scope=time-series in the query string" do
      empty = fixture_envelope([] of NamedTuple(cve: String, epss: String, percentile: String, date: String))
      stub = StubTransport.from_body(empty)
      EPSS::Client.new(transport: stub).time_series("CVE-1")
      stub.requests.first[0].query.not_nil!.should contain("scope=time-series")
    end
  end

  describe "#each_score (pagination)" do
    it "uses the request offset and limit when an envelope omits them" do
      first = %({"status":"OK","status-code":200,"total":3,"data":[{"cve":"CVE-2","epss":"0.1","percentile":"0.5"}]})
      second = %({"status":"OK","status-code":200,"total":3,"data":[{"cve":"CVE-3","epss":"0.1","percentile":"0.5"}]})
      stub = StubTransport.from_queue([
        HTTP::Client::Response.new(200, body: first),
        HTTP::Client::Response.new(200, body: second),
      ])
      client = EPSS::Client.new(transport: stub)

      scores = client.all_scores(EPSS::Query.new(offset: 1), page_size: 2)
      scores.map(&.cve).should eq(["CVE-2", "CVE-3"])
      stub.requests.map { |(uri, _)| uri.query_params["offset"] }.should eq(["1", "2"])
    end

    it "rejects a non-empty page that starts at a different offset before yielding" do
      payload = %({"status":"OK","status-code":200,"total":3,"offset":0,"limit":1,"data":[{"cve":"CVE-1","epss":"0.1","percentile":"0.5"}]})
      stub = StubTransport.from_body(payload)
      client = EPSS::Client.new(transport: stub)

      expect_raises(EPSS::ParseError, /requested offset 1/) do
        client.each_score(EPSS::Query.new(offset: 1), page_size: 1) { |_| fail "should not yield a mismatched page" }
      end
      stub.requests.size.should eq(1)
    end

    it "rejects a page exceeding the remaining budget before yielding any of its rows" do
      rows = (1..4).map { |i| {cve: "CVE-#{i}", epss: "0.1", percentile: "0.5", date: "2026-05-18"} }
      first = fixture_envelope(rows.first(2), total: 4, limit: 2)
      second = fixture_envelope(rows.last(2), total: 4, offset: 2, limit: 1)
      stub = StubTransport.from_queue([
        HTTP::Client::Response.new(200, body: first),
        HTTP::Client::Response.new(200, body: second),
      ])
      client = EPSS::Client.new(transport: stub)
      seen = [] of String
      expect_raises(EPSS::ParseError, /2 rows for requested limit 1/) do
        client.each_score(EPSS::Query.top(3), page_size: 2) { |score| seen << score.cve }
      end
      seen.should eq(["CVE-1", "CVE-2"])
      stub.requests.map { |(uri, _)| uri.query_params["limit"] }.should eq(["2", "1"])
    end

    it "rejects oversized pages even without a total query limit" do
      rows = (1..2).map { |i| {cve: "CVE-#{i}", epss: "0.1", percentile: "0.5", date: "2026-05-18"} }
      client = EPSS::Client.new(transport: StubTransport.from_body(fixture_envelope(rows)))
      expect_raises(EPSS::ParseError, /2 rows for requested limit 1/) do
        client.each_score(page_size: 1) { |_| fail "unexpected row from oversized page" }
      end
    end

    it "counts time-series rows before expanding their daily scores" do
      payload = %({"status":"OK","status-code":200,"total":2,"limit":1,"data":[{"cve":"CVE-1","epss":"0.2","percentile":"0.5","time-series":[{"epss":"0.1","percentile":"0.4"}]}]})
      stub = StubTransport.from_body(payload)
      client = EPSS::Client.new(transport: stub)
      scores = client.all_scores(EPSS::Query.new(scope: "time-series", limit: 1))
      scores.map(&.epss).should eq([0.2, 0.1])
      stub.requests.size.should eq(1)
    end

    it "follows the offset/total cursor until exhaustion" do
      page1 = fixture_envelope(
        (1..3).map { |i| {cve: "CVE-#{i}", epss: "0.1", percentile: "0.5", date: "2026-05-18"} }.to_a,
        total: 5,
        offset: 0,
        limit: 3,
      )
      page2 = fixture_envelope(
        (4..5).map { |i| {cve: "CVE-#{i}", epss: "0.1", percentile: "0.5", date: "2026-05-18"} }.to_a,
        total: 5,
        offset: 3,
        limit: 3,
      )
      stub = StubTransport.from_queue([
        HTTP::Client::Response.new(200, body: page1),
        HTTP::Client::Response.new(200, body: page2),
      ])
      client = EPSS::Client.new(transport: stub)

      seen = [] of String
      client.each_score(EPSS::Query.new(epss_gt: 0.0), page_size: 3) { |s| seen << s.cve }
      seen.should eq(["CVE-1", "CVE-2", "CVE-3", "CVE-4", "CVE-5"])
      stub.requests.size.should eq(2)
    end

    # Regression: `limit` used to be overwritten by `page_size`, so a bounded
    # query such as `Query.top(10)` paginated through the whole population.
    it "treats a query limit as the total row budget" do
      stub = paging_stub(total: 5000)
      client = EPSS::Client.new(transport: stub)

      scores = client.all_scores(EPSS::Query.top(10))
      scores.size.should eq(10)
      stub.requests.size.should eq(1)
      URI::Params.parse(stub.requests.first[0].query.not_nil!)["limit"].should eq("10")
    end

    it "splits a large query limit across pages and stops at the budget" do
      stub = paging_stub(total: 5000)
      client = EPSS::Client.new(transport: stub)

      scores = client.all_scores(EPSS::Query.new(epss_gt: 0.5).with_limit(2500), page_size: 1000)
      scores.size.should eq(2500)
      limits = stub.requests.map { |(uri, _)| URI::Params.parse(uri.query.not_nil!)["limit"] }
      limits.should eq(["1000", "1000", "500"])
    end

    it "caps individual pages while honoring a total row budget above 10000" do
      stub = paging_stub(11_000)
      client = EPSS::Client.new(transport: stub)
      client.all_scores(EPSS::Query.new(limit: 10_001), page_size: 25_000).size.should eq(10_001)
      params = stub.requests.map { |(uri, _)| URI::Params.parse(uri.query.not_nil!) }
      params.map { |p| {p["offset"], p["limit"]} }.should eq([{"0", "10000"}, {"10000", "1"}])
    end

    it "makes no paginated requests when the row budget is zero" do
      stub = paging_stub(42)
      client = EPSS::Client.new(transport: stub)
      client.all_scores(EPSS::Query.new(limit: 0)).should be_empty
      stub.requests.should be_empty
    end

    it "starts at the base offset and stops at the inherited row budget" do
      stub = paging_stub(42)
      base = URI.parse("https://example.test/epss?offset=12&limit=3&date=2022-02-28")
      client = EPSS::Client.new(base_uri: base, transport: stub)

      client.all_scores(page_size: 2).map(&.cve).should eq(["CVE-12", "CVE-13", "CVE-14"])
      params = stub.requests.map { |(uri, _)| uri.query_params }
      params.map { |p| {p["offset"], p["limit"], p["date"]} }.should eq([
        {"12", "2", "2022-02-28"},
        {"14", "1", "2022-02-28"},
      ])
    end

    # Regression: with `envelope=false` FIRST moves total/offset into headers,
    # so the bare array looked like a single complete page and iteration
    # stopped after `page_size` rows.
    it "paginates to exhaustion when the query asks for envelope=false" do
      stub = paging_stub(total: 5)
      scores = EPSS::Client.new(transport: stub).all_scores(EPSS::Query.new(envelope: false), page_size: 2)
      scores.size.should eq(5)
      stub.requests.size.should eq(3)
    end

    # FIRST caps `cve` at 2000 characters, so a large batch_size must still
    # split before the joined list overflows (Query raises past the cap).
    it "#scores splits batches at FIRST's cve length cap" do
      stub = StubTransport.from_body(fixture_envelope([] of NamedTuple(cve: String, epss: String, percentile: String, date: String)))
      ids = (0...300).map { |i| "CVE-2021-#{40000 + i}" }
      EPSS::Client.new(transport: stub).scores(ids, batch_size: 1000)
      sizes = stub.requests.map { |(uri, _)| URI::Params.parse(uri.query.not_nil!)["cve"].split(',').size }
      sizes.should eq([133, 133, 34])
    end

    it "counts commas and resets the length after an exact-fit batch" do
      stub = StubTransport.from_body(fixture_envelope([] of NamedTuple(cve: String, epss: String, percentile: String, date: String)))
      ids = ["A" * (EPSS::Query::MAX_CVE_PARAM - 2), "B", "C", "D"]
      EPSS::Client.new(transport: stub).scores(ids)
      stub.requests.map { |(uri, _)| uri.query_params["cve"] }.should eq([ids.first + ",B", "C,D"])
    end

    it "still paginates to exhaustion when the query has no limit" do
      stub = paging_stub(total: 5)
      scores = EPSS::Client.new(transport: stub).all_scores(EPSS::Query.new(epss_gt: 0.5), page_size: 2)
      scores.size.should eq(5)
      stub.requests.size.should eq(3)
    end
  end

  describe "#fetch_feed" do
    it "follows the current-feed redirect and uses the publication day" do
      body = "#model_version:v2026.06.15,score_date:2026-06-16T12:00:00Z\ncve,epss,percentile\nCVE-1,0.1,0.5\n"
      stub = StubTransport.from_queue([
        HTTP::Client::Response.new(302, headers: HTTP::Headers{"Location" => "/epss_scores-2026-06-16.csv.gz"}),
        HTTP::Client::Response.new(200, body: body),
      ])
      feed = EPSS::Client.new(transport: stub).fetch_feed

      stub.requests.map { |(uri, _)| uri.path }.should eq([
        "/epss_scores-current.csv.gz", "/epss_scores-2026-06-16.csv.gz",
      ])
      feed.scores.first.date.should eq(Time.utc(2026, 6, 16))
    end

    it "downloads and ranks the earliest two-column feed" do
      stub = StubTransport.from_body("cve,epss\nCVE-2020-5902,0.65117\nCVE-2020-1472,0.2\n")
      feed = EPSS::Client.new(transport: stub).fetch_feed(Time.utc(2021, 4, 14))

      stub.requests.first[0].path.should eq("/epss_scores-2021-04-14.csv.gz")
      feed.scores.map(&.percentile).should eq([1.0, 0.5])
      feed.scores.first.date.should eq(Time.utc(2021, 4, 14))
    end

    # Feeds before 2022-02-04 start straight at the header row.
    it "stamps the requested date on a feed without a metadata line" do
      client = EPSS::Client.new(transport: StubTransport.from_body("cve,epss,percentile\nCVE-2021-4034,0.04225,0.74118\n"))
      feed = client.fetch_feed(Time.utc(2022, 2, 3))
      feed.metadata.score_date.should be_nil
      feed.scores.first.date.should eq(Time.utc(2022, 2, 3))
    end

    it "downloads, gzip-decodes, and parses the daily feed via Transport" do
      csv_body = <<-CSV
        #model_version:v2025.03.14,score_date:2026-05-18T00:00:00+0000
        cve,epss,percentile
        CVE-1,0.10,0.50
        CVE-2,0.20,0.60
        CSV
      gzipped = IO::Memory.new
      Compress::Gzip::Writer.open(gzipped, &.print(csv_body))
      gzipped.rewind
      stub = StubTransport.from_body(gzipped.to_s)
      client = EPSS::Client.new(transport: stub)

      feed = client.fetch_feed(Time.utc(2026, 5, 18))
      feed.scores.size.should eq(2)
      feed.metadata.model_version.should eq("v2025.03.14")
      stub.requests.first[0].host.should eq("epss.empiricalsecurity.com")
      stub.requests.first[0].path.should eq("/epss_scores-2026-05-18.csv.gz")
    end

    it "honors the legacy host override" do
      stub = StubTransport.from_body("cve,epss,percentile\nCVE-1,0.1,0.5\n")
      client = EPSS::Client.new(transport: stub)
      client.fetch_feed(Time.utc(2026, 5, 18), host: "epss.cyentia.com")
      stub.requests.first[0].host.should eq("epss.cyentia.com")
    end

    it "raises APIError when the feed host returns non-200" do
      stub = StubTransport.from_body("not found", status: 404)
      client = EPSS::Client.new(transport: stub, max_retries: 0)
      expect_raises(EPSS::APIError, /404/) do
        client.fetch_feed(Time.utc(2026, 5, 18))
      end
    end
  end

  describe "#build_uri" do
    it "merges the query string into the base URI" do
      client = EPSS::Client.new(transport: StubTransport.from_body("{}"))
      uri = client.build_uri(EPSS::Query.new(cves: ["CVE-1"]))
      uri.host.should eq("api.first.org")
      uri.path.should eq("/data/v1/epss")
      uri.query.not_nil!.should contain("cve=CVE-1")
    end

    it "preserves base parameters and replaces only explicitly set keys" do
      base = URI.parse("https://example.test/epss?date=2022-02-28&limit=10&tag=one&tag=two&pretty=true&fields=cve")
      client = EPSS::Client.new(base_uri: base)
      query = EPSS::Query.for_cve("CVE-2022-27225").with_limit(5).with_pretty(false).with_fields([] of String)

      params = client.build_uri(query).query_params
      params["date"].should eq("2022-02-28")
      params["limit"].should eq("5")
      params["cve"].should eq("CVE-2022-27225")
      params.fetch_all("tag").should eq(["one", "two"])
      params["pretty"].should eq("false")
      params["fields"]?.should be_nil
      client.build_uri(EPSS::Query.new).to_s.should eq(base.to_s)
    end
  end

  describe "#backoff_delay" do
    it "grows exponentially for small attempt counts" do
      client = EPSS::Client.new(
        transport: StubTransport.from_body("{}"),
        retry_backoff: 1.second,
      )
      # base * 2^(attempt-1): 1s, 2s, 4s (plus <=10% jitter each).
      client.backoff_delay(1).should be >= 1.second
      client.backoff_delay(2).should be >= 2.seconds
      client.backoff_delay(3).should be >= 4.seconds
    end

    it "caps the delay at MAX_BACKOFF (plus jitter) and never grows unbounded" do
      client = EPSS::Client.new(
        transport: StubTransport.from_body("{}"),
        retry_backoff: 1.second,
      )
      ceiling = EPSS::Client::MAX_BACKOFF * 1.1
      # A large attempt count would overflow / sleep for hours without a cap.
      [10, 20, 40, 100].each do |attempt|
        delay = client.backoff_delay(attempt)
        delay.should be >= EPSS::Client::MAX_BACKOFF
        delay.should be <= ceiling
      end
    end

    it "adds jitter so concurrent retries do not wake in lockstep" do
      client = EPSS::Client.new(
        transport: StubTransport.from_body("{}"),
        retry_backoff: 1.second,
      )
      samples = Array.new(50) { client.backoff_delay(10) }
      # attempt 10 with a 1s base would be 512s, so it is clamped to
      # MAX_BACKOFF; jitter must keep it within [cap, cap*1.1] and produce
      # more than one distinct value across samples.
      samples.uniq.size.should be > 1
      samples.each do |d|
        d.should be >= EPSS::Client::MAX_BACKOFF
        d.should be <= EPSS::Client::MAX_BACKOFF * 1.1
      end
    end
  end
end

describe EPSS::Response do
  describe "#more?" do
    it "is true when offset + size < total" do
      payload = fixture_envelope(
        [{cve: "CVE-1", epss: "0.1", percentile: "0.5", date: "2026-05-18"}],
        total: 10,
        offset: 0,
        limit: 1,
      )
      EPSS::Response.from_json(payload).more?.should be_true
    end

    it "is false on the final page" do
      payload = fixture_envelope(
        [{cve: "CVE-1", epss: "0.1", percentile: "0.5", date: "2026-05-18"}],
        total: 1,
        offset: 0,
        limit: 1,
      )
      EPSS::Response.from_json(payload).more?.should be_false
    end
  end

  it "rejects an envelope reporting an error status" do
    payload = %({"status":"error","status-code":500,"message":"boom","version":"1.0","access":"public","total":0,"offset":0,"limit":100,"data":[]})
    expect_raises(EPSS::APIError, /boom/) do
      EPSS::Response.from_json(payload)
    end
  end
end

describe "Retry delay bounds" do
  it "rejects negative delays and non-positive attempt numbers" do
    expect_raises(ArgumentError, /retry_backoff/) { EPSS::Client.new(retry_backoff: -1.second) }
    expect_raises(ArgumentError, /attempt/) { EPSS::Client.new.backoff_delay(Int32::MIN) }
  end

  it "saturates extreme delays and preserves zero backoff" do
    {Time::Span::MAX, 1.nanosecond}.each do |base|
      delay = EPSS::Client.new(retry_backoff: base).backoff_delay(Int32::MAX)
      delay.should be >= EPSS::Client::MAX_BACKOFF
      delay.should be <= EPSS::Client::MAX_BACKOFF * 1.1
    end
    EPSS::Client.new(retry_backoff: Time::Span.zero).backoff_delay(Int32::MAX).should eq(Time::Span.zero)
  end
end

describe "EPSS endpoint ownership" do
  it "isolates the endpoint and query defaults from later URI changes" do
    input = URI.parse("https://example.test/epss?offset=5")
    client = EPSS::Client.new(base_uri: input)
    input.host = "changed.test"
    client.base_uri.query = "offset=7"
    client.build_uri(EPSS::Query.new).to_s.should eq("https://example.test/epss?offset=5")
  end
end

describe "HTTP configuration" do
  it "validates headers and timeouts before opening a connection" do
    expect_raises(ArgumentError, /User-Agent/) { EPSS::Client.new(user_agent: "example\nagent") }
    expect_raises(ArgumentError, /connect_timeout/) { EPSS::HTTPTransport.new(connect_timeout: -1.second) }
    expect_raises(ArgumentError, /read_timeout/) { EPSS::HTTPTransport.new(read_timeout: -1.second) }
  end
end

describe "EPSS transport recovery" do
  it "retries a short success body even when the partial data is valid JSON" do
    short = HTTP::Client::Response.new(200, "[]", HTTP::Headers{"Content-Length" => "20"})
    full = HTTP::Client::Response.new(200, "[1]")
    stub = StubTransport.from_queue([short, full])
    EPSS::Client.new(transport: stub, retry_backoff: Time::Span.zero).fetch_raw.body.should eq("[1]")
    stub.requests.size.should eq(2)
    ex = expect_raises(EPSS::APIError, /truncated/) do
      EPSS::Client.new(transport: StubTransport.from_queue([short]), max_retries: 0).fetch
    end
    ex.cause.should be_a(IO::EOFError)
  end

  it "checks the byte count for identity encoding" do
    headers = HTTP::Headers{"Content-Encoding" => "identity", "Content-Length" => "20"}
    stub = StubTransport.from_queue([HTTP::Client::Response.new(200, "[]", headers)])
    expect_raises(EPSS::APIError, /truncated/) { EPSS::Client.new(transport: stub, max_retries: 0).fetch }
  end

  it "does not apply a stale length to a chunked response" do
    headers = HTTP::Headers{"Content-Length" => "99", "Transfer-Encoding" => "chunked"}
    stub = StubTransport.from_queue([HTTP::Client::Response.new(200, "[]", headers)])
    EPSS::Client.new(transport: stub).fetch.scores.should be_empty
  end
end

describe "Compressed HTTP responses" do
  it "retries gzip read failures and retains the final cause" do
    attempts = 0
    stub = StubTransport.new ->(_uri : URI, _headers : HTTP::Headers) {
      attempts += 1
      raise Compress::Gzip::Error.new("incomplete stream") if attempts <= 2
      HTTP::Client::Response.new(200, "[]")
    }
    ex = expect_raises(EPSS::APIError, /incomplete stream/) do
      EPSS::Client.new(transport: stub, max_retries: 1, retry_backoff: Time::Span.zero).fetch
    end
    stub.requests.size.should eq(2)
    ex.cause.should be_a(Compress::Gzip::Error)
  end
end
