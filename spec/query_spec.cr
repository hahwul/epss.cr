require "./spec_helper"

describe EPSS::Query do
  describe "#to_params" do
    it "returns an empty list for a default query" do
      EPSS::Query.new.to_params.should be_empty
    end

    it "joins multiple CVEs with commas" do
      q = EPSS::Query.new(cves: ["CVE-1", "cve-2"])
      pairs = q.to_params
      pairs.should contain({"cve", "CVE-1,CVE-2"})
    end

    it "emits date as YYYY-MM-DD" do
      q = EPSS::Query.new(date: Time.utc(2026, 5, 18))
      q.to_params.should contain({"date", "2026-05-18"})
    end

    it "encodes filter thresholds" do
      q = EPSS::Query.new(epss_gt: 0.95, percentile_lt: 0.5)
      params = q.to_params.to_h
      params["epss-gt"].should eq("0.95")
      params["percentile-lt"].should eq("0.5")
    end

    it "encodes pagination and order" do
      q = EPSS::Query.new(offset: 100, limit: 50, order: "!epss")
      params = q.to_params.to_h
      params["offset"].should eq("100")
      params["limit"].should eq("50")
      params["sort"].should eq("-epss")
    end

    # Regression: FIRST documents only the global `sort` parameter (`-` for
    # descending) and silently ignores `order=` and a `!` prefix, so every
    # "top N" query came back in CVE-id order instead of by EPSS.
    it "sends order as FIRST's sort parameter with a '-' descending prefix" do
      EPSS::Query.new(order: "!epss").to_params.should eq([{"sort", "-epss"}])
      EPSS::Query.new(order: "-percentile").to_params.should eq([{"sort", "-percentile"}])
      EPSS::Query.new(order: "epss").to_params.should eq([{"sort", "epss"}])
      EPSS::Query.top(10).to_query_string.should eq("sort=-epss&limit=10")
    end

    it "emits decimal notation for small thresholds (no scientific form)" do
      q = EPSS::Query.new(epss_gt: 0.0000001)
      params = q.to_params.to_h
      params["epss-gt"].should_not contain("e")
      params["epss-gt"].should eq("0.0000001")
    end

    it "preserves threshold precision on either side of an inclusive boundary" do
      params = EPSS::Query.new(
        epss_gt: 0.5000000004,
        epss_lt: 0.4999999996,
        percentile_gt: 1e-11,
        percentile_lt: 1.23456789e-10,
      ).to_params.to_h

      params["epss-gt"].should eq("0.5000000004")
      params["epss-lt"].should eq("0.4999999996")
      params["percentile-gt"].should eq("0.00000000001")
      params["percentile-lt"].should eq("0.000000000123456789")
    end

    it "round-trips the smallest normal threshold as a fixed-point decimal" do
      value = Float64::MIN_POSITIVE
      decimal = EPSS::Query.new(epss_gt: value).to_params.to_h["epss-gt"]
      decimal.should_not contain("e")
      decimal.to_f64.should eq(value)
    end

    it "encodes fields/pretty/envelope global params" do
      q = EPSS::Query.new(fields: ["cve", "epss"], pretty: true, envelope: false)
      params = q.to_params.to_h
      params["fields"].should eq("cve,epss")
      params["pretty"].should eq("true")
      params["envelope"].should eq("false")
    end

    it "omits pretty when false and envelope when nil" do
      q = EPSS::Query.new(pretty: false)
      params = q.to_params.to_h
      params.has_key?("pretty").should be_false
      params.has_key?("envelope").should be_false
    end

    it "encodes days" do
      q = EPSS::Query.new(days: 7)
      q.to_params.to_h["days"].should eq("7")
    end
  end

  describe "#to_query_string" do
    it "produces a URL-encoded query string" do
      q = EPSS::Query.new(cves: ["CVE-2022-27225"], epss_gt: 0.5)
      qs = q.to_query_string
      qs.should contain("cve=CVE-2022-27225")
      qs.should contain("epss-gt=0.5")
    end

    it "returns empty string for an empty query" do
      EPSS::Query.new.to_query_string.should eq("")
    end
  end

  describe "validation" do
    it "rejects out-of-range thresholds" do
      expect_raises(EPSS::ParseError) { EPSS::Query.new(epss_gt: 1.5) }
      expect_raises(EPSS::ParseError) { EPSS::Query.new(percentile_lt: -0.1) }
    end

    it "checks inclusive endpoints and non-finite values for every probability filter" do
      query = EPSS::Query.new(epss_gt: -0.0, epss_lt: 1.0, percentile_gt: 0.0, percentile_lt: 1.0)
      params = query.to_params.to_h
      %w[epss percentile].each do |name|
        params["#{name}-gt"].should eq("0")
        params["#{name}-lt"].should eq("1")
      end
      {Float64::NAN, Float64::INFINITY, -Float64::INFINITY, -Float64::MIN_POSITIVE, 1.0.next_float}.each do |value|
        expect_raises(EPSS::ParseError, /epss_gt/) { query.with_epss_gt(value) }
        expect_raises(EPSS::ParseError, /epss_lt/) { query.with_epss_lt(value) }
        expect_raises(EPSS::ParseError, /percentile_gt/) { query.with_percentile_gt(value) }
        expect_raises(EPSS::ParseError, /percentile_lt/) { query.with_percentile_lt(value) }
      end
    end

    it "accepts a zero limit for count-only queries" do
      EPSS::Query.new.with_limit(0).to_params.should eq([{"limit", "0"}])
    end

    it "rejects negative offset and limit" do
      expect_raises(EPSS::ParseError) { EPSS::Query.new(offset: -1) }
      expect_raises(EPSS::ParseError) { EPSS::Query.new(limit: -1) }
    end

    it "accepts only non-empty alphanumeric JSONP callback names" do
      EPSS::Query.new(callback: "epss1").to_params.should eq([{"callback", "epss1"}])
      ["", "obj.epss", "epss()", "é"].each do |name|
        expect_raises(EPSS::ParseError, /callback/) { EPSS::Query.new.with_callback(name) }
      end
    end

    # Regression: FIRST treats an empty `cve=` as "no filter", so a blank id
    # silently turned a single-CVE lookup into a whole-population query.
    it "rejects blank CVE ids" do
      expect_raises(EPSS::ParseError, "blank CVE id") { EPSS::Query.new(cves: [""]) }
      expect_raises(EPSS::ParseError, "blank CVE id") { EPSS::Query.for_cve("") }
      expect_raises(EPSS::ParseError, "blank CVE id") { EPSS::Query.new.with_cves(["CVE-1", ""]) }
    end

    # Regression: FIRST caps `cve` at 2000 characters and answers a longer
    # value with `total: 0` instead of an error.
    it "rejects a cve parameter longer than FIRST's 2000-character cap" do
      ids = (0...133).map { |i| "CVE-2021-#{40000 + i}" } # 133*14 + 132 = 1994
      EPSS::Query.new(cves: ids).to_params.first[1].size.should eq(1994)
      expect_raises(EPSS::ParseError, /2000/) do
        EPSS::Query.new(cves: ids + ["CVE-2021-99999"])
      end
    end

    # Regression: FIRST matches nothing for an id with leading whitespace.
    it "strips whitespace around CVE ids" do
      EPSS::Query.new(cves: [" cve-2022-27225\n"]).cves.should eq(["CVE-2022-27225"])
      expect_raises(EPSS::ParseError, "blank CVE id") { EPSS::Query.new(cves: ["  "]) }
    end

    it "rejects non-positive days" do
      expect_raises(EPSS::ParseError) { EPSS::Query.new(days: 0) }
    end
  end

  describe "class-method factories" do
    it "Query.for_cve / for_cves build CVE-filtered queries" do
      EPSS::Query.for_cve("cve-1").cves.should eq(["CVE-1"])
      EPSS::Query.for_cves(["a", "b"]).cves.should eq(["A", "B"])
    end

    it "Query.top sorts descending with a limit" do
      q = EPSS::Query.top(10)
      q.order.should eq("!epss")
      q.limit.should eq(10)
    end

    it "Query.above / below set threshold filters" do
      EPSS::Query.above.epss_gt.should eq(0.95)
      EPSS::Query.above(0.7).epss_gt.should eq(0.7)
      EPSS::Query.below(0.01).epss_lt.should eq(0.01)
    end

    it "Query.search sets q + ordering" do
      q = EPSS::Query.search("openssl")
      q.q.should eq("openssl")
      q.order.should eq("!epss")
    end

    it "Query.recent sets days" do
      EPSS::Query.recent(7).days.should eq(7)
    end
  end

  describe "with_* derivation" do
    it "protects filters and projections from external array mutations" do
      cves = ["CVE-2022-27225"]
      fields = ["cve"]
      query = EPSS::Query.new(cves: cves, fields: fields)
      derived = query.with_limit(3)

      cves.clear
      fields << "epss"
      query.cves.clear
      query.fields.not_nil! << "date"
      derived.fields.not_nil!.clear

      query.to_params.should eq([{"cve", "CVE-2022-27225"}, {"fields", "cve"}])
      derived.to_params.should eq([{"cve", "CVE-2022-27225"}, {"limit", "3"}, {"fields", "cve"}])
    end

    it "returns a new instance" do
      q = EPSS::Query.new(cves: ["CVE-1"])
      q2 = q.with_limit(50)
      q.limit.should be_nil
      q2.limit.should eq(50)
    end

    it "with_cve replaces with a single id" do
      q = EPSS::Query.new(cves: ["CVE-1", "CVE-2"]).with_cve("CVE-3")
      q.cves.should eq(["CVE-3"])
    end

    it "covers the full parameter surface" do
      q = EPSS::Query.new
        .with_q("openssl")
        .with_scope("time-series")
        .with_order("!epss")
        .with_days(7)
        .with_epss_gt(0.1)
        .with_epss_lt(0.9)
        .with_percentile_gt(0.5)
        .with_percentile_lt(0.99)
        .with_fields("cve,epss")
        .with_pretty(true)
        .with_envelope(false)
        .with_callback("epss1")
      params = q.to_params.to_h
      params["q"].should eq("openssl")
      params["scope"].should eq("time-series")
      params["sort"].should eq("-epss")
      params["days"].should eq("7")
      params["epss-gt"].should eq("0.1")
      params["epss-lt"].should eq("0.9")
      params["percentile-gt"].should eq("0.5")
      params["percentile-lt"].should eq("0.99")
      params["fields"].should eq("cve,epss")
      params["pretty"].should eq("true")
      params["envelope"].should eq("false")
      params["callback"].should eq("epss1")
    end
  end
end

describe "EPSS CVE list serialization" do
  it "rejects a comma in an individual ID" do
    expect_raises(EPSS::ParseError, /separate list element/) do
      EPSS::Query.for_cve("CVE-2024-1234,CVE-2024-2345")
    end
    EPSS::Query.for_cves(["CVE-2024-1234", "CVE-2024-2345"]).to_params
      .should eq([{"cve", "CVE-2024-1234,CVE-2024-2345"}])
  end
end

describe "Query field projection" do
  it "skips blank fields while retaining order and duplicates" do
    EPSS::Query.new.with_fields(" epss, ,cve,, epss,").fields.should eq(%w[epss cve epss])
  end
end
