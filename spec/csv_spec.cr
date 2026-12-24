require "./spec_helper"
require "compress/gzip"
require "http/content"

private class ReadOnlyCSVStream < IO
  def initialize(@source : IO)
  end

  def read(slice : Bytes) : Int32
    @source.read(slice[0, Math.min(slice.size, 1)])
  end

  def write(slice : Bytes) : NoReturn
    raise IO::Error.new("read-only stream")
  end
end

describe EPSS::CSV do
  describe ".parse" do
    it "ignores malformed score dates and uses the fallback for rows" do
      {"Zjunk", "+0000suffix", "+99:99", "+01:60", "-2400"}.each do |zone|
        body = "#score_date:2025-01-01T00:00:00#{zone}\ncve,epss,percentile\nCVE-1,0.1,0.5\n"
        feed = EPSS::CSV.parse(body, date: Time.utc(2024, 1, 2))
        feed.metadata.score_date.should be_nil
        feed.scores.first.date.should eq(Time.utc(2024, 1, 2))
      end
    end

    it "preserves fractions and applies compact offsets before selecting the UTC day" do
      body = "#score_date:2025-01-01T00:15:00.123+0130\ncve,epss,percentile\nCVE-1,0.1,0.5\n"
      feed = EPSS::CSV.parse(body)
      feed.metadata.score_date.should eq(Time.utc(2024, 12, 31, 22, 45, nanosecond: 123_000_000))
      feed.scores.first.date.should eq(Time.utc(2024, 12, 31))
    end

    it "matches whole metadata keys and recognizes lower-case UTC markers" do
      body = "#old_score_date:2020-01-01T00:00:00Z,score_date:2025-01-01t12:00:00z\ncve,epss,percentile\n"
      EPSS::CSV.parse(body).metadata.score_date.should eq(Time.utc(2025, 1, 1, 12))
    end

    it "rejects repeated score columns after header normalization" do
      expect_raises(EPSS::ParseError, /duplicate.*epss/) do
        EPSS::CSV.parse("cve,epss,percentile, EPSS \nCVE-1,0.1,0.5,0.9\n")
      end
    end

    it "extracts metadata, header, and rows" do
      csv = <<-CSV
        #model_version:v2025.03.14,score_date:2026-05-18T00:00:00+0000
        cve,epss,percentile
        CVE-1999-0001,0.00460,0.73850
        CVE-1999-0002,0.04525,0.92176
        CSV

      feed = EPSS::CSV.parse(csv)
      feed.metadata.model_version.should eq("v2025.03.14")
      feed.metadata.score_date.should_not be_nil
      feed.metadata.score_date.not_nil!.to_s("%Y-%m-%d").should eq("2026-05-18")

      feed.scores.size.should eq(2)
      first = feed.scores.first
      first.cve.should eq("CVE-1999-0001")
      first.epss.should be_close(0.00460, 1e-9)
      first.percentile.should be_close(0.73850, 1e-9)
      first.date.should eq(feed.metadata.score_date)
    end

    # Regression: v2025+ feeds carry the publish *time* in score_date
    # (e.g. `T12:55:00Z`). Rows were stamped with that instant, so a feed
    # score never equalled the API score for the same day (which carries
    # `"date": "YYYY-MM-DD"`) nor survived a JSON round-trip.
    it "stamps rows with the calendar day of a timestamped score_date" do
      csv = <<-CSV
        #model_version:v2025.03.14,score_date:2025-03-17T12:55:00Z
        cve,epss,percentile
        CVE-1999-0001,0.07126,0.90885
        CSV

      feed = EPSS::CSV.parse(csv)
      feed.metadata.score_date.should eq(Time.utc(2025, 3, 17, 12, 55, 0))
      score = feed.scores.first
      score.date.should eq(Time.utc(2025, 3, 17))
      EPSS.from_json(score.to_json).first.should eq(score)
      score.should eq(EPSS::Score.from_row("CVE-1999-0001", "0.071260000", "0.908850000", "2025-03-17"))
    end

    it "is Enumerable over scores" do
      csv = <<-CSV
        #model_version:v2025.03.14,score_date:2026-05-18T00:00:00+0000
        cve,epss,percentile
        CVE-1,0.1,0.5
        CVE-2,0.2,0.6
        CSV

      feed = EPSS::CSV.parse(csv)
      feed.map(&.cve).should eq(["CVE-1", "CVE-2"])
      feed.size.should eq(2)
    end

    it "tolerates missing metadata header" do
      csv = "cve,epss,percentile\nCVE-1,0.1,0.5\n"
      feed = EPSS::CSV.parse(csv)
      feed.metadata.model_version.should be_nil
      feed.scores.first.cve.should eq("CVE-1")
      feed.scores.first.date.should be_nil
    end

    # The metadata used to be picked up only alongside a row, so a feed with
    # a `#` line but no rows reported empty metadata.
    it "keeps the metadata of a feed with no rows" do
      feed = EPSS::CSV.parse("#model_version:v2025.03.14,score_date:2026-05-18T12:00:22Z\ncve,epss,percentile\n")
      feed.size.should eq(0)
      feed.metadata.model_version.should eq("v2025.03.14")
      feed.metadata.score_date.should eq(Time.utc(2026, 5, 18, 12, 0, 22))
    end

    it "ignores a # line after the last row" do
      feed = EPSS::CSV.parse("#model_version:v2025.03.14\ncve,epss,percentile\nCVE-1,0.1,0.5\n# trailer\n")
      feed.metadata.model_version.should eq("v2025.03.14")
    end

    it "handles varying row widths without carrying an optional date forward" do
      csv = "percentile,cve,epss,date,extra\n0.4,CVE-1,0.1,2024-03-01,a,b\n0.5,CVE-2,0.2\n"
      rows = EPSS::CSV.parse(csv).scores
      rows.map(&.cve).should eq(["CVE-1", "CVE-2"])
      rows.first.date.should eq(Time.utc(2024, 3, 1))
      rows.last.date.should be_nil
    end

    it "rejects CSVs missing required columns" do
      expect_raises(EPSS::ParseError, /required columns/) do
        EPSS::CSV.parse("cve,score\nCVE-1,0.1\n")
      end
    end

    it "rejects feeds without a header and accepts a header with zero rows" do
      ["", "\r\n", "#model_version:v2026.06.15\n"].each do |body|
        expect_raises(EPSS::ParseError, /missing header row/) { EPSS::CSV.parse(body) }
        expect_raises(EPSS::ParseError, /missing header row/) do
          EPSS::CSV.each_score(body) { |_| fail "should not yield" }
        end
      end
      EPSS::CSV.parse("cve,epss,percentile\n").scores.should be_empty
    end

    it "ranks legacy endpoint ties without changing the row order" do
      csv = "cve,epss\nCVE-1,1\nCVE-2,0\nCVE-3,0.5\nCVE-4,0\nCVE-5,1\n"
      ranks = [] of Float64
      EPSS::CSV.each_score(csv) { |score| ranks << score.percentile }
      ranks.should eq([1.0, 0.4, 0.6, 0.4, 1.0])
    end

    it "derives percentiles for two-column feeds and preserves file order and ties" do
      csv = "cve,epss\nCVE-1,0.4\nCVE-2,2.5e-4\nCVE-3,0.9\nCVE-4,0.400\nCVE-5,0.00025\n"
      feed = EPSS::CSV.parse(csv, date: Time.utc(2021, 4, 14))

      feed.map(&.cve).should eq(["CVE-1", "CVE-2", "CVE-3", "CVE-4", "CVE-5"])
      feed.map(&.percentile).should eq([0.8, 0.4, 1.0, 0.8, 0.4])
      feed.map(&.date).uniq!.should eq([Time.utc(2021, 4, 14)])
      feed.metadata.score_date.should be_nil
      EPSS::CSV.parse("cve,epss\n").scores.should be_empty
    end

    it "uses published percentiles when the column is present" do
      csv = "cve,epss,percentile\nCVE-2021-26084,0.03197,0.8142562925898793\n"
      score = EPSS::CSV.parse(csv).scores.first

      score.percentile.should eq(0.8142562925898793)
      EPSS::Score.from_json(score.to_json).should eq(score)
    end

    it "accepts a Path pointing at a CSV file on disk" do
      csv = "cve,epss,percentile\nCVE-1,0.1,0.5\n"
      path = File.tempfile("epss-feed", ".csv") do |f|
        f.print csv
      end
      begin
        feed = EPSS::CSV.parse(Path.new(path.path))
        feed.scores.first.cve.should eq("CVE-1")
      ensure
        path.delete
      end
    end

    it "raises on a row that's shorter than the header" do
      csv = "cve,epss,percentile\nCVE-1,0.1\n"
      expect_raises(EPSS::ParseError, /columns/) do
        EPSS::CSV.parse(csv)
      end
    end

    # Regression: a caller-supplied IO is theirs to manage; parse must not
    # close it out from under them.
    it "does not close a caller-supplied IO" do
      io = IO::Memory.new("cve,epss,percentile\nCVE-1,0.1,0.5\n")
      EPSS::CSV.parse(io)
      io.closed?.should be_false
    end

    # Regression: parsing a Path opens (and must close) its own File, so the
    # same path can be parsed repeatedly without leaking file handles.
    it "closes its own File handle for a Path and can be re-parsed" do
      csv = "cve,epss,percentile\nCVE-1,0.1,0.5\n"
      path = File.tempfile("epss-feed", ".csv") do |f|
        f.print csv
      end
      begin
        first = EPSS::CSV.parse(Path.new(path.path))
        second = EPSS::CSV.parse(Path.new(path.path))
        first.scores.first.cve.should eq("CVE-1")
        second.scores.first.cve.should eq("CVE-1")
        first.scores.size.should eq(1)
      ensure
        path.delete
      end
    end

    it "reads model_version/score_date written with '=' separators" do
      csv = <<-CSV
        #model_version=v2025.03.14,score_date=2026-05-18T00:00:00+0000
        cve,epss,percentile
        CVE-1,0.1,0.5
        CSV

      feed = EPSS::CSV.parse(csv)
      feed.metadata.model_version.should eq("v2025.03.14")
      feed.metadata.score_date.not_nil!.to_s("%Y-%m-%d").should eq("2026-05-18")
    end

    # Both escaped as raw ArgumentError: `Regex#match` on invalid UTF-8 and
    # `Time.parse` on an impossible timestamp.
    it "tolerates invalid UTF-8 and impossible timestamps in the metadata line" do
      {"#model_version:v\xff1,score_date:2026-05-18T00:00:00Z",
       "#model_version:v1,score_date:2026-02-30T00:00:00Z",
       "#model_version:v1,score_date:2026-01-01T25:00:00+0000"}.each do |meta|
        feed = EPSS::CSV.parse("#{meta}\ncve,epss,percentile\nCVE-1,0.1,0.5\n")
        feed.size.should eq(1)
      end
    end

    it "auto-detects gzip input" do
      raw = <<-CSV
        #model_version:v2025.03.14,score_date:2026-05-18T00:00:00+0000
        cve,epss,percentile
        CVE-9,0.42,0.95
        CSV

      buffer = IO::Memory.new
      Compress::Gzip::Writer.open(buffer) do |gz|
        gz.print raw
      end
      buffer.rewind

      feed = EPSS::CSV.parse(buffer)
      feed.scores.size.should eq(1)
      feed.scores.first.cve.should eq("CVE-9")
      feed.scores.first.epss.should be_close(0.42, 1e-9)
    end

    it "reads gzip and plain CSV from IO without peek support" do
      csv = "cve,epss,percentile\nCVE-1,0.1,0.5\n"
      buffer = IO::Memory.new
      Compress::Gzip::Writer.open(buffer, &.print(csv))
      buffer.rewind

      EPSS::CSV.parse(ReadOnlyCSVStream.new(buffer)).map(&.cve).should eq(["CVE-1"])
      EPSS::CSV.parse(ReadOnlyCSVStream.new(IO::Memory.new(csv))).map(&.cve).should eq(["CVE-1"])
    end

    # Regression: `EPSS::CSV.parse(File.read("...csv.gz"))` — the usage the
    # README documents — hands us a String full of NUL bytes. Probing the
    # filesystem with it used to raise `ArgumentError: String contains null
    # byte` before the content ever reached the gzip reader.
    it "parses a String holding raw gzip bytes" do
      raw = <<-CSV
        #model_version:v2025.03.14,score_date:2026-05-18T00:00:00+0000
        cve,epss,percentile
        CVE-7,0.31,0.91
        CSV

      buffer = IO::Memory.new
      Compress::Gzip::Writer.open(buffer, &.print(raw))

      feed = EPSS::CSV.parse(String.new(buffer.to_slice))
      feed.metadata.model_version.should eq("v2025.03.14")
      feed.scores.map(&.cve).should eq(["CVE-7"])
    end

    # Regression: a corrupt feed must raise the library's own error type;
    # `Compress::Deflate::Error` / `IO::EOFError` used to leak straight out.
    it "raises ParseError on a truncated gzip stream" do
      buffer = IO::Memory.new
      Compress::Gzip::Writer.open(buffer) do |gz|
        gz.print "cve,epss,percentile\n"
        200.times { |i| gz.print "CVE-#{i},0.1,0.5\n" }
      end
      truncated = buffer.to_slice[0, buffer.size // 2]

      expect_raises(EPSS::ParseError, /gzip/) do
        EPSS::CSV.parse(IO::Memory.new(truncated))
      end
    end

    it "raises ParseError on a corrupt gzip header" do
      corrupt = IO::Memory.new(Bytes[0x1f, 0x8b, 0x08, 0x00, 0x41, 0x42, 0x43, 0x44])
      expect_raises(EPSS::ParseError, /gzip/) do
        EPSS::CSV.parse(corrupt)
      end
    end
  end

  describe "date: fallback" do
    body = "cve,epss,percentile\nCVE-1,0.1,0.5\n"

    it "is nil without a fallback when the feed has no metadata date" do
      EPSS::CSV.parse(body).scores.first.date.should be_nil
    end

    it "stamps the fallback day when the feed has no metadata date" do
      feed = EPSS::CSV.parse(body, date: Time.local(2022, 2, 3, 23, 30, location: Time::Location.fixed(9 * 3600)))
      feed.scores.first.date.should eq(Time.utc(2022, 2, 3))
      feed.metadata.score_date.should be_nil
      dates = [] of Time?
      EPSS::CSV.each_score(body, date: Time.utc(2022, 2, 3)) { |s| dates << s.date }
      dates.should eq([Time.utc(2022, 2, 3)])
    end

    it "lets the metadata score_date and a date column win over the fallback" do
      with_meta = "#model_version:v2022.01.01,score_date:2022-02-04T00:00:00+0000\n" + body
      EPSS::CSV.parse(with_meta, date: Time.utc(2000, 1, 1)).scores.first.date.should eq(Time.utc(2022, 2, 4))
      with_col = "cve,epss,percentile,date\nCVE-1,0.1,0.5,2022-01-05\n"
      EPSS::CSV.parse(with_col, date: Time.utc(2000, 1, 1)).scores.first.date.should eq(Time.utc(2022, 1, 5))
    end

    it "falls back when the metadata line has no score_date" do
      EPSS::CSV.parse("#model_version:v1\n" + body, date: Time.utc(2022, 2, 3)).scores.first.date.should eq(Time.utc(2022, 2, 3))
    end
  end

  describe ".feed_url" do
    it "builds the stable current-feed URL when the date is omitted" do
      EPSS::CSV.feed_url.to_s.should eq("https://epss.empiricalsecurity.com/epss_scores-current.csv.gz")
    end

    it "builds the canonical empirical-security host URL by date" do
      uri = EPSS::CSV.feed_url(Time.utc(2026, 5, 18))
      uri.to_s.should eq("https://epss.empiricalsecurity.com/epss_scores-2026-05-18.csv.gz")
    end

    it "accepts a legacy host override" do
      uri = EPSS::CSV.feed_url(Time.utc(2026, 5, 18), host: "epss.cyentia.com")
      uri.host.should eq("epss.cyentia.com")
      uri.path.should eq("/epss_scores-2026-05-18.csv.gz")
    end
  end

  describe ".each_score" do
    it "detects gzip when the HTTP chunk boundary splits its magic bytes" do
      compressed = IO::Memory.new
      Compress::Gzip::Writer.open(compressed, &.print("cve,epss,percentile\nCVE-1,0.1,0.5\n"))
      body = IO::Memory.new
      body << "1\r\n"
      body.write(compressed.to_slice[0, 1])
      body << "\r\n" << (compressed.size - 1).to_s(16) << "\r\n"
      body.write(compressed.to_slice[1..])
      body << "\r\n0\r\n\r\n"

      body.rewind
      scores = [] of String
      EPSS::CSV.each_score(HTTP::ChunkedContent.new(body)) { |score| scores << score.cve }
      scores.should eq(["CVE-1"])
    end

    it "propagates the consumer's original error from a valid gzip stream" do
      buffer = IO::Memory.new
      Compress::Gzip::Writer.open(buffer, &.print("cve,epss,percentile\nCVE-1,0.1,0.5\n"))
      buffer.rewind
      original = IO::EOFError.new("consumer stopped")

      raised = expect_raises(IO::EOFError, "consumer stopped") do
        EPSS::CSV.each_score(buffer) { |_| raise original }
      end
      raised.same?(original).should be_true
      buffer.closed?.should be_false
    end

    it "ranks gzipped historical rows across the full feed before yielding" do
      buffer = IO::Memory.new
      Compress::Gzip::Writer.open(buffer, &.print("cve,epss\nCVE-1,0.4\nCVE-2,0.1\nCVE-3,0.4\n"))
      buffer.rewind
      scores = [] of EPSS::Score
      EPSS::CSV.each_score(buffer) { |s| scores << s }

      scores.map(&.percentile).should eq([1.0, 1.0 / 3, 1.0])
      EPSS::Score.from_json(scores[1].to_json).should eq(scores[1])
      buffer.closed?.should be_false
    end

    it "streams without buffering" do
      csv = <<-CSV
        #model_version:v2025.03.14,score_date:2026-05-18T00:00:00+0000
        cve,epss,percentile
        CVE-1,0.1,0.5
        CVE-2,0.2,0.6
        CVE-3,0.3,0.7
        CSV

      seen = [] of String
      EPSS::CSV.each_score(IO::Memory.new(csv)) { |s| seen << s.cve }
      seen.should eq(["CVE-1", "CVE-2", "CVE-3"])
    end

    # Regression: streaming over a caller-supplied IO must not close it.
    it "does not close a caller-supplied IO" do
      io = IO::Memory.new("cve,epss,percentile\nCVE-1,0.1,0.5\n")
      EPSS::CSV.each_score(io) { |_| }
      io.closed?.should be_false
    end

    it "raises ParseError when streaming a truncated gzip stream" do
      buffer = IO::Memory.new
      Compress::Gzip::Writer.open(buffer) do |gz|
        gz.print "cve,epss,percentile\n"
        200.times { |i| gz.print "CVE-#{i},0.1,0.5\n" }
      end
      truncated = buffer.to_slice[0, buffer.size // 2]

      expect_raises(EPSS::ParseError, /gzip/) do
        EPSS::CSV.each_score(IO::Memory.new(truncated)) { |_| }
      end
    end

    # Regression: each_score opens (and must close) its own File for a Path
    # so it can be streamed repeatedly without leaking handles.
    it "closes its own File handle for a Path and can be re-streamed" do
      csv = "cve,epss,percentile\nCVE-1,0.1,0.5\n"
      path = File.tempfile("epss-feed", ".csv") do |f|
        f.print csv
      end
      begin
        seen = [] of String
        EPSS::CSV.each_score(Path.new(path.path)) { |s| seen << s.cve }
        EPSS::CSV.each_score(Path.new(path.path)) { |s| seen << s.cve }
        seen.should eq(["CVE-1", "CVE-1"])
      ensure
        path.delete
      end
    end
  end
end

describe "Feed row limits" do
  it "bounds legacy buffering and stops streaming before an excess score" do
    date = Time.utc(2025, 1, 1)
    legacy = "cve,epss\nCVE-1,0.1\nCVE-2,0.2\n"
    EPSS::CSV.parse(legacy, date: date, max_rows: 2).scores.size.should eq(2)
    expect_raises(EPSS::ParseError, "max_rows") { EPSS::CSV.parse(legacy, date: date, max_rows: 1) }
    modern = "cve,epss,percentile\nCVE-1,0.1,0.2\nCVE-2,0.2,0.3\n"
    seen = 0
    expect_raises(EPSS::ParseError, "max_rows") do
      EPSS::CSV.each_score(modern, date: date, max_rows: 1) { |_| seen += 1 }
    end
    seen.should eq(1)
    expect_raises(ArgumentError) { EPSS::CSV.parse("", max_rows: -1) }
  end
end

describe "Feed byte limits" do
  it "counts bytes after decompression and rejects partial final rows" do
    csv = "#score_date:2025-01-01\ncve,epss,percentile\nCVE-1,0.1,0.55"
    compressed = IO::Memory.new
    Compress::Gzip::Writer.open(compressed, &.print(csv))
    compressed.rewind
    {IO::Memory.new(csv), compressed}.each do |source|
      EPSS::CSV.parse(source, max_bytes: csv.bytesize).scores.size.should eq(1)
      source.rewind
      expect_raises(EPSS::ParseError, "max_bytes") do
        EPSS::CSV.each_score(source, max_bytes: csv.bytesize - 2) { |_| fail "yielded truncated row" }
      end
      source.closed?.should be_false
    end
    expect_raises(ArgumentError) { EPSS::CSV.parse(csv, max_bytes: -1) }
  end
end
