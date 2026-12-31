require "./spec_helper"

describe EPSS::Score do
  it "retains UTC date parsing, trimming and calendar validation" do
    ["2024-02-29", " 1999-12-31 ", "0001-01-01", "9999-12-31", "2023-2-9", "2000-03-01"].each do |text|
      expected = Time.parse(text.strip, "%Y-%m-%d", Time::Location::UTC)
      value = EPSS::Score.from_row("CVE-2025-1234", 0.5, 0.5, text).date.not_nil!
      value.should eq(expected)
      value.utc?.should be_true
    end
    ["2025-02-29", "2024-13-01", "2024-04-31", "202A-01-01"].each do |text|
      expect_raises(EPSS::ParseError) { EPSS::Score.from_row("CVE-2025-1234", 0.5, 0.5, text) }
    end
  end
end
