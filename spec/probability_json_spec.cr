require "./spec_helper"

describe EPSS::Score do
  it "matches FIRST formatting at decimal boundaries and preserves historical precision" do
    values = [0.0, -0.0, 1.0, 1e-20, 1e-9, 0.0000000015, 0.123456789, 0.12345678901, 0.999999999, 0.9999999999]
    values.each do |value|
      score = EPSS::Score.new("CVE-2025-1234", value, value)
      row = JSON.parse(score.to_json)
      decimal = "%.9f" % value
      expected = decimal.to_f64 == value ? decimal : value.to_s
      row["epss"].as_s.should eq(expected)
      row["percentile"].as_s.should eq(expected)
    end
  end
end
