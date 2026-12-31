require "./spec_helper"

describe EPSS::Query do
  it "isolates changed and inherited fields while paginating" do
    ids = [" cve-2024-1001 "]
    fields = ["epss"]
    base = EPSS::Query.for_cves(ids).with_fields(fields)
    page = base.with_limit(10).with_offset(2).with_pretty(false)
    ids.clear
    fields.clear
    base.cves.clear
    page.fields.not_nil!.clear
    page.to_query_string.should eq("cve=CVE-2024-1001&offset=2&limit=10&fields=epss")
    base.to_query_string.should eq("cve=CVE-2024-1001&fields=epss")
    page.with_cve(" cve-2025-1002 ").cves.should eq(["CVE-2025-1002"])
    expect_raises(EPSS::ParseError) { page.with_cve("  ") }
    expect_raises(EPSS::ParseError) { page.with_offset(-1) }
  end
end
