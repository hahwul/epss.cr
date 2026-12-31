require "../src/epss"
require "digest/crc32"

# Measure the operation only. Keep the result live and verify it outside the loop.
private def measure(&)
  value = yield
  count = 1
  loop do
    start = Time.instant
    count.times { value = yield }
    break if Time.instant - start >= 1.millisecond || count >= 65536
    count *= 2
  end

  times = [] of Float64
  allocations = [] of Float64
  5.times do
    before = GC.stats.total_bytes
    start = Time.instant
    count.times { value = yield }
    times << (Time.instant - start).total_nanoseconds / count
    allocations << (GC.stats.total_bytes - before) / count
  end
  {Digest::CRC32.checksum(value.to_s), times.sort![2], allocations.sort![2]}
end

private def run_case(op, fixture, size)
  ids = Array.new(size) { |i| "CVE-2025-#{1000 + i}" }
  query = EPSS::Query.for_cves(ids)
  query = case fixture
          when "basic"     then query
          when "projected" then query.with_fields(["cve", "epss", "percentile"])
          when "sorted"    then query.with_order("!epss,!percentile")
          when "filtered"  then query.with_epss_gt(0.02).with_percentile_lt(0.99)
          when "series"    then query.with_scope("time-series").with_days(30).with_pretty(false)
          else                  raise "Unknown fixture"
          end
  case op
  when "offset"     then measure { query.with_offset(100).offset }
  when "page"       then measure { query.with_offset(100).with_limit(25).limit }
  when "projection" then measure { query.with_fields("cve,epss").to_params }
  when "encode"     then measure { query.to_query_string }
  when "paginate"   then measure { query.with_offset(100).with_limit(25).to_query_string }
  else                   raise "Unknown operation"
  end
end

# Read a subset or the entire case file on standard input.
STDIN.each_line do |line|
  next if line.empty? || line.starts_with?('#')
  fields = line.split('\t')
  crc, elapsed, allocated = run_case(fields[0], fields[1], fields[2].to_i)
  if expected = fields[3]?
    raise "Result changed for #{line} (got #{crc})" unless expected.to_u32 == crc
  end
  puts "#{fields[0]}\t#{fields[1]}\t#{fields[2]}\t#{crc}\t#{elapsed.round(2)}\t#{allocated.round(2)}"
  STDOUT.flush
end
