require "../src/epss"
require "digest/crc32"

# Measure the operation only. Keep the result live and verify it outside the loop.
private def measure(&)
  # A fixed amount of work lets external tools compare CPU time and peak RSS.
  if ARGV.includes?("--fixed")
    before = GC.stats.total_bytes
    start = Time.instant
    value = yield
    99.times { value = yield }
    elapsed = (Time.instant - start).total_nanoseconds
    allocated = GC.stats.total_bytes - before
    return {Digest::CRC32.checksum(value.to_s), elapsed / 100, allocated / 100}
  end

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
  if op.in?({"lines", "array", "undated", "envelope", "history"})
    return run_extended_case(op, fixture, size)
  end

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

private def run_extended_case(op, fixture, size)
  date = Time.utc(2025, 1, 1)
  scores = Array.new(size) do |i|
    value = case fixture
            when "zero" then 0.0
            when "one"  then 1.0
            when "api"  then (i + 18995642) / 1_000_000_000.0
            when "csv"  then (i + 654321) / 1234567.0
            when "tiny" then (i + 1) / 1_000_000_000.0
            else             raise "Unknown probability"
            end
    cve = op == "history" ? 1000 : 1000 + i
    EPSS::Score.new("CVE-2025-#{cve}", value, 0.40129, op == "undated" ? nil : date + i.days)
  end
  count = op == "history" ? 1 : size
  response = EPSS::Response.new("OK", 200, "1.0", "public", count, 0, count, scores, count)
  case op
  when "lines"               then measure { scores.join("\n", &.to_json) }
  when "array", "undated"    then measure { scores.to_json }
  when "envelope", "history" then measure { response.to_json }
  else                            raise "Unknown output"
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
