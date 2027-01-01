# SecureDev Performance Benchmark

## 1. Overview

This directory contains a lightweight performance benchmarking script for the SecureDev backend API.

The benchmark measures:
- Request throughput
- Average response latency
- Median response latency
- 95th percentile (P95) latency
- 99th percentile (P99) latency
- Minimum and maximum response latency
- Successful and failed requests

## 2. Test Configuration

| Parameter | Value |
|---|---|
| Target endpoint | `GET /api/findings` |
| Total requests | 100 |
| Concurrent workers | 5 |
| Request timeout | 10 seconds |
| Benchmark tool | Python 3 standard library |
| Test type | Concurrent HTTP GET requests |

The endpoint is read-only, so the benchmark does not intentionally modify application data.

## 3. Baseline Results

| Metric | Result |
|---|---:|
| Total requests | 100 |
| Successful requests | 100 |
| Failed requests | 0 |
| Throughput | 374.58 requests/sec |
| Average latency | 13.06 ms |
| Median latency | 7.91 ms |
| P95 latency | 18.71 ms |
| P99 latency | 103.10 ms |
| Minimum latency | 5.26 ms |
| Maximum latency | 103.85 ms |

## 4. Execution

Run the benchmark from the repository root:

```bash
python backend/securedev-backend/performance/benchmark.py
```

Ensure the SecureDev backend is running and accessible at:

`http://localhost:8080`

## 5. Observations

- All 100 requests completed successfully during the recorded baseline run.
- The median response latency was 7.91 ms.
- P95 latency was 18.71 ms.
- P99 latency was significantly higher than the median, indicating occasional slower responses.
- The measured throughput was approximately 374.58 successful requests per second.

## 6. Limitations

- This is an initial local benchmark, not a production load test.
- Results depend on the host machine, Docker configuration, database state, and network conditions.
- Only one API endpoint was tested.
- The test used five concurrent workers and 100 total requests.
- No sustained-load, stress, or large-scale concurrency testing has been performed.

These results should be treated as an initial performance baseline rather than a production capacity guarantee.

## 7. Future Improvements

- Test additional API endpoints.
- Increase request volume and concurrency gradually.
- Perform sustained-load and stress testing.
- Investigate P95 and P99 latency under higher concurrency.
- Compare performance before and after optimization.
