
import time
import statistics
import threading
import urllib.request
import urllib.error
from concurrent.futures import ThreadPoolExecutor, as_completed

URL = "http://localhost:8080/api/findings"

TOTAL_REQUESTS = 100
CONCURRENCY = 5

latencies = []
failures = 0
lock = threading.Lock()


def send_request():
    global failures

    start = time.perf_counter()

    try:
        with urllib.request.urlopen(URL, timeout=10) as response:
            response.read()
            success = response.status == 200
    except (urllib.error.URLError, TimeoutError, OSError):
        success = False

    elapsed = time.perf_counter() - start

    with lock:
        if success:
            latencies.append(elapsed)
        else:
            failures += 1


def percentile(values, percentile_value):
    values = sorted(values)
    index = round((percentile_value / 100) * (len(values) - 1))
    return values[index]


if __name__ == "__main__":
    print(f"Starting benchmark: {TOTAL_REQUESTS} requests, "
          f"{CONCURRENCY} concurrent workers")

    benchmark_start = time.perf_counter()

    with ThreadPoolExecutor(max_workers=CONCURRENCY) as executor:
        futures = [
            executor.submit(send_request)
            for _ in range(TOTAL_REQUESTS)
        ]

        for future in as_completed(futures):
            future.result()

    total_time = time.perf_counter() - benchmark_start

    print("\n--- SecureDev Performance Results ---")
    print(f"Total requests: {TOTAL_REQUESTS}")
    print(f"Successful requests: {len(latencies)}")
    print(f"Failed requests: {failures}")
    print(f"Throughput: {TOTAL_REQUESTS / total_time:.2f} requests/sec")

    if latencies:
        print(f"Average latency: {statistics.mean(latencies) * 1000:.2f} ms")
        print(f"Median latency: {statistics.median(latencies) * 1000:.2f} ms")
        print(f"P95 latency: {percentile(latencies, 95) * 1000:.2f} ms")
        print(f"P99 latency: {percentile(latencies, 99) * 1000:.2f} ms")
        print(f"Minimum latency: {min(latencies) * 1000:.2f} ms")
        print(f"Maximum latency: {max(latencies) * 1000:.2f} ms")
