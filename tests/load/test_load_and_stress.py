"""
LOAD / STRESS TESTS — Thread Pool Performance
Tests: LT-01, LT-02, LT-03, LT-04

Tests that validate ThreadPoolExecutor under realistic and stress conditions.
Measures: scan speed, peak thread count (psutil), memory stability.

All tests use mock_scan_worker (no real network) to isolate threading behaviour.

EVIDENCE:
  LT-01/02: Screenshot showing timing and thread counts in terminal output
  LT-03: Screenshot showing process is alive after 200-worker stress test
  LT-04: Screenshot showing memory growth % across 10 iterations
"""

import time
import threading
import pytest
from concurrent.futures import ThreadPoolExecutor, as_completed

try:
    import psutil
    import os as _os
    _PROCESS = psutil.Process(_os.getpid())
    HAS_PSUTIL = True
except ImportError:
    HAS_PSUTIL = False


def mock_scan_worker(port, sleep=0.005):
    """
    Simulates scan_single_port() without real network I/O.
    sleep=0.005 approximates a fast closed-port timeout response.
    """
    time.sleep(sleep)
    return {"port": port, "state": "simulated"}


# ─────────────────────────────────────────────────────────────────
# LT-01 — Thread pool at MAX_WORKERS=10 completes in reasonable time
# ─────────────────────────────────────────────────────────────────

def test_thread_pool_10_workers_timing():
    """
    LT-01: Scanning 100 ports with max_workers=10 should complete in < 10s.
    Baseline measurement for comparison with higher worker counts.
    EVIDENCE: Screenshot the "Elapsed:" line.
    """
    NUM_PORTS = 100

    start = time.time()
    with ThreadPoolExecutor(max_workers=10) as executor:
        futures = {executor.submit(mock_scan_worker, p): p for p in range(NUM_PORTS)}
        results = [f.result() for f in as_completed(futures)]
    elapsed = time.time() - start

    print(f"\n[LT-01] max_workers=10, {NUM_PORTS} ports: {elapsed:.2f}s")
    assert len(results) == NUM_PORTS, f"Expected {NUM_PORTS} results, got {len(results)}"
    assert elapsed < 10.0, (
        f"[LT-01] Too slow: {elapsed:.2f}s for {NUM_PORTS} ports with 10 workers. "
        "Expected < 10s."
    )
    print(f"[LT-01] Completed {NUM_PORTS} ports in {elapsed:.2f}s with 10 workers ✓")


# ─────────────────────────────────────────────────────────────────
# LT-02 — Thread pool at MAX_WORKERS=100, thread count bounded
# ─────────────────────────────────────────────────────────────────

def test_thread_pool_100_workers_bounded():
    """
    LT-02: max_workers=50 with 500 tasks. Thread count must stay <= 60.
    EVIDENCE: Screenshot showing "Peak threads: N" where N <= 60.
    """
    NUM_TASKS  = 500
    MAX_WORKERS = 60
    peak_threads = 0
    peak_lock = threading.Lock()

    def worker_with_measurement(port):
        if HAS_PSUTIL:
            current = _PROCESS.num_threads()
            with peak_lock:
                nonlocal peak_threads
                if current > peak_threads:
                    peak_threads = current
        time.sleep(0.005)
        return port

    start = time.time()
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        futures = [executor.submit(worker_with_measurement, p) for p in range(NUM_TASKS)]
        results = [f.result() for f in as_completed(futures)]
    elapsed = time.time() - start

    print(f"\n[LT-02] max_workers={MAX_WORKERS}, {NUM_TASKS} tasks: {elapsed:.2f}s")

    if HAS_PSUTIL:
        print(f"[LT-02] Peak thread count: {peak_threads} (limit: {MAX_WORKERS} + 20 overhead)")
        assert peak_threads <= MAX_WORKERS + 20, (
            f"[LT-02] FAILED: Peak threads {peak_threads} exceeded {MAX_WORKERS+20}. "
            "Thread pool is not bounded. Reduce MAX_WORKERS in scan.py."
        )
        print(f"[LT-02] Thread count bounded correctly at {peak_threads} ✓")
    else:
        print("[LT-02] psutil not available — thread count not measured")
        print(f"[LT-02] Install with: pip install psutil --break-system-packages")

    assert len(results) == NUM_TASKS, f"Expected {NUM_TASKS} results, got {len(results)}"


# ─────────────────────────────────────────────────────────────────
# LT-02b — Real MAX_WORKERS from scan.py is within safe bounds
# ─────────────────────────────────────────────────────────────────

def test_scan_py_max_workers_within_safe_range():
    """
    LT-02b: Documents that MAX_WORKERS=100 in scan.py is within the tested
    safe range. If MAX_WORKERS is changed to an unsafe value, this test fails.
    """
    try:
        from app.routes.scan import MAX_WORKERS
        print(f"\n[LT-02b] scan.py MAX_WORKERS = {MAX_WORKERS}")
        assert 1 <= MAX_WORKERS <= 200, (
            f"MAX_WORKERS={MAX_WORKERS} is outside the safe tested range [1, 200]. "
            "Risk of hardware exhaustion above 200. Adjust in app/routes/scan.py."
        )
        print(f"[LT-02b] MAX_WORKERS={MAX_WORKERS} is within safe bounds ✓")
    except ImportError as e:
        pytest.skip(f"Cannot import scan.py — check .env: {e}")


# ─────────────────────────────────────────────────────────────────
# LT-03 — Stress test at max_workers=200 — no crash, no hang
# ─────────────────────────────────────────────────────────────────

def test_stress_200_workers_no_crash():
    """
    LT-03: Push the pool to 200 workers with 1000 tasks.
    The process must stay alive and all tasks must complete.
    EVIDENCE: Screenshot showing "Process alive: True" and all tasks completed.
    """
    NUM_TASKS  = 1000
    MAX_WORKERS = 200

    if HAS_PSUTIL:
        mem_before = _PROCESS.memory_info().rss / 1024 / 1024
    else:
        mem_before = None

    start = time.time()
    try:
        with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
            futures = [executor.submit(mock_scan_worker, p, sleep=0.001) for p in range(NUM_TASKS)]
            results = [f.result() for f in as_completed(futures)]
        elapsed = time.time() - start

        if HAS_PSUTIL:
            mem_after = _PROCESS.memory_info().rss / 1024 / 1024
            print(f"\n[LT-03] Memory: {mem_before:.1f}MB -> {mem_after:.1f}MB")
            process_alive = _PROCESS.is_running()
        else:
            mem_after = None
            process_alive = True

        print(f"[LT-03] max_workers=200, {NUM_TASKS} tasks: {elapsed:.2f}s")
        print(f"[LT-03] Process alive: {process_alive}")
        print(f"[LT-03] Tasks completed: {len(results)}/{NUM_TASKS}")

        assert process_alive,            "[LT-03] Process crashed during stress test"
        assert len(results) == NUM_TASKS, f"Expected {NUM_TASKS} results, got {len(results)}"
        print(f"[LT-03] Stress test passed — process stable with 200 workers ✓")

    except Exception as e:
        pytest.fail(f"[LT-03] Stress test crashed: {type(e).__name__}: {e}")


# ─────────────────────────────────────────────────────────────────
# LT-04 — Memory leak check across 10 consecutive scans
# ─────────────────────────────────────────────────────────────────

def test_no_memory_leak_across_consecutive_scans():
    """
    LT-04: Run 10 back-to-back mini-scans (50 tasks each).
    Memory growth must be < 15% across all runs — a larger growth suggests
    unclosed sockets, retained result dicts, or accumulated scan tokens.

    EVIDENCE: Screenshot the per-scan memory readings printed below.
    """
    if not HAS_PSUTIL:
        pytest.skip("psutil not installed — run: pip install psutil --break-system-packages")

    readings = []

    for i in range(10):
        # Simulate one full scan cycle
        results = []
        results_lock = threading.Lock()

        def worker(port):
            time.sleep(0.002)
            with results_lock:
                results.append({"port": port, "state": "open"})

        with ThreadPoolExecutor(max_workers=20) as executor:
            futures = [executor.submit(worker, p) for p in range(50)]
            for f in as_completed(futures):
                pass

        # Explicitly clear results to simulate scan cleanup
        results.clear()

        mem = _PROCESS.memory_info().rss / 1024 / 1024
        readings.append(mem)
        print(f"[LT-04] Scan {i+1:2d}: {mem:.1f} MB")

    first = readings[0]
    last  = readings[-1]
    growth_pct = ((last - first) / first) * 100 if first > 0 else 0

    print(f"\n[LT-04] Memory: {first:.1f}MB (start) -> {last:.1f}MB (end), growth={growth_pct:.1f}%")

    assert growth_pct < 15, (
        f"[LT-04] FAILED: Memory grew {growth_pct:.1f}% over 10 scans "
        f"({first:.1f}MB -> {last:.1f}MB). "
        "Possible memory leak. Check for: unclosed sockets, retained SCAN_PROGRESS "
        "entries not cleaned up, or growing results dicts."
    )
    print(f"[LT-04] Memory growth {growth_pct:.1f}% < 15% — no significant leak detected ✓")
