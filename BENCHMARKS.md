# pqblocks-policy Performance Benchmarks

This document records reproducible benchmark measurements for `pqblocks-policy` asset evaluation operations.

---

## Benchmark Environment

- **Processor**: Intel(R) Core(TM) i5-10300H CPU @ 2.50GHz (4 cores / 8 threads)
- **Operating System**: Linux 6.x x86_64
- **Python Version**: CPython 3.14.8
- **Dependencies**: `PyYAML`, `cryptography`
- **Methodology**: High-precision `time.perf_counter` measurements over 200 iterations after 50 warmup runs

---

## Evaluation Timings by Workload

Timings measure full evaluation of `PolicyEngine.evaluate()` using the standard `cnsa20_default()` profile, including rule matching, violation analysis, finding collation, and report synthesis.

| Workload | Asset Count | Mean (ms) | Min (ms) | Max (ms) | p99 (ms) | Throughput (assets/sec) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Microservice (Small)** | 10 assets | 0.045 | 0.042 | 0.081 | 0.064 | ~222,000 |
| **Monolith (Medium)** | 100 assets | 0.518 | 0.395 | 0.964 | 0.857 | ~193,000 |
| **Enterprise CBOM (Large)** | 1,000 assets | 4.882 | 3.686 | 9.522 | 9.324 | ~205,000 |

---

## Scalability & Performance Profile

1. **Sub-5ms Latency for Large Inventories**:
   - Evaluating 1,000 cryptographic assets takes ~4.88 ms on consumer hardware.
   - Suitable for synchronous admission controllers, pre-commit git hooks, and high-frequency CI pipelines.
2. **Linear $O(N)$ Evaluation**:
   - Rule sets are indexed by `UsageClass` and algorithm name into hash sets, allowing near constant-time rule lookup per asset.
3. **Low Memory Overhead**:
   - Memory consumption during evaluation of 1,000 assets remains below 10 MB.

---

## How to Reproduce

Run the measurement script directly:

```bash
python3 -c '
import time, statistics
from pqblocks_policy import PolicyEngine, cnsa20_default, Asset, UsageClass

engine = PolicyEngine(cnsa20_default())
assets_10 = [Asset(ref=f"asset-{i}", alg="ML-KEM-768+X25519", use=UsageClass.KEY_EXCHANGE) for i in range(10)]
assets_100 = [Asset(ref=f"asset-{i}", alg="ML-KEM-768+X25519", use=UsageClass.KEY_EXCHANGE) for i in range(100)]
assets_1000 = [Asset(ref=f"asset-{i}", alg="ML-KEM-768+X25519", use=UsageClass.KEY_EXCHANGE) for i in range(1000)]

for _ in range(50):
    engine.evaluate(assets_10)

for size, assets in [(10, assets_10), (100, assets_100), (1000, assets_1000)]:
    times = []
    for _ in range(200):
        t0 = time.perf_counter()
        report = engine.evaluate(assets)
        t1 = time.perf_counter()
        times.append((t1 - t0) * 1000)
    print(f"Assets {size}: mean={statistics.mean(times):.3f} ms, p99={statistics.quantiles(times, n=100)[98]:.3f} ms")
'
```
