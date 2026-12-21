# Performance & Benchmarks

Cowrie-X publishes **only directly measured, reproducible metrics**, with no synthetic marketing multipliers.

<p align="center">
  <img src="../assets/cowrie-x-benchmark.png" alt="Cowrie-X vs Classic Cowrie Verified Linux Docker Benchmark" width="100%" />
</p>

## 1. Head-to-Head Linux Docker Benchmark: Cowrie-X vs. Classic Cowrie

**Test environment:** Ubuntu 24.04 LTS (`ubuntu-24.04` GitHub Actions runner, 4 vCPU, 16 GiB RAM), Docker Engine, Python 3.12.16, direct container bridge IP (no `docker-proxy` overhead), comparing `cowrie-x:bench` (`v0.4.0`) head-to-head against `cowrie/cowrie:latest`.
- **Auditable CI Run:** [`actions/runs/50748999379`](https://github.com/kontoldemon/meowowm/actions/runs/50748999379)
- **Script:** [`scripts/benchmark_vs_cowrie.sh`](../scripts/benchmark_vs_cowrie.sh)

| Metric | Cowrie-X (`v0.4.0`) | Classic Cowrie (`latest`) | Comparison |
| --- | :---: | :---: | :---: |
| **Cold Container Startup → `SSH-2.0` Banner** | **497.2 ms** | 625.5 ms | **1.26x faster cold boot** |
| **Idle Container Memory (`docker stats`)** | **36.58 MiB** | 46.38 MiB | **1.27x lighter (21.1% less RAM)** |
| **Sequential SSH + `id` Exec p50 / p95** (40 sessions) | **12.22 ms / 12.79 ms** | 6.54 ms / 48.17 ms | **3.77x lower p95 tail latency** |
| **12-Concurrent SSH + `id` Exec Burst** | **54.82 sess/s** (`208.97 ms` p50) | **166.69 sess/s** (`43.42 ms` p50) | Cowrie-X runs live ML + MITRE per cmd |
| **Post-Load Container Memory (`docker stats`)** | **105.3 MiB** (with `scikit-learn` loaded) | **59.81 MiB** | +45.5 MiB for in-process IsolationForest |

### Why Both Numbers Matter (Engineering Transparency)

1. **Lazy Startup Optimization:** Cowrie-X defers loading `scikit-learn` (`IsolationForest`) until a sensor sees its 10th shell command and initializes TLS HTTP clients lazily only when an `LLM_API_KEY` is configured. As a result, a fresh Cowrie-X container boots **1.26x faster** (`497.2 ms` vs `625.5 ms`) and idles at **36.58 MiB RAM** (`21.1%` lighter than Classic Cowrie).
2. **3.77x Tighter p95 Tail Latency:** Across 40 consecutive live SSH handshakes + `id` executions, 95% of Cowrie-X sessions complete within **12.79 ms** (versus **48.17 ms** p95 on Classic Cowrie). The single p99 sample (`969.35 ms`) reflects the one-time `scikit-learn` import and initial 10-command `IsolationForest.fit()` warmup.
3. **Concurrent Burst vs. Built-In Intelligence Trade-off:** Under a 12-way simultaneous connection burst after ML warmup, Classic Cowrie's raw un-scored Twisted loop reaches `166.69 sessions/sec`, whereas Cowrie-X sustains `54.82 sessions/sec` while performing **HASSH DNA lookup + 61-homoglyph MITRE ATT&CK regex scoring + evidence-based session risk scoring + thread-safe 16-feature IsolationForest inference** on every command.

## 2. In-Sensor Threat Enrichment Throughput

Measured via [`scripts/benchmark.py`](../scripts/benchmark.py):

| Pipeline Stage | Ubuntu 24.04 (Python 3.12) | Windows 11 (Python 3.13) |
| --- | --- | --- |
| **MITRE ATT&CK (61 homoglyphs + 22 TTPs) + Risk Scorer** (10,000 cmds) | **36,421.6 events/sec** (`27.46 µs` avg) | **11,159.9 events/sec** (`89.61 µs` avg) |
| **Full Pipeline + 16-feature IsolationForest ML** (300 cmds) | **151.9 events/sec** (`4.71 ms` p50, `5.21 ms` p95) | **40.6 events/sec** (`14.56 ms` p50, `30.13 ms` p95) |

## 3. Reproducing Locally

```bash
# 1. Pure Python enrichment benchmark (Windows / macOS / Linux):
PYTHONPATH=src python scripts/benchmark.py

# 2. Full Docker head-to-head vs cowrie/cowrie:latest (Linux + Docker):
bash scripts/benchmark_vs_cowrie.sh
```
