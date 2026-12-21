# Performance & Benchmarks

Cowrie-X publishes **only directly measured, reproducible metrics**, with no synthetic marketing multipliers. Every number below was produced by running `scripts/benchmark.py` in this repository.

## 1. Local Benchmark Results (Cowrie-X v0.4.0)

**Test environment:** Python 3.13.0, Windows 11, 4 logical CPUs, single process (`PYTHONPATH=src python scripts/benchmark.py`).

| Workload | Throughput / Time | Latency |
| --- | --- | --- |
| **Cold AsyncSSH server startup** (incl. Ed25519 keygen) | **57.98-83.81 ms** | N/A |
| **MITRE ATT&CK (61 homoglyphs + 22 TTPs) + Risk Scorer** (10,000 cmds) | **11,159.9 events/sec** | **89.6 µs** avg / event |
| **Full Pipeline + 16-feature IsolationForest ML** (300 cmds) | **40.6 events/sec** | **p50 14.56 ms** / **p95 30.13 ms** / p99 459.7 ms* |
| **Process RSS Memory** (with scikit-learn loaded) | **205.7 MB** | N/A |

\* *The p99 spike (459.7 ms) occurs only when IsolationForest periodically retrains on the sliding 100-command window every 50 commands; normal inference sits at 14.56 ms median.*

## 2. Reproducing Locally

Run the built-in benchmark script on your own hardware:

```bash
PYTHONPATH=src python scripts/benchmark.py
```

## 3. Side-by-Side Docker Benchmark: Cowrie-X vs. Classic Cowrie

Because classic Cowrie (`cowrie/cowrie:latest`) targets Linux/Docker and Twisted (`epoll`), a fair head-to-head comparison against Cowrie-X must run both containers on the **same Linux host** with identical concurrency and command workloads.

We provide a turnkey, reproducible harness in `scripts/benchmark_vs_cowrie.sh`:

```bash
bash scripts/benchmark_vs_cowrie.sh
```

It automatically:
1. Starts `cowrie-x:bench` (`127.0.0.1:2222`) and `cowrie/cowrie:latest` (`127.0.0.1:2223`).
2. Captures idle container memory (`docker stats --no-stream`).
3. Runs 20 concurrent SSH handshakes + `id` command executions against both containers and prints `sessions/sec`, `p50`, and `p99` latencies side by side.
4. Tears down both containers cleanly.

## 4. Where Cowrie-X Wins Over Classic Cowrie (Verifiable Advantages)

Rather than claiming an unverified "Nx faster" speed number across all hardware, Cowrie-X's measurable advantages over classic Cowrie are **in-sensor intelligence and zero-dependency triage**:

- **Sub-millisecond built-in threat classification:** `89.6 µs` per command for 61-entry Unicode homoglyph normalization + 22 MITRE ATT&CK TTPs + evidence-based 0-100 risk scoring (in classic Cowrie, this requires shipping logs to an external SIEM and writing custom rules).
- **Zero-database instant analytics:** `cowrie-x stats` and `cowrie-x watch` summarize and live-tail attacker IPs, HASSH, MITRE TTPs, and captured URLs directly from `events.jsonl` in milliseconds without deploying Elasticsearch/Kibana or Splunk.
- **Native HASSH active defense:** 33-signature HASSH DNA classification with optional pre-auth `drop` mode built directly into the SSH handshake.
