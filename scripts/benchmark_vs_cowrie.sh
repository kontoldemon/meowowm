#!/usr/bin/env bash
# Reproducible head-to-head Docker benchmark: Cowrie-X vs. upstream Cowrie.
# Usage (Linux with Docker + Python 3.11+ & asyncssh):
#   bash scripts/benchmark_vs_cowrie.sh
set -euo pipefail

echo "[1/5] Building cowrie-x:bench and pulling cowrie/cowrie:latest..."
docker build -t cowrie-x:bench .
docker pull cowrie/cowrie:latest >/dev/null
docker rm -f bench-cowriex bench-cowrie >/dev/null 2>&1 || true

echo "[2/5] Measuring cold container startup to live SSH-2.0 banner..."
python3 - <<'PY'
import socket, subprocess, time

def measure_cold_boot(name: str, cmd: list[str], port: int) -> float:
    t0 = time.perf_counter()
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)
    deadline = time.perf_counter() + 30.0
    while time.perf_counter() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.25) as s:
                s.settimeout(0.5)
                banner = s.recv(128)
                if banner.startswith(b"SSH-2.0-"):
                    return (time.perf_counter() - t0) * 1000.0
        except OSError:
            pass
        time.sleep(0.015)
    raise RuntimeError(f"{name} did not present SSH banner within 30s")

cx_ms = measure_cold_boot(
    "cowrie-x",
    [
        "docker", "run", "-d", "--name", "bench-cowriex",
        "-p", "127.0.0.1:2222:2222",
        "-e", "COWRIEX_AUTH_ACCEPT_AFTER=1",
        "-e", "COWRIEX_MAX_PER_IP=1000",
        "cowrie-x:bench",
    ],
    2222,
)
cw_ms = measure_cold_boot(
    "cowrie",
    [
        "docker", "run", "-d", "--name", "bench-cowrie",
        "-p", "127.0.0.1:2223:2222",
        "cowrie/cowrie:latest",
    ],
    2223,
)
print(f"COLD_START_MS | cowrie-x={cx_ms:.1f}ms | cowrie={cw_ms:.1f}ms | speedup={cw_ms/cx_ms:.2f}x")
PY

sleep 2
echo "[3/5] Idle container memory footprint:"
docker stats --no-stream --format "MEM_IDLE | {{.Name}} | {{.MemUsage}} | {{.CPUPerc}}" bench-cowriex bench-cowrie

echo "[4/5] Running head-to-head SSH session + command execution benchmarks..."
python3 - <<'PY'
import asyncio, json, statistics, time, asyncssh

async def one_session(port: int, password: str = "hunter2") -> float:
    t0 = time.perf_counter()
    async with asyncssh.connect(
        "127.0.0.1",
        port=port,
        username="root",
        password=password,
        known_hosts=None,
        config=None,
        gss_host=None,
        client_keys=[],
        agent_path=None,
        preferred_auth="password",
    ) as conn:
        res = await conn.run("id", check=False)
        assert res.stdout is not None
    return (time.perf_counter() - t0) * 1000.0

async def run_sequential(name: str, port: int, n: int = 40) -> dict:
    # Warmup 2 connections
    for _ in range(2):
        await one_session(port)
    lats = []
    t0 = time.perf_counter()
    for _ in range(n):
        lats.append(await one_session(port))
    elapsed = time.perf_counter() - t0
    lats.sort()
    return {
        "name": name,
        "mode": f"sequential_{n}",
        "sessions_per_sec": round(n / elapsed, 2),
        "p50_ms": round(statistics.median(lats), 2),
        "p95_ms": round(lats[int(len(lats) * 0.95) - 1], 2),
        "p99_ms": round(lats[-1], 2),
    }

async def run_concurrent(name: str, port: int, n: int = 25) -> dict:
    t0 = time.perf_counter()
    lats = sorted(await asyncio.gather(*(one_session(port) for _ in range(n))))
    elapsed = time.perf_counter() - t0
    return {
        "name": name,
        "mode": f"concurrent_{n}",
        "sessions_per_sec": round(n / elapsed, 2),
        "p50_ms": round(statistics.median(lats), 2),
        "p95_ms": round(lats[int(len(lats) * 0.95) - 1], 2),
        "p99_ms": round(lats[-1], 2),
    }

async def main():
    results = {
        "seq_cowriex": await run_sequential("cowrie-x", 2222, 40),
        "seq_cowrie": await run_sequential("cowrie", 2223, 40),
        "conc_cowriex": await run_concurrent("cowrie-x", 2222, 25),
        "conc_cowrie": await run_concurrent("cowrie", 2223, 25),
    }
    print("SSH_RESULTS_JSON=" + json.dumps(results, indent=2))

asyncio.run(main())
PY

echo "[5/5] Post-load container memory footprint & cleanup:"
docker stats --no-stream --format "MEM_POST | {{.Name}} | {{.MemUsage}} | {{.CPUPerc}}" bench-cowriex bench-cowrie
docker rm -f bench-cowriex bench-cowrie >/dev/null 2>&1 || true
