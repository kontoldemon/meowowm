#!/usr/bin/env bash
# Reproducible side-by-side Docker benchmark: Cowrie-X vs. upstream Cowrie.
# Usage (Linux/macOS with Docker + Python 3.11+):
#   bash scripts/benchmark_vs_cowrie.sh
set -euo pipefail

echo "[1/4] Starting Cowrie-X (port 2222) and upstream Cowrie (port 2223)..."
docker build -t cowrie-x:bench . >/dev/null
docker rm -f bench-cowriex bench-cowrie >/dev/null 2>&1 || true

docker run -d --name bench-cowriex -p 127.0.0.1:2222:2222 \
  -e COWRIEX_AUTH_ACCEPT_AFTER=1 cowrie-x:bench >/dev/null
docker run -d --name bench-cowrie -p 127.0.0.1:2223:2222 \
  cowrie/cowrie:latest >/dev/null

sleep 4

echo "[2/4] Measuring container idle RSS memory..."
docker stats --no-stream --format "table {{.Name}}\t{{.MemUsage}}\t{{.CPUPerc}}" bench-cowriex bench-cowrie

echo "[3/4] Running 20 concurrent SSH handshakes + 'id' exec against each sensor..."
python3 - <<'PY'
import asyncio, statistics, time, asyncssh

async def measure(name: str, port: int, n: int = 20):
    async def one():
        t0 = time.perf_counter()
        async with asyncssh.connect(
            "127.0.0.1", port=port, username="root", password="password123",
            known_hosts=None, config=None, gss_host=None, preferred_auth="password"
        ) as conn:
            await conn.run("id", check=False)
        return (time.perf_counter() - t0) * 1000.0
    t_all = time.perf_counter()
    lats = sorted(await asyncio.gather(*(one() for _ in range(n))))
    total = time.perf_counter() - t_all
    print(f"{name:12s} | {n} concurrent | {n/total:5.1f} sess/s | p50={statistics.median(lats):6.1f}ms | p99={lats[-1]:6.1f}ms")

async def main():
    await measure("cowrie-x", 2222)
    await measure("cowrie", 2223)

asyncio.run(main())
PY

echo "[4/4] Cleaning up benchmark containers..."
docker rm -f bench-cowriex bench-cowrie >/dev/null 2>&1 || true
