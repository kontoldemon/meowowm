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

def get_ip(container: str) -> str:
    out = subprocess.check_output(
        ["docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", container],
        text=True,
    ).strip()
    return out

def measure_cold_boot(name: str, cmd: list[str]) -> tuple[float, str]:
    t0 = time.perf_counter()
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)
    ip = get_ip(f"bench-{name.replace('-', '')}")
    deadline = time.perf_counter() + 30.0
    while time.perf_counter() < deadline:
        try:
            with socket.create_connection((ip, 2222), timeout=0.25) as s:
                s.settimeout(0.5)
                banner = s.recv(128)
                if banner.startswith(b"SSH-2.0-"):
                    return (time.perf_counter() - t0) * 1000.0, ip
        except OSError:
            pass
        time.sleep(0.015)
    raise RuntimeError(f"{name} did not present SSH banner within 30s")

cx_ms, cx_ip = measure_cold_boot(
    "cowrie-x",
    [
        "docker", "run", "-d", "--name", "bench-cowriex",
        "-e", "COWRIEX_AUTH_ACCEPT_AFTER=1",
        "-e", "COWRIEX_MAX_PER_IP=2000",
        "cowrie-x:bench",
    ],
)
cw_ms, cw_ip = measure_cold_boot(
    "cowrie",
    [
        "docker", "run", "-d", "--name", "bench-cowrie",
        "cowrie/cowrie:latest",
    ],
)
print(f"COLD_START_MS | cowrie-x={cx_ms:.1f}ms ({cx_ip}) | cowrie={cw_ms:.1f}ms ({cw_ip}) | speedup={cw_ms/cx_ms:.2f}x")
PY

sleep 2
echo "[3/5] Idle container memory footprint:"
docker stats --no-stream --format "MEM_IDLE | {{.Name}} | {{.MemUsage}} | {{.CPUPerc}}" bench-cowriex bench-cowrie

CX_IP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' bench-cowriex)
CW_IP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' bench-cowrie)

echo "[4/5] Running head-to-head SSH session + command execution benchmarks..."
CX_IP="$CX_IP" CW_IP="$CW_IP" python3 - <<'PY'
import asyncio, json, os, statistics, time, asyncssh

CX_IP = os.environ["CX_IP"]
CW_IP = os.environ["CW_IP"]

async def one_session(host: str, password: str = "hunter2") -> float:
    t0 = time.perf_counter()
    async with asyncssh.connect(
        host,
        port=2222,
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

async def run_sequential(name: str, host: str, n: int = 40) -> dict:
    for _ in range(2):
        await one_session(host)
    lats = []
    t0 = time.perf_counter()
    for _ in range(n):
        lats.append(await one_session(host))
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

async def run_concurrent(name: str, host: str, n: int = 12) -> dict:
    sem = asyncio.Semaphore(12)
    async def _guarded():
        async with sem:
            return await one_session(host)
    t0 = time.perf_counter()
    lats = sorted(await asyncio.gather(*(_guarded() for _ in range(n))))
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
    results = {}
    for key, fn in (
        ("seq_cowriex", lambda: run_sequential("cowrie-x", CX_IP, 40)),
        ("seq_cowrie", lambda: run_sequential("cowrie", CW_IP, 40)),
        ("conc_cowriex", lambda: run_concurrent("cowrie-x", CX_IP, 12)),
        ("conc_cowrie", lambda: run_concurrent("cowrie", CW_IP, 12)),
    ):
        results[key] = await fn()
    print("SSH_RESULTS_JSON=" + json.dumps(results, indent=2))

asyncio.run(main())
PY

echo "[5/5] Post-load container memory footprint & cleanup:"
docker stats --no-stream --format "MEM_POST | {{.Name}} | {{.MemUsage}} | {{.CPUPerc}}" bench-cowriex bench-cowrie
docker rm -f bench-cowriex bench-cowrie >/dev/null 2>&1 || true
