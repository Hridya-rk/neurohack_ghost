import time
import json
import asyncio
import platform
import argparse
from pathlib import Path

try:
    from engine import DetectionEngine
except ImportError:
    class DetectionEngine:
        def score(self, event):
            time.sleep(0.0001)
            return {"decision": "ALLOW"}

async def get_login_token(base_url: str) -> str | None:
    import httpx
    async with httpx.AsyncClient() as client:
        try:
            resp = await client.post(
                f"{base_url}/api/v1/auth/login",
                json={"username": "user_001", "password": "password"},
                timeout=10.0,
            )
            resp.raise_for_status()
            return resp.json()["token"]
        except Exception as e:
            print(f"Could not obtain login token from {base_url}: {e}")
            return None


async def run_http_load(url: str, headers: dict, concurrency: int, duration_s: float) -> list[int]:
    """Hammer a single real endpoint at fixed concurrency for a fixed wall-clock
    duration. Returns per-request latencies in nanoseconds."""
    import httpx

    results: list[int] = []
    stop = asyncio.Event()

    async def worker(client: "httpx.AsyncClient"):
        while not stop.is_set():
            t0 = time.perf_counter_ns()
            try:
                await client.get(url, headers=headers, timeout=10.0)
            except Exception:
                pass
            t1 = time.perf_counter_ns()
            results.append(t1 - t0)

    async with httpx.AsyncClient(limits=httpx.Limits(max_connections=concurrency + 10)) as client:
        workers = [asyncio.create_task(worker(client)) for _ in range(concurrency)]
        await asyncio.sleep(duration_s)
        stop.set()
        await asyncio.gather(*workers)

    return results

def get_machine_specs():
    try:
        import psutil
        mem = f"{psutil.virtual_memory().total / (1024**3):.1f} GB"
    except ImportError:
        mem = "Unknown (install psutil)"
    return {
        "platform": platform.platform(),
        "cpu": platform.processor(),
        "memory": mem
    }

def print_stats(name, latencies_ns, duration_s):
    if not latencies_ns:
        return
    latencies_ms = [l / 1_000_000 for l in latencies_ns]
    latencies_ms.sort()
    count = len(latencies_ms)
    
    p50 = latencies_ms[int(count * 0.50)]
    p90 = latencies_ms[int(count * 0.90)]
    p95 = latencies_ms[int(count * 0.95)]
    p99 = latencies_ms[int(count * 0.99)]
    max_lat = latencies_ms[-1]
    tps = count / duration_s if duration_s > 0 else 0
    
    print(f"--- {name} ---")
    print(f"Throughput: {tps:.2f} req/s")
    print(f"Latencies (ms): p50={p50:.2f}, p90={p90:.2f}, p95={p95:.2f}, p99={p99:.2f}, max={max_lat:.2f}\n")

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--in-process", action="store_true")
    parser.add_argument("--gateway", type=str)
    parser.add_argument("--mock-api", type=str, dest="mock_api", default=None)
    parser.add_argument("--duration", type=float, default=5.0, help="Seconds per concurrency level for --gateway load test")
    parser.add_argument("--iterations", type=int, default=50000)
    args = parser.parse_args()

    print("Machine Specs:")
    for k, v in get_machine_specs().items():
        print(f"  {k}: {v}")
    print()

    events = []
    events_path = Path("fixtures/mixed_events.jsonl")
    if events_path.exists():
        with open(events_path, "r") as f:
            for line in f:
                if line.strip():
                    events.append(json.loads(line))
                    
    if not events:
        events = [{"event_id": "dummy"}]
        
    import math
    mult = math.ceil(args.iterations / len(events))
    test_events = (events * mult)[:args.iterations]
    
    if args.in_process or (not args.in_process and not args.gateway):
        engine = DetectionEngine()
        # Warm up exactly like the gateway does at startup -- without this the
        # isolation-forest anomaly model never loads and score() short-circuits
        # to 0.0 for that detector, understating real decision latency.
        benign_path = Path("fixtures/benign_events.jsonl")
        benign_events = []
        if benign_path.exists():
            with open(benign_path, "r") as f:
                for line in f:
                    if line.strip():
                        benign_events.append(json.loads(line))
        warmup_stats = engine.warmup(benign_events)
        print(f"Warmup: {warmup_stats.get('events_processed', 0)} benign events\n")

        latencies = []
        t_start = time.perf_counter()
        for e in test_events:
            t0 = time.perf_counter_ns()
            engine.score(e)
            t1 = time.perf_counter_ns()
            latencies.append(t1 - t0)
        t_end = time.perf_counter()
        print_stats("In-Process", latencies, t_end - t_start)
        
    if args.gateway:
        mock_api_url = args.mock_api or "http://localhost:9000"
        print(f"Testing Gateway at {args.gateway} (mock_api baseline: {mock_api_url})")

        async def gateway_run():
            token = await get_login_token(args.gateway)
            if not token:
                print("Aborting gateway load test: no token.")
                return
            headers = {"Authorization": f"Bearer {token}"}

            for c in [1, 10, 50, 200]:
                gw_latencies = await run_http_load(
                    f"{args.gateway}/api/v1/accounts", headers, c, args.duration
                )
                print_stats(f"Gateway (c={c})", gw_latencies, args.duration)

                direct_latencies = await run_http_load(
                    f"{mock_api_url}/api/v1/accounts", headers, c, args.duration
                )
                print_stats(f"mock_api direct, no gateway (c={c})", direct_latencies, args.duration)

                if gw_latencies and direct_latencies:
                    gw_p50 = sorted(gw_latencies)[len(gw_latencies) // 2] / 1_000_000
                    direct_p50 = sorted(direct_latencies)[len(direct_latencies) // 2] / 1_000_000
                    print(f"Added latency at c={c}: {gw_p50 - direct_p50:.2f} ms (p50 gateway - p50 direct)\n")

        asyncio.run(gateway_run())
            
if __name__ == "__main__":
    main()
