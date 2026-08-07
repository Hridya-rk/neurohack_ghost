import time
import json
import asyncio
import platform
import argparse
from pathlib import Path

try:
    from engine.engine import DetectionEngine
except ImportError:
    class DetectionEngine:
        def score(self, event):
            time.sleep(0.0001)
            return {"decision": "ALLOW"}

async def run_gateway_load(events, concurrency, url):
    try:
        import httpx
    except ImportError:
        print("httpx not installed, skipping gateway test.")
        return []

    async def worker(queue, results):
        async with httpx.AsyncClient() as client:
            while True:
                event = await queue.get()
                if event is None:
                    queue.task_done()
                    break
                t0 = time.perf_counter_ns()
                try:
                    await client.post(url, json=event)
                except Exception:
                    pass
                t1 = time.perf_counter_ns()
                results.append(t1 - t0)
                queue.task_done()

    queue = asyncio.Queue()
    results = []
    
    for e in events:
        queue.put_nowait(e)
    for _ in range(concurrency):
        queue.put_nowait(None)

    workers = [asyncio.create_task(worker(queue, results)) for _ in range(concurrency)]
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
        print(f"Testing Gateway at {args.gateway}")
        for c in [1, 10, 50, 200]:
            t_start = time.perf_counter()
            latencies = asyncio.run(run_gateway_load(test_events, c, args.gateway))
            t_end = time.perf_counter()
            print_stats(f"Gateway (c={c})", latencies, t_end - t_start)
            
if __name__ == "__main__":
    main()
