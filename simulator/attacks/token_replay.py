"""
Token Replay Attack — one valid JTI used from 5 different IPs in 60 seconds.

Usage:
    python -m simulator.attacks.token_replay --target http://localhost:8080
"""
from __future__ import annotations

import argparse
import asyncio
import json
import time
import uuid

import httpx

PASSWORD = "password"
REPLAY_USER = "user_007"
SIMULATED_IPS = ["10.0.1.50", "10.0.2.60", "10.0.3.70", "10.0.4.80", "10.0.5.90"]


async def run(
    target: str = "http://localhost:8080",
    output: str | None = None,
) -> dict:
    """Replay a single token from multiple IPs."""
    async with httpx.AsyncClient(timeout=30.0) as client:
        # Get a valid token
        print(f"[*] Logging in as {REPLAY_USER}...")
        resp = await client.post(
            f"{target}/api/v1/auth/login",
            json={"username": REPLAY_USER, "password": PASSWORD},
        )
        resp.raise_for_status()
        token = resp.json()["token"]
        print(f"[*] Token obtained. Replaying from {len(SIMULATED_IPS)} IPs...\n")

        results = []
        headers = {"Authorization": f"Bearer {token}"}

        print(f"{'='*60}")
        print(f"  TOKEN REPLAY — Same token from {len(SIMULATED_IPS)} IPs")
        print(f"{'='*60}\n")

        endpoints = [
            "/api/v1/accounts",
            "/api/v1/accounts/1001/transactions",
            "/api/v1/users/user_007/profile",
        ]

        for round_num in range(3):
            for ip in SIMULATED_IPS:
                endpoint = endpoints[round_num % len(endpoints)]
                # We can't actually spoof IPs in HTTP, but we pass X-Forwarded-For
                # which the gateway should pick up
                req_headers = {
                    **headers,
                    "X-Forwarded-For": ip,
                    "X-Real-IP": ip,
                }
                t0 = time.perf_counter()
                try:
                    resp = await client.get(
                        f"{target}{endpoint}",
                        headers=req_headers,
                    )
                    elapsed = (time.perf_counter() - t0) * 1000
                    results.append({
                        "event_id": uuid.uuid4().hex,
                        "ts": time.time(),
                        "ip": ip,
                        "path": endpoint,
                        "status": resp.status_code,
                        "latency_ms": round(elapsed, 2),
                        "label": "TOKEN_ANOMALY",
                        "round": round_num,
                    })
                    status_str = str(resp.status_code)
                    if resp.status_code == 403:
                        status_str = "\033[91m403 BLOCKED\033[0m"
                    elif resp.status_code == 429:
                        status_str = "\033[93m429 THROTTLED\033[0m"
                    print(f"  [IP {ip}] {endpoint} → {status_str} ({elapsed:.1f}ms)")
                except httpx.HTTPError as e:
                    print(f"  [IP {ip}] {endpoint} → ERROR: {e}")

                await asyncio.sleep(0.5)

        summary = {
            "attack": "Token Replay",
            "total_requests": len(results),
            "unique_ips": len(SIMULATED_IPS),
            "blocked": sum(1 for r in results if r["status"] == 403),
            "throttled": sum(1 for r in results if r["status"] == 429),
        }

        print(f"\n{'='*60}")
        print(f"  TOKEN REPLAY RESULTS")
        print(f"  Requests: {summary['total_requests']} from {summary['unique_ips']} IPs")
        print(f"  Blocked: {summary['blocked']}, Throttled: {summary['throttled']}")
        print(f"{'='*60}\n")

        if output:
            with open(output, "w") as f:
                json.dump({"summary": summary, "events": results}, f, indent=2)

        return summary


def main():
    parser = argparse.ArgumentParser(description="Token Replay Attack")
    parser.add_argument("--target", default="http://localhost:8080")
    parser.add_argument("--output", default=None)
    args = parser.parse_args()
    asyncio.run(run(target=args.target, output=args.output))


if __name__ == "__main__":
    main()
