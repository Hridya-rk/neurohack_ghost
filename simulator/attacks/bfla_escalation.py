"""
BFLA (Broken Function Level Authorization) Escalation Attack.

A customer token attempts to access admin-only endpoints.
The mock API returns 403, which is itself a detectable signal.

Usage:
    python -m simulator.attacks.bfla_escalation --target http://localhost:8080
"""
from __future__ import annotations

import argparse
import asyncio
import json
import random
import time
import uuid

import httpx

RNG = random.Random(42)
ATTACKER_USER = "user_010"
ATTACKER_PASSWORD = "password"


async def login(client: httpx.AsyncClient, target: str, username: str) -> str:
    resp = await client.post(
        f"{target}/api/v1/auth/login",
        json={"username": username, "password": ATTACKER_PASSWORD},
    )
    resp.raise_for_status()
    return resp.json()["token"]


async def run(
    target: str = "http://localhost:8080",
    rate: float = 2.0,
    duration: int = 60,
    output: str | None = None,
) -> dict:
    """Run BFLA escalation attack."""
    async with httpx.AsyncClient(timeout=30.0) as client:
        print(f"[*] Logging in as customer {ATTACKER_USER}...")
        token = await login(client, target, ATTACKER_USER)
        headers = {"Authorization": f"Bearer {token}"}
        delay = 1.0 / rate

        results = []
        target_users = [f"user_{i:03d}" for i in range(1, 20)]

        print(f"\n{'='*60}")
        print(f"  BFLA ESCALATION — Customer accessing admin endpoints")
        print(f"{'='*60}\n")

        # Phase 1: Try to list all users (admin endpoint)
        for attempt in range(5):
            t0 = time.perf_counter()
            resp = await client.get(f"{target}/api/v1/admin/users", headers=headers)
            elapsed = (time.perf_counter() - t0) * 1000
            results.append({
                "event_id": uuid.uuid4().hex,
                "ts": time.time(),
                "path": "/api/v1/admin/users",
                "method": "GET",
                "status": resp.status_code,
                "latency_ms": round(elapsed, 2),
                "label": "BFLA",
            })
            status = "\033[91m403\033[0m" if resp.status_code == 403 else str(resp.status_code)
            print(f"  [BFLA] GET /admin/users → {status} ({elapsed:.1f}ms)")
            await asyncio.sleep(delay)

        # Phase 2: Try to escalate user roles
        for target_user in target_users[:10]:
            for new_role in ["admin", "support"]:
                t0 = time.perf_counter()
                resp = await client.post(
                    f"{target}/api/v1/admin/users/{target_user}/role",
                    headers=headers,
                    json={"role": new_role},
                )
                elapsed = (time.perf_counter() - t0) * 1000
                results.append({
                    "event_id": uuid.uuid4().hex,
                    "ts": time.time(),
                    "path": f"/api/v1/admin/users/{target_user}/role",
                    "method": "POST",
                    "status": resp.status_code,
                    "latency_ms": round(elapsed, 2),
                    "label": "BFLA",
                    "target_user": target_user,
                    "attempted_role": new_role,
                })
                status = "\033[91m403\033[0m" if resp.status_code == 403 else str(resp.status_code)
                print(f"  [BFLA] POST /admin/users/{target_user}/role "
                      f"(→{new_role}) → {status} ({elapsed:.1f}ms)")
                await asyncio.sleep(delay)

        # Phase 3: Try self-escalation
        t0 = time.perf_counter()
        resp = await client.post(
            f"{target}/api/v1/admin/users/{ATTACKER_USER}/role",
            headers=headers,
            json={"role": "admin"},
        )
        elapsed = (time.perf_counter() - t0) * 1000
        results.append({
            "event_id": uuid.uuid4().hex,
            "ts": time.time(),
            "path": f"/api/v1/admin/users/{ATTACKER_USER}/role",
            "method": "POST",
            "status": resp.status_code,
            "latency_ms": round(elapsed, 2),
            "label": "BFLA",
            "target_user": ATTACKER_USER,
            "attempted_role": "admin",
        })
        print(f"\n  [BFLA] Self-escalation attempt → {resp.status_code}")

        total = len(results)
        blocked = sum(1 for r in results if r["status"] == 403)
        summary = {
            "attack": "BFLA Escalation",
            "total_requests": total,
            "blocked_403": blocked,
            "succeeded": total - blocked,
        }

        print(f"\n{'='*60}")
        print(f"  BFLA RESULTS: {blocked}/{total} blocked by role check")
        print(f"{'='*60}\n")

        if output:
            with open(output, "w") as f:
                json.dump({"summary": summary, "events": results}, f, indent=2)

        return summary


def main():
    parser = argparse.ArgumentParser(description="BFLA Escalation Attack")
    parser.add_argument("--target", default="http://localhost:8080")
    parser.add_argument("--rate", type=float, default=2.0)
    parser.add_argument("--duration", type=int, default=60)
    parser.add_argument("--output", default=None)
    args = parser.parse_args()
    asyncio.run(run(target=args.target, rate=args.rate, duration=args.duration, output=args.output))


if __name__ == "__main__":
    main()
