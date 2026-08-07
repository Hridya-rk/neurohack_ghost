"""
Scraping Attack — High-velocity systematic traversal of the full catalogue.

Usage:
    python -m simulator.attacks.scraping --target http://localhost:8080
"""
from __future__ import annotations

import argparse
import asyncio
import json
import time
import uuid

import httpx

ATTACKER_USER = "user_015"
PASSWORD = "password"


async def run(
    target: str = "http://localhost:8080",
    rate: float = 20.0,
    output: str | None = None,
) -> dict:
    """Systematically scrape all available data."""
    async with httpx.AsyncClient(timeout=30.0) as client:
        print(f"[*] Logging in as {ATTACKER_USER}...")
        resp = await client.post(
            f"{target}/api/v1/auth/login",
            json={"username": ATTACKER_USER, "password": PASSWORD},
        )
        resp.raise_for_status()
        token = resp.json()["token"]
        headers = {"Authorization": f"Bearer {token}"}
        delay = 1.0 / rate

        results = []
        total_data = 0

        print(f"\n{'='*60}")
        print(f"  SCRAPING — Systematic full-catalogue traversal at {rate} req/s")
        print(f"{'='*60}\n")

        # Phase 1: List all accounts
        print("  Phase 1: Enumerating all accounts...")
        t0 = time.perf_counter()
        resp = await client.get(f"{target}/api/v1/accounts", headers=headers,
                                params={"limit": "500"})
        elapsed = (time.perf_counter() - t0) * 1000
        accounts_data = resp.json().get("data", []) if resp.status_code == 200 else []
        account_ids = [a.get("id", a.get("account_id", 1000 + i))
                       for i, a in enumerate(accounts_data)]
        if not account_ids:
            account_ids = list(range(1000, 1200))

        results.append({
            "event_id": uuid.uuid4().hex, "ts": time.time(),
            "path": "/api/v1/accounts", "status": resp.status_code,
            "records": len(accounts_data), "latency_ms": round(elapsed, 2),
            "label": "SCRAPING",
        })
        total_data += len(resp.content)
        print(f"    Found {len(account_ids)} accounts ({elapsed:.1f}ms)")

        # Phase 2: Hit every account detail
        print(f"\n  Phase 2: Scraping all account details...")
        for i, aid in enumerate(account_ids[:100]):
            t0 = time.perf_counter()
            resp = await client.get(f"{target}/api/v1/accounts/{aid}", headers=headers)
            elapsed = (time.perf_counter() - t0) * 1000
            results.append({
                "event_id": uuid.uuid4().hex, "ts": time.time(),
                "path": f"/api/v1/accounts/{aid}", "status": resp.status_code,
                "latency_ms": round(elapsed, 2), "label": "SCRAPING",
            })
            total_data += len(resp.content)
            if i % 20 == 0:
                print(f"    Account {aid}: {resp.status_code} ({elapsed:.1f}ms) "
                      f"[{i+1}/{min(len(account_ids), 100)}]")
            await asyncio.sleep(delay)

        # Phase 3: Scrape all transactions for each account
        print(f"\n  Phase 3: Scraping all transactions...")
        for i, aid in enumerate(account_ids[:80]):
            t0 = time.perf_counter()
            resp = await client.get(
                f"{target}/api/v1/accounts/{aid}/transactions",
                headers=headers,
                params={"limit": "500"},
            )
            elapsed = (time.perf_counter() - t0) * 1000
            body = resp.json() if resp.status_code == 200 else {}
            records = len(body.get("data", []))
            results.append({
                "event_id": uuid.uuid4().hex, "ts": time.time(),
                "path": f"/api/v1/accounts/{aid}/transactions",
                "status": resp.status_code, "records": records,
                "latency_ms": round(elapsed, 2), "label": "SCRAPING",
            })
            total_data += len(resp.content)
            if i % 20 == 0:
                print(f"    Account {aid} txns: {records} records ({elapsed:.1f}ms)")
            await asyncio.sleep(delay)

        summary = {
            "attack": "Scraping",
            "total_requests": len(results),
            "total_data_bytes": total_data,
            "accounts_scraped": min(len(account_ids), 100),
            "transaction_pages": min(len(account_ids), 80),
        }

        print(f"\n{'='*60}")
        print(f"  SCRAPING RESULTS")
        print(f"  Requests: {summary['total_requests']}")
        print(f"  Data scraped: {total_data:,} bytes")
        print(f"{'='*60}\n")

        if output:
            with open(output, "w") as f:
                json.dump({"summary": summary, "events": results}, f, indent=2)

        return summary


def main():
    parser = argparse.ArgumentParser(description="Scraping Attack")
    parser.add_argument("--target", default="http://localhost:8080")
    parser.add_argument("--rate", type=float, default=20.0)
    parser.add_argument("--output", default=None)
    args = parser.parse_args()
    asyncio.run(run(target=args.target, rate=args.rate, output=args.output))


if __name__ == "__main__":
    main()
