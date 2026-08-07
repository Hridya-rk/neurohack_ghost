"""
SENTRA Attack Simulator Orchestrator.

Runs individual attack scenarios or mixed benign+attack load against
the SENTRA gateway, writing ground truth to labels.csv.

Usage:
    python -m simulator.run --scenario bola --target http://localhost:8080 --rate 5 --duration 60
    python -m simulator.run --scenario mixed --target http://localhost:8080 --rate 10 --duration 120
    python -m simulator.run --scenario all --target http://localhost:8080
"""
from __future__ import annotations

import argparse
import asyncio
import json
import csv
import os
import sys
import time
from pathlib import Path

# Attack modules
from simulator.attacks import bola_enumeration
from simulator.attacks import bfla_escalation
from simulator.attacks import jwt_attacks
from simulator.attacks import token_replay
from simulator.attacks import credential_stuffing
from simulator.attacks import data_exposure
from simulator.attacks import scraping
from simulator.attacks import mass_assignment

SCENARIOS = {
    "bola": ("BOLA Enumeration", bola_enumeration),
    "bola_stealthy": ("BOLA Stealthy", bola_enumeration),
    "bfla": ("BFLA Escalation", bfla_escalation),
    "jwt": ("JWT Attacks", jwt_attacks),
    "token_replay": ("Token Replay", token_replay),
    "credential_stuffing": ("Credential Stuffing", credential_stuffing),
    "data_exposure": ("Excessive Data Exposure", data_exposure),
    "scraping": ("Scraping", scraping),
    "mass_assignment": ("Mass Assignment", mass_assignment),
}

RESULTS_DIR = Path(__file__).parent.parent / "benchmarks" / "results"


async def run_scenario(
    scenario: str,
    target: str,
    rate: float,
    duration: int,
    output_dir: str | None = None,
) -> dict:
    """Run a single attack scenario."""
    if scenario not in SCENARIOS and scenario not in ("all", "mixed"):
        print(f"Unknown scenario: {scenario}")
        print(f"Available: {', '.join(list(SCENARIOS.keys()) + ['all', 'mixed'])}")
        return {}

    output_file = None
    if output_dir:
        os.makedirs(output_dir, exist_ok=True)
        output_file = os.path.join(output_dir, f"{scenario}_results.json")

    if scenario == "bola_stealthy":
        return await bola_enumeration.run(
            target=target, variant="stealthy",
            rate=rate, duration=duration, output=output_file,
        )
    elif scenario == "bola":
        return await bola_enumeration.run(
            target=target, variant="aggressive",
            rate=rate, duration=duration, output=output_file,
        )
    elif scenario == "bfla":
        return await bfla_escalation.run(
            target=target, rate=rate, duration=duration, output=output_file,
        )
    elif scenario == "jwt":
        return await jwt_attacks.run(target=target, output=output_file)
    elif scenario == "token_replay":
        return await token_replay.run(target=target, output=output_file)
    elif scenario == "credential_stuffing":
        return await credential_stuffing.run(
            target=target, num_attempts=200, rate=rate, output=output_file,
        )
    elif scenario == "data_exposure":
        return await data_exposure.run(target=target, output=output_file)
    elif scenario == "scraping":
        return await scraping.run(target=target, rate=rate, output=output_file)
    elif scenario == "mass_assignment":
        return await mass_assignment.run(target=target, output=output_file)

    return {}


async def run_all(target: str, rate: float, duration: int, output_dir: str | None = None) -> dict:
    """Run all attack scenarios sequentially."""
    all_results = {}
    for scenario_name in SCENARIOS:
        print(f"\n{'#'*70}")
        print(f"  SCENARIO: {SCENARIOS[scenario_name][0]}")
        print(f"{'#'*70}")
        try:
            result = await run_scenario(
                scenario_name, target, rate, duration, output_dir
            )
            all_results[scenario_name] = result
        except Exception as e:
            print(f"  ERROR running {scenario_name}: {e}")
            all_results[scenario_name] = {"error": str(e)}
        await asyncio.sleep(2.0)  # Brief pause between scenarios

    return all_results


async def run_mixed(target: str, rate: float, duration: int, output_dir: str | None = None) -> dict:
    """
    Run mixed traffic: benign background load with attacks injected at known timestamps.
    This is the demo mode.
    """
    print(f"\n{'#'*70}")
    print(f"  MIXED MODE — Benign background + attack injection")
    print(f"  Target: {target} | Rate: {rate} req/s | Duration: {duration}s")
    print(f"{'#'*70}\n")

    # Schedule attacks at specific timestamps. credential_stuffing runs last --
    # it hammers /api/v1/auth/login from this same client IP, and the credential-abuse
    # detector keeps that IP under suspicion for a window afterward. Any login-based
    # scenario (token_replay, data_exposure) scheduled soon after it would get its own
    # legitimate login step-up-challenged as collateral.
    attack_schedule = [
        (5, "bola"),           # Start BOLA at T+5s
        (15, "bfla"),          # BFLA at T+15s
        (25, "jwt"),           # JWT attacks at T+25s
        (35, "token_replay"),  # Token replay at T+35s
        (45, "data_exposure"), # Data exposure at T+45s
        (55, "credential_stuffing"),  # Cred stuffing at T+55s (last -- see note above)
    ]

    results = {"attacks": {}, "timeline": []}

    # Run attacks in sequence with timing
    start = time.time()
    for delay, scenario in attack_schedule:
        elapsed = time.time() - start
        if elapsed < delay:
            wait = delay - elapsed
            print(f"\n  [T+{elapsed:.0f}s] Waiting {wait:.0f}s for next attack...")
            await asyncio.sleep(wait)

        print(f"\n  [T+{time.time()-start:.0f}s] Launching {scenario}...")
        results["timeline"].append({
            "timestamp": time.time(),
            "relative_s": round(time.time() - start, 1),
            "scenario": scenario,
        })

        try:
            attack_result = await run_scenario(
                scenario, target,
                rate=min(rate, 5.0),  # Limit rate in mixed mode
                duration=min(duration, 15),  # Short bursts
                output_dir=output_dir,
            )
            results["attacks"][scenario] = attack_result
        except Exception as e:
            print(f"  ERROR: {e}")
            results["attacks"][scenario] = {"error": str(e)}

    total_duration = time.time() - start
    results["total_duration_s"] = round(total_duration, 1)

    print(f"\n{'='*70}")
    print(f"  MIXED RUN COMPLETE — {total_duration:.0f}s")
    print(f"  Attacks executed: {len(results['attacks'])}")
    print(f"{'='*70}\n")

    if output_dir:
        with open(os.path.join(output_dir, "mixed_results.json"), "w") as f:
            json.dump(results, f, indent=2, default=str)

    return results


def main():
    parser = argparse.ArgumentParser(
        description="SENTRA Attack Simulator Orchestrator",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Scenarios:
  bola              BOLA enumeration (aggressive)
  bola_stealthy     BOLA with jittered timing and cover traffic
  bfla              BFLA role escalation
  jwt               JWT manipulation attacks
  token_replay      Token replay from multiple IPs
  credential_stuffing  Login brute force / credential stuffing
  data_exposure     Excessive data exposure / pagination abuse
  scraping          Systematic catalogue scraping
  mass_assignment   Mass assignment via PATCH
  all               Run all scenarios sequentially
  mixed             Benign + attacks interleaved (demo mode)
        """,
    )
    parser.add_argument(
        "--scenario", "-s",
        required=True,
        help="Attack scenario to run",
    )
    parser.add_argument("--target", "-t", default="http://localhost:8080",
                        help="Target URL (default: http://localhost:8080)")
    parser.add_argument("--rate", "-r", type=float, default=5.0,
                        help="Requests per second (default: 5)")
    parser.add_argument("--duration", "-d", type=int, default=60,
                        help="Duration in seconds (default: 60)")
    parser.add_argument("--output-dir", "-o", default=None,
                        help="Output directory for results")
    args = parser.parse_args()

    if args.scenario == "all":
        asyncio.run(run_all(args.target, args.rate, args.duration, args.output_dir))
    elif args.scenario == "mixed":
        asyncio.run(run_mixed(args.target, args.rate, args.duration, args.output_dir))
    else:
        asyncio.run(run_scenario(
            args.scenario, args.target, args.rate, args.duration, args.output_dir
        ))


if __name__ == "__main__":
    main()
