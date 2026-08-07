"""Unit tests and benchmarks for SENTRA behavioural detection engine."""
import time
import unittest
import uuid
from typing import List, Dict

from engine import DetectionEngine

class TestDetectionEngine(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = DetectionEngine()

    def generate_benign_events(self, num_events: int = 100) -> List[dict]:
        events = []
        base_ts = 1720000000.0
        
        # We simulate a few users behaving normally
        for i in range(num_events):
            user_id = f"u_{i % 5}"
            resource_id = f"r_{i % 5}"  # User only touches their own resource
            event_id = uuid.uuid4().hex
            
            event = {
                "event_id": event_id,
                "ts": base_ts + (i * 3.0),  # every 3 seconds
                "method": "GET",
                "path": f"/api/v1/accounts/{resource_id}",
                "route_template": "/api/v1/accounts/{account_id}",
                "path_params": {"account_id": resource_id},
                "query": {},
                "resource_ids": [resource_id],
                "client_ip": f"192.168.1.{i % 5}",
                "user_agent": "Mozilla/5.0 Chrome/120.0",
                "session_id": f"sess_{user_id}",
                "body_size": 0,
                "body_keys": [],
                "identity": {
                    "sub": user_id,
                    "roles": ["customer"],
                    "scopes": ["read"],
                    "tenant": "tenant_1",
                    "token_id": f"token_{user_id}",
                    "token_valid": True,
                    "token_error": None,
                    "auth_method": "jwt"
                },
                "upstream": {
                    "status": 200,
                    "latency_ms": 12.5,
                    "resp_size": 250,
                    "resp_record_count": 1,
                    "resp_field_count": 5
                }
            }
            events.append(event)
        return events

    def test_warmup_and_basic_scoring(self) -> None:
        benign_events = self.generate_benign_events(120)
        
        # Warmup engine
        stats = self.engine.warmup(benign_events)
        self.assertEqual(stats["status"], "warmup_completed")
        self.assertEqual(stats["events_processed"], 120)
        
        # Test a standard benign request
        test_event = {
            "event_id": uuid.uuid4().hex,
            "ts": 1720000500.0,
            "method": "GET",
            "path": "/api/v1/accounts/r_0",
            "route_template": "/api/v1/accounts/{account_id}",
            "path_params": {"account_id": "r_0"},
            "query": {},
            "resource_ids": ["r_0"],
            "client_ip": "192.168.1.0",
            "user_agent": "Mozilla/5.0 Chrome/120.0",
            "session_id": "sess_u_0",
            "body_size": 0,
            "body_keys": [],
            "identity": {
                "sub": "u_0",
                "roles": ["customer"],
                "scopes": ["read"],
                "tenant": "tenant_1",
                "token_id": "token_u_0",
                "token_valid": True,
                "token_error": None,
                "auth_method": "jwt"
            },
            "upstream": {}  # pre-flight passes empty upstream
        }
        
        verdict = self.engine.score(test_event)
        self.assertEqual(verdict["decision"], "ALLOW")
        self.assertLess(verdict["risk_score"], 0.30)
        self.assertEqual(verdict["trust_tier"], "TRUSTED")

    def test_bola_detection(self) -> None:
        # Warmup
        benign_events = self.generate_benign_events(100)
        self.engine.warmup(benign_events)
        
        # BOLA Attack: User u_0 requests resource r_3 (owned by u_3)
        bola_event = {
            "event_id": uuid.uuid4().hex,
            "ts": 1720000500.0,
            "method": "GET",
            "path": "/api/v1/accounts/r_3",
            "route_template": "/api/v1/accounts/{account_id}",
            "path_params": {"account_id": "r_3"},
            "query": {},
            "resource_ids": ["r_3"],
            "client_ip": "192.168.1.0",
            "user_agent": "Mozilla/5.0 Chrome/120.0",
            "session_id": "sess_u_0",
            "body_size": 0,
            "body_keys": [],
            "identity": {
                "sub": "u_0",
                "roles": ["customer"],
                "scopes": ["read"],
                "tenant": "tenant_1",
                "token_id": "token_u_0",
                "token_valid": True,
                "token_error": None,
                "auth_method": "jwt"
            },
            "upstream": {}
        }
        
        verdict = self.engine.score(bola_event)
        self.assertIn("BOLA", verdict["labels"])
        self.assertGreaterEqual(verdict["risk_score"], 0.70)
        self.assertTrue(len(verdict["explanation"]) > 0)
        self.assertTrue(len(verdict["reasons"]) > 0)
        
        # Check incident correlation in observe
        incident = self.engine.observe(bola_event, verdict)
        self.assertIsNotNone(incident)
        self.assertEqual(incident["category"], "BOLA")
        self.assertEqual(incident["severity"], "HIGH")  # risk_score (>=0.70) * sensitivity (4) -> >=2.8 -> HIGH

    def test_bfla_detection(self) -> None:
        benign_events = self.generate_benign_events(50)
        self.engine.warmup(benign_events)
        
        # BFLA Attack: User u_0 with role 'customer' attempts to hit admin routes
        bfla_event = {
            "event_id": uuid.uuid4().hex,
            "ts": 1720000500.0,
            "method": "POST",
            "path": "/api/v1/admin/users",
            "route_template": "/api/v1/admin/{rest:path}",
            "path_params": {"rest": "users"},
            "query": {},
            "resource_ids": [],
            "client_ip": "192.168.1.0",
            "user_agent": "Mozilla/5.0 Chrome/120.0",
            "session_id": "sess_u_0",
            "body_size": 25,
            "body_keys": ["username"],
            "identity": {
                "sub": "u_0",
                "roles": ["customer"],
                "scopes": ["read"],
                "tenant": "tenant_1",
                "token_id": "token_u_0",
                "token_valid": True,
                "token_error": None,
                "auth_method": "jwt"
            },
            "upstream": {}
        }
        
        verdict = self.engine.score(bfla_event)
        self.assertIn("BFLA", verdict["labels"])
        self.assertEqual(verdict["decision"], "BLOCK")
        self.assertEqual(verdict["policy_matched"], "POLICY_BFLA_ADMIN")

    def test_latency_benchmark(self) -> None:
        benign_events = self.generate_benign_events(100)
        self.engine.warmup(benign_events)
        
        test_event = benign_events[0]
        
        # Measure scoring latency over 1000 requests
        latencies = []
        for _ in range(1000):
            start = time.perf_counter_ns()
            _ = self.engine.score(test_event)
            end = time.perf_counter_ns()
            latencies.append((end - start) / 1_000_000.0)  # ms
            
        latencies_sorted = sorted(latencies)
        p50 = latencies_sorted[500]
        p95 = latencies_sorted[950]
        p99 = latencies_sorted[990]
        
        print(f"\n--- Latency Benchmark Results (1000 requests) ---")
        print(f"p50: {p50:.3f} ms")
        print(f"p95: {p95:.3f} ms")
        print(f"p99: {p99:.3f} ms")
        print(f"-------------------------------------------------")
        
        # Check that latency is well under 15 ms end-to-end
        self.assertLess(p99, 15.0)

if __name__ == "__main__":
    unittest.main()
