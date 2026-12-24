import json
from pathlib import Path
import runpy
import tempfile
import unittest


analysis = runpy.run_path(str(Path(__file__).with_name("compare-resource-cost.py")))


class WindowsCostComparisonTests(unittest.TestCase):
    def test_host_counter_wrap_and_vm_restart_have_distinct_results(self):
        rows = [
            {"utc_ns": i * 1_000_000_000, "monotonic_ns": i * 1_000_000_000,
             "energy_uj": {"demo-package": energy}, "range_uj": {"demo-package": 100_000_000},
             "host_busy_ticks": i * 75, "vm_cpu_usec": i * 500_000, "ticks_per_second": 100}
            for i, energy in enumerate((99_000_000, 1_000_000, 3_000_000), 1)
        ]
        times = [row["utc_ns"] for row in rows]
        measure = analysis["host_window"]
        result = measure(rows, times, 1_500_000_000, 2_500_000_000)
        self.assertEqual(result["host_package_joules"], 2)
        self.assertEqual(result["vm_cgroup_core_seconds"], 0.5)
        self.assertEqual(result["other_host_core_seconds_estimate"], 0.25)
        rows[-1]["vm_cpu_usec"] = 0
        with self.assertRaisesRegex(ValueError, "counter reset"):
            measure(rows, times, times[0], times[-1])

    def test_boot_change_applies_to_a_complete_pair_on_the_same_os(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            coords = {"guest_boot_event": 10, "guest": {"version": "demo-build", "revision": 1}}
            runs = [{"kind": "ab", "block": block} for block in (1, 1, 2, 2)]
            change = {"first_kind": "ab", "first_block": 2, "previous_boot_event_id": 10,
                      "boot_event_id": 20, "system_observation": "demo-boot.json"}
            (root / "measurement-boot-changes.json").write_text(json.dumps([change]))
            observed = {"latest": 20, "release": "demo-build", "revision": 1}
            record = root / "demo-boot.json"
            record.write_text(json.dumps(observed))
            self.assertEqual(analysis["boots_for_pairs"](root, runs, coords), {("ab", 1): 10, ("ab", 2): 20})
            observed["revision"] = 2
            record.write_text(json.dumps(observed))
            with self.assertRaisesRegex(ValueError, "OS build differs"):
                analysis["boots_for_pairs"](root, runs, coords)

    def test_interval_uses_independent_pairs_and_preserves_direction(self):
        summarize = analysis["paired_summary"]
        self.assertIsNone(summarize([10] * 5, [9] * 5)["interval"])
        stats = summarize([10] * 6, [4, 5, 6, 7, 8, 9])
        self.assertEqual(stats["median"], -3.5)
        self.assertEqual(stats["median_paired_percent"], -35)
        self.assertEqual(stats["interval"], [-6, -1])
        self.assertEqual(stats["coverage"], 0.96875)

    def test_equal_transfers_require_complete_distinct_target_connections(self):
        plan = {"workload_sha256": "demo-workload", "warmup_seconds": 15, "requests": 4, "bytes_per_request": 2**28}
        coords = {"versions": {"A": {"app": "demo-app", "msi": "demo-msi"}}, "native": "demo-native"}
        fixture = {"DeviceID": "demo-device", "ServiceID": "demo-service", "PolicyID": "demo-policy",
                   "FinalExit": "demo-exit", "Resources": ["demo-wg", "demo-hy2"], "TargetSHA": "demo-body"}
        route = {"reported": True, "runtime_digest": "demo-view", "network_generation": "demo-network", "device": fixture["DeviceID"],
                 "scope": "internet:demo-service", "policy": fixture["PolicyID"], "chosen": fixture["PolicyID"], "exit": fixture["FinalExit"], "candidate": "demo-route"}
        lanes = [{"first_resource": resource, "service_id": fixture["ServiceID"], "policy_id": fixture["PolicyID"],
                  "final_exit": fixture["FinalExit"], "state": "active", "connections": 1, "download": "65536"}
                 for resource in fixture["Resources"]]
        def counters(seconds):
            return {role: {"pid": i, "start": str(i), "cpu": seconds} for i, role in enumerate(("gui", "broker", "dataplane"), 1)}
        start = "2025-01-01T00:00:00+00:00"
        now = analysis["utc_ns"](start)
        cost = {"started_utc": start, "finished_utc": "2025-01-01T00:00:04+00:00", "seconds": 4,
                "workload": "demo-workload", "boot_event_id": 10, "visible": True, "pre": route, "post": route,
                "binary": "demo-app", "native_bundle": "demo-native", "carriers": lanes, "carrier_observed_ms": now // 10**6 + 2000,
                "before": counters(1), "after": counters(2)}
        times = [now - 10**9, now + 2 * 10**9, now + 5 * 10**9]
        host = [{"utc_ns": t, "monotonic_ns": t, "energy_uj": {"demo-package": 2_000_000 * i},
                 "range_uj": {"demo-package": 100_000_000}, "host_busy_ticks": 200 * i, "vm_cpu_usec": 1_000_000 * i,
                 "ticks_per_second": 100} for i, t in enumerate(times)]
        sockets = [{"case": case, "connection": i, "complete": True, "sent": plan["bytes_per_request"] if case == "single" else 20}
                   for i, case in enumerate(["https"] * 2 + ["single"] * 4, 10)]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            arm = root / "demo-transfer"
            arm.mkdir()
            def put(path, data):
                path.write_text(json.dumps(data))
            put(root / "demo-transfer-setup-coordinate.json", {"after": {"running": True, "app": "demo-app", "native": "demo-native"},
                                                              "installer": "demo-msi"})
            put(arm / "bulk-cost.json", cost)
            put(arm / "equal-https.json", {"requests": 4, "verified_bytes": 2**30, "duration_seconds": 4})
            (arm / "guest-exit.stdout").write_text("0")
            put(root / "bulk-binding.json", {"verified": True, "service": fixture["ServiceID"], "device": fixture["DeviceID"],
                                            "policy": fixture["PolicyID"], "exit": fixture["FinalExit"],
                                            "selector_scope": route["scope"], "runtime_digest": "demo-view"})
            put(arm / "fixture.json", dict(fixture, WarmupSeconds=15, WorkloadSHA="demo-workload",
                                           SelectorScope=route["scope"], ViewDigest="demo-view"))
            for point, t in (("before", times[0]), ("after", times[-1])):
                put(arm / ("clock-" + point + ".json"), {"guest_ns": t, "host_mid_ns": t, "rtt_ns": 1000})
            def measure():
                (arm / "target-connections.jsonl").write_text("".join(json.dumps(row) + "\n" for row in sockets))
                return analysis["equal_transfer"](arm, plan, coords, fixture, "A", 10, host, times)
            self.assertEqual(measure()["loom_core_seconds_per_gib"], 3)
            sockets.insert(2, {"case": "single", "connection": 9, "complete": False, "sent": 1024})
            self.assertEqual(measure()["earlier_connections_logged_late"], [9])
            sockets[-1]["connection"] = 8
            with self.assertRaisesRegex(ValueError, "complete transfers"):
                measure()
            sockets[-1]["connection"] = sockets[-2]["connection"]
            with self.assertRaisesRegex(ValueError, "complete transfers"):
                measure()
            sockets.pop()
            (arm / "equal-https.json").unlink()
            (arm / "guest-exit.stdout").write_text("1")
            (arm / "equal.stderr").write_text("context deadline exceeded")
            failed = measure()
            self.assertEqual(failed["status"], "timeout")
            self.assertEqual(failed["target_complete_payloads"], 3)
            self.assertNotIn("loom_core_seconds_per_gib", failed)


if __name__ == "__main__":
    unittest.main()
