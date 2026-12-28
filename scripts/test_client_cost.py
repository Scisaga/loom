from datetime import datetime, timedelta
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from xml.etree import ElementTree as ET


def load(name):
    path = Path(__file__).with_name("client-cost") / (name + ".py")
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


lineage = load("lineage")
playback = load("playback")
verify = load("verify")
release = load("release")


class PlaybackTests(unittest.TestCase):
    finished = datetime(2024, 12, 31, 23, 59, 59)
    line = ("  7: {nuplayer, (01-01 00:00:00.200), (123, 0, 123), ("
            "android.media.mediaplayer.frames=50, android.media.mediaplayer.height=90, "
            "android.media.mediaplayer.playingMs=2050, android.media.mediaplayer.durationMs=2000, "
            "android.media.mediaplayer.dropped=0, android.media.mediaplayer.width=160)}")

    def match(self, *lines):
        return playback.match_nuplayer(lines, uid=123, width=160, height=90, duration_ms=2000,
                                       finished=self.finished, until=self.finished + timedelta(seconds=2))

    def test_matches_one_player_across_year_boundary_and_preserves_zero(self):
        result = self.match(self.line.replace("123", "1234"),
                            self.line.replace("01-01 00:00:00.200", "12-31 23:59:58.900"),
                            self.line, self.line.replace("00:00:00.200", "00:00:01.000"))
        self.assertEqual(result, (datetime(2025, 1, 1, 0, 0, 0, 200000), 50, 0, 2050))

    def test_requires_unique_matching_clip_and_actual_measurements(self):
        for lines in [(), (self.line, self.line), (self.line, self.line[:-2]), (self.line[:-2],),
                      (self.line.replace("123, 0", "124, 0"),),
                      (self.line.replace("width=160", "width=161"),),
                      (self.line.replace("durationMs=2000", "durationMs=2001"),),
                      (self.line.replace("frames=50", "frames=0"),),
                      (self.line.replace("dropped=0", "dropped=-1"),),
                      (self.line.replace("dropped=0", "unknown=1"),),
                      (self.line.replace("dropped=0", "dropped=5, android.media.mediaplayer.dropped=0"),)]:
            with self.subTest(lines=lines), self.assertRaises(ValueError):
                self.match(*lines)


class ClientCostTests(unittest.TestCase):
    def test_branch_conflicts_are_separate_from_kept_and_missing_inputs(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(lineage, "ROOT", Path(folder)):
            root = Path(folder)

            def git(*args):
                return subprocess.check_output(["git", *args], cwd=root, text=True).strip()

            def commit(title):
                git("add", ".")
                git("-c", "user.name=demo", "-c", "user.email=demo@example.org",
                    "-c", "commit.gpgsign=false", "commit", "-qm", title)
                return git("rev-parse", "HEAD")

            git("init", "-q")
            for name, content in {
                "clients/android/app/build.gradle.kts": 'versionCode = 3\nversionName = "demo-app"\n',
                "internal/clientcomponent/package.go": 'const AndroidDataPlaneVersion = "demo-core"\n',
                "a": "base", "b": "base", "c": "base",
            }.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content)
            start = commit("base")
            for name in ("a", "b", "c"):
                (root / name).write_text("change")
            evaluated = commit("evaluated")
            git("checkout", "-q", "--detach", start)
            (root / "a").write_text("change")
            (root / "b").write_text("revised")
            candidate = commit("candidate")
            (root / "c").write_text("local only")
            git("add", "c")
            index = git("write-tree")
            result = lineage.compare(evaluated, candidate)
            self.assertEqual(result["candidate"]["mobile"], "demo-core")
            self.assertEqual(result["candidate"]["android"], "demo-app")
            self.assertFalse(result["baseline_is_ancestor"])
            row, = result["history"]
            self.assertEqual((row["no_delta"], row["conflict"], row["delta"]), (["a"], ["b"], ["c"]))
            manifest = root / "kept.sha"
            digest = hashlib.sha256(b"change").hexdigest()
            manifest.write_text("".join(f"{digest}  {name}\n" for name in ["a", "b", "c", "missing"]))
            self.assertEqual(lineage.check_retained(candidate, manifest),
                             {"identical": ["a"], "changed": ["b", "c"], "missing": ["missing"]})
            manifest.write_text(f"{digest}  ../escape\n")
            with self.assertRaises(ValueError):
                lineage.check_retained(candidate, manifest)
            self.assertEqual(git("write-tree"), index)
            self.assertEqual((root / "c").read_text(), "local only")

    def test_go_requires_a_completed_package_and_the_exact_passing_case(self):
        def event(test=None, action="pass", package="demo"):
            return json.dumps({"Package": package, "Test": test, "Action": action})
        with patch.object(verify, "GO", {"demo": {"demo": ("TestWait",)}}):
            start = [event(action="start"), event("TestWait", "run")]
            passed = [*start, event("TestWait"), event()]
            self.assertEqual(verify.verify_go("demo", passed), 1)
            for events in (passed * 2, passed[2:], passed[1:], passed[:-1],
                           [*start, event("TestWait/early", "skip"), *passed[2:]],
                           [*start, event("TestWait", "skip"), *passed[2:]],
                           [*start, event(), event("TestWait")], [event("TestWait")], [event("TestWait", "skip"), event()],
                           [event("TestWait", package="another"), event()],
                           [event("TestWait"), event("TestFailure", "fail"), event()]):
                with self.assertRaises(ValueError):
                    verify.verify_go("demo", events)

    def test_instrumentation_requires_each_guest_run_to_finish_without_skips(self):
        self.assertIn("instrumented", release.SUITES["android"])

        def result(name, code):
            return ["INSTRUMENTATION_STATUS: id=AndroidJUnitRunner",
                    "INSTRUMENTATION_STATUS: numtests=1",
                    "INSTRUMENTATION_STATUS: current=1",
                    "INSTRUMENTATION_STATUS: class=demo.Tests",
                    "INSTRUMENTATION_STATUS: test=" + name,
                    "INSTRUMENTATION_STATUS_CODE: " + str(code)]

        end = ["INSTRUMENTATION_CODE: -1"]
        first = result("select", 1) + result("select", 0) + end
        second = result("layout", 1) + result("layout", 0) + end
        with patch.object(verify, "INSTRUMENTED", {"demo.Tests": ("select", "layout")}):
            self.assertEqual(verify.verify_instrumented(first + second), 2)
            for trial in (first, first[:-1] + second, first + second[:-1], first + second * 2,
                          first + result("layout", 0) + end,
                          first + result("select", 1) + result("layout", 0) + end,
                          first + result("layout", 1) + result("layout", -4) + end,
                          first + result("layout", 1) + result("layout", -2) + end):
                with self.assertRaises(ValueError):
                    verify.verify_instrumented(trial)

    def test_android_skips_and_duplicate_reports_do_not_count_as_passes(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(verify, "ANDROID", {"Demo": ("wait",)}):
            root = Path(folder)
            case = ET.Element("testcase", classname="Demo", name="wait")
            ET.ElementTree(case).write(root / "TEST-demo.xml")
            self.assertEqual(verify.verify_android(root), 1)
            ET.ElementTree(case).write(root / "TEST-other.xml")
            with self.assertRaises(ValueError):
                verify.verify_android(root)
            (root / "TEST-other.xml").unlink()
            ET.SubElement(case, "skipped")
            ET.ElementTree(case).write(root / "TEST-demo.xml")
            with self.assertRaises(ValueError):
                verify.verify_android(root)


class EarlyRequestTests(unittest.TestCase):
    def setUp(self):
        self.sample = dict(mode="early", verified=True, tries=1, error="", bytes=10,
                           t=100, vpn=10, start=11, ui=20, dns=16, first=30, done=40)
        self.trace = [
            "112000 tun0 query demo id=10 type=28 v=6",
            "113000 tun0 query demo id=20 type=1 v=6",
            "114000 tun0 answer demo id=20 type=1 v=6",
            "115000 tun0 answer demo id=10 type=28 v=6",
            "117000 tun0 syn fake4",
        ]

    def test_eventual_body_does_not_hide_first_packet_failures(self):
        verify.verify_early_packets(self.sample, self.trace)
        a, b, c, d, syn = self.trace
        for trace in ([a.replace("tun0", "wlan0"), *self.trace], [a, a, b, c, d, syn],
                      [a, b, c, syn], [a, b, c, d.replace("10", "19"), syn],
                      [a, b, c, d, syn.replace("tun0", "wlan0")], [*self.trace, syn],
                      [a, b, c, d], [a, b, c, d, syn.replace("117000", "107000")]):
            with self.subTest(trace=trace), self.assertRaises(ValueError):
                verify.verify_early_packets(self.sample, trace)
        for change in (dict(tries=2), dict(start=20), dict(mode="on-ui"), dict(verified=False)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                verify.verify_early_packets(dict(self.sample, **change), self.trace)

    def write_series(self, root, offset=0):
        series = root / "series"
        series.mkdir(parents=True)
        apk = hashlib.sha256(b"demo").hexdigest()
        (root / "demo.apk.sha").write_text(apk)
        origin = series / "origin-requests.log"
        for index in range(1, 5):
            label = f"first{index}-demo"
            raw = dict(self.sample, t=index * 100 + offset, sample=label, apk=apk, flavor="demo")
            del raw["verified"]
            (series / (label + "-ungated.json")).write_text(json.dumps(raw))
            receipt = series / (label + "-accepted.json")
            receipt.write_text(json.dumps(dict(raw, verified=True)))
            packet_log = series / (label + "-timeline")
            packet_log.write_text("\n".join(str(index + offset // 100) + line[1:] for line in self.trace))
            with origin.open("a") as stream:
                stream.write(f"GET /first-{label}?try=1 HTTP/1.1\n")

    def test_requires_original_series_matching_apk_and_one_delivery(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.write_series(root)
            series = root / "series"
            origin = series / "origin-requests.log"
            label = "first4-demo"
            receipt = series / (label + "-accepted.json")
            raw = json.loads(receipt.read_bytes())
            packet_log = series / (label + "-timeline")
            self.assertEqual(verify.verify_early_requests(root, "demo"), 4)
            for path, replacement in ((origin, origin.read_text() * 2), (packet_log, ""),
                                      (receipt, json.dumps(dict(raw, apk="other", verified=True)))):
                original = path.read_text()
                path.write_text(replacement)
                with self.assertRaises(ValueError):
                    verify.verify_early_requests(root, "demo")
                path.write_text(original)
            for suffix in ("-timeline", "-accepted.json", "-ungated.json"):
                (series / (label + suffix)).unlink()
            with self.assertRaisesRegex(ValueError, "missing early"):
                verify.verify_early_requests(root, "demo")

    def test_android_signing_rechecks_all_early_runs_even_if_marked_passed(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            small, large, repeat = (root / name for name in ("small", "large", "repeat"))
            for folder, offset, rules in [(small, 0, 2), (large, 1000, 119964), (repeat, 2000, 2)]:
                self.write_series(folder, offset)
                (folder / "series/large-demo-range.json").write_text(json.dumps(dict(rules=rules)))
            plan = release.template("demo-commit", "android")
            evidence = root / "early.json"
            row = plan["review"]["early-request"]

            def record():
                data = release.early_evidence(root, plan["commit"], "demo", [large, small, repeat])
                evidence.write_text(json.dumps(data))
                row.update(outcome="passed", reason="demo", evidence=dict(
                    path=evidence.name, sha256=release.file_digest(evidence)))

            record()
            with self.assertRaisesRegex(ValueError, "unresolved client"):
                release.check(plan, plan["commit"], "android", root)
            with self.assertRaisesRegex(ValueError, "inputs changed"):
                release.check_early(root, "demo-other-commit", row["evidence"])
            duplicate = root / "duplicate"
            self.write_series(duplicate)
            (duplicate / "series/large-demo-range.json").write_text(json.dumps(dict(rules=119964)))
            with self.assertRaisesRegex(ValueError, "reused early request sample"):
                release.early_evidence(root, plan["commit"], "demo", [small, duplicate])
            trace = repeat / "series/first1-demo-timeline"
            trace.write_text(trace.read_text().replace("tun0", "wlan0", 1))
            with self.assertRaisesRegex(ValueError, "inputs changed"):
                release.check(plan, plan["commit"], "android", root)
            record()
            with self.assertRaisesRegex(ValueError, "repeat: .*first request left the VPN"):
                release.check(plan, plan["commit"], "android", root)
            with self.assertRaisesRegex(ValueError, "small and large"):
                release.early_evidence(root, plan["commit"], "demo", [small, repeat])
            (large / "demo.apk.sha").write_text(hashlib.sha256(b"demo-other").hexdigest())
            with self.assertRaisesRegex(ValueError, "same APK"):
                record()


class ReleaseTests(unittest.TestCase):
    def test_uncommitted_platform_and_review_inputs_block_signing(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(release, "ROOT", Path(tmp)):
            root = Path(tmp)

            def git(*args):
                subprocess.run(["git", *args], cwd=root, check=True)

            git("init", "-q")
            source = root / "clients/windows/main.go"
            source.parent.mkdir(parents=True)
            source.write_text("package main")
            git("add", ".")
            git("-c", "user.name=demo", "-c", "user.email=demo@example.org",
                "-c", "commit.gpgsign=false", "commit", "-qm", "demo")
            release.clean_inputs("HEAD", "windows")
            source.write_text("package demo")
            with self.assertRaises(ValueError):
                release.clean_inputs("HEAD", "windows")
            git("add", ".")
            with self.assertRaises(ValueError):
                release.clean_inputs("HEAD", "windows")
            release.clean_inputs("HEAD", "android")
            (root / "scripts").mkdir()
            (root / "scripts/demo.py").write_text("pass")
            with self.assertRaises(ValueError):
                release.clean_inputs("HEAD", "android")

    def test_candidate_history_and_unresolved_rows_block_signing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plan = release.template("demo-commit", "windows")
            self.assertEqual(len(plan["review"]), 132 + len(release.SCENARIOS))
            for source in ("demo-commit", "demo-other"):
                with self.assertRaises(ValueError):
                    release.check(plan, source, "windows", root)
            del plan["review"]["startup"]
            with self.assertRaisesRegex(ValueError, "missing review entries"):
                release.check(plan, "demo-commit", "windows", root)

    def test_reports_are_pinned_and_replayed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            report = root / "demo-report"
            report.write_text("demo")
            link = dict(path=report.name, sha256=release.file_digest(report))
            plan = release.template("demo-commit", "windows")
            for name, row in plan["review"].items():
                row.update(outcome="passed" if name in release.SCENARIOS else "retained",
                           reason="demo", evidence=link)
            plan["checks"] = dict.fromkeys(release.SUITES["windows"], link)
            with patch.object(release.subprocess, "run"), self.assertRaisesRegex(ValueError, "separate runs"):
                release.check(plan, "demo-commit", "windows", root)
            race = root / "demo-race-report"
            race.write_text("demo race")
            plan["checks"]["native-race"] = dict(path=race.name, sha256=release.file_digest(race))
            with patch.object(release.subprocess, "run") as invoke:
                release.check(plan, "demo-commit", "windows", root)
                self.assertEqual([c.args[0][2] for c in invoke.call_args_list], ["shared", "native", "native", "windows"])
            with self.assertRaises(subprocess.CalledProcessError):
                with patch.object(release.subprocess, "run", side_effect=subprocess.CalledProcessError(1, "verify")):
                    release.check(plan, "demo-commit", "windows", root)
            report.write_text("changed")
            with self.assertRaisesRegex(ValueError, "evidence changed"):
                release.check(plan, "demo-commit", "windows", root)


class NodeMemoryTests(unittest.TestCase):
    memory = load("node_memory")

    def row(self, when):
        return dict(
            unit="loom-client.service", time_ns=when,
            state=dict(InvocationID="demo-run", MainPID="17", ActiveState="active", Result="success"),
            events=dict(oom=0, oom_kill=0, high=0, max=0),
            host_kib=dict(MemAvailable=100), current=8192, stat_bytes=dict(anon=4096, file=3072, shmem=1024),
            processes=[dict(identity=["17", 2, 1, 3], Pss=4, Private_Dirty=2, fds=5, sockets=2),
                       dict(identity=["21", 3, 1, 4], Pss=2, Private_Dirty=1, fds=4, sockets=1)],
        )

    def test_distinguish_private_shared_and_group(self):
        before, after = self.row(1), self.row(2)
        after["events"]["high"] = 1
        after["processes"][1]["Pss"] = 3
        result = self.memory.compare([before, after])
        self.assertEqual(result["events"]["high"], 1)
        self.assertEqual([s["pss_kib"] for s in result["samples"]], [6, 7])
        last = result["samples"][-1]
        self.assertEqual((last["private_dirty_kib"], last["service_bytes"], last["fds"]), (3, 8192, 9))
        self.assertIsNone(last["lifetime_peak_bytes"])
        self.assertEqual(last["stat_bytes"], dict(anon=4096, file=3072, shmem=1024))
        self.assertEqual(last["sockets"], 3)

    def test_connections_belong_to_the_process_and_exclude_listeners(self):
        with tempfile.TemporaryDirectory() as tmp:
            net = Path(tmp)
            for name in ("tcp", "udp", "tcp6", "udp6"):
                (net / name).write_text("sl local_address rem_address st inode\n"
                                        "0: - - 0A - - - - - 10\n1: - - 01 - - - - - 11\n"
                                        "2: - - 01 - - - - - 12\n")
            self.assertEqual(self.memory.owned_sockets(net, {"10", "11"}),
                             {"tcp": 1, "udp": 2, "tcp6": 1, "udp6": 2})

    def test_memory_stat_requires_anon_and_file_and_preserves_available_details(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "memory.stat"
            path.write_text("anon 4096\nfile 2048\nshmem 1024\nrefault 1\n")
            values = self.memory.counters(path, ("anon", "file"), ("kernel", "shmem"))
            self.assertEqual(values, dict(anon=4096, file=2048, shmem=1024))
            path.write_text("anon 4096\n")
            with self.assertRaises(ValueError):
                self.memory.counters(path, ("anon", "file"))

    def test_incomplete_or_different_lifetimes(self):
        baseline = self.row(2)
        baseline["events"]["high"] = 1
        with self.assertRaises(ValueError):
            self.memory.compare([baseline, self.row(3)])
        for mutate in (
            lambda x: x.update(time_ns=1),
            lambda x: x["state"].update(Result="oom-kill", ActiveState="failed"),
            lambda x: x["state"].update(InvocationID="demo-new"),
            lambda x: x["processes"].pop(),
            lambda x: x["processes"][1].update(identity=["21", 8, 1, 4]),
        ):
            before, after = self.row(1), self.row(2)
            mutate(after)
            with self.assertRaises(ValueError):
                self.memory.compare([before, after])

    def test_oom_is_not_a_clean_window_after_memory_drops(self):
        before, after = self.row(1), self.row(2)
        after["events"]["oom_kill"] = 1
        after["current"] = 4096
        with tempfile.TemporaryDirectory() as tmp:
            paths = [Path(tmp) / label for label in ("before", "after")]
            for path, row in zip(paths, (before, after)):
                path.write_text(json.dumps(row))
            run = subprocess.run([sys.executable, self.memory.__file__, "compare", *paths],
                                 capture_output=True, text=True)
            self.assertEqual(run.returncode, 1)
            self.assertEqual(json.loads(run.stdout)["events"]["oom_kill"], 1)
