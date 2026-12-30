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
with patch.dict(sys.modules, verify=verify):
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

    def write_series(self, root, offset=0, count=4):
        series = root / "series"
        series.mkdir(parents=True)
        apk = hashlib.sha256(b"demo").hexdigest()
        (root / "demo.apk.sha").write_text(apk)
        origin = series / "origin-requests.log"
        for index in range(1, count + 1):
            label = f"first{index}-demo"
            click = index * 100 + offset
            sample = dict(self.sample, t=click, bytes=262144, digest="demo-body",
                          appUid=10010, vpnNumber="4", attemptTimes=[click + 11], networkEvents=[
                              dict(network="4", at=click + 11, kind="available"),
                              dict(network="4", at=click + 12, kind="capabilities", vpn=True),
                              dict(network="4", at=click + 14, kind="link", iface="tun0",
                                   dns=["192.0.2.1"], routes=2)])
            del sample["verified"]
            (series / (label + "-timer.stdout")).write_text(
                f"INSTRUMENTATION_RESULT: sample={json.dumps(sample)}\nINSTRUMENTATION_CODE: -1\n")
            (series / (label + "-digest.stdout")).write_text(apk)
            raw = dict(sample, sample=label, apk=apk, flavor="demo")
            (series / (label + "-ungated.json")).write_text(json.dumps(raw))
            receipt = series / (label + "-accepted.json")
            receipt.write_text(json.dumps(dict(raw, verified=True, kind="hysteria2", resource="demo-hop")))
            packet_log = series / (label + "-timeline")
            lines = ["100000 ready pid=1", "105000 carrier out bytes=1200", *self.trace,
                     "142000 end complete drops=0 carrier_drops=0"]
            packet_log.write_text("\n".join(f"{int(l[:6]) + (click - 100) * 1000}{l[6:]}" for l in lines))
            sec, ms = divmod(click + 11, 1000)
            (series / (label + "-system")).write_text(
                f"{sec}.{ms:03d}432 GetAddrInfoHandler::run: {{0 0 4 0 10010 0}}\n")
            with origin.open("a") as stream:
                stream.write(f"GET /first-{label}?try=1 HTTP/1.1\n")

    def test_early_capture_covers_entire_request_without_drops_or_restarts(self):
        start = "100000 ready pid=5"
        end = "142000 end complete drops=0 carrier_drops=0"
        verify.verify_capture_window(self.sample, [start, *self.trace, end])
        for lines in ([start, *self.trace], [*self.trace, end], [start, start, end],
                      [start, end, end], ["101000 ready pid=5", end],
                      [start, end.replace("142000", "139999")],
                      [start, end.replace("complete", "timeout")],
                      [start, end.replace("drops=0", "drops=4")],
                      [start, end.replace("carrier_drops=0", "carrier_drops=2")]):
            with self.subTest(lines=lines), self.assertRaisesRegex(ValueError, "capture"):
                verify.verify_capture_window(self.sample, lines)

    def test_early_dns_requires_system_choice_and_actual_vpn_interface(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.write_series(root)
            series = root / "series"
            path = series / "first1-demo-system"
            original = path.read_text()
            for replacement in ("", original * 2, original.replace(" 4 ", " 5 "),
                                original.replace("10010", "10011"), original.replace("0.111", "0.711")):
                path.write_text(replacement)
                with self.subTest(value=replacement), self.assertRaisesRegex(ValueError, "system lookup"):
                    verify.verify_early_requests(root, "demo")
            raw = json.loads((series / "first1-demo-ungated.json").read_bytes())
            for change in (dict(networkEvents=[]), dict(vpnNumber="5"), dict(attemptTimes=[111, 115])):
                with self.assertRaises(ValueError):
                    verify.verify_early_network(dict(raw, **change), [original], "tun0")
            with self.assertRaises(ValueError):
                verify.verify_early_network(raw, [original], "tun1")

    def test_observer_may_finish_after_body_but_must_describe_the_same_network(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.write_series(root)
            series = root / "series"
            raw = json.loads((series / "first1-demo-ungated.json").read_bytes())
            events = raw["networkEvents"]
            system = (series / "first1-demo-system").read_text().splitlines()
            verify.verify_early_network(dict(raw, networkEvents=[dict(e, at=e["at"] + 100) for e in events]),
                                        system, "tun0")
            for bad in (events[1:], [dict(events[0], at=90), *events[1:]],
                        [*events, dict(kind="lost", at=118, network="4")],
                        [*events[:-1], dict(events[-1], dns=[""])]):
                with self.assertRaises(ValueError):
                    verify.verify_early_network(dict(raw, networkEvents=bad), system, "tun0")
            path = series / "first1-demo-timer.stdout"
            original = path.read_text()
            for field in ("appUid", "attemptTimes", "networkEvents", "vpnNumber"):
                path.write_text(original.replace(field, "omitted"))
                with self.assertRaisesRegex(ValueError, "device timer"):
                    verify.verify_early_requests(root, "demo")
            path.write_text(original)
            (series / "first1-demo-system").unlink()
            with self.assertRaisesRegex(ValueError, "missing early request observations"):
                verify.verify_early_requests(root, "demo")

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

    def test_retry_before_delivery_does_not_hide_a_later_dns_failure(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.write_series(root)
            series = root / "series"
            for suffix in ("-ungated.json", "-accepted.json"):
                path = series / ("first1-demo" + suffix)
                path.write_text(json.dumps(dict(json.loads(path.read_bytes()), tries=3, error="UnknownHostException")))
            timer = series / "first1-demo-timer.stdout"
            timer.write_text(timer.read_text().replace('"tries": 1', '"tries": 3')
                             .replace('"error": ""', '"error": "UnknownHostException"'))
            origin = series / "origin-requests.log"
            origin.write_text(origin.read_text().replace("first1-demo?try=1", "first1-demo?try=3"))
            path = series / "first4-demo-timeline"
            path.write_text(path.read_text().replace("tun0", "wlan0", 1))
            with self.assertRaisesRegex(ValueError, "single origin request on attempt 3.*first4-demo first request left the VPN"):
                verify.verify_early_requests(root, "demo")

    def test_single_lookup_can_stall_before_the_first_captured_packet(self):
        # One lookup, one complete in-tunnel exchange, one HTTP delivery.
        for delay in (4999, 5000):
            with self.subTest(delay=delay), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                self.sample.update(dns=self.sample["start"] + delay, first=delay + 25, done=delay + 35)
                self.write_series(root)
                for path in (root / "series").glob("*-timeline"):
                    lines = path.read_text().splitlines()
                    for index in range(2, len(lines)):
                        stamp, rest = lines[index].split(" ", 1)
                        lines[index] = f"{int(stamp) + (delay - 5) * 1000} {rest}"
                    path.write_text("\n".join(lines))
                if delay < 5000:
                    self.assertEqual(verify.verify_early_requests(root, "demo"), 4)
                    continue
                with self.assertRaises(ValueError) as rejected:
                    verify.verify_early_requests(root, "demo")
                self.assertEqual(str(rejected.exception), ", ".join(
                    f"first{i}-demo DNS waited 5000 ms" for i in range(1, 5)))

    def test_wrong_first_network_and_packet_failure_are_independent(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.write_series(root)
            series = root / "series"
            path = series / "first1-demo-system"
            original = path.read_text()
            # Resolver log lines can arrive out of timestamp order.
            path.write_text(original.replace(".111", ".113") + original.replace(" 4 ", " 5 "))
            trace = series / "first1-demo-timeline"
            trace.write_text(trace.read_text().replace("tun0", "wlan0", 1))
            with self.assertRaises(ValueError) as rejected:
                verify.verify_early_requests(root, "demo")
            message = str(rejected.exception)
            self.assertIn("first request left the VPN", message)
            self.assertIn("first system lookup selected another network", message)
            self.assertIn("repeated system lookup", message)
            self.assertNotIn("missing matching VPN link", message)

    def test_early_signing_replays_original_attempt_and_installed_package(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            small, large = root / "small", root / "large"
            for folder, offset, rules in [(small, 0, 2), (large, 1000, 119964)]:
                self.write_series(folder, offset)
                (folder / "series/large-demo-range.json").write_text(json.dumps(dict(rules=rules)))
            series = large / "series"
            old = series / "first1-demo-digest.stdout"
            installed = series / "first1-demo-apk-hash.stdout"
            installed.write_text(old.read_text())
            old.write_text(hashlib.sha256(b"previous").hexdigest())
            args = (root, "demo-commit", "demo", [small, large])
            record = release.early_evidence(*args)
            self.assertIn("series/first1-demo-timer.stdout", record["runs"]["large"])
            timer = series / "first1-demo-timer.stdout"
            for path, changed in [(installed, old.read_text()), (timer, timer.read_text().replace('"tries": 1', '"tries": 2')),
                                  (timer, timer.read_text().replace('"tries": 1', '"other": 1'))]:
                saved = path.read_text()
                path.write_text(changed)
                with self.subTest(change=changed), self.assertRaisesRegex(ValueError, "first1-demo"):
                    release.early_evidence(*args)
                path.write_text(saved)
            # Even when the app had the same digest before reinstalling it,
            # the observer must have read the package back after installation.
            old.write_text(installed.read_text())
            (series / "first1-demo-install.stdout").write_text("Success")
            installed.unlink()
            with self.assertRaisesRegex(ValueError, "missing installed APK"):
                release.early_evidence(*args)

    def test_signing_requires_startup_traffic_before_business_at_both_sizes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            small, large = root / "small", root / "large"
            for folder, offset, rules in [(small, 0, 2), (large, 3000, 119964)]:
                self.write_series(folder, offset, 20)
                (folder / "series/large-demo-range.json").write_text(json.dumps(dict(rules=rules)))

            def check():
                path = root / "early.json"
                record = release.early_evidence(root, "demo", "demo", [small, large])
                path.write_text(json.dumps(record))
                return release.check_early(root, "demo", dict(path=path.name, sha256=release.file_digest(path)))

            self.assertEqual(check(), hashlib.sha256(b"demo").hexdigest())
            for folder in (small, large):
                traces = {path: path.read_text() for path in (folder / "series").glob("*-timeline")}
                for case in ("absent", "before click", "incoming", "after SYN"):
                    for path, text in traces.items():
                        opening, first, rest = text.split("\n", 2)
                        stamp, payload = first.split(" ", 1)
                        packet = {
                            "absent": "",
                            "before click": f"1 {payload}",
                            "incoming": first.replace("out", "in"),
                            "after SYN": f"{int(stamp) + 13000} {payload}",
                        }[case]
                        path.write_text(opening + "\n" + packet + "\n" + rest)
                    with self.subTest(folder=folder.name, case=case), self.assertRaisesRegex(ValueError, "pre-SYN"):
                        check()
                for path, text in traces.items():
                    path.write_text(text)
            for path in (large / "series").glob("first20-demo-*"):
                path.unlink()
            with self.assertRaisesRegex(ValueError, "missing early request samples from origin"):
                check()
            log = large / "series/origin-requests.log"
            log.write_text("".join(log.read_text().splitlines(keepends=True)[:-1]))
            with self.assertRaisesRegex(ValueError, "at least 20"):
                check()

    def test_android_signing_rechecks_all_early_runs_even_if_marked_passed(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            small, large, repeat = (root / name for name in ("small", "large", "repeat"))
            for folder, offset, rules in [(small, 0, 2), (large, 3000, 119964), (repeat, 6000, 2)]:
                self.write_series(folder, offset, 20 if folder == large else 10)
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


class StartupTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.runs = [self.root / name for name in ("paired", "small", "large")]
        self.apk = hashlib.sha256(b"demo").hexdigest()
        self.plan = release.template("demo-commit", "android")
        self.row = self.plan["review"]["startup"]
        self.evidence = self.root / "startup.json"
        for directory, count in zip(self.runs, (119964, 2, 119964)):
            series = directory / "series"
            series.mkdir(parents=True)
            (directory / "demo.apk.sha").write_text(self.apk)
            (series / "large-demo-range.json").write_text(json.dumps(dict(rules=count)))
            self.time = count + (100 if directory == self.runs[0] else 0)
            if directory == self.runs[0]:
                self.report(series, "sizing-start", "large")
            for i in range(1, 5):
                if directory != self.runs[0]:
                    self.observe(series, f"coldTap{i}-demo", cold=True)
                    continue
                for size in (("large", "small") if i in (1, 4) else ("small", "large")):
                    label = f"volume{i}-{size}"
                    data = dict(size=count if size == "large" else 2, equal_selection=True,
                                content="sha256:" + hashlib.sha256(size.encode()).hexdigest(), app=self.apk)
                    (series / (label + "-size.json")).write_text(json.dumps(data))
                    self.observe(series, label)
                    self.report(series, label + "-end", size)
                    self.observe(series, "warm" + label)
                    self.report(series, "warm" + label + "-end", size)
                    (series / ("warm" + label + "-pid.json")).write_text('{"stable":true}')

    def report(self, series, label, size):
        values = dict(report=str(self.time), proc=[1], view=size,
                      selected={f"demo-{i}": "demo-policy" for i in range(4)})
        (series / (label + "-scoped.json")).write_text(json.dumps(values))

    def observe(self, series, label, cold=False):
        self.time += 10000
        sample = dict(t=self.time, cold=cold, launchToTap=100 if cold else -1, mode="on-ui",
                      tabletSwitch=not cold, x=12, y=35, vpn=40, ui=60, start=62, dns=65, request=66,
                      headers=70, first=73, done=82, tries=1, error="", bytes=262144, digest="demo")
        (series / (label + ("-apk-hash.stdout" if cold else "-digest.stdout"))).write_text(self.apk)
        if cold:
            (series / (label + "-no-process.stdout")).touch()
        timer = series / (label + "-timer.stdout")
        timer.write_text(f"INSTRUMENTATION_RESULT: sample={json.dumps(sample)}\nINSTRUMENTATION_CODE: -1\n")
        raw = dict(sample, sample=label, apk=self.apk, flavor="demo")
        (series / (label + "-ungated.json")).write_text(json.dumps(raw))
        accepted = dict(raw, verified=True, uid="demo", services=4, receiver="demo-exit", kind="hysteria2")
        (series / (label + "-accepted.json")).write_text(json.dumps(accepted))
        with (series / "origin-requests.log").open("a") as stream:
            stream.write(f"GET /first-{label}?try=1 HTTP/1.1\n")

    def seal(self):
        record = release.startup_evidence(self.root, self.plan["commit"], "demo", self.runs)
        self.evidence.write_text(json.dumps(record))
        self.row.update(outcome="passed", reason="demo", evidence=dict(
            path=self.evidence.name, sha256=release.file_digest(self.evidence)))

    def test_recompute_startup_instead_of_accepting_a_summary(self):
        self.seal()
        with self.assertRaisesRegex(ValueError, "unresolved client"):
            release.check(self.plan, self.plan["commit"], "android", self.root)
        timer = self.runs[0] / "series/volume1-large-timer.stdout"
        timer.write_text(timer.read_text().replace('"ui": 60', '"ui": 20'))
        with self.assertRaisesRegex(ValueError, "volume1-large"):
            release.check(self.plan, self.plan["commit"], "android", self.root)

    def test_switch_observation_and_response_must_come_from_original_timer(self):
        run = release.startup_run(self.runs[0], "demo", self.apk)
        self.assertEqual(len(run["click_ms"]), 16)
        self.assertEqual(run["click_ms"]["warmvolume1-small"],
                         dict(vpn=40, ui=60, start=62, dns=65, request=66, headers=70, first=73, done=82))
        for label in ("volume2-large", "warmvolume3-small"):
            for old, new in [('"tabletSwitch": true', '"tabletSwitch": false'), ('"x": 12', '"x": 0'),
                             ('"headers": 70', '"headers": 74'), ('"request": 66', '"request": 64')]:
                with self.subTest(label=label, change=new):
                    paths = [self.runs[0] / "series" / (label + suffix)
                             for suffix in ("-timer.stdout", "-ungated.json", "-accepted.json")]
                    saved = {path: path.read_text() for path in paths}
                    for path, text in saved.items():
                        path.write_text(text.replace(old, new))
                    with self.assertRaisesRegex(ValueError, label):
                        self.seal()
                    for path, text in saved.items():
                        path.write_text(text)

    def test_missing_cold_size_changed_apk_and_duplicate_delivery(self):
        with self.assertRaisesRegex(ValueError, "cold"):
            release.startup_evidence(self.root, self.plan["commit"], "demo", self.runs[:2])
        apk = self.runs[1] / "demo.apk.sha"
        apk.write_text(hashlib.sha256(b"demo-other").hexdigest())
        with self.assertRaisesRegex(ValueError, "APK"):
            self.seal()
        apk.write_text(self.apk)
        with (self.runs[0] / "series/origin-requests.log").open("a") as stream:
            stream.write("GET /first-warmvolume2-small?try=1 HTTP/1.1\n")
        with self.assertRaisesRegex(ValueError, "warmvolume2-small"):
            self.seal()

    def test_incomplete_pairs_and_mixed_app_measurements_are_rejected(self):
        series = self.runs[0] / "series"
        for label, value in (("volume4-large-digest.stdout", "demo-other"),
                             ("warmvolume1-large-pid.json", '{"stable":false}'),
                             ("volume3-large-end-scoped.json", (series / "volume1-large-end-scoped.json").read_text()),
                             ("volume1-small-size.json", (series / "volume1-large-size.json").read_text())):
            path = series / label
            original = path.read_text()
            path.write_text(value)
            with self.subTest(file=label), self.assertRaises(ValueError):
                self.seal()
            path.write_text(original)
        (series / "volume4-small-timer.stdout").unlink()
        with self.assertRaisesRegex(ValueError, "incomplete"):
            self.seal()

    def test_startup_and_first_request_must_cover_one_apk(self):
        self.seal()
        self.plan["review"]["early-request"]["outcome"] = "passed"
        with patch.object(release, "check_early", return_value="demo-other"), self.assertRaisesRegex(
                ValueError, "same APK"):
            release.check(self.plan, self.plan["commit"], "android", self.root)

    def test_repeated_slow_toggles_block_even_when_every_body_arrives(self):
        series = self.runs[0] / "series"
        for i in range(1, 5):
            label = f"volume{i}-large"
            for suffix in ("-timer.stdout", "-ungated.json", "-accepted.json"):
                path = series / (label + suffix)
                text = path.read_text()
                for key, ms in [("ui", 60), ("start", 62), ("dns", 65), ("request", 66),
                                ("headers", 70), ("first", 73), ("done", 82)]:
                    text = text.replace(f'"{key}": {ms}', f'"{key}": {ms + 4000}')
                path.write_text(text)
            self.seal()
            expected = "slow.*page.*large" if i > 2 else "unresolved client"
            with self.assertRaisesRegex(ValueError, expected):
                release.check(self.plan, self.plan["commit"], "android", self.root)


class AndroidUpgradeTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.baselines = [
            dict(version_name=name, version_code=code, sha256=hashlib.sha256(str(i).encode()).hexdigest())
            for i, (name, code) in enumerate([("0.5.76", 85), ("0.5.77", 86), ("0.5.77", 86), ("0.5.78", 87)])
        ]
        self.target = hashlib.sha256(b"demo-signed-apk").hexdigest()
        self.results = [dict(before_sha256=r["sha256"], after_sha256=self.target,
                             identity_preserved=True, configuration_preserved=True) for r in self.baselines]

    def link(self, name, value):
        file = self.root / name
        file.write_text(json.dumps(value))
        return dict(path=name, sha256=release.file_digest(file))

    def upgrades(self, results):
        links = [self.link(f"demo-run-{i}", result) for i, result in enumerate(results)]
        return self.link("demo-upgrades", dict(baselines=self.baselines, upgrades=links))

    def test_pending_android_costs_do_not_waive_upgrade_or_verification(self):
        plan = release.template("demo-commit", "android")
        ref = self.link("demo-report", {})
        for name, row in plan["review"].items():
            row.update(outcome="passed" if name in release.SCENARIOS else "retained", reason="demo", evidence=ref)
        plan["checks"] = dict.fromkeys(release.SUITES["android"], ref)
        plan["checks"]["native-race"] = self.link("demo-race", {"race": True})
        reports = self.root / "demo-unit"
        reports.mkdir()
        (reports / "TEST-demo.xml").write_text("<testsuite/>")
        plan["checks"]["android"] = dict(directory=reports.name,
            reports={"TEST-demo.xml": release.file_digest(reports / "TEST-demo.xml")})
        upgrade = plan["review"]["upgrade"]
        upgrade.update(outcome="pending", evidence=self.upgrades([]))

        def check(**kwargs):
            release.check(plan, "demo-commit", "android", self.root, **kwargs)

        with patch.object(release, "check_startup", return_value="demo-apk"), \
                patch.object(release, "check_early", return_value="demo-apk"), \
                patch.object(release, "android_version", return_value=("demo-next", 88)), \
                patch.object(release.subprocess, "run"):
            check(candidate=True)
            with patch.dict(upgrade, issue="https://github.com/Scisaga/loom/issues/1"):
                with self.assertRaisesRegex(ValueError, "upgrade"):
                    check(apk=self.target)
            for case in ("startup", "early-request", "rules", next(iter(release.requirements()))):
                row = plan["review"][case]
                row["outcome"] = "pending"
                with self.assertRaisesRegex(ValueError, "unresolved"):
                    check(candidate=True)
                row["issue"] = "https://github.com/Scisaga/loom/issues/1"
                check(candidate=True)
                self.assertEqual(row["outcome"], "pending")
                row["reason"] = ""
                with self.assertRaisesRegex(ValueError, "unresolved"):
                    check(candidate=True)
                row["reason"] = "demo"
            with patch.dict(plan["review"]["rules"], evidence=dict(path=ref["path"], sha256="0" * 64)):
                with self.assertRaisesRegex(ValueError, "evidence changed"):
                    check(candidate=True)
            with patch.object(release.subprocess, "run", side_effect=subprocess.CalledProcessError(1, "verify")):
                with self.assertRaises(subprocess.CalledProcessError):
                    check(candidate=True)
            upgrade.update(outcome="passed", evidence=self.upgrades(self.results))
            check(apk=self.target)
            with self.assertRaisesRegex(ValueError, "unresolved"):
                check(candidate=True)
            (self.root / "demo-run-1").write_text("changed")
            with self.assertRaisesRegex(ValueError, "evidence changed"):
                check(apk=self.target)

    def test_both_same_number_builds_and_one_exact_upgrade_target(self):
        def check(results, version=("demo-next", 88)):
            release.check_upgrades(self.root, self.upgrades(results), version, candidate=False, apk=self.target)

        check(self.results)
        for version in (("demo-next", 87), ("0.5.78", 88), ("", 88)):
            with self.assertRaises(ValueError):
                check(self.results, version)
        for change in (dict(before_sha256=self.results[1]["before_sha256"]), dict(after_sha256="a" * 64),
                       dict(identity_preserved=False), dict(configuration_preserved=False)):
            with self.assertRaises(ValueError):
                check([*self.results[:2], dict(self.results[2], **change), self.results[3]])
        with self.assertRaises(ValueError):
            check(self.results[:-1])
        self.baselines.pop(1)
        with self.assertRaisesRegex(ValueError, "missing delivered"):
            check(self.results)


class ReleaseTests(unittest.TestCase):
    def test_packager_can_import_the_reviewed_verifier_in_isolated_mode(self):
        plan = subprocess.check_output(
            [sys.executable, "-I", "-B", release.__file__, "plan", "android"], cwd=release.ROOT)
        self.assertEqual(json.loads(plan)["platform"], "android")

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
