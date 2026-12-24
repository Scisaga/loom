import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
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
verify = load("verify")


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
            self.assertEqual(verify.verify_go("demo", [event("TestWait"), event()]), 1)
            for events in ([event("TestWait")], [event("TestWait", "skip"), event()],
                           [event("TestWait", package="another"), event()],
                           [event("TestWait"), event("TestFailure", "fail"), event()]):
                with self.assertRaises(ValueError):
                    verify.verify_go("demo", events)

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
