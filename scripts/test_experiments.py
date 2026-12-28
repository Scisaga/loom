import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class ExperimentTests(unittest.TestCase):
    def test_detached_staged_and_untracked_round_trip(self):
        tool = Path(__file__).resolve().parent / "client-cost/experiments.py"
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / "repo"
            root.mkdir()

            def git(cwd, *args):
                return subprocess.check_output(["git", "-C", cwd, "-c", "user.name=demo", "-c",
                                                "user.email=demo@example.org", "-c", "commit.gpgsign=false",
                                                *args])

            def run(*args, success=True):
                result = subprocess.run([sys.executable, tool, *args], cwd=root, capture_output=True)
                self.assertEqual(result.returncode == 0, success, result.stderr)

            git(root, "init", "-q")
            (root / ".gitignore").write_text("/out/\n")
            (root / "a").write_text("base")
            git(root, "add", ".")
            git(root, "commit", "-qm", "base")
            src = root / "out/demo"
            git(root, "worktree", "add", "-q", "--detach", str(src))
            (src / "a").write_text("detached")
            git(src, "commit", "-qam", "detached")
            (src / "a").write_bytes(b"staged\0data")
            git(src, "add", "a")
            (src / "a").write_bytes(b"unstaged\0data")
            (src / "other name").write_text("untracked")
            archive = Path(folder) / "archive"
            run("archive", archive)
            digest = hashlib.sha256((archive / "manifest.json").read_bytes()).hexdigest()
            opts = (archive, "--sha256", digest, "--tree", "1")
            run("verify", *opts)
            target = Path(folder) / "restored"
            run("rerun", *opts, "--dest", target, "--command", "git", "status")
            for args in [("rev-parse", "HEAD"), ("ls-files", "--stage"), ("status", "--porcelain")]:
                self.assertEqual(git(src, *args), git(target / "source", *args))
            run("clean", *opts, success=False)
            (archive / "1/work").write_text("tampered")
            run("verify", *opts, success=False)
            self.assertEqual((src / "a").read_bytes(), b"unstaged\0data")
