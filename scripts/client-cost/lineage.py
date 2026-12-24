#!/usr/bin/env python3
"""Compare committed client inputs and replay historical changes without a checkout."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[2]


def git(*args, allow_conflict=False):
    result = subprocess.run(["git", *args], cwd=ROOT, stdout=subprocess.PIPE)
    if result.returncode and not (allow_conflict and result.returncode == 1):
        result.check_returncode()
    return result.stdout.decode("utf-8", "surrogateescape").rstrip("\n")


def commit(ref):
    return git("rev-parse", "--verify", "--end-of-options", ref + "^{commit}")


def snapshot(revision):
    def field(text, key):
        match = re.search(r'(?m)^\s*(?:const )?' + key + r'\s*=\s*"?([^"\s]+)', text)
        return match[1] if match else None

    app = git("show", revision + ":clients/android/app/build.gradle.kts")
    versions = git("show", revision + ":internal/clientcomponent/package.go")
    return dict(commit=revision, tree=git("rev-parse", revision + "^{tree}"),
                android=field(app, "versionName"), code=field(app, "versionCode"),
                mobile=field(versions, "AndroidDataPlaneVersion"),
                desktop=field(versions, "DataPlaneVersion"),
                linux=field(versions, "LinuxDataPlaneVersion"))


def replay(revision, target):
    # A first-parent diff includes the result of conflict resolution in a merge.
    # Never update the index, worktree or a branch. A clean replay is a source
    # comparison only. It cannot certify behavior or an installed binary.
    merged = git("merge-tree", "--write-tree", "--no-messages", "--name-only", "-z",
                 "--merge-base=" + revision + "^1", target["commit"], revision,
                 allow_conflict=True)
    tree, *conflicts = merged.rstrip("\0").split("\0")
    if not re.fullmatch(r"[0-9a-f]{40,64}", tree):
        raise ValueError("missing comparison tree")
    def changes(base, head):
        paths = git("diff", "--name-only", "--no-renames", "-z", base, head)
        return set(paths.rstrip("\0").split("\0")) if paths else set()

    touched = changes(revision + "^1", revision)
    residual = changes(target["tree"], tree)
    # Keep clean files from an otherwise conflicting commit visible. A rename
    # on the target may introduce a conflict path outside the original diff.
    return dict(commit=revision, subject=git("show", "-s", "--format=%s", revision),
                conflict=sorted(conflicts), delta=sorted(residual.difference(conflicts)),
                no_delta=sorted(touched.difference(residual, conflicts)))


def compare(baseline, candidate, since=None):
    a, b = commit(baseline), commit(candidate)
    common = git("merge-base", a, b)
    start = commit(since) if since else common
    if git("merge-base", start, a) != start:
        raise ValueError("history start must be an ancestor of the baseline")
    target = snapshot(b)
    history = git("rev-list", "--reverse", "--first-parent", start + ".." + a)
    rows = [replay(ref, target) for ref in history.splitlines()]
    changed = git("diff", "--name-only", "-z", a, b)
    return dict(baseline=snapshot(a), candidate=target, merge_base=common, since=start,
                baseline_is_ancestor=a == common,
                changed=changed.rstrip("\0").split("\0") if changed else [],
                files_by_replay={key: sum(len(row[key]) for row in rows)
                                 for key in ("conflict", "delta", "no_delta")}, history=rows)


def check_retained(revision, manifest):
    """Read only blobs from the candidate, including when the checkout is dirty."""
    files = {}
    for line in manifest.read_text().splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
        if not match or match[2] in files or match[2].startswith("/") or ".." in match[2].split("/"):
            raise ValueError(f"invalid file list in {manifest}")
        files[match[2]] = match[1]
    if not files:
        raise ValueError(f"empty file list in {manifest}")
    changes = {"identical": [], "changed": [], "missing": []}
    for name, digest in files.items():
        entry = git("--literal-pathspecs", "ls-tree", revision, "--", name)
        if not entry or not entry.startswith(("100644 blob ", "100755 blob ")):
            changes["missing"].append(name)
            continue
        data = subprocess.check_output(["git", "cat-file", "blob", entry.split()[2]], cwd=ROOT)
        state = "identical" if hashlib.sha256(data).hexdigest() == digest else "changed"
        changes[state].append(name)
    return changes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", help="previously evaluated or distributed revision")
    parser.add_argument("candidate", nargs="?", default="HEAD")
    parser.add_argument("--since", help="exclusive history start, including for a linear upgrade")
    parser.add_argument("--control", help="source of the independently verified running control")
    parser.add_argument("--receiver", help="source of the independently verified receiving data plane")
    parser.add_argument("--retained", type=Path, nargs="+", default=[],
                        help="SHA-256 file lists retained with earlier measurements")
    args = parser.parse_args()
    result = compare(args.baseline, args.candidate, args.since)
    for role in ("control", "receiver"):
        ref = getattr(args, role)
        result[role] = commit(ref) if ref else None
    result["retained"] = {str(path): check_retained(result["candidate"]["commit"], path)
                          for path in args.retained}
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
