#!/usr/bin/env python3
"""Require a source-specific review of retained client behavior before signing."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
EVIDENCE = ROOT / "deploy/evidence"
SUITES = {
    "android": ("shared", "native", "native-race", "mobile", "android-native", "android", "instrumented"),
    "windows": ("shared", "native", "native-race", "windows"),
}
SCENARIOS = ("startup", "early-request", "rules", "revoke", "idle", "transfer", "playback",
             "recovery", "upgrade", "memory", "inbound", "service-policy")


def unique(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError(f"duplicate review key {key}")
        result[key] = value
    return result


def read(path):
    return json.loads(path.read_bytes(), object_pairs_hook=unique)


def requirements():
    historical = [commit for rows in read(HERE / "history.json").values() for commit in rows]
    if not historical or len(set(historical)) != len(historical) or any(
            not re.fullmatch("[a-f0-9]{40}", name) for name in historical):
        raise ValueError("invalid history coverage")
    return (*historical, *SCENARIOS)


def template(commit, platform):
    return dict(commit=commit, platform=platform, checks={suite: {} for suite in SUITES[platform]},
                review={key: dict(outcome="pending", reason="", evidence={}) for key in requirements()})


def file_digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def clean_inputs(commit, platform):
    # Sign exactly the reviewed client and the tools enforcing that review.
    paths = ["internal", "protocol", "go.mod", "go.sum", "go.work", "go.work.sum",
             "third_party", "scripts", "clients/" + platform]
    if platform == "android":
        paths.append("mobile/loomcore")
    else:
        paths.extend(("cmd", "assets"))
    tracked = subprocess.check_output(["git", "diff", "--name-only", "-z", commit, "--", *paths], cwd=ROOT)
    extra = subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard", "-z", "--", *paths], cwd=ROOT)
    if tracked or extra:
        raise ValueError("client build or review inputs differ from the reviewed commit")


def check_file(root, link):
    name = link["path"]
    path = (root / name).resolve(strict=True)
    if Path(name).is_absolute() or path != root / name or not path.is_relative_to(root) or not path.is_file() or not path.stat().st_size:
        raise ValueError("expected a nonempty private evidence file")
    if file_digest(path) != link["sha256"]:
        raise ValueError(f"evidence changed: {name}")
    return path


def early_evidence(root, commit, candidate, directories):
    """Pin the raw inputs consumed by android-early, including failed repeats."""
    if not isinstance(candidate, str) or not re.fullmatch(r"[a-zA-Z0-9_-]+", candidate):
        raise ValueError("invalid early request candidate")
    runs, apks, sizes, samples = {}, set(), set(), set()
    for directory in directories:
        if (directory.resolve(strict=True) != directory or not directory.is_relative_to(root)
                or directory == root or not directory.is_dir()):
            raise ValueError("expected a private early request directory")
        name = str(directory.relative_to(root))
        if name in runs:
            raise ValueError("duplicate early request directory")
        apk = directory / (candidate + ".apk.sha")
        series = directory / "series"
        scale = series / "large-demo-range.json"
        files = [apk, scale, series / "origin-requests.log"]
        for suffix in ("-ungated.json", "-accepted.json", "-timeline"):
            files.extend(sorted(series.glob("first[0-9]*-" + candidate + suffix)))
        if any(path.resolve(strict=True) != path or not path.is_file() for path in files):
            raise ValueError("expected original early request files")
        fields = apk.read_text().split(maxsplit=1)
        if not fields or not re.fullmatch(r"[a-f0-9]{64}", fields[0]):
            raise ValueError("invalid early request APK digest")
        apks.add(fields[0])
        rules = read(scale)["rules"]
        if type(rules) is not int or rules < 1:
            raise ValueError("invalid early request rule count")
        sizes.add(rules)
        runs[name] = {str(path.relative_to(directory)): file_digest(path) for path in files}
        raw = {digest for filename, digest in runs[name].items() if filename.endswith("-ungated.json")}
        if not raw or samples.intersection(raw):
            raise ValueError("missing or reused early request sample")
        samples.update(raw)
    # The small fixture has just the two business rules. The full fixture
    # adds synthetic names without changing the selected service.
    if 2 not in sizes or max(sizes) < 119_964 or len(apks) != 1:
        raise ValueError("need small and large early request runs of the same APK")
    return dict(commit=commit, candidate=candidate, apk=apks.pop(), runs=runs)


def check_early(root, commit, evidence):
    record = read(check_file(root, evidence))
    directories = [root / name for name in record["runs"]]
    if record != early_evidence(root, commit, record["candidate"], directories):
        raise ValueError("early request inputs changed")
    failures = []
    for directory in directories:
        result = subprocess.run(["python3", HERE / "verify.py", "android-early", directory,
                                 "--candidate", record["candidate"]], capture_output=True, text=True)
        if result.returncode:
            detail = result.stderr.strip().splitlines()
            failures.append(f"{directory.name}: {detail[-1] if detail else 'verification failed'}")
    if failures:
        raise ValueError("early request verification failed for " + ", ".join(failures))


def check(review, commit, platform, root):
    if (review["commit"], review["platform"]) != (commit, platform):
        raise ValueError("review does not cover this candidate")
    rows = review["review"]
    required = set(requirements())
    if missing := required.difference(rows):
        raise ValueError(f"missing review entries: {sorted(missing)}")
    if platform == "android" and rows["early-request"]["outcome"] == "passed":
        check_early(root, commit, rows["early-request"]["evidence"])
    unresolved = []
    for name, row in rows.items():
        allowed = {"passed"} if name in SCENARIOS else {"retained", "reimplemented", "retired", "unaffected"}
        if row["outcome"] not in allowed or not row["reason"].strip():
            unresolved.append(name)
    if unresolved:
        raise ValueError(f"unresolved client regressions or unverified cases: {unresolved}")
    for row in rows.values():
        check_file(root, row["evidence"])
    checks = review["checks"]
    if set(checks) != set(SUITES[platform]):
        raise ValueError("missing required client test reports")
    for suite, entry in checks.items():
        if suite == "android":
            directory = root / entry["directory"]
            if (Path(entry["directory"]).is_absolute() or not directory.is_relative_to(root)
                    or directory.resolve(strict=True) != directory):
                raise ValueError("expected a private Android report directory")
            files = {p.name: file_digest(p) for p in directory.glob("TEST-*.xml") if p.is_file() and not p.is_symlink()}
            if not files or files != entry["reports"] or len(files) != len(list(directory.glob("TEST-*.xml"))):
                raise ValueError("Android result directory changed")
            path = directory
        else:
            path = check_file(root, entry)
        subprocess.run(["python3", HERE / "verify.py", suite.removesuffix("-race"), path], check=True)
    if checks["native"]["sha256"] == checks["native-race"]["sha256"]:
        raise ValueError("native and race reports must be separate runs")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("plan", "check", "early"))
    parser.add_argument("platform", choices=tuple(SUITES))
    parser.add_argument("--candidate", help="APK label for the Android early request evidence")
    parser.add_argument("--runs", nargs="+", type=Path, help="original Android run directories")
    args = parser.parse_args()
    if args.action == "early":
        if args.platform != "android" or not args.runs or not args.candidate:
            parser.error("early requires android, --candidate and --runs")
    elif args.runs is not None or args.candidate is not None:
        parser.error("--runs and --candidate are only valid for early")
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    if args.action == "plan":
        print(json.dumps(template(head, args.platform), indent=2))
        return
    path = EVIDENCE / "client-efficiency" / head / (args.platform + ".json")
    try:
        if args.action == "early":
            print(json.dumps(early_evidence(EVIDENCE.resolve(strict=True), head, args.candidate,
                                            [p.absolute() for p in args.runs]), indent=2))
            return
        clean_inputs(head, args.platform)
        check(read(path), head, args.platform, EVIDENCE.resolve(strict=True))
        if subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip() != head:
            raise ValueError("candidate changed during verification")
    except (TypeError, KeyError, ValueError, OSError, subprocess.CalledProcessError) as exc:
        parser.error(f"signing blocked: {exc}")


if __name__ == "__main__":
    main()
