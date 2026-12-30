#!/usr/bin/env python3
"""Require a source-specific review of retained client behavior before signing."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

# package-android uses Python's isolated mode. Only add the directory
# containing the reviewed verifier, never the caller's working directory.
HERE = Path(__file__).resolve().parent
if sys.flags.isolated:
    sys.path.insert(0, str(HERE))

from verify import device_timer, unique


ROOT = HERE.parents[1]
EVIDENCE = ROOT / "deploy/evidence"
SUITES = {
    "android": ("shared", "native", "native-race", "mobile", "android-native", "android-archive", "android", "instrumented"),
    "windows": ("shared", "native", "native-race", "windows"),
}
SCENARIOS = ("startup", "early-request", "rules", "revoke", "idle", "transfer", "playback",
             "recovery", "upgrade", "memory", "inbound", "service-policy")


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
        paths.extend(("mobile/loomcore", "cmd/loom"))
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
        suffixes = ("-ungated.json", "-accepted.json", "-timeline", "-timer.stdout", "-system",
                    "-install.stdout", "-apk-hash.stdout", "-digest.stdout")
        labels = set()
        for suffix in suffixes:
            for path in sorted(series.glob("first[0-9]*-" + candidate + suffix)):
                files.append(path)
                labels.add(path.name.removesuffix(suffix))
        if any(path.resolve(strict=True) != path or not path.is_file() for path in files):
            raise ValueError("expected original early request files")
        fields = apk.read_text().split(maxsplit=1)
        if not fields or not re.fullmatch(r"[a-f0-9]{64}", fields[0]):
            raise ValueError("invalid early request APK digest")
        for label in sorted(labels):
            raw = read(series / (label + "-ungated.json"))
            timer = device_timer(label, (series / (label + "-timer.stdout")).read_text(), raw)
            # A swap records the previous package in digest.stdout. Use the
            # post-install readback whenever the observer installed an APK.
            installed = series / (label + "-apk-hash.stdout")
            if not installed.exists() and not (series / (label + "-install.stdout")).exists():
                installed = series / (label + "-digest.stdout")
            if not installed.is_file():
                raise ValueError(f"{label} missing installed APK readback")
            if installed.read_text().split()[:1] != [fields[0]] or raw["apk"] != fields[0]:
                raise ValueError(f"{label} early measurements must use the same APK")
            if timer["mode"] != "early" or timer["bytes"] < 256 * 1024 or not timer["digest"]:
                raise ValueError(f"{label} inconsistent early workload")
        apks.add(fields[0])
        rules = read(scale)["rules"]
        if type(rules) is not int or rules < 1:
            raise ValueError("invalid early request rule count")
        sizes.add(rules)
        runs[name] = {str(path.relative_to(directory)): file_digest(path) for path in files}
        timers = [digest for filename, digest in runs[name].items() if filename.endswith("-timer.stdout")]
        if not timers or len(timers) != len(set(timers)) or samples.intersection(timers):
            raise ValueError("missing or reused early request sample")
        samples.update(timers)
    # The small fixture has just the two business rules. The full fixture
    # adds synthetic names without changing the selected service.
    if 2 not in sizes or max(sizes) < 119_964 or len(apks) != 1:
        raise ValueError("need small and large early request runs of the same APK")
    return dict(commit=commit, candidate=candidate, apk=apks.pop(), runs=runs)


def observed_hy2_start(series, candidate):
    """Replay only the selected sender's trace from the isolated workload."""
    for receipt in series.glob("first[0-9]*-" + candidate + "-accepted.json"):
        sample = read(receipt)
        if sample.get("kind") != "hysteria2" or not sample.get("resource"):
            continue
        first = None
        with (series / (sample["sample"] + "-timeline")).open() as lines:
            for line in lines:
                if match := re.fullmatch(r"(\d+) carrier out bytes=[1-9]\d*", line.strip()):
                    stamp = int(match[1])
                    if first is None and stamp >= sample["t"] * 1000:
                        first = stamp
                elif match := re.fullmatch(r"(\d+) tun\d+ syn fake[46]", line.strip()):
                    if first is not None and first < int(match[1]):
                        return True
                    break
    return False


def check_early(root, commit, evidence):
    record = read(check_file(root, evidence))
    directories = [root / name for name in record["runs"]]
    if record != early_evidence(root, commit, record["candidate"], directories):
        raise ValueError("early request inputs changed")
    failures = []
    samples = Counter()
    for directory in directories:
        result = subprocess.run(["python3", HERE / "verify.py", "android-early", directory,
                                 "--candidate", record["candidate"]], capture_output=True, text=True)
        if result.returncode:
            detail = result.stderr.strip().splitlines()
            failures.append(f"{directory.name}: {detail[-1] if detail else 'verification failed'}")
        else:
            rules = read(directory / "series/large-demo-range.json")["rules"]
            files = record["runs"][str(directory.relative_to(root))]
            samples[rules] += sum(path.endswith("-timer.stdout") for path in files)
    if failures:
        raise ValueError("early request verification failed for " + ", ".join(failures))
    # Check that the real startup path still reaches the optimization.
    # Do not impose a machine-dependent latency threshold on every request.
    prepared = {read(d / "series/large-demo-range.json")["rules"] for d in directories
                if observed_hy2_start(d / "series", record["candidate"])}
    if 2 not in prepared or max(prepared) < 119_964:
        raise ValueError("missing pre-SYN Hy2 startup traffic at small or large rule count")
    if samples[2] < 20 or sum(count for rules, count in samples.items() if rules >= 119_964) < 20:
        raise ValueError("need at least 20 early requests at each of the small and large rule counts")
    return record["apk"]


def startup_run(directory, candidate, apk):
    """Replay the observer's click times, independent of any edited summary."""
    files, timings, clicks = {}, {}, {}

    def original(name):
        path = directory / "series" / name
        if path.resolve(strict=True) != path or not path.is_file():
            raise ValueError(f"expected original startup file {name}")
        body = path.read_bytes()
        files[name] = hashlib.sha256(body).hexdigest()
        return body.decode()

    def data(name):
        return json.loads(original(name + ".json"), object_pairs_hook=unique)

    origin = original("origin-requests.log")
    previous = 0
    identities = set()

    def observe(label, case, size):
        nonlocal previous
        raw = data(label + "-ungated")
        accepted = data(label + "-accepted")
        row = device_timer(label, original(label + "-timer.stdout"), raw)
        cold = case == "cold"
        installed = original(label + ("-apk-hash.stdout" if cold else "-digest.stdout")).split()
        if cold and original(label + "-no-process.stdout").strip():
            raise ValueError(f"{label} application already running at cold launch")
        if (not installed or installed[0] != apk
                or raw["sample"] != label or raw["apk"] != apk or raw["flavor"] != candidate
                or any(accepted.get(k) != v for k, v in raw.items())
                or accepted["verified"] is not True or accepted["services"] != 4
                or row["mode"] != "on-ui" or row["cold"] is not cold
                or any(type(row.get(k)) is not int for k in ("launchToTap", "request", "headers"))
                or (row["launchToTap"] > 0) != cold or row["tries"] != 1 or row["error"] != ""
                or row["bytes"] < 256 * 1024 or not row["digest"]
                or row["t"] <= previous
                or not 0 < row["vpn"] <= row["ui"] <= row["start"] <= row["dns"] <= row["request"]
                or not row["request"] <= row["headers"] <= row["first"] <= row["done"]
                or re.findall(r"GET /first-" + re.escape(label) + r"(\?\S*)? ", origin) != ["?try=1"]):
            raise ValueError(f"{label} inconsistent startup timing, APK or delivery")
        # A phone button or a cold launch cannot stand in for a user toggling
        # an already open tablet page. Require the observer's original event.
        if not cold and (row.get("tabletSwitch") is not True or
                         any(type(row.get(k)) is not int or row[k] <= 0 for k in ("x", "y"))):
            raise ValueError(f"{label} missing tablet switch click")
        previous = row["t"] + row["done"]
        identities.add((accepted["uid"], accepted["receiver"], accepted["kind"], row["bytes"], row["digest"]))
        timings.setdefault(case + "-" + size, []).append(row["ui"])
        clicks[label] = {key: row[key] for key in ("vpn", "ui", "start", "dns", "request", "headers", "first", "done")}

    count = data("large-demo-range")["rules"]
    if type(count) is not int or (count != 2 and count < 119964):
        raise ValueError("unexpected startup rule count")
    series = directory / "series"
    paired = any(series.glob("*volume*-*.json"))
    pattern = "*volume*-" if paired else "coldTap[0-9]*-" + candidate + "-"
    members = list(series.glob(pattern + "timer.stdout"))
    group = 4 if paired else 1
    if len(members) < 4 * group or len(members) % group:
        raise ValueError("incomplete Android startup series")
    rounds = range(1, len(members) // group + 1)
    if paired:
        content = {}
        prior = data("sizing-start-scoped")
        last_size = "large"
        for index in rounds:
            # Alternate which size goes first without reinstalling the app.
            for size in (("large", "small") if index % 4 in (1, 0) else ("small", "large")):
                label = f"volume{index}-{size}"
                meta = data(label + "-size")
                if (meta["size"] != (count if size == "large" else 2) or count < 119964
                        or meta["app"] != apk or meta["equal_selection"] is not True
                        or not re.fullmatch(r"sha256:[a-f0-9]{64}", meta["content"])
                        or content.setdefault(size, meta["content"]) != meta["content"]
                        or data("warm" + label + "-pid")["stable"] is not True):
                    raise ValueError(f"{label} invalid paired startup inputs")
                page = data(label + "-end-scoped")
                warm = data("warm" + label + "-end-scoped")
                if (not prior["selected"] == page["selected"] == warm["selected"]
                        or len(page["selected"]) != 4 or page["proc"] != warm["proc"]
                        or not int(prior["report"]) < int(page["report"]) < int(warm["report"])
                        or (page["view"] == prior["view"]) != (size == last_size)
                        or warm["view"] != page["view"]):
                    raise ValueError(f"{label} unconfirmed startup selection or changed process")
                prior, last_size = warm, size
                observe(label, "page", size)
                observe("warm" + label, "warm", size)
        if content["small"] == content["large"]:
            raise ValueError("same rules for both startup sizes")
    else:
        for index in rounds:
            observe(f"coldTap{index}-{candidate}", "cold", "small" if count == 2 else "large")
    for suffix in ("timer.stdout", "ungated.json", "accepted.json"):
        if any(path.name not in files for path in series.glob(pattern + suffix)):
            raise ValueError("unreviewed startup samples")
    if len(identities) != 1:
        raise ValueError("startup app, workload or exit changed")
    return dict(files=files, ui_ms=timings, click_ms=clicks)


def check_startup_times(name, run):
    for case, values in run["ui_ms"].items():
        if sum(ms > 3000 for ms in values) > len(values) // 2:
            raise ValueError(f"repeated slow Android startup in {name} {case}: {values} ms")


def startup_evidence(root, commit, candidate, directories):
    if not isinstance(candidate, str) or not re.fullmatch(r"[a-zA-Z0-9_-]+", candidate):
        raise ValueError("invalid startup candidate")
    runs, cases, samples = {}, set(), set()
    apk = None
    for directory in directories:
        source = directory / (candidate + ".apk.sha")
        if (not directory.is_relative_to(root) or directory == root or source.resolve(strict=True) != source
                or not source.is_file() or str(directory.relative_to(root)) in runs):
            raise ValueError("expected distinct private startup directories")
        fields = source.read_text().split()
        if not fields or not re.fullmatch("[a-f0-9]{64}", fields[0]) or apk not in (None, fields[0]):
            raise ValueError("startup runs must use the same APK")
        apk = fields[0]
        run = startup_run(directory, candidate, apk)
        runs[str(directory.relative_to(root))] = run
        cases.update(run["ui_ms"])
        for name, digest in run["files"].items():
            if name.endswith("-timer.stdout"):
                if digest in samples:
                    raise ValueError("reused startup sample")
                samples.add(digest)
    if cases != {case + "-" + size for case in ("page", "warm", "cold") for size in ("small", "large")}:
        raise ValueError("need paired page, warm and cold startup at both sizes")
    return dict(commit=commit, candidate=candidate, apk=apk, runs=runs)


def check_startup(root, commit, evidence):
    record = read(check_file(root, evidence))
    directories = [root / name for name in record["runs"]]
    if record != startup_evidence(root, commit, record["candidate"], directories):
        raise ValueError("startup inputs changed")
    for name, run in record["runs"].items():
        check_startup_times(name, run)
    return record["apk"]


def android_version():
    app = (ROOT / "clients/android/app/build.gradle.kts").read_text()
    name, = re.findall(r'(?m)^\s*versionName\s*=\s*"([^"]+)"\s*$', app)
    code, = re.findall(r"(?m)^\s*versionCode\s*=\s*([0-9]+)\s*$", app)
    return name, int(code)


def check_upgrades(root, evidence, version, *, candidate, apk=None):
    """The two delivered builds with code 86 are distinct upgrade paths."""
    record = read(check_file(root, evidence))
    if (not isinstance(record["baselines"], list) or not isinstance(record["upgrades"], list)
            or not isinstance(version[0], str) or not version[0] or not 0 < version[1] <= 2147483647):
        raise ValueError("invalid Android upgrade evidence or release version")
    builds, versions = set(), Counter()
    for item in record["baselines"]:
        name, code, digest = item["version_name"], item["version_code"], item["sha256"]
        if (type(code) is not int or not 0 < code < version[1] or not isinstance(name, str) or not name or name == version[0]
                or not re.fullmatch("[0-9a-f]{64}", digest) or digest in builds):
            raise ValueError("invalid or repeated Android baseline, version name or version code")
        builds.add(digest)
        versions[name, code] += 1
    required = Counter({("0.5.76", 85): 1, ("0.5.77", 86): 2, ("0.5.78", 87): 1})
    if required - versions:
        raise ValueError("missing delivered Android upgrade baselines")
    if candidate:
        if record["upgrades"] or apk is not None:
            raise ValueError("do not sign another APK after upgrade testing")
        return
    if not apk or not re.fullmatch("[0-9a-f]{64}", apk) or apk in builds:
        raise ValueError("expected the exact new signed Android APK")
    for link in record["upgrades"]:
        result = read(check_file(root, link))
        before = result["before_sha256"]
        if (before not in builds or result["after_sha256"] != apk
                or result["identity_preserved"] is not True or result["configuration_preserved"] is not True):
            raise ValueError("invalid Android upgrade source, target, identity or configuration")
        builds.remove(before)
    if builds:
        raise ValueError("missing Android upgrade results")


def check_review(review, root, *, candidate):
    """Keep measurements separate from the ability to sign an Android upgrade."""
    rows = review["review"]
    android = review["platform"] == "android"
    required = set(requirements())
    if missing := required.difference(rows):
        raise ValueError(f"missing review entries: {sorted(missing)}")
    if rows.keys() - required:
        raise ValueError("unknown review entries")

    if android:
        # A claimed success must still reproduce from the original observations.
        apks = {check(root, review["commit"], rows[name]["evidence"])
                for name, check in (("startup", check_startup), ("early-request", check_early))
                if rows[name]["outcome"] == "passed"}
        if len(apks) > 1:
            raise ValueError("startup and early requests must use the same APK")

    unresolved = []
    for name, row in rows.items():
        allowed = {"passed"} if name in SCENARIOS else {"retained", "reimplemented", "retired", "unaffected"}
        if android and name == "upgrade":
            allowed = {"pending"} if candidate else {"passed"}
        elif android and re.fullmatch(r"https://github\.com/Scisaga/loom/issues/[1-9][0-9]*", row.get("issue", "")):
            # Tracked work stays pending. This never waives a required test or upgrade.
            allowed.add("pending")
        if row["outcome"] not in allowed or not row["reason"].strip():
            unresolved.append(name)
    if unresolved:
        cases = [name for name in unresolved if name in SCENARIOS]
        raise ValueError(f"unresolved client regressions or unverified cases: {len(unresolved) - len(cases)} "
                         f"historical changes, {len(cases)} scenarios ({', '.join(cases)})")
    for row in rows.values():
        check_file(root, row["evidence"])


def check(review, commit, platform, root, *, candidate=False, apk=None):
    if (review["commit"], review["platform"]) != (commit, platform):
        raise ValueError("review does not cover this candidate")
    if candidate and platform != "android":
        raise ValueError("only Android requires a local candidate for signed upgrades")
    check_review(review, root, candidate=candidate)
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
        subprocess.run(["python3", HERE / "verify.py", suite.removesuffix("-race"), path],
                       check=True, stdout=sys.stderr)
    if checks["native"]["sha256"] == checks["native-race"]["sha256"]:
        raise ValueError("native and race reports must be separate runs")
    if platform == "android":
        check_upgrades(root, review["review"]["upgrade"]["evidence"], android_version(), candidate=candidate, apk=apk)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("plan", "preflight", "check", "early", "startup"))
    parser.add_argument("platform", choices=tuple(SUITES))
    parser.add_argument("--candidate", help="tested Android APK label")
    parser.add_argument("--runs", nargs="+", type=Path, help="original Android run directories")
    args = parser.parse_args()
    if args.action in ("early", "startup"):
        if args.platform != "android" or not args.runs or not args.candidate:
            parser.error(f"{args.action} requires android, --candidate and --runs")
    elif args.runs is not None or args.candidate is not None:
        parser.error("--runs and --candidate are only valid for early or startup")
    if args.action == "preflight" and args.platform != "android":
        parser.error("preflight is for Android candidate signing only")
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    if args.action == "plan":
        print(json.dumps(template(head, args.platform), indent=2))
        return
    path = EVIDENCE / "client-efficiency" / head / (args.platform + ".json")
    try:
        if args.action in ("early", "startup"):
            collect = startup_evidence if args.action == "startup" else early_evidence
            print(json.dumps(collect(EVIDENCE.resolve(strict=True), head, args.candidate,
                                     [p.absolute() for p in args.runs]), indent=2))
            return
        clean_inputs(head, args.platform)
        candidate = args.action == "preflight"
        apk = None
        if args.platform == "android":
            signed = path.parent / "candidate/loom-android.apk"
            if candidate and signed.parent.exists():
                raise ValueError("a candidate directory already exists for this commit")
            if not candidate and signed.is_file() and signed.resolve() == signed:
                apk = file_digest(signed)
        check(read(path), head, args.platform, EVIDENCE.resolve(strict=True), candidate=candidate, apk=apk)
        if subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip() != head:
            raise ValueError("candidate changed during verification")
        if args.platform == "android":
            if candidate:
                print(head)
            else:
                # package-android compares this with the actual APK in memory.
                print(head, *android_version(), apk)
    except (TypeError, KeyError, ValueError, OSError, subprocess.CalledProcessError) as exc:
        parser.error(f"signing blocked: {exc}")


if __name__ == "__main__":
    main()
