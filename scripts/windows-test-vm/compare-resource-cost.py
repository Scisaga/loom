"""Compare preordered, paired Windows VM measurements from protected evidence."""

import argparse
from bisect import bisect_right
from datetime import datetime
import json
import math
from pathlib import Path
from statistics import median


def read(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def lines(path):
    with path.open(encoding="utf-8-sig") as source:
        return [json.loads(line) for line in source if line.strip()]


def utc_ns(timestamp):
    return round(datetime.fromisoformat(timestamp).timestamp() * 1e9)


def check(condition, message):
    if not condition:
        raise ValueError(message)


def local_name(name):
    return isinstance(name, str) and name not in ("", ".", "..") and Path(name).name == name


def host_times(guest, before, after):
    span = after["guest_ns"] - before["guest_ns"]
    check(span > 0 and after["host_mid_ns"] > before["host_mid_ns"], "clock ran backward")
    mapped = []
    for t in guest:
        check(before["guest_ns"] <= t <= after["guest_ns"], "guest sample outside clock anchors")
        fraction = (t - before["guest_ns"]) / span
        mapped.append(before["host_mid_ns"] + round(fraction * (after["host_mid_ns"] - before["host_mid_ns"])))
    return mapped


def boots_for_pairs(directory, runs, coordinates):
    current = coordinates["guest_boot_event"]
    pairs = list(dict.fromkeys((r["kind"], r["block"]) for r in runs))
    source = directory / "measurement-boot-changes.json"
    changes = {}
    for change in read(source) if source.is_file() else ():
        pair = (change["first_kind"], change["first_block"])
        name = change["system_observation"]
        check(pair in pairs and pair not in changes and local_name(name), "ambiguous guest boot boundary")
        observed = read(directory / name)
        check(observed["latest"] == change["boot_event_id"] and observed["release"] == coordinates["guest"]["version"]
              and observed["revision"] == coordinates["guest"]["revision"], "boot observation or OS build differs")
        changes[pair] = change
    result = {}
    for pair in pairs:
        if pair in changes:
            change = changes[pair]
            check(change["previous_boot_event_id"] == current and change["boot_event_id"] != current, "guest boot chain differs")
            current = change["boot_event_id"]
        result[pair] = current
    return result


def same_guest_boot(directory, coordinates, boot):
    system = read(directory / "operating-system.json")
    check(all(system[k] == coordinates["guest"][k] for k in ("version", "revision")), "guest OS build differs")
    if "boot_event_id" in system:
        check(system["boot_event_id"] == boot, "guest boot event differs")
        return
    # WMI LastBootUpTime can shift slightly after a clock adjustment. For a
    # capture with no event ID, bracket both clocks with the immutable boot log.
    history = read(directory.parent / "guest-boot-events.json")
    events = sorted((utc_ns(row["utc"]), row["id"]) for row in history["events"])
    for anchor in ("before", "after"):
        t = read(directory / ("clock-" + anchor + ".json"))["guest_ns"]
        prior = [record for when, record in events if when <= t]
        check(prior and prior[-1] == boot and t <= utc_ns(history["as_of"]), "guest boot history does not cover the sample")


def host_window(rows, times, start, end):
    check(times and times[0] <= start < end <= times[-1], "host samples do not bracket the guest window")
    energy = vm = host = 0.0
    for i in range(max(0, bisect_right(times, start) - 1), bisect_right(times, end)):
        if times[i] >= end:
            break
        a, b = rows[i], rows[i + 1]
        width = b["utc_ns"] - a["utc_ns"]
        elapsed = b["monotonic_ns"] - a["monotonic_ns"]
        check(0 < elapsed <= 10e9 and width > 0 and abs(width - elapsed) <= 0.25e9, "host clock jump or sampling gap")
        fraction = (min(end, times[i + 1]) - max(start, times[i])) / width
        limits = a["range_uj"]
        check(limits and limits == b["range_uj"] and limits.keys() == a["energy_uj"].keys() == b["energy_uj"].keys(),
              "RAPL package set or range changed")
        for pkg, limit in limits.items():
            old, new = a["energy_uj"][pkg], b["energy_uj"][pkg]
            check(0 <= old < limit and 0 <= new < limit, "RAPL counter outside its range")
            if new < old:
                check(old > 0.9 * limit and new < 0.1 * limit, "ambiguous RAPL reset")
            energy += ((new - old) % limit) / 1e6 * fraction
        ticks = b["host_busy_ticks"] - a["host_busy_ticks"]
        cgroup = b["vm_cpu_usec"] - a["vm_cpu_usec"]
        check(ticks >= 0 and cgroup >= 0 and a["ticks_per_second"] == b["ticks_per_second"], "host CPU counter reset")
        vm += cgroup / 1e6 * fraction
        host += ticks / a["ticks_per_second"] * fraction
    return {"host_package_joules": energy, "host_package_mean_watts": energy / ((end - start) / 1e9),
            "vm_cgroup_core_seconds": vm, "other_host_core_seconds_estimate": host - vm}


def phase_window(directory, phase, fixture, seconds):
    rows = lines(directory / (phase + ".jsonl"))
    check(len(rows) >= 2, "no full process interval")
    elapsed = rows[-1]["elapsed_seconds"] - rows[0]["elapsed_seconds"]
    check(seconds - 1 <= elapsed <= seconds + 6, "incomplete process window")
    owners = {"gui", "broker", "sampler"}
    connected = phase != "disconnected"
    if connected:
        owners.add("data-plane")
        for when in ("before", "after"):
            proof = read(directory / f"{phase}-{when}.json")
            routes = proof["route"]
            check(proof["reported"] and len(routes) == 1, "missing unique running route")
            route = routes[0]
            check(route["scope"] == "internet:" + fixture["ServiceID"] and route["policy_id"] == fixture["PolicyID"]
                  and route["final_exit"] == fixture["FinalExit"] and route["candidate_id"], "service/policy/exit changed")
        first = read(directory / f"{phase}-before.json")
        check(first["runtime_digest"] == proof["runtime_digest"] and first["network_generation"] == proof["network_generation"],
              "runtime view or network generation changed")
        control = read(directory.parent / f"control-{directory.name}-{phase}.json")
        device = control["device"]
        signed = device["evidence"]
        check(device["id"] == fixture["DeviceID"] and device["authorized"] and device["runtime_state"] == "running"
              and signed["view_digest"] == first["runtime_digest"] and signed["network_generation"] == first["network_generation"]
              and signed["enabled_internet_service_ids"] == [fixture["ServiceID"]]
              and signed["service_policy_ids"].get(fixture["ServiceID"]) == fixture["PolicyID"],
              "control did not confirm the measured route")
        selected = [path for path in control["paths"] if path.get("selected")]
        check(len(selected) == 1 and selected[0]["final_exit"] == fixture["FinalExit"]
              and selected[0]["policy_id"] == fixture["PolicyID"], "control did not confirm the fixed exit")
    window = read(directory / f"{phase}-window.json")
    check(window["visible"] == (phase == "visible") and window["connected"] == connected
          and window["binary"] == fixture["BinarySHA"] and window["native_bundle"] == fixture["DataPlaneSHA"], "wrong window or build")
    samples = []
    memory = []
    previous = -1.0
    for row in rows:
        ts = row["elapsed_seconds"]
        check(ts > previous and (previous < 0 or ts - previous < 12), "missing or out-of-order guest sample")
        previous = ts
        processes = {p["label"]: p for p in row["processes"]}
        check(len(processes) == len(row["processes"]) and set(processes) == owners, "process set changed")
        for label, proc in processes.items():
            if samples:
                prev = samples[-1][label]
                check((proc["process_id"], proc["start_utc_ticks"]) == (prev["process_id"], prev["start_utc_ticks"])
                      and proc["cpu_seconds"] >= prev["cpu_seconds"], "process replaced or CPU counter reset")
        samples.append(processes)
        memory.append(sum(proc["private_working_set_bytes"] for label, proc in processes.items() if label != "sampler"))
    product = sorted(owners - {"sampler"})
    def difference(label, key):
        return samples[-1][label][key] - samples[0][label][key]
    roles = {k: difference(k, "cpu_seconds") * 60 / elapsed for k in sorted(owners)}
    system_delta = {part: rows[-1][part] - rows[0][part]
                    for part in ("system_kernel_100ns", "system_user_100ns", "system_idle_100ns")}
    busy = system_delta["system_kernel_100ns"] + system_delta["system_user_100ns"] - system_delta["system_idle_100ns"]
    check(busy >= 0 and min(system_delta.values()) >= 0, "guest system CPU counter reset")
    return {"seconds": elapsed, "loom_core_seconds_per_min": sum(roles[k] for k in product),
            "guest_busy_core_seconds_per_min": busy / 1e7 * 60 / elapsed,
            "role_core_seconds_per_min": roles, "median_private_working_set_bytes": median(memory),
            "read_operations": sum(difference(k, "io_read_operations") for k in product),
            "write_operations": sum(difference(k, "io_write_operations") for k in product),
            "read_bytes": sum(difference(k, "io_read_bytes") for k in product),
            "write_bytes": sum(difference(k, "io_write_bytes") for k in product)}, [utc_ns(rows[i]["utc"]) for i in (0, -1)]


def paired_median(deltas):
    # Exact two-sided sign interval for a population median of independent pairs.
    ordered = sorted(deltas)
    n = len(ordered)
    result = {"pairs": n, "deltas": deltas, "median": median(deltas) if deltas else None, "interval": None}
    for k in range(n // 2, 0, -1):
        coverage = 1 - 2 * sum(math.comb(n, j) for j in range(k)) / (2 ** n)
        if coverage >= 0.95:
            result.update(interval=[ordered[k - 1], ordered[n - k]], coverage=coverage)
            break
    return result


def equal_transfer(directory, plan, coordinates, fixture, version, boot, host, times):
    cost = read(directory / "bulk-cost.json")
    workload = read(directory / "fixture.json")
    binding = read(directory.parent / "bulk-binding.json")
    check(binding["verified"] and binding["device"] == fixture["DeviceID"] and binding["service"] == fixture["ServiceID"]
          and binding["policy"] == fixture["PolicyID"] and binding["exit"] == fixture["FinalExit"], "fixed policy grant differs")
    check(all(workload[k] == v for k, v in fixture.items()) and workload["WarmupSeconds"] == plan["warmup_seconds"]
          and workload["WorkloadSHA"] == plan["workload_sha256"], "fixed exit, target digest or warmup differs")
    build = coordinates["versions"][version]
    installed = read(directory.parent / (directory.name + "-setup-coordinate.json"))
    check(installed["after"]["running"] and installed["after"]["app"] == cost["binary"] == build["app"]
          and installed["installer"] == build["msi"] and installed["after"]["native"] == cost["native_bundle"] == coordinates["native"],
          "bulk transfer used a different signed build")
    check(cost["workload"] == plan["workload_sha256"] and cost["boot_event_id"] == boot
          and cost["visible"], "bulk workload, boot or GUI state differs")
    check(cost["pre"]["reported"] and cost["post"]["reported"]
          and cost["pre"]["runtime_digest"] == cost["post"]["runtime_digest"]
          and cost["pre"]["network_generation"] == cost["post"]["network_generation"], "bulk runtime generation changed")
    for proof in (cost["pre"], cost["post"]):
        check(proof["device"] == fixture["DeviceID"] and proof["scope"] == workload["SelectorScope"] == binding["selector_scope"]
              and proof["runtime_digest"] == workload["ViewDigest"] == binding["runtime_digest"]
              and proof["chosen"] == proof["policy"] == fixture["PolicyID"] and proof["exit"] == fixture["FinalExit"] and proof["candidate"],
              "bulk transfer left its authorized service, policy or exit")
    sockets = lines(directory / "target-connections.jsonl")
    probes = [s for s in sockets if s["case"] == "https"]
    # The target assigns increasing socket IDs at accept and writes its log
    # after the body. A cancelled preceding transfer can finish logging late.
    check(len(probes) == 2 and all(p["complete"] for p in probes)
          and all(type(s["connection"]) is int and s["case"] in ("https", "single") for s in sockets)
          and len({s["connection"] for s in sockets}) == len(sockets)
          and probes[0]["connection"] < probes[1]["connection"], "target did not confirm distinct complete transfers")
    first_probe, last_probe = (p["connection"] for p in probes)
    earlier = [s for s in sockets if s["connection"] < first_probe]
    payloads = [s for s in sockets if s["case"] == "single" and s["connection"] > last_probe]
    check(len(sockets) == len(probes) + len(earlier) + len(payloads), "unexpected payload between the two TLS probes")
    check(all(type(plan[k]) is int and plan[k] > 0 for k in ("requests", "bytes_per_request")), "invalid bulk workload size")
    expected = plan["requests"] * plan["bytes_per_request"]
    start, end = (utc_ns(cost[k]) for k in ("started_utc", "finished_utc"))
    lanes = cost["carriers"]
    check(start / 1e6 <= cost["carrier_observed_ms"] <= end / 1e6 and len(lanes) == len(set(fixture["Resources"])) == len(fixture["Resources"]) == 2
          and {p["first_resource"] for p in lanes} == set(fixture["Resources"])
          and all(p["service_id"] == fixture["ServiceID"] and p["policy_id"] == fixture["PolicyID"]
                  and p["final_exit"] == fixture["FinalExit"] and p["state"] == "active"
                  and p["connections"] > 0 and int(p["download"]) > 0 for p in lanes), "both exact carriers were not observed during the transfer")
    check(cost["seconds"] > 0 and abs((end - start) / 1e9 - cost["seconds"]) < 1, "transfer window disagrees with the monotonic clock")
    roles = ("gui", "broker", "dataplane")
    check(set(cost["before"]) == set(cost["after"]) == set(roles), "unexpected bulk process set")
    result = {"seconds": cost["seconds"], "earlier_connections_logged_late": [s["connection"] for s in earlier]}
    cpu = {}
    for role in roles:
        a, b = (cost[point][role] for point in ("before", "after"))
        check(a["start"] == b["start"] and a["pid"] == b["pid"] and b["cpu"] >= a["cpu"], "bulk process or counter changed")
        cpu[role] = b["cpu"] - a["cpu"]
    before, after = (read(directory / ("clock-" + part + ".json")) for part in ("before", "after"))
    bounds = host_times([start, end], before, after)
    result.update(host_window(host, times, *bounds), host_bounds_ns=bounds)
    result["max_clock_half_rtt_seconds"] = max(before["rtt_ns"], after["rtt_ns"]) / 2e9
    load_file = directory / "equal-https.json"
    exit_status = (directory / "guest-exit.stdout").read_text(encoding="utf-8-sig").strip()
    if not load_file.is_file():
        message = (directory / "equal.stderr").read_text(encoding="utf-8-sig").strip()
        check(exit_status.isdigit() and int(exit_status) != 0 and "context deadline exceeded" in message
              and len(payloads) <= plan["requests"], "bulk transfer did not produce a verified workload or timeout")
        result.update(status="timeout", target_complete_payloads=sum(
            bool(s["complete"]) and s["sent"] == plan["bytes_per_request"] for s in payloads), role_core_seconds=cpu)
        return result
    load = read(load_file)
    check(exit_status == "0" and load["requests"] == len(payloads) == plan["requests"] and load["verified_bytes"] == expected
          and all(s["complete"] and s["sent"] == plan["bytes_per_request"] for s in payloads)
          and 0 < load["duration_seconds"] <= cost["seconds"] + 0.1, "target did not confirm identical complete transfers")
    result.update(status="complete", payload_seconds=load["duration_seconds"], verified_bytes=expected)
    gib = expected / 2**30
    result.update({key + "_core_seconds_per_gib": value / gib for key, value in cpu.items()})
    result["loom_core_seconds_per_gib"] = sum(cpu.values()) / gib
    result["host_package_joules_per_gib"] = result["host_package_joules"] / gib
    return result


def compare_equal_transfers(directory, coordinates, boot, host, times):
    plan = read(directory / "bulk-plan.json")
    windows = {}
    paired = []
    fixture_path = directory / "bulk-fixture.json"
    fixture = read(fixture_path) if fixture_path.is_file() else {}
    for block, order in enumerate(plan["pairs"], 1):
        check(sorted(order) == ["A", "B"], "invalid fixed-exit transfer pair")
        pair = {}
        for slot, version in enumerate(order, 1):
            label = f"bulk-{block:02}-{slot}-{version.lower()}"
            sample = directory / label
            if (sample / "clock-after.json").is_file() and (sample / "target-connections.jsonl").is_file():
                try:
                    result = equal_transfer(sample, plan, coordinates, fixture, version, boot, host, times)
                    if result["status"] == "complete":
                        pair[version] = result
                except (OSError, KeyError, TypeError, ValueError) as error:
                    result = {"sample_error": str(error)}
            else:
                result = {"status": "incomplete" if sample.exists() else "unstarted"}
            windows[label] = result
        if len(pair) == 2:
            paired.append(pair)
    metrics = {}
    for key in ("loom_core_seconds_per_gib", "payload_seconds", "host_package_joules_per_gib", "vm_cgroup_core_seconds",
                "other_host_core_seconds_estimate", "gui_core_seconds_per_gib", "broker_core_seconds_per_gib", "dataplane_core_seconds_per_gib"):
        baseline = [p["A"][key] for p in paired]
        optimized = [p["B"][key] for p in paired]
        metrics[key] = paired_summary(baseline, optimized)
    excluded = directory / "bulk-prior-attempts.json"
    return {"primary": plan["primary"], "windows": windows, "comparisons": metrics,
            "prior_attempts": read(excluded) if excluded.is_file() else []}


def paired_summary(first, second):
    results = paired_median([b - a for a, b in zip(first, second)])
    results["first_median"] = median(first) if first else None
    results["second_median"] = median(second) if second else None
    percentages = [100 * (b - a) / a for a, b in zip(first, second) if a > 0]
    results["median_paired_percent"] = median(percentages) if percentages else None
    return results


def compare_states(group, measurements, phases):
    comparisons = {}
    for phase in phases:
        fields = {}
        for metric in ("loom_core_seconds_per_min", "guest_busy_core_seconds_per_min", "host_package_joules",
                       "vm_cgroup_core_seconds", "other_host_core_seconds_estimate"):
            first_values, second_values = [], []
            for first, second in zip(group[::2], group[1::2]):
                if first["kind"] == "ab" and first["version"] == "B":
                    first, second = second, first
                x, y = (measurements[item["label"]].get(phase, {}).get(metric) for item in (first, second))
                if x is not None and y is not None:
                    first_values.append(x)
                    second_values.append(y)
            fields[metric] = paired_summary(first_values, second_values)
        comparisons[phase] = fields
    return comparisons


def compare(directory):
    schedule = read(directory / "schedule.json")
    runs = read(directory / "measurement-runs.json")
    coordinates = read(directory / "measurement-coordinates.json")
    host = lines(directory / "host-energy.jsonl")
    times = [row["utc_ns"] for row in host]
    check(all(a < b for a, b in zip(times, times[1:])), "host UTC series is not monotonic")
    expected = [(kind, b, s, v) for kind in ("aa", "ab") for b, order in enumerate(schedule[kind], 1)
                for s, v in enumerate(order, 1)]
    check([(r["kind"], r["block"], r["slot"], r["version"]) for r in runs] == expected, "run list differs from declared order")
    boots = boots_for_pairs(directory, runs, coordinates)
    phases = ("disconnected", "visible", "tray")
    measurements = {}
    previous_attempts = []
    labels = {r["label"] for r in runs}
    for r in runs:
        label = r["label"]
        check(local_name(label) and label not in measurements, "invalid or duplicate run label")
        for attempt in r.get("prior_attempts", []):
            earlier = attempt["label"]
            check(local_name(earlier) and earlier not in labels, "invalid or duplicate previous sample label")
            labels.add(earlier)
            raw = directory / earlier
            previous_attempts.append({"label": earlier, "reason": attempt["reason"], "replacement": label,
                                      "available_phases": [p for p in phases if (raw / (p + ".jsonl")).is_file()]})
        current = directory / label
        values = measurements[label] = {}
        if not (current / "pass.json").is_file():
            values["status"] = "incomplete" if current.exists() else "unstarted"
            continue
        if (current / "exit.stdout").read_text(encoding="utf-8-sig").strip() != "0":
            values["status"] = "guest_failed"
            continue
        fixture = read(current / "fixture.json")
        check(read(current / "pass.json")["all_windows_pass"], "guest sample failed")
        actual = read(directory / (label + "-setup-coordinate.json"))
        build = coordinates["versions"][r["version"]]
        check(actual["after"]["running"] and actual["after"]["app"] == fixture["BinarySHA"] == build["app"]
              and actual["installer"] == build["msi"] and actual["after"]["native"] == fixture["DataPlaneSHA"] == coordinates["native"]
              and all(fixture[k] == v for k, v in coordinates["fixture"].items()), "running installation or workload differs")
        same_guest_boot(current, coordinates, boots[(r["kind"], r["block"])])
        for phase in phases:
            try:
                result, guest = phase_window(current, phase, fixture, schedule["window_seconds"])
                values[phase] = result
            except (ValueError, OSError, KeyError, TypeError) as error:
                values[phase] = {"sample_error": str(error)}
                continue
            try:
                before, after = (read(current / ("clock-" + part + ".json")) for part in ("before", "after"))
                bounds = host_times(guest, before, after)
                result.update(host_window(host, times, *bounds), host_bounds_ns=bounds,
                              max_clock_half_rtt_seconds=max(before["rtt_ns"], after["rtt_ns"]) / 2e9)
            except (ValueError, OSError, KeyError, TypeError) as error:
                result["energy_error"] = str(error)
    comparisons = {}
    for kind in ("aa", "ab"):
        group = [r for r in runs if r["kind"] == kind]
        for phase, fields in compare_states(group, measurements, phases).items():
            comparisons[kind + "-" + phase] = fields
    results = {"primary": schedule["primary"], "windows": measurements,
               "prior_attempts": previous_attempts, "comparisons": comparisons}
    if len(set(boots.values())) > 1:
        results["ab_by_guest_boot"] = {}
        for boot in dict.fromkeys(boots.values()):
            group = [r for r in runs if r["kind"] == "ab" and boots[("ab", r["block"])] == boot]
            results["ab_by_guest_boot"][boot] = compare_states(group, measurements, phases)
    if (directory / "bulk-plan.json").is_file():
        results["equal_transfers"] = compare_equal_transfers(directory, coordinates, list(boots.values())[-1], host, times)
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="private evidence directory with schedule, guest samples and host JSONL")
    args = parser.parse_args()
    print(json.dumps(compare(args.directory), indent=2, allow_nan=False))
