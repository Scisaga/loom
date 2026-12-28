#!/usr/bin/env python3
"""Read one Loom systemd service at a time. Never write to the cgroup."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import time


UNITS = ("loom-client.service", "loom-control.service", "loom-control-edge.service")
FIELDS = ("ActiveState", "Result", "MainPID", "InvocationID", "ControlGroup", "NRestarts")


def counters(path, names, optional=()):
    wanted = set(names).union(optional)
    rows = (line.split() for line in path.read_text().splitlines())
    values = {row[0].rstrip(":"): int(row[1]) for row in rows if row and row[0].rstrip(":") in wanted}
    if not set(names).issubset(values) or any(v < 0 for v in values.values()):
        raise ValueError(f"incomplete accounting in {path.name}")
    return values


def identity(root):
    # comm can include spaces and parentheses. Field 22 is starttime.
    start = int((root / "stat").read_text().rsplit(")", 1)[1].split()[19])
    exe = (root / "exe").stat()
    return (root.name, start, exe.st_dev, exe.st_ino)


def owned_sockets(net, inodes):
    # /proc/PID/net lists the whole namespace. Count only sockets open by
    # this process. UDP sockets do not imply established conversations.
    counts = {}
    for name in ("tcp", "tcp6", "udp", "udp6"):
        table = net / name
        if not table.exists() and name.endswith("6"):
            continue
        with table.open() as stream:
            if "inode" not in stream.readline().split():
                raise ValueError("invalid socket accounting")
            rows = (line.split() for line in stream)
            counts[name] = sum(row[9] in inodes and (name.startswith("udp") or row[3] == "01")
                               for row in rows)
    return counts


def process(pid):
    root = Path("/proc") / str(pid)
    before = identity(root)
    status = counters(root / "status", ("VmRSS", "VmHWM", "RssAnon", "VmSwap", "Threads"))
    status.update(counters(
        root / "smaps_rollup", ("Pss", "Private_Dirty"),
        ("Pss_Anon", "Pss_File", "Pss_Shmem", "Private_Clean", "Shared_Clean", "SwapPss"),
    ))
    status["fds"] = status["sockets"] = 0
    inodes = set()
    for fd in (root / "fd").iterdir():
        try:
            target = os.readlink(fd)
        except FileNotFoundError:
            continue  # A descriptor can close during enumeration.
        status["fds"] += 1
        if target.startswith("socket:[") and target.endswith("]"):
            inodes.add(target[8:-1])
            status["sockets"] += 1
    status.update(owned_sockets(root / "net", inodes))
    if before != identity(root):
        raise ValueError("process changed during read")
    return dict(identity=before, **status)


def unit_state(unit):
    if unit not in UNITS:
        raise ValueError("unknown Loom unit")
    output = subprocess.check_output(
        ["systemctl", "show", "-p", ",".join(FIELDS), unit], text=True, timeout=10
    )
    return dict(line.split("=", 1) for line in output.splitlines())


def members(group):
    return sorted({int(pid) for procs in group.rglob("cgroup.procs") for pid in procs.read_text().split()})


def sample(unit):
    state = unit_state(unit)
    data = dict(unit=unit, state=state, time_ns=time.monotonic_ns(),
                host_kib=counters(Path("/proc/meminfo"), ("MemTotal", "MemAvailable", "SwapFree")))
    if state["ActiveState"] != "active" or state["Result"] != "success":
        return data  # Keep the failed state even when the cgroup is gone.
    name = state["ControlGroup"]
    if not name.startswith("/") or name == "/" or ".." in Path(name).parts or not state["InvocationID"]:
        raise ValueError("missing service cgroup or invocation")
    group = Path("/sys/fs/cgroup") / name.lstrip("/")
    pids = members(group)
    if int(state["MainPID"]) not in pids:
        raise ValueError("service leader missing from its cgroup")
    data["processes"] = [process(pid) for pid in pids]
    # These counters overlap. In particular shmem is included in file.
    data["stat_bytes"] = counters(
        group / "memory.stat", ("anon", "file"),
        ("kernel", "sock", "shmem", "slab", "file_mapped", "pagetables", "active_file", "inactive_file"),
    )
    data["events"] = counters(group / "memory.events", ("high", "max", "oom", "oom_kill"))
    for key in ("current", "peak", "max", "high", "swap.current"):
        path = group / ("memory." + key)
        if key in ("peak", "swap.current") and not path.exists():
            continue
        value = path.read_text().strip()
        data[key] = value if value == "max" else int(value)
    if pids != members(group) or unit_state(unit) != state:
        raise ValueError("service changed during read")
    return data


def compare(samples):
    """Within one stable window only. Keep recovery in a separate window."""
    if len(samples) < 2:
        raise ValueError("need at least two samples")
    first = samples[0]
    history = []
    previous = None
    for row in samples:
        state = row["state"]
        if state["ActiveState"] != "active" or state["Result"] != "success":
            raise ValueError(f"service {state['ActiveState']} ({state['Result']})")
        if row["unit"] != first["unit"] or state != first["state"] or not state["InvocationID"]:
            raise ValueError("different service lifetime")
        ids = [p["identity"] for p in row["processes"]]
        pids = [int(i[0]) for i in ids]
        if int(state["MainPID"]) not in pids or pids != sorted(set(pids)):
            raise ValueError("missing or duplicate member")
        if previous:
            if row["time_ns"] <= previous["time_ns"]:
                raise ValueError("not in sample order")
            if ids != [p["identity"] for p in previous["processes"]]:
                raise ValueError("service processes changed")
            for field in ("high", "max", "oom", "oom_kill"):
                if row["events"][field] < previous["events"][field]:
                    raise ValueError("memory event counter reset")
        previous = row
        totals = {key: sum(p[key] for p in row["processes"])
                  for key in ("Pss_Anon", "Pss_File", "RssAnon", "VmSwap", "SwapPss", "tcp", "tcp6", "udp", "udp6")
                  if all(key in p for p in row["processes"])}
        history.append(dict(
            elapsed_s=(row["time_ns"] - first["time_ns"]) / 1e9,
            available_kib=row["host_kib"]["MemAvailable"],
            service_bytes=row["current"], lifetime_peak_bytes=row.get("peak"),
            pss_kib=sum(p["Pss"] for p in row["processes"]),
            private_dirty_kib=sum(p["Private_Dirty"] for p in row["processes"]),
            stat_bytes=row["stat_bytes"], swap_bytes=row.get("swap.current"), process_totals=totals,
            fds=sum(p["fds"] for p in row["processes"]),
            sockets=sum(p["sockets"] for p in row["processes"]),
        ))
    events = {k: samples[-1]["events"][k] - first["events"][k]
              for k in ("high", "max", "oom", "oom_kill")}
    return dict(unit=first["unit"], samples=history, initial_events=first["events"], events=events)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("sample").add_argument("unit", choices=UNITS)
    commands.add_parser("compare").add_argument("files", nargs="+", type=Path)
    args = parser.parse_args()
    if args.action == "sample":
        result = sample(args.unit)
        failed = "processes" not in result
    else:
        result = compare([json.loads(path.read_bytes()) for path in args.files])
        failed = result["events"]["oom"] or result["events"]["oom_kill"]
    print(json.dumps(result, sort_keys=True))
    if failed:
        raise SystemExit(1)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, IndexError, OSError, TypeError, subprocess.SubprocessError) as exc:
        sys.exit(f"node memory evidence incomplete: {exc}")
