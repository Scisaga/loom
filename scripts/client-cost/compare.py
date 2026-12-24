#!/usr/bin/env python3
"""Validate paired guest logs and print a Markdown table of medians."""
import argparse
from pathlib import Path
import re
from statistics import median

# Keep the byte counts independent of the measurement logs.
WORK = {
    "one": ("TCP 单路", 512 * (256 << 10)),
    "two": ("TCP 双路", 512 * (256 << 10)),
    "short": ("TCP 短块", 16384 * 1400),
    "udp": ("UDP", 4096 * (96 + 1184 + 1200 + 1248)),
}


def read_run(path):
    raw = path.read_bytes()
    log = raw.decode("utf-16" if raw.startswith(b"\xff\xfe") else "utf-8-sig")
    lines = [line.strip() for line in log.splitlines() if line.strip()]
    if not lines or lines[-1] != "PASS" or "--- FAIL" in log or "--- SKIP" in log:
        raise ValueError(f"{path} did not pass")
    results = {}
    current = None
    passed = []
    for line in lines:
        run = re.fullmatch(r"=== RUN\s+TestVirtualCost/(\w+)", line)
        if run:
            current = run[1]
            if current not in WORK or current in results:
                raise ValueError(f"{path} bad workload {current}")
        elif "transfer size=" in line:
            if current not in WORK or current in results:
                raise ValueError(f"{path} unexpected measurement")
            values = {k: int(v) for k, v in re.findall(r"(\w+)=(\d+)", line)}
            if (values.get("size") != WORK[current][1] or
                    not all(values.get(k, 0) > 0 for k in ("ns", "cpu", "alloc", "writes")) or
                    not {"gc", "objects", "control"} <= values.keys()):
                raise ValueError(f"{path} invalid workload {current}")
            results[current] = values
        else:
            done = re.match(r"--- PASS: TestVirtualCost/(\w+) ", line)
            if done:
                passed.append(done[1])
    if list(results) != list(WORK) or passed != list(WORK):
        raise ValueError(f"{path} incomplete or reordered cases")
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, nargs="+", required=True)
    parser.add_argument("--candidate", type=Path, nargs="+", required=True)
    args = parser.parse_args()
    paths = args.baseline + args.candidate
    if len(args.baseline) != len(args.candidate) or len(args.baseline) < 2:
        parser.error("supply equal numbers of runs in pair order with at least two pairs")
    if len({p.resolve() for p in paths}) != len(paths):
        parser.error("each log can be used only once")
    try:
        a, b = ([read_run(p) for p in group] for group in (args.baseline, args.candidate))
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    print("| 负载 | 耗时 ms | CPU ms | CPU 较低的组数 | 分配 MB | GC 次数 | 正向写入或数据报数 | 反馈写入 |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|")
    for key, (title, _) in WORK.items():
        def change(metric, scale=1, precision=1):
            return " → ".join(f"{median(r[key][metric] for r in group) / scale:.{precision}f}"
                              for group in (a, b))

        lower = sum(y[key]["cpu"] < x[key]["cpu"] for x, y in zip(a, b))
        row = [title, change("ns", 1e6), change("cpu", 1e6), f"{lower}/{len(a)}",
               change("alloc", 1e6, 2), change("gc"), change("writes"), change("control")]
        print("| " + " | ".join(row) + " |")


if __name__ == "__main__":
    main()
