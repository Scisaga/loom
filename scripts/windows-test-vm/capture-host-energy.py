"""Record host package energy and VM/background CPU on the same timeline."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import time


def read_cpu():
    fields = Path("/proc/stat").read_text().splitlines()[0].split()
    # /proc/stat already includes guest execution in user and nice.
    return sum(int(fields[i]) for i in (1, 2, 3, 6, 7, 8))


def sample(output, interval):
    cgroup = subprocess.check_output([
        "systemctl", "show", "loom-windows-test-vm.service",
        "--property=ControlGroup", "--value",
    ], text=True).strip()
    if not cgroup.startswith("/") or cgroup == "/":
        raise ValueError("Windows VM has no active cgroup")
    usage = Path("/sys/fs/cgroup") / cgroup.lstrip("/") / "cpu.stat"
    packages = sorted(p for p in Path("/sys/class/powercap").glob("intel-rapl:*")
                      if (p / "name").read_text().strip().startswith("package-"))
    if not packages:
        raise ValueError("host does not expose an Intel RAPL package energy counter")
    ranges = {p.name: int((p / "max_energy_range_uj").read_text()) for p in packages}
    ticks = os.sysconf("SC_CLK_TCK")
    os.umask(0o077)
    with output.open("x", buffering=1) as stream:
        next_sample = time.monotonic()
        while True:
            now = time.monotonic()
            vm = dict(line.split() for line in usage.read_text().splitlines())
            row = {
                "utc_ns": time.time_ns(), "monotonic_ns": time.monotonic_ns(),
                "energy_uj": {p.name: int((p / "energy_uj").read_text()) for p in packages},
                "range_uj": ranges, "host_busy_ticks": read_cpu(), "ticks_per_second": ticks,
                "vm_cpu_usec": int(vm["usage_usec"]),
            }
            stream.write(json.dumps(row, separators=(",", ":")) + "\n")
            next_sample = max(next_sample + interval, now)
            time.sleep(max(0, next_sample - time.monotonic()))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--interval", type=float, default=2)
    args = parser.parse_args()
    if not 0.5 <= args.interval <= 10:
        parser.error("interval must be between 0.5 and 10 seconds")
    try:
        sample(args.output, args.interval)
    except KeyboardInterrupt:
        pass
