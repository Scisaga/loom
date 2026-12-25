"""Recover frame counters from an isolated Android player's media.metrics dump."""
import argparse
from datetime import datetime, timedelta
from pathlib import Path
import re
from typing import NamedTuple


class Playback(NamedTuple):
    recorded: datetime
    frames: int
    dropped: int
    playing_ms: int


_RECORD = re.compile(
    r"\s*\d+: \{nuplayer, \(([^)]+)\), \((\d+), 0, \2\), (.*)"
)


def match_nuplayer(lines, *, uid, finished, until, width, height, duration_ms):
    """Match one release record in [finished, until), in the device's wall clock."""
    if min(uid, width, height, duration_ms) <= 0:
        raise ValueError("expected a player UID and positive clip dimensions and duration")
    if finished.tzinfo != until.tzinfo:
        raise ValueError("use the same device clock for both timestamps")
    if not timedelta(0) < until - finished < timedelta(days=1):
        raise ValueError("expected a bounded collection window for one playback")
    matches = []
    for line in lines:
        record = _RECORD.fullmatch(line.rstrip())
        if not record or int(record[2]) != uid:
            continue
        # Android omits the year. A short collection can cross midnight on New Year's Eve.
        day = next((d for d in (finished, until) if record[1].startswith(d.strftime("%m-%d "))), None)
        if day is None:
            continue
        stamp = datetime.strptime(f"{day.year}-{record[1]}", "%Y-%m-%d %H:%M:%S.%f")
        stamp = stamp.replace(tzinfo=finished.tzinfo)
        if finished <= stamp < until:
            matches.append((stamp, record[3]))
    if len(matches) != 1:
        raise ValueError(f"expected one NuPlayer record for this playback, found {len(matches)}")
    stamp, payload = matches[0]
    if not payload.startswith("(") or not payload.endswith(")}"):
        raise ValueError("incomplete NuPlayer record")
    fields = payload[1:-2]

    def counter(key):
        values = re.findall(r"(?:^|, )android\.media\.mediaplayer\." + key + r"=([^,]*)", fields)
        if len(values) != 1 or not re.fullmatch(r"[0-9]+", values[0]):
            raise ValueError(f"missing, invalid or repeated NuPlayer field {key}")
        return int(values[0])

    if (counter("width"), counter("height"), counter("durationMs")) != (width, height, duration_ms):
        raise ValueError("NuPlayer record does not match the clip")
    result = Playback(stamp, counter("frames"), counter("dropped"), counter("playingMs"))
    if not result.frames or not result.playing_ms:
        raise ValueError("no measured video playback")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dump", type=Path)
    for name in ("uid", "width", "height", "duration-ms"):
        parser.add_argument("--" + name, type=int, required=True)
    for name in ("finished", "until"):
        parser.add_argument("--" + name, type=datetime.fromisoformat, required=True)
    args = vars(parser.parse_args())
    try:
        with args.pop("dump").open(encoding="utf-8") as lines:
            result = match_nuplayer(lines, **args)
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    print(f"recorded={result.recorded.isoformat()} frames={result.frames} "
          f"dropped={result.dropped} playing_ms={result.playing_ms}")


if __name__ == "__main__":
    main()
