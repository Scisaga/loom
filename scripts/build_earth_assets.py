#!/usr/bin/env python3
"""Rebuild the pinned, public-domain globe substrate; never use node data."""

import argparse
import hashlib
import json
import math
from pathlib import Path
from urllib.request import urlopen

SOURCE = "https://raw.githubusercontent.com/nvkelso/natural-earth-vector/v5.1.2/geojson/ne_110m_land.geojson"
SHA256 = "9e0729ee253ca7d7a5c4ae9395fb1902264c5377c52e224d13dd85010e2835d9"
SAMPLES = 24000


def build(original):
    if hashlib.sha256(original).hexdigest() != SHA256:
        raise ValueError("Natural Earth source does not match the pinned dataset")
    source = json.loads(original)
    land = {"type": "FeatureCollection", "features": [
        {"type": "Feature", "properties": {}, "geometry": item["geometry"]}
        for item in source["features"]
    ]}
    bands = {index: [] for index in range(-90, 90)}
    polygons, identity = [], 0
    for feature in land["features"]:
        rings = []
        for ring in feature["geometry"]["coordinates"]:
            rings.append(identity)
            for a, b in zip(ring, ring[1:]):
                if a[1] == b[1]:
                    continue
                for band in range(max(-90, math.floor(min(a[1], b[1]))),
                                  min(89, math.floor(max(a[1], b[1]))) + 1):
                    bands[band].append((identity, a, b))
            identity += 1
        polygons.append(rings)

    def contains(longitude, latitude):
        inside = set()
        for ring_id, a, b in bands[math.floor(latitude)]:
            if a[1] <= latitude < b[1] or b[1] <= latitude < a[1]:
                crossing = a[0] + (latitude - a[1]) * (b[0] - a[0]) / (b[1] - a[1])
                if crossing > longitude:
                    inside.symmetric_difference_update({ring_id})
        return any(rings[0] in inside and not any(hole in inside for hole in rings[1:])
                   for rings in polygons)

    dots = []
    angle = math.pi * (3 - math.sqrt(5))
    for index in range(SAMPLES):
        latitude = math.degrees(math.asin(1 - 2 * (index + .5) / SAMPLES))
        longitude = (math.degrees(index * angle) + 180) % 360 - 180
        if contains(longitude, latitude):
            dots.append([round(longitude, 5), round(latitude, 5)])
    compact = lambda value: json.dumps(value, separators=(",", ":"))
    return ("// Natural Earth 1:110m land (public domain); see ../static-earth-sources.md.\n"
            + "export const earthLand=" + compact(land) + ";\n"
            + "export const earthDots=" + compact(dots) + ";\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, help="Use an already downloaded, hash-verified GeoJSON")
    arguments = parser.parse_args()
    if arguments.source:
        original = arguments.source.read_bytes()
    else:
        with urlopen(SOURCE, timeout=30) as response:
            original = response.read(2 << 20)
    target = Path(__file__).resolve().parents[1] / "internal/control/static/earth-data.js"
    target.write_text(build(original))
    print("Rebuilt deterministic Natural Earth globe substrate")


if __name__ == "__main__":
    main()
