#!/usr/bin/env python3
"""Build a guest-only transfer or trial timing test against one prepared source tree."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("guest", choices=["android", "windows"])
    parser.add_argument("source", type=Path, help="prepared sing-box tree")
    parser.add_argument("output", type=Path, help="new test executable")
    parser.add_argument("--timing", action="store_true",
                        help="build the virtual-clock datagram trial scenarios separately")
    args = parser.parse_args()
    source = args.source.resolve(strict=True)
    target = args.output.resolve()
    if target.exists():
        parser.error("select a new output path")
    package = source / "common/multipath"
    if not (package / "stream.go").is_file() or not (package / "packets.go").is_file():
        parser.error("expected the prepared multipath package")
    env = dict(os.environ, GOOS=args.guest, GOARCH="amd64", CGO_ENABLED="0")
    if args.guest == "android":
        if not env.get("CC"):
            parser.error("set CC to the Android NDK x86_64 clang driver")
        env["CGO_ENABLED"] = "1"
    tests = Path(__file__).resolve().parent / "testdata"
    if args.timing:
        tests = tests / "timing"
    replacements = {str(package / p.name): str(p) for p in sorted(tests.glob("*_test.go"))}
    if not replacements or any(Path(name).exists() for name in replacements):
        parser.error("missing tests or test name collision in the prepared source")
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        overlay = Path(tmp) / "overlay.json"
        overlay.write_text(json.dumps({"Replace": replacements}), encoding="utf-8")
        binary = Path(tmp) / "test.exe"
        subprocess.run(["go", "test", "-c", "-trimpath", f"-overlay={overlay}",
                        "-o", binary, "./common/multipath"], cwd=source, env=env, check=True)
        os.link(binary, target)
    print(hashlib.sha256(target.read_bytes()).hexdigest(), target)


if __name__ == "__main__":
    main()
