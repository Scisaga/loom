#!/usr/bin/env python3
"""Snapshot experiments, recover in isolation and retire reviewed clean checkouts."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


def git(root, *args, data=None):
    return subprocess.check_output(["git", "--no-optional-locks", "-C", root, *args], input=data)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def checksum(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def write(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")


def inventory(root):
    rows = []
    for block in git(root, "worktree", "list", "--porcelain", "-z").split(b"\0\0"):
        if block.strip(b"\0"):
            fields = [os.fsdecode(item).partition(" ") for item in block.split(b"\0")]
            row = {k: v for k, _, v in fields}
            if "HEAD" not in row or "prunable" in row or "bare" in row:
                raise ValueError("unavailable worktree")
            rows.append(row)
    return rows


def paths(raw):
    for name in raw.rstrip(b"\0").split(b"\0"):
        if name:
            path = Path(os.fsdecode(name))
            if path.is_absolute() or ".." in path.parts or ".git" in path.parts:
                raise ValueError("unsafe path")
            yield path


def content(root, save=None):
    """Keep staged and unstaged patches separate, including mode and binary changes."""
    patches = {}
    for name, flags in (("index", ["--cached"]), ("work", [])):
        diff = git(root, "diff", "--binary", "--full-index", "--no-ext-diff",
                   "--no-textconv", "--no-renames", *flags)
        patches[name] = digest(diff)
        if save and diff:
            (save / name).write_bytes(diff)
    stage = git(root, "ls-files", "--stage", "-z")
    if git(root, "ls-files", "-u"):
        raise ValueError("unmerged index")
    status = git(root, "status", "--porcelain=v1", "-z", "-uall")
    unknown = set(paths(git(root, "ls-files", "--others", "--exclude-standard", "-z")))
    files = {}
    for path in sorted(set(paths(git(root, "ls-files", "-z"))) | unknown):
        source = root / path
        if source.is_symlink():
            files[str(path)] = ["link", digest(os.fsencode(os.readlink(source)))]
        elif source.is_file():
            files[str(path)] = ["exec" if source.stat().st_mode & 0o111 else "file", checksum(source)]
        elif not source.exists() and path not in unknown:
            files[str(path)] = ["deleted"]
        else:
            raise ValueError("unsupported file or submodule")
        if save and path in unknown:
            dest = save / "untracked" / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, dest, follow_symlinks=False)
    return dict(files=files, status=status.hex(), stage=digest(stage), patches=patches,
                untracked=sorted(map(str, unknown)), head=git(root, "rev-parse", "HEAD").decode().strip(),
                tree=git(root, "rev-parse", "HEAD^{tree}").decode().strip())


def objects(root):
    entries = git(root, "cat-file", "--batch-all-objects", "--batch-check=%(objectname) %(objecttype)")
    return sorted(line.split()[0] for line in entries.decode().splitlines() if line.endswith(" commit"))


def archive(root, output):
    rows = inventory(root)
    refs = git(root, "show-ref")
    commits = objects(root)
    normal = set(git(root, "rev-list", "--branches", "--tags").decode().split())
    if any(output.resolve().is_relative_to(Path(r["worktree"])) and
           subprocess.run(["git", "-C", r["worktree"], "check-ignore", "-q", "--", str(output)]).returncode
           for r in rows):
        raise ValueError("use an ignored or external directory for private archives")
    output.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory() as directory:
        mirror = Path(directory)
        git(mirror, "init", "--bare", "-q")
        source = git(root, "rev-parse", "--path-format=absolute", "--git-common-dir").decode().strip()
        (mirror / "objects/info/alternates").write_text(str(Path(source) / "objects") + "\n")
        commands = [b"create " + name + b" " + oid for oid, name in
                    (line.split() for line in refs.splitlines())]
        commands.extend(f"create refs/experiments/{oid} {oid}".encode() for oid in commits)
        git(mirror, "update-ref", "--stdin", data=b"\n".join(commands) + b"\n")
        bundle = output / "history.bundle"
        git(mirror, "bundle", "create", str(bundle), "--all")
    for i, row in enumerate(rows):
        folder = output / str(i)
        folder.mkdir()
        src = Path(row["worktree"])
        state = content(src, folder)
        if state["head"] != row["HEAD"]:
            raise ValueError("HEAD changed")
        write(folder / "source.json", state)
        row["dirty"] = bool(state["status"])
        row["sha256"] = checksum(folder / "source.json")
        print(i, row["HEAD"], row["dirty"], flush=True)
    if git(root, "show-ref") != refs or inventory(root) != [
            {k: v for k, v in row.items() if k not in ("dirty", "sha256")} for row in rows]:
        raise ValueError("references changed during archive")
    write(output / "manifest.json", dict(bundle=checksum(bundle), refs=refs.decode(), commits=commits,
                                         detached=sorted({r["HEAD"] for r in rows} - normal), rows=rows))
    print("manifest", checksum(output / "manifest.json"))


def load(output, expected):
    manifest = output / "manifest.json"
    if checksum(manifest) != expected:
        raise ValueError("manifest mismatch")
    data = json.loads(manifest.read_bytes())
    if checksum(output / "history.bundle") != data["bundle"]:
        raise ValueError("bundle mismatch")
    return data


def read_state(output, data, number):
    folder = output / str(number)
    if number < 0 or checksum(folder / "source.json") != data["rows"][number]["sha256"]:
        raise ValueError("source manifest mismatch")
    state = json.loads((folder / "source.json").read_bytes())
    if state["head"] != data["rows"][number]["HEAD"]:
        raise ValueError("source commit mismatch")
    return folder, state


def recover(output, data, repo, number, dest):
    folder, state = read_state(output, data, number)
    if dest.exists() or dest.is_symlink():
        raise ValueError("recovery needs a new directory")
    git(repo, "worktree", "add", "--quiet", "--detach", str(dest), state["head"])
    for name, flags in (("index", ["--index"]), ("work", [])):
        patch = folder / name
        diff = patch.read_bytes() if patch.exists() else b""
        if digest(diff) != state["patches"][name]:
            raise ValueError("patch mismatch")
        if diff:
            git(dest, "apply", "--whitespace=nowarn", *flags, "-", data=diff)
    for name in state["untracked"]:
        path, = paths(os.fsencode(name))
        target = dest / path
        if target.exists() or target.is_symlink() or not target.parent.resolve().is_relative_to(dest):
            raise ValueError("untracked collision")
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(folder / "untracked" / path, target, follow_symlinks=False)
    if content(dest) != state:
        raise ValueError(f"restoration mismatch {number}")


def unpack(output, data, repo):
    repo.mkdir(mode=0o700)
    git(repo, "init", "--bare", "-q")
    bundle = str(output / "history.bundle")
    git(repo, "bundle", "verify", bundle)
    git(repo, "fetch", "-q", "--no-tags", bundle, "refs/*:refs/*")
    git(repo, "fsck", "--full", "--no-dangling")
    if objects(repo) != data["commits"] or not set(data["refs"].splitlines()).issubset(
            git(repo, "show-ref").decode().splitlines()):
        raise ValueError("incomplete history")


def verify(output, data):
    with tempfile.TemporaryDirectory() as directory:
        repo, dest = Path(directory) / "history.git", Path(directory) / "source"
        unpack(output, data, repo)
        for i, row in enumerate(data["rows"]):
            recover(output, data, repo, i, dest)
            print("verified", i, row["HEAD"], flush=True)
            git(repo, "worktree", "remove", "--force", str(dest))


def retire(root, output, data, numbers):
    """Only remove unchanged, unused, explicitly selected clean experiment trees."""
    for i in numbers:
        if not 0 < i < len(data["rows"]):
            raise ValueError("invalid experiment number")
        row = data["rows"][i]
        path = Path(row["worktree"])
        if (row["dirty"] or "locked" in row or path.resolve() != path
                or not path.is_relative_to(root / "out") or path == root / "out"
                or row["HEAD"] != git(path, "rev-parse", "HEAD").decode().strip()
                or git(path, "ls-files", "--others", "-z")
                or content(path) != read_state(output, data, i)[1]):
            raise ValueError(f"protected tree {i}")
        current = next(r for r in inventory(root) if r["worktree"] == str(path))
        if any(current.get(k) != row.get(k) for k in ("HEAD", "branch", "locked", "detached")):
            raise ValueError("worktree binding changed")
        for proc in Path("/proc").glob("[0-9]*"):
            try:
                for link in [proc / "cwd", proc / "exe", *(proc / "fd").iterdir()]:
                    try:
                        if Path(os.readlink(link)).is_relative_to(path):
                            raise ValueError("active worktree")
                    except FileNotFoundError:
                        continue
            except (FileNotFoundError, ProcessLookupError):
                continue
        git(root, "worktree", "remove", str(path))
        print("retired", i, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("op", choices=("preview", "archive", "verify", "restore", "clean", "rerun"))
    parser.add_argument("directory", nargs="?", type=Path)
    parser.add_argument("--sha256", help="independently recorded manifest SHA-256")
    parser.add_argument("--tree", type=int, action="append")
    parser.add_argument("--dest", type=Path)
    parser.add_argument("--command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    os.umask(0o077)
    root = Path.cwd().resolve()
    if args.op == "preview":
        for i, row in enumerate(inventory(root)):
            print(i, row["HEAD"], row["worktree"])
        return
    if not args.directory:
        parser.error("provide a private archive directory")
    output = args.directory.absolute()
    if args.op == "archive":
        archive(root, output)
        return
    data = load(output, args.sha256)
    if args.op in ("verify", "clean"):
        verify(output, data)
        if args.op == "clean":
            retire(root, output, data, args.tree or [])
        return
    if not args.dest or len(args.tree or []) != 1:
        parser.error("use --tree NUMBER --dest NEW_DIRECTORY")
    dest = args.dest.absolute()
    dest.mkdir(mode=0o700)
    repo = dest / "history.git"
    unpack(output, data, repo)
    recover(output, data, repo, args.tree[0], dest / "source")
    if args.op == "rerun":
        subprocess.run(args.command or ["go", "test", "./..."], cwd=dest / "source", check=True)


if __name__ == "__main__":
    main()
