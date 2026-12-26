#!/usr/bin/env python3
"""Stage the pinned Longfellow runtime and catalogue archives outside the Cargo build."""

import argparse
import hashlib
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent
RUNTIME = ROOT / "runtime"
DEST = RUNTIME / "upstream"
UPSTREAM = "git@github.com:google/longfellow-zk.git"
REV = "fde2947ad7d3b9a7ea603711da63739faf26ae21"
# Combined digest of the patched Rust tree, including the 32/64-bit and ARM paths.
EXPECTED = "89f249617312cc8ec5c7409c118614398024f2b4fe4a4296248f7963aec9f8a3"


def git(root, *args):
    subprocess.run(["git", "-C", root, *args], check=True)


def check(tree):
    digest = hashlib.sha256()
    for path in sorted(tree.rglob("*"), key=lambda p: p.as_posix()):
        if path.is_symlink():
            raise SystemExit(f"Unexpected symlink in the runtime at {path}")
        if path.is_file():
            digest.update(path.relative_to(tree).as_posix().encode() + b"\0")
            digest.update(hashlib.sha256(path.read_bytes()).digest())
    if digest.hexdigest() != EXPECTED:
        raise SystemExit(f"Wrong Longfellow source digest in {tree}. Preserve local changes "
                         "and move any previous runtime aside before staging again.")


def stage(source):
    files = (ROOT / "runtime-files.txt").read_text(encoding="utf-8").splitlines()
    with tempfile.TemporaryDirectory(prefix=".stage-", dir=RUNTIME) as scratch:
        work = Path(scratch)
        git(work, "init", "--quiet")
        if source:
            # git archive reads the pinned commit, ignoring any local checkout edits.
            archive = work / "runtime.tar"
            git(source, "archive", "--format=tar", "-o", archive, REV, "--", *files)
            subprocess.run(["tar", "-xf", archive], cwd=work, check=True)
        else:
            # Fetch only the listed blobs. No compiler, mdoc fixtures or other circuits.
            git(work, "remote", "add", "origin", UPSTREAM)
            git(work, "fetch", "--no-tags", "--depth=1", "--filter=blob:none", "origin", REV)
            git(work, "checkout", "--quiet", REV, "--", *files)
        git(work, "apply", "--whitespace=error", ROOT / "nym-auth.patch")
        check(work / "rust/src")
        (work / "rust").rename(DEST)


# The catalogue revision pins the same bytes across builds, including before
# the public API is promoted. Reuse the prover's pins, never a downloaded pin.
CATALOGUE = ("https://raw.githubusercontent.com/sirosfoundation/go-zk-circuits/"
             "40c460afe6c90eef76c9e0f4d9ed7315e4e684d1/artifacts/sha256")


def circuits(check_only):
    dest = ROOT.parent / "artifacts/longfellow-v2"
    for profile, directory in (("compact", "compact"), ("compact_age", "compact-age"),
                               ("item", ""), ("item_age", "age")):
        pin = (ROOT / "nym2/artifacts" / directory / "pin.bin").read_bytes()
        path = dest / f"nym_auth_mdoc_v2_{profile}.lfa2.zst"
        if not path.exists() and not check_only:
            dest.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(dir=dest) as scratch:
                download = Path(scratch) / path.name
                subprocess.run(["curl", "--proto", "=https", "-fsSL", "--retry", "3",
                                "--max-filesize", "100000", "-o", download,
                                f"{CATALOGUE}/{pin.hex()}"], check=True)
                if hashlib.sha256(download.read_bytes()).digest() != pin:
                    raise SystemExit(f"Wrong catalogue digest for {path.name}")
                download.replace(path)
        if not path.is_file() or hashlib.sha256(path.read_bytes()).digest() != pin:
            raise SystemExit(f"Missing or incorrect catalogue archive: {path}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, help="use a local Google Git repository, including a bare one")
    parser.add_argument("--check", action="store_true", help="check staged source and archives without fetching")
    args = parser.parse_args()
    if not DEST.exists() and not args.check:
        stage(args.source)
    check(DEST / "src")
    circuits(args.check)
    print(f"Verified Longfellow {REV} with the nym_auth patch and four catalogue archives")


if __name__ == "__main__":
    main()
