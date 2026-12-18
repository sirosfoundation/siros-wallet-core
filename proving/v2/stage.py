#!/usr/bin/env python3
"""Stage and verify the optional Longfellow runtime, outside the Cargo build."""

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
EXPECTED = "6c5667a0b0f69c66a1541704cdc4a26f9cdba479d0e5b5d5de44a1b55bcc97a1"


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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, help="use a local Google Git repository, including a bare one")
    parser.add_argument("--check", action="store_true", help="only check the staged source, without fetching")
    args = parser.parse_args()
    if not DEST.exists() and not args.check:
        stage(args.source)
    check(DEST / "src")
    print(f"Verified Longfellow {REV} with the nym_auth runtime patch")


if __name__ == "__main__":
    main()
