#!/usr/bin/env python3
"""Stage optional Longfellow v2 support from the experimental nym-auth-v2 kit.

Usage: python3 proving/scripts/stage-v2.py /path/to/nym-auth-v2
Then: cargo test --manifest-path proving-v2/Cargo.toml --features v2

The kit's Longfellow runtime has local changes. Keep this dependency outside
the normal Cargo graph (even optional dependencies need to resolve). The new
workspace shares the checkout's sources and adds v2 only to its manifests.
Re-run when a manifest or a top-level package directory changes.
"""
import argparse
import hashlib
import os
import shutil
import tempfile
import tomllib
from pathlib import Path

PROVING = Path(__file__).resolve().parents[1]
OUT = PROVING.with_name("proving-v2")
# nym2 and the modified runtime based on google/longfellow-zk fde2947a,
# including the kit's four archive pins and files. No compiler or test fixtures.
SNAPSHOT = "dc9fa3a47af3dbb8970205b0d79ab487d1bc61ae535f396cd5e409884bcc664e"


def stage_kit(source):
    # Snapshot before checking, so subsequent edits to the kit cannot change
    # what Cargo builds. Only copy the library inputs, never a build script.
    kit = OUT / "kit"
    with tempfile.TemporaryDirectory(dir=OUT) as tmp:
        snapshot = Path(tmp) / "kit"
        for name in ("nym2", "lf/rust"):
            target = snapshot / name
            target.mkdir(parents=True)
            shutil.copyfile(source / name / "Cargo.toml", target / "Cargo.toml")
            shutil.copytree(
                source / name / "src",
                target / "src",
                ignore=lambda d, _: ("proofs", "circuits") if Path(d).name == "artifacts" else (),
            )
        shutil.copyfile(source / "lf/LICENSE", snapshot / "lf/LICENSE")
        shutil.copytree(source / "nym2/artifacts", snapshot / "nym2/artifacts")
        checked(snapshot)
        if kit.exists():
            # Re-staging never deletes or overwrites another tree.
            checked(kit)
        else:
            snapshot.rename(kit)


def checked(snapshot):
    digest = hashlib.sha256()
    for path in sorted(snapshot.rglob("*")):
        if path.is_symlink():
            raise SystemExit(f"Unexpected symlink in v2 kit: {path}")
        if path.is_file():
            digest.update(path.relative_to(snapshot).as_posix().encode() + b"\0")
            digest.update(hashlib.sha256(path.read_bytes()).digest())
    if digest.hexdigest() != SNAPSHOT:
        raise SystemExit(f"Unexpected v2 kit SHA-256: {digest.hexdigest()}")


def stage():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kit", type=Path)
    args = parser.parse_args()
    OUT.mkdir(exist_ok=True)
    stage_kit(args.kit)
    manifest = (PROVING / "Cargo.toml").read_text()
    (OUT / "Cargo.toml").write_text(
        manifest.replace("[workspace]", '[workspace]\nexclude = ["kit"]')
    )
    shutil.copyfile(PROVING / "Cargo.lock", OUT / "Cargo.lock")
    for package in tomllib.loads(manifest)["workspace"]["members"]:
        source = PROVING / package
        target = OUT / package
        target.mkdir(exist_ok=True)
        for path in source.iterdir():
            if path.name not in ("target", "Cargo.toml", "Cargo.lock"):
                link(target / path.name, path)
        contents = (source / "Cargo.toml").read_text()
        if package == "siros-zkp-backend-longfellow":
            contents += '\n[dependencies.nym2]\npath = "../kit/nym2"\noptional = true\n'
            feature = 'v2 = ["dep:nym2"]'
        elif package in ("siros-zkp-req-wasm", "e2e"):
            feature = 'v2 = ["siros-zkp-backend-longfellow/v2"]'
        else:
            feature = None
        if feature:
            if "[features]" not in contents:
                contents += "\n[features]\n"
            contents = contents.replace("[features]", f"[features]\n{feature}")
        (target / "Cargo.toml").write_text(contents)
    link(OUT / ".cargo", PROVING / ".cargo")
    for path in (PROVING / "artifacts").glob("*"):
        link(OUT / "artifacts" / path.name, path)
    profiles = (("compact", ""), ("", "-item"), ("compact-age", "-age"), ("age", "-item-age"))
    for profile, suffix in profiles:
        name = f"nym_auth_mdoc_v07{suffix.replace('-', '_')}.lfa2.zst"
        link(
            OUT / "artifacts" / f"longfellow-v2{suffix}" / name,
            OUT / "kit/nym2/artifacts" / profile / "nym2.lfa2.zst",
        )
    print(f"Staged {OUT}. Use --manifest-path {OUT}/Cargo.toml --features v2")


def link(target, source):
    target.parent.mkdir(parents=True, exist_ok=True)
    if not target.is_symlink() or target.resolve() != source.resolve():
        target.symlink_to(os.path.relpath(source, target.parent))


if __name__ == "__main__":
    stage()
