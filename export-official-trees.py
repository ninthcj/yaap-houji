#!/usr/bin/env python3
"""Export standalone YAAP official device trees and upstream PR patch series."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys

DEVICE_TREES = (
    ("device/xiaomi/houji", "device_xiaomi_houji", "9236d9e936771ee9587a6569de6a00d340ec5781"),
    ("device/xiaomi/sm8650-common", "device_xiaomi_sm8650-common", "db264b4226242d40477154d93f0fbb9a7cc5a7cc"),
    ("vendor/xiaomi/houji", "vendor_xiaomi_houji", "e7f91c48d3096d423f25d5b036361609d8cfa235"),
)

UPSTREAM_PR_PATCHES = (
    ("hardware_xiaomi", "66389495bf9a81a0e714b4153247f265dedb43a7"),
    ("vendor_yaap", "7ac9801a850fe3db9e08cadf23217a1e83495deb"),
    ("vendor_microg", "29c3c3249daabd2a727a7fa4aedcd4cd87bc3879"),
    ("bootable_recovery", "2bc75fbed39574986be294b510ee07ed269b8176"),
)


def git_out(repo: Path, *args: str) -> str:
    return subprocess.check_output(["git", "-C", str(repo), *args], text=True).strip()


def export_device_tree(src_repo: Path, dst_repo: Path, base_sha: str, branch: str = "seventeen") -> dict[str, object]:
    if not (src_repo / ".git").exists():
        raise FileNotFoundError(f"Missing synced git repository: {src_repo}")
    dirty = git_out(src_repo, "status", "--porcelain")
    if dirty:
        raise RuntimeError(f"Refusing to export dirty repository {src_repo}:\n{dirty}")
    head_sha = git_out(src_repo, "rev-parse", "yaap-17")
    commit_count = int(git_out(src_repo, "rev-list", "--count", f"{base_sha}..{head_sha}"))

    subprocess.run(["git", "clone", "-q", "--no-hardlinks", "--single-branch", "--branch", "yaap-17", str(src_repo), str(dst_repo)], check=True)
    subprocess.run(["git", "-C", str(dst_repo), "branch", "-M", "yaap-17", branch], check=True)
    subprocess.run(["git", "-C", str(dst_repo), "remote", "remove", "origin"], check=True)
    dst_dirty = git_out(dst_repo, "status", "--porcelain")
    if dst_dirty:
        raise RuntimeError(f"Exported repository {dst_repo} is unexpectedly dirty:\n{dst_dirty}")

    return {
        "name": dst_repo.name,
        "branch": branch,
        "base_sha": base_sha,
        "head_sha": git_out(dst_repo, "rev-parse", "HEAD"),
        "commits_above_base": commit_count,
    }


def export_upstream_patches(patches_root: Path, out_prs: Path) -> list[dict[str, object]]:
    entries: list[dict[str, object]] = []
    for slug, base_sha in UPSTREAM_PR_PATCHES:
        src_dir = patches_root / slug
        dst_dir = out_prs / slug
        dst_dir.mkdir(parents=True, exist_ok=True)
        patches = sorted(src_dir.glob("*.patch"))
        for p in patches:
            shutil.copy2(p, dst_dir / p.name)
        entries.append({
            "repo": slug,
            "base_sha": base_sha,
            "patch_count": len(patches),
            "patches": [p.name for p in patches],
        })
    return entries


def main() -> int:
    root = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--yaap-dir", type=Path, default=root / "yaap")
    parser.add_argument("--out-dir", type=Path, required=True)
    args = parser.parse_args()

    yaap_dir = args.yaap_dir.resolve()
    out_dir = args.out_dir.resolve()
    if out_dir.exists():
        raise FileExistsError(f"Output directory already exists: {out_dir}")

    out_trees = out_dir / "device-trees"
    out_prs = out_dir / "upstream-prs"
    tree_manifest = [
        export_device_tree(yaap_dir / rel, out_trees / name, base_sha)
        for rel, name, base_sha in DEVICE_TREES
    ]
    pr_manifest = export_upstream_patches(root / "patches", out_prs)

    manifest = {
        "target_branch": "seventeen",
        "device_trees": tree_manifest,
        "upstream_prs": pr_manifest,
    }
    manifest_path = out_dir / "SUBMISSION_MANIFEST.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"Exported official YAAP trees & PR series -> {out_dir}")
    print(json.dumps(manifest, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
