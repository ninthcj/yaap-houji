#!/usr/bin/env python3
import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_kernel_release(krel: str):
    m = re.match(r"^(\d+\.\d+)\.\d+-(android\d+)-\d+-g([0-9a-f]+)", krel)
    if not m:
        raise ValueError(f"Unexpected kernel_release format: {krel}")
    short_ver, android_ver, short_sha = m.groups()
    return short_ver, f"{android_ver}-{short_ver}", short_sha


def resolve_upstream_commit(kernel_repo: Path, short_ver: str, fallback_sha: str) -> str:
    candidates = [
        kernel_repo / f"kernel-{short_ver}" / "kp6" / "common",
        kernel_repo / "kp6" / "common",
    ]
    for repo in candidates:
        if (repo / ".git").exists():
            res = subprocess.run(
                ["git", "-C", str(repo), "rev-parse", "HEAD"],
                capture_output=True,
                text=True,
                check=False,
            )
            if res.returncode == 0 and res.stdout.strip():
                return res.stdout.strip()
    return fallback_sha


def main() -> int:
    repo_root = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(
        description="Stage verified Pure GKI 2.0 kernel/DT/DLKM artifacts into yaap/kernel/prebuilts/houji-gki."
    )
    parser.add_argument("--kernel-repo", type=Path, default=repo_root.parent / "SM8650-houji")
    parser.add_argument("--out-dir", type=Path, default=None)
    parser.add_argument("--dt-dir", type=Path, default=None)
    parser.add_argument("--dest", type=Path, default=repo_root / "yaap/kernel/prebuilts/houji-gki")
    args = parser.parse_args()

    kernel_repo = args.kernel_repo.resolve()
    out_dir = (args.out_dir or (kernel_repo / "out-6.18")).resolve()
    dt_dir = (args.dt_dir or (kernel_repo / "devicetree-houji/out")).resolve()
    dest = args.dest.resolve()

    verify_json = out_dir / "images/ASSEMBLY_VERIFICATION.json"
    if not verify_json.is_file():
        sys.exit(f"Missing {verify_json}; run assemble-images-6.18.py first.")
    verify_data = json.loads(verify_json.read_text(encoding="utf-8"))
    if verify_data.get("status") != "PASS":
        sys.exit(f"Refusing to stage unverified kernel build: status={verify_data.get('status')}")
    if not verify_data.get("rootless", False):
        sys.exit("Refusing to stage non-rootless kernel build.")

    krel = verify_data["kernel_release"]
    short_ver, gki_branch, short_sha = parse_kernel_release(krel)
    upstream_commit = resolve_upstream_commit(kernel_repo, short_ver, short_sha)

    src_image = out_dir / "staged-modules/Image"
    src_symvers = out_dir / "staged-modules/vmlinux.symvers"
    src_dtb = dt_dir / "dtb.img"
    src_dtbo = dt_dir / "dtbo.img"
    src_sdlkm = out_dir / "work/system_dlkm_stage/lib/modules" / krel
    src_vdlkm = out_dir / "work/vendor_dlkm_stage/lib/modules"
    src_vram = out_dir / "work/vendor_ramdisk_stage/lib/modules"

    for p in (src_image, src_symvers, src_dtb, src_dtbo, src_sdlkm, src_vdlkm, src_vram):
        if not p.exists():
            sys.exit(f"Required input missing: {p}")

    tmp = dest.parent / f"{dest.name}.tmp"
    bak = dest.parent / f"{dest.name}.bak"
    if tmp.exists():
        shutil.rmtree(tmp)
    tmp.mkdir(parents=True)

    shutil.copy(src_image, tmp / "Image")
    shutil.copy(src_symvers, tmp / "vmlinux.symvers")
    (tmp / "dtb").mkdir()
    shutil.copy(src_dtb, tmp / "dtb" / f"houji-{short_ver}.dtb")
    shutil.copy(src_dtbo, tmp / "dtbo.img")

    shutil.copytree(src_sdlkm, tmp / "system_dlkm/lib/modules" / krel, copy_function=shutil.copy)
    shutil.copytree(src_vdlkm, tmp / "vendor_dlkm/lib/modules", copy_function=shutil.copy)
    shutil.copytree(src_vram, tmp / "vendor_ramdisk/lib/modules", copy_function=shutil.copy)

    provenance = {
        "gki_branch": gki_branch,
        "gki_build_mode": f"source-built-{gki_branch}-pure-oot-ddk",
        "gki_release": krel,
        "gki_upstream_commit": upstream_commit,
        "patches": [],
    }
    (tmp / "provenance.json").write_text(
        json.dumps(provenance, indent=2) + "\n", encoding="utf-8"
    )

    files = sorted(p for p in tmp.rglob("*") if p.is_file())
    sums_lines = [f"{sha256_file(p)}  {p.relative_to(tmp).as_posix()}" for p in files]
    (tmp / "SHA256SUMS").write_text("\n".join(sums_lines) + "\n", encoding="utf-8")

    if bak.exists():
        shutil.rmtree(bak)
    if dest.exists():
        dest.rename(bak)
    tmp.rename(dest)
    if bak.exists():
        shutil.rmtree(bak)

    ko_counts = {
        "system_dlkm": len(list((dest / "system_dlkm").rglob("*.ko"))),
        "vendor_dlkm": len(list((dest / "vendor_dlkm").rglob("*.ko"))),
        "vendor_ramdisk": len(list((dest / "vendor_ramdisk").rglob("*.ko"))),
    }
    print(f"Staged {krel} ({gki_branch}) -> {dest}")
    print(f"Modules: {ko_counts}, total hashed files: {len(sums_lines)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
