#!/usr/bin/env python3
"""Build static ARMv7 transactional publisher utilities (commit, live_update, cleanup)."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent


def find_zig(explicit: str | None) -> str:
    cand = explicit or os.environ.get("ZIG") or shutil.which("zig")
    if not cand or (not shutil.which(cand) and not Path(cand).is_file()):
        raise FileNotFoundError("zig compiler not found; set ZIG=/path/to/zig or pass --zig")
    return cand


def build_publishers(out_dir: Path, zig: str | None = None) -> dict[str, dict[str, object]]:
    zig_bin = find_zig(zig)
    out_dir.mkdir(parents=True, exist_ok=True)
    targets = {
        "commit": [HERE / "commit/main.c"],
        "live_update": [HERE / "live-update/live_update.c"],
        "cleanup": [HERE / "cleanup/cleanup.c", HERE / "cleanup/cleanup_engine.c"],
    }
    built: dict[str, dict[str, object]] = {}
    for name, srcs in targets.items():
        out_elf = out_dir / f"{name}.elf"
        cmd = [
            zig_bin,
            "cc",
            "-target",
            "arm-linux-musleabi",
            "-mcpu=cortex_a9",
            "-Os",
            "-static",
            "-Wall",
            "-Wextra",
            "-Werror",
            *map(str, srcs),
            "-o",
            str(out_elf),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"publisher {name!r} build failed:\n{res.stderr}")
        raw = out_elf.read_bytes()
        built[name] = {
            "name": out_elf.name,
            "bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
        }
    return built


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--out-dir", type=Path, required=True)
    p.add_argument("--zig", help="Path to zig binary")
    args = p.parse_args()
    print(json.dumps(build_publishers(args.out_dir, args.zig), indent=2))


if __name__ == "__main__":
    main()
