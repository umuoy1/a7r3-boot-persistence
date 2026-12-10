#!/usr/bin/env python3
"""Build minimal reference payload (liba7r_payload.so) against extracted FW 3.10 ABI."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
sys.path.insert(0, str(REPO / "boot-owner"))
from build import patch_dt_relcount_zero  # noqa: E402


def build_minimal_payload(
    fw_root: Path, output: Path, zig: str | None = None
) -> dict[str, object]:
    zig_bin = zig or os.environ.get("ZIG") or shutil.which("zig")
    if not zig_bin or (not shutil.which(zig_bin) and not Path(zig_bin).is_file()):
        raise FileNotFoundError("zig compiler not found; set ZIG=/path/to/zig or pass --zig")

    root_lib = fw_root / "nflasha7/export/lib"
    output.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        zig_bin,
        "cc",
        "-target",
        "arm-linux-gnueabi",
        "-mcpu=cortex_a9",
        "-marm",
        "-mfloat-abi=soft",
        "-Os",
        "-fno-builtin",
        "-fno-stack-protector",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-nostdlib",
        "-shared",
        "-fPIC",
        "-fvisibility=hidden",
        "-I" + str(REPO / "include"),
        "-Wl,--hash-style=sysv",
        "-Wl,-z,now",
        "-Wl,-z,defs",
        "-Wl,-z,noexecstack",
        "-Wl,-soname,liba7r_payload.so",
        "-Wl,--version-script=" + str(HERE / "exports.map"),
        str(HERE / "payload.c"),
        str(root_lib / "libdl-2.11.2.so"),
        str(root_lib / "libc-2.11.2.so"),
        "-o",
        str(output),
    ]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"minimal-payload build failed:\n{res.stderr}")
    raw = patch_dt_relcount_zero(output)
    return {
        "name": output.name,
        "bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
    }


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--fw-root", type=Path, default=os.environ.get("A7R3_FW_ROOT"))
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--zig", help="Path to zig binary")
    args = p.parse_args()
    if not args.fw_root:
        p.error("Provide --fw-root or set A7R3_FW_ROOT")
    print(
        json.dumps(
            build_minimal_payload(Path(args.fw_root), args.output, args.zig),
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
