#!/usr/bin/env python3
"""Synchronize deployment identity headers across boot-guard, boot-owner, and publishers.

Supports both two-stage chicken-and-egg-free builds (`--stage pre-build` before
compiling runtime binaries, followed by `--stage publishers` before compiling
publisher tools) and single-shot synchronization (`--stage all`) across:
  - boot-guard/identity.h
  - boot-guard/configuration.h
  - boot-owner/core/identity.h
  - publishers/commit/production_identity.h
  - publishers/live-update/publication_identity.h
  - publishers/cleanup/cleanup_identity.h
  - publishers/cleanup/cleanup_engine.h
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
STOCK_IMDB_SHA256 = "0f4d6355c0f8903714f8af506da7c4d357c9d66ed725fbc9f344fe82c928a321"
STOCK_IMDB_BYTES = 31468
OWNER_BUILD_HEX = "0x3120b001u"

REF_ANCHOR_C = (
    "{45,233,240,65,0,175,136,70,255,247,244,254,5,70,216,177,198,104,52,70,"
    "9,224,163,104,152,69,5,209,99,104,0,32,1,51,99,96,189,232,240,129,36,104,"
    "0,44,243,209,12,32,253,247,126,233,96,177,192,248,8,128,1,35,6,96,67,96,"
    "232,96,32,70,189,232,240,129,111,240,3,0,189,232,240,129,111,240,2,0,189,232}"
)


def _c_byte_array(raw: bytes) -> str:
    return "{" + ",".join(str(b) for b in raw) + "}"


def _file_info(path: Path) -> tuple[int, str, bytes]:
    data = path.read_bytes()
    digest = hashlib.sha256(data).digest()
    return len(data), digest.hex(), digest


def _read_existing_nonce_hex(identity_h: Path) -> str:
    text = identity_h.read_text(encoding="utf-8")
    m = re.search(r"installation\[\]\s*=\s*\{([0-9,\s]+)\}", text)
    if not m:
        raise ValueError(f"Could not parse installation[] from {identity_h}")
    vals = [int(x.strip()) for x in m.group(1).split(",") if x.strip()]
    if len(vals) != 16 or not any(vals):
        raise ValueError(f"Invalid 16-byte installation nonce in {identity_h}")
    return bytes(vals).hex()


def generate_headers(
    artifacts_dir: Path,
    *,
    nonce_hex: str | None = None,
    out_root: Path | None = None,
    stage: str = "all",
    old_owner_so: Path | None = None,
    stock_imdb_sha_hex: str = STOCK_IMDB_SHA256,
    stock_imdb_bytes: int = STOCK_IMDB_BYTES,
) -> dict[str, object]:
    if stage not in ("all", "pre-build", "publishers"):
        raise ValueError(f"Unsupported --stage {stage!r}")

    target_root = out_root or REPO
    owner_id_h = target_root / "boot-owner/core/identity.h"

    if not nonce_hex:
        if stage == "publishers" and owner_id_h.is_file():
            nonce_hex = _read_existing_nonce_hex(owner_id_h)
        else:
            raw_nonce = os.urandom(16)
            if not any(raw_nonce):
                raw_nonce = b"\x01" + bytes(15)
            nonce_hex = raw_nonce.hex()
    nonce_bytes = bytes.fromhex(nonce_hex)
    if len(nonce_bytes) != 16 or not any(nonce_bytes):
        raise ValueError("--nonce must be 32 hex chars representing 16 non-zero bytes")
    nonce_hex = nonce_bytes.hex()

    imdb_path = artifacts_dir / "libIMDB.candidate.so"
    if not imdb_path.is_file():
        imdb_path = artifacts_dir / "libIMDB.so"
    if not imdb_path.is_file():
        raise FileNotFoundError(
            f"Expected libIMDB.candidate.so or libIMDB.so in {artifacts_dir}"
        )

    imdb_bytes, imdb_sha_hex, imdb_sha_raw = _file_info(imdb_path)
    stock_sha_raw = bytes.fromhex(stock_imdb_sha_hex)
    written: list[str] = []

    if stage in ("all", "pre-build"):
        bg_id_h = target_root / "boot-guard/identity.h"
        cfg_h = target_root / "boot-guard/configuration.h"
        for p in (bg_id_h, cfg_h, owner_id_h):
            p.parent.mkdir(parents=True, exist_ok=True)

        bg_id_h.write_text(
            f"static const unsigned char installation[16]={_c_byte_array(nonce_bytes)};\n",
            encoding="utf-8",
        )
        cfg_h.write_text(
            f'static const struct gx_config configuration={{.target="libIMDB.so",'
            f'.retained="libIMDB.a7r-retired-{nonce_hex}.so",'
            f'.standby="libIMDB.a7r-stock-{nonce_hex}.so",'
            f".original_bytes={stock_imdb_bytes},.candidate_bytes={imdb_bytes},"
            f".mode=0555,.uid=57285,.gid=1000,.ready_build={OWNER_BUILD_HEX},.wait_ms=60000,"
            f".original={_c_byte_array(stock_sha_raw)},"
            f".candidate={_c_byte_array(imdb_sha_raw)}}};\n",
            encoding="utf-8",
        )
        owner_id_h.write_text(
            f"#define OWNER_BUILD {OWNER_BUILD_HEX}\n"
            '#define READY_DIR "/tmp/a7r-boot-guard"\n'
            f'#define ENTRY_RECORD "/tmp/a7r-{nonce_hex}-entry.bin"\n'
            f"static const unsigned char installation[]={_c_byte_array(nonce_bytes)};\n"
            f"static const unsigned char ref_anchor[]={REF_ANCHOR_C};\n"
            'static const char*const db_strings[]={"/usr/lib/liba7r_boot_owner.so",'
            '"A7R_Lifecycle_Init","A7R_Lifecycle_Exit","A7R_Lifecycle_Sus",'
            '"A7R_Lifecycle_Res","A7R_Lifecycle_Inact","A7R_Lifecycle_Act"};\n',
            encoding="utf-8",
        )
        written.extend([str(bg_id_h), str(cfg_h), str(owner_id_h)])

    owner_bytes = 0
    owner_sha_hex = ""
    if stage in ("all", "publishers"):
        owner_path = artifacts_dir / "liba7r_boot_owner.so"
        if not owner_path.is_file():
            raise FileNotFoundError(f"Expected liba7r_boot_owner.so in {artifacts_dir}")
        owner_bytes, owner_sha_hex, _ = _file_info(owner_path)
        if old_owner_so is not None:
            old_owner_bytes, old_owner_sha_hex, _ = _file_info(old_owner_so)
        else:
            old_owner_bytes, old_owner_sha_hex = owner_bytes, owner_sha_hex

        commit_id_h = target_root / "publishers/commit/production_identity.h"
        live_id_h = target_root / "publishers/live-update/publication_identity.h"
        clean_id_h = target_root / "publishers/cleanup/cleanup_identity.h"
        clean_eng_h = target_root / "publishers/cleanup/cleanup_engine.h"
        for p in (commit_id_h, live_id_h, clean_id_h, clean_eng_h):
            p.parent.mkdir(parents=True, exist_ok=True)

        prereq_specs = [
            ("a7r-boot-guard.elf", "/usr/bin/a7r-boot-guard.elf", 0, 0, "0555"),
            ("profile", "/tmp/profile", 0, 0, "0444"),
            ("liba7r_boot_owner.so", "/usr/lib/liba7r_boot_owner.so", 0, 0, "0555"),
            ("liba7r_exit_bridge.so", "/usr/lib/liba7r_exit_bridge.so", 0, 0, "0555"),
        ]
        prereq_lines: list[str] = []
        for fname, cam_path, uid, gid, mode_oct in prereq_specs:
            cand = artifacts_dir / fname
            if fname == "profile" and not cand.is_file() and (REPO / "boot-guard/profile").is_file():
                cand = REPO / "boot-guard/profile"
            if cand.is_file():
                sz, _, raw_digest = _file_info(cand)
                prereq_lines.append(
                    f'{{"{cam_path}",{sz},{uid},{gid},{mode_oct},{_c_byte_array(raw_digest)}}},'
                )
            else:
                prereq_lines.append(f'{{"{cam_path}",0,{uid},{gid},{mode_oct},{{0}}}},')

        commit_id_h.write_text(
            "struct staged_prerequisite {const char*path;unsigned bytes,uid,gid,mode;unsigned char hash[32];};\n"
            "static const struct staged_prerequisite prerequisites[]={\n"
            + "\n".join(prereq_lines)
            + "\n};\n"
            f'#define SOURCE_NAME "libIMDB.a7r-candidate-{nonce_hex}.so"\n'
            f'#define RETAINED_ORIGINAL "libIMDB.a7r-original-{nonce_hex}.so"\n',
            encoding="utf-8",
        )

        # Base-runtime immutable dependencies only (decoupled from optional upper-layer payloads).
        live_dep_lines = [
            f'{{"/usr/lib/libIMDB.so",{imdb_bytes},57285,1000,0555,"{imdb_sha_hex}"}},',
        ]
        for fname, cam_path, uid, gid, mode_oct in [
            ("a7r-boot-guard.elf", "/usr/bin/a7r-boot-guard.elf", 0, 0, "0555"),
            ("liba7r_exit_bridge.so", "/usr/lib/liba7r_exit_bridge.so", 0, 0, "0555"),
        ]:
            cand = artifacts_dir / fname
            if cand.is_file():
                sz, sha_hex, _ = _file_info(cand)
                live_dep_lines.append(f'{{"{cam_path}",{sz},{uid},{gid},{mode_oct},"{sha_hex}"}},')
            else:
                live_dep_lines.append(f'{{"{cam_path}",0,{uid},{gid},{mode_oct},""}},')

        live_id_h.write_text(
            "#ifndef A7R_LIVE_PUBLICATION_IDENTITY_H\n"
            "#define A7R_LIVE_PUBLICATION_IDENTITY_H\n"
            f"#define READY_BUILD_ID {OWNER_BUILD_HEX}\n"
            '#define JOURNAL_DIR_PATH "/tmp/a7r-boot-guard"\n'
            f'#define ACCEPTED_REGISTRY_SHA "{imdb_sha_hex}"\n'
            f"static const unsigned char accepted_installation[16]={_c_byte_array(nonce_bytes)};\n"
            "struct dep {const char*path;unsigned bytes,uid,gid,mode;const char*hash;};\n"
            "static const struct dep immutable_dependencies[]={\n"
            + "\n".join(live_dep_lines)
            + "\n};\n"
            '#define UPDATE_TARGET "liba7r_boot_owner.so"\n'
            '#define UPDATE_STANDBY "liba7r_boot_owner.prev-copy.so"\n'
            '#define UPDATE_SOURCE "liba7r_boot_owner.new.so"\n'
            '#define UPDATE_RETAINED "liba7r_boot_owner.prev-retained.so"\n'
            f"#define UPDATE_OLD_BYTES {old_owner_bytes}u\n"
            f"#define UPDATE_NEW_BYTES {owner_bytes}u\n"
            f'#define UPDATE_OLD_SHA "{old_owner_sha_hex}"\n'
            f'#define UPDATE_NEW_SHA "{owner_sha_hex}"\n'
            "#define UPDATE_MODE 0555u\n"
            "#endif\n",
            encoding="utf-8",
        )

        clean_dep_lines = [
            f'{{"/usr/lib/libIMDB.so",{imdb_bytes},57285,1000,0555,"{imdb_sha_hex}"}},',
        ]
        for fname, cam_path, uid, gid, mode_oct in [
            ("a7r-boot-guard.elf", "/usr/bin/a7r-boot-guard.elf", 0, 0, "0555"),
            ("liba7r_boot_owner.so", "/usr/lib/liba7r_boot_owner.so", 0, 0, "0555"),
            ("liba7r_exit_bridge.so", "/usr/lib/liba7r_exit_bridge.so", 0, 0, "0555"),
        ]:
            cand = artifacts_dir / fname
            if cand.is_file():
                sz, sha_hex, _ = _file_info(cand)
                clean_dep_lines.append(f'{{"{cam_path}",{sz},{uid},{gid},{mode_oct},"{sha_hex}"}},')
            else:
                clean_dep_lines.append(f'{{"{cam_path}",0,{uid},{gid},{mode_oct},""}},')

        clean_id_h.write_text(
            "#ifndef A7R_CLEANUP_IDENTITY_H\n"
            "#define A7R_CLEANUP_IDENTITY_H\n"
            f"#define READY_BUILD_ID {OWNER_BUILD_HEX}\n"
            '#define JOURNAL_DIR_PATH "/tmp/a7r-boot-guard"\n'
            f'#define ACCEPTED_REGISTRY_SHA "{imdb_sha_hex}"\n'
            f"static const unsigned char accepted_installation[16]={_c_byte_array(nonce_bytes)};\n"
            "struct dep {const char*path;unsigned bytes,uid,gid,mode;const char*hash;};\n"
            "static const struct dep immutable_dependencies[]={\n"
            + "\n".join(clean_dep_lines)
            + "\n};\n"
            "#endif\n",
            encoding="utf-8",
        )

        clean_eng_h.write_text(
            "#ifndef A7R_OBSOLETE_CLEANUP_ENGINE_H\n"
            "#define A7R_OBSOLETE_CLEANUP_ENGINE_H\n"
            "#include <stdint.h>\n"
            "#ifndef CL_CUSTOM_SPECS\n"
            "#define CL_COUNT 2u\n"
            "#define CL_ALL_MASK ((1u<<CL_COUNT)-1u)\n"
            '#define CL_BOOT ""\n'
            "#define CL_PID 0u\n"
            "#define CL_START 0ull\n"
            "struct cl_spec {const char*name;uint32_t bytes,mode;const char*sha;};\n"
            "static const struct cl_spec cl_specs[CL_COUNT]={\n"
            f'{{"liba7r_boot_owner.prev-copy.so",{old_owner_bytes}u,0555u,"{old_owner_sha_hex}"}},\n'
            f'{{"liba7r_boot_owner.prev-retained.so",{old_owner_bytes}u,0555u,"{old_owner_sha_hex}"}},\n'
            "};\n"
            "static const char*const cl_names[CL_COUNT]={\n"
            ' "liba7r_boot_owner.prev-copy.so",\n'
            ' "liba7r_boot_owner.prev-retained.so"\n'
            "};\n"
            "static const uint64_t cl_expected_inodes[CL_COUNT]={0};\n"
            "#endif /* CL_CUSTOM_SPECS */\n"
            "struct cl_identity {uint64_t dev,ino,size;uint32_t mode,uid,gid,nlink;int64_t mtime,ctime;uint32_t mtime_ns,ctime_ns;uint8_t sha[32];};\n"
            "struct cl_api {\n"
            " void*context;\n"
            " int(*readonly)(void*);int(*qualify)(void*);int(*root_namespace)(void*);\n"
            " int(*remount)(void*,int);\n"
            " int(*open_candidate)(void*,unsigned);\n"
            " int(*identify)(void*,int,struct cl_identity*);\n"
            " int(*namespace_same)(void*,unsigned,int,const struct cl_identity*);\n"
            " int(*references)(void*,const struct cl_identity[CL_COUNT],const int[CL_COUNT]);\n"
            " int(*unlink_candidate)(void*,unsigned);\n"
            " int(*absent)(void*,unsigned);\n"
            " int(*sync_dirs)(void*);\n"
            " int(*close_candidate)(void*,int);\n"
            "};\n"
            "enum {CL_OK=0,CL_INVALID=10,CL_QUALIFY=11,CL_CANDIDATE=12,CL_DISTINCT=13,CL_REFERENCED=14,CL_MOUNT=15,CL_CHANGED=16,CL_UNLINK=17,CL_SYNC=18,CL_CLOSE=19,CL_READONLY=20};\n"
            "struct cl_result {uint32_t code,verified,deleted,readonly,rw_attempted,close_uncertain;struct cl_identity identity[CL_COUNT];};\n"
            "int cl_same(const struct cl_identity*,const struct cl_identity*);\n"
            "int cl_run(const struct cl_api*,int,struct cl_result*);\n"
            "#endif\n",
            encoding="utf-8",
        )
        written.extend([str(commit_id_h), str(live_id_h), str(clean_id_h), str(clean_eng_h)])

    return {
        "stage": stage,
        "nonce": nonce_hex,
        "imdb_bytes": imdb_bytes,
        "imdb_sha256": imdb_sha_hex,
        "owner_bytes": owner_bytes,
        "owner_sha256": owner_sha_hex,
        "headers_written": written,
    }


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument(
        "--artifacts-dir",
        type=Path,
        required=True,
        help="Directory containing user-compiled artifacts",
    )
    p.add_argument(
        "--stage",
        choices=("all", "pre-build", "publishers"),
        default="all",
        help="Two-stage build phase ('pre-build' before runtime build, 'publishers' before publisher build, or 'all')",
    )
    p.add_argument(
        "--nonce",
        help="Optional 32-hex-char 16-byte installation nonce (default: random in pre-build/all, active identity.h in publishers)",
    )
    p.add_argument(
        "--old-owner-so",
        type=Path,
        help="Optional previous liba7r_boot_owner.so when building live_update.elf / cleanup.elf for an upgrade",
    )
    p.add_argument(
        "--out-root",
        type=Path,
        help="Optional output repository root (default: update current repo headers)",
    )
    args = p.parse_args()
    summary = generate_headers(
        args.artifacts_dir,
        nonce_hex=args.nonce,
        out_root=args.out_root,
        stage=args.stage,
        old_owner_so=args.old_owner_so,
    )
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
