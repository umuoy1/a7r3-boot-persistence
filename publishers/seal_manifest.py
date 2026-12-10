#!/usr/bin/env python3
"""Seal a 128-byte A7PBM001 payload manifest for a custom liba7r_payload.so.

Decouples custom payload DSO builds from liba7r_boot_owner.so so users can
compile and update /usr/lib/liba7r_payload.so + /usr/lib/a7r_payload_manifest.bin
without modifying or re-hashing liba7r_boot_owner.so or libIMDB.so.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "imdb-registry"))
from build_imdb import DT_RELCOUNT, Elf32View, PT_LOAD  # noqa: E402

MANIFEST_MAGIC = b"A7PBM001"
MANIFEST_BUILD = 0x3120C001
ENTRY_SYMBOL = "A7R_Payload_Entry"
PT_GNU_STACK = 0x6474E551
PF_X = 0x1
PF_W = 0x2
FORBIDDEN_DYNAMIC_TAGS = {
    12: "DT_INIT",
    13: "DT_FINI",
    25: "DT_INIT_ARRAY",
    26: "DT_FINI_ARRAY",
}


def read_nonce_from_identity_header(identity_h: Path) -> bytes:
    text = identity_h.read_text(encoding="utf-8")
    m = re.search(r"installation\[\]\s*=\s*\{([0-9,\s]+)\}", text)
    if not m:
        raise ValueError(f"Could not parse installation[] from {identity_h}")
    vals = [int(x.strip()) for x in m.group(1).split(",") if x.strip()]
    if len(vals) != 16 or not any(vals):
        raise ValueError(f"Invalid 16-byte installation nonce in {identity_h}")
    return bytes(vals)


def seal_payload_manifest(
    payload_so: Path,
    owner_so: Path,
    output: Path,
    *,
    nonce_hex: str | None = None,
    entry_symbol: str = ENTRY_SYMBOL,
) -> dict[str, object]:
    payload_raw = payload_so.read_bytes()
    owner_raw = owner_so.read_bytes()
    if not (1024 <= len(payload_raw) <= 1048576):
        raise ValueError(f"Payload DSO byte length {len(payload_raw)} outside [1024, 1048576]")
    if not (4096 <= len(owner_raw) <= 1048576):
        raise ValueError(f"Owner DSO byte length {len(owner_raw)} outside [4096, 1048576]")

    if nonce_hex:
        nonce_bytes = bytes.fromhex(nonce_hex)
    else:
        nonce_bytes = read_nonce_from_identity_header(REPO / "boot-owner/core/identity.h")
    if len(nonce_bytes) != 16 or not any(nonce_bytes):
        raise ValueError("Installation nonce must be 16 non-zero bytes")

    elf = Elf32View(payload_raw)
    if elf.e_type != 3 or elf.e_machine != 40:
        raise ValueError("Payload must be a 32-bit ARM ET_DYN shared object")

    load_phdrs = [ph for ph in elf.phdrs if ph["p_type"] == PT_LOAD]
    if not load_phdrs or min(int(ph["p_vaddr"]) for ph in load_phdrs) != 0:
        raise ValueError("Payload ET_DYN base PT_LOAD p_vaddr must be 0")

    for ph in elf.phdrs:
        if ph["p_type"] == PT_LOAD and (ph["p_flags"] & (PF_W | PF_X)) == (PF_W | PF_X):
            raise ValueError("Payload contains forbidden RWX PT_LOAD segment")
        if ph["p_type"] == PT_GNU_STACK and (ph["p_flags"] & PF_X):
            raise ValueError("Payload contains forbidden executable PT_GNU_STACK")
    for _, d_tag, d_val in elf.dynamic_tags():
        if d_tag == DT_RELCOUNT and d_val != 0:
            raise ValueError(
                "Payload has non-zero DT_RELCOUNT; patch DT_RELCOUNT=0 for ld-2.11.2.so safety"
            )
        if d_tag in FORBIDDEN_DYNAMIC_TAGS:
            raise ValueError(
                f"Payload contains forbidden {FORBIDDEN_DYNAMIC_TAGS[d_tag]} constructor/destructor"
            )

    syms = {s["name"]: s for s in elf.dynsym_symbols()}
    if entry_symbol not in syms:
        raise ValueError(f"Payload missing exported symbol {entry_symbol!r} in .dynsym")
    sym = syms[entry_symbol]
    if int(sym["st_shndx"]) == 0 or int(sym["st_value"]) == 0:
        raise ValueError(f"Exported symbol {entry_symbol!r} is undefined or zero-valued")

    entry_offset = int(sym["st_value"])
    code_va = entry_offset & ~1
    if code_va > 0x01000000:
        raise ValueError(f"Entry offset {entry_offset:#x} exceeds maximum allowed VA")

    in_exec_load = False
    for ph in elf.phdrs:
        if ph["p_type"] == PT_LOAD and (ph["p_flags"] & PF_X):
            if ph["p_vaddr"] <= code_va and code_va + 16 <= ph["p_vaddr"] + ph["p_filesz"]:
                in_exec_load = True
                break
    if not in_exec_load:
        raise ValueError(f"Entry symbol {entry_symbol!r} ({code_va:#x}) not in executable PT_LOAD")

    entry_anchor = elf.read_va(code_va, 16)
    if not any(entry_anchor):
        raise ValueError("Entry instruction anchor is all zeros")

    payload_sha = hashlib.sha256(payload_raw).digest()
    owner_sha = hashlib.sha256(owner_raw).digest()

    manifest = struct.pack(
        "<8s6I32s16s32s16s",
        MANIFEST_MAGIC,
        1,
        128,
        MANIFEST_BUILD,
        1,
        len(payload_raw),
        entry_offset,
        payload_sha,
        entry_anchor,
        owner_sha,
        nonce_bytes,
    )
    assert len(manifest) == 128
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(manifest)

    return {
        "manifest_path": str(output),
        "manifest_bytes": len(manifest),
        "manifest_sha256": hashlib.sha256(manifest).hexdigest(),
        "magic": MANIFEST_MAGIC.decode("ascii"),
        "payload_bytes": len(payload_raw),
        "payload_sha256": payload_sha.hex(),
        "entry_symbol": entry_symbol,
        "entry_offset": entry_offset,
        "entry_anchor_hex": entry_anchor.hex(),
        "owner_bytes": len(owner_raw),
        "owner_sha256": owner_sha.hex(),
        "nonce": nonce_bytes.hex(),
    }


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--payload-so", type=Path, required=True, help="Path to liba7r_payload.so")
    p.add_argument("--owner-so", type=Path, required=True, help="Path to liba7r_boot_owner.so")
    p.add_argument(
        "--output",
        type=Path,
        required=True,
        help="Output path for 128-byte a7r_payload_manifest.bin",
    )
    p.add_argument(
        "--nonce",
        help="32-hex installation nonce (default: read from boot-owner/core/identity.h)",
    )
    args = p.parse_args()
    print(
        json.dumps(
            seal_payload_manifest(
                args.payload_so, args.owner_so, args.output, nonce_hex=args.nonce
            ),
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
