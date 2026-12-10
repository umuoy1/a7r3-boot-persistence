#!/usr/bin/env python3
"""Offline unit test for journal decoder, release header generator, and manifest sealer."""
from __future__ import annotations

import hashlib
import json
import struct
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "boot-guard"))
sys.path.insert(0, str(REPO / "publishers"))
sys.path.insert(0, str(REPO / "imdb-registry"))
from build_imdb import DT_RELCOUNT, PT_LOAD, SHF_ALLOC, SHF_EXECINSTR  # noqa: E402
from configure_release import generate_headers  # noqa: E402
from journal_decode import (  # noqa: E402
    BO_BUILD,
    BO_MAGIC,
    DB,
    NONCE,
    gx,
    observer,
    runtime_recovery,
    summarize,
)
from seal_manifest import MANIFEST_BUILD, MANIFEST_MAGIC, seal_payload_manifest  # noqa: E402


def make_gx(
    phase: int = 2,
    seq: int = 2,
    boot: str = "aaaaaaaa-1111-2222-3333-444444444444",
    error: int = 0,
) -> bytes:
    b = bytearray(256)
    b[:8] = b"A7GXST01"
    struct.pack_into("<IIQII", b, 8, 1, 256, seq, phase, 0x3120B001 if phase in (4, 6) else 0)
    b[32:48] = bytes.fromhex(NONCE)
    b[48:84] = boot.encode("ascii")
    b[88:120] = bytes.fromhex(DB)
    struct.pack_into("<I", b, 120, 151)
    if phase in (4, 6):
        struct.pack_into("<Q", b, 124, 106)
    if phase == 6:
        struct.pack_into("<I", b, 132, error)
    b[224:] = hashlib.sha256(b[:224]).digest()
    return bytes(b)


def make_synthetic_payload_elf(
    dt_relcount: int = 0,
    extra_dyn_tag: int = 0,
    base_vaddr: int = 0,
) -> bytes:
    """Construct a synthetic >= 1024-byte ARM32 ET_DYN ELF exporting A7R_Payload_Entry."""
    b = bytearray(1280)
    text_off = 0x100
    text_va = base_vaddr + text_off
    anchor = bytes(
        (0x10, 0x40, 0x2D, 0xE9, 0x00, 0x00, 0x50, 0xE3, 0x01, 0x00, 0x00, 0x0A, 0x00, 0x00, 0xA0, 0xE3)
    )
    b[text_off : text_off + 16] = anchor
    dynstr = b"\x00A7R_Payload_Entry\x00"
    b[0x140 : 0x140 + len(dynstr)] = dynstr
    struct.pack_into("<IIIBBH", b, 0x180 + 16, 1, text_va, 16, 0x12, 0, 1)
    struct.pack_into("<II", b, 0x200, DT_RELCOUNT, dt_relcount)
    if extra_dyn_tag:
        struct.pack_into("<II", b, 0x208, extra_dyn_tag, text_va)
        struct.pack_into("<II", b, 0x210, 0, 0)
        dyn_sz = 24
    else:
        struct.pack_into("<II", b, 0x208, 0, 0)
        dyn_sz = 16
    shstr = b"\x00.text\x00.dynsym\x00.dynstr\x00.dynamic\x00.shstrtab\x00"
    b[0x240 : 0x240 + len(shstr)] = shstr

    def noff(s: str) -> int:
        return shstr.index(s.encode("ascii") + b"\x00")

    shoff = 0x280
    secs = [
        (0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        (noff(".text"), 1, SHF_ALLOC | SHF_EXECINSTR, text_va, text_off, 32, 0, 0, 4, 0),
        (noff(".dynsym"), 11, SHF_ALLOC, base_vaddr + 0x180, 0x180, 32, 3, 1, 4, 16),
        (noff(".dynstr"), 3, SHF_ALLOC, base_vaddr + 0x140, 0x140, len(dynstr), 0, 0, 1, 0),
        (noff(".dynamic"), 6, SHF_ALLOC | 1, base_vaddr + 0x200, 0x200, dyn_sz, 3, 0, 4, 8),
        (noff(".shstrtab"), 3, 0, 0, 0x240, len(shstr), 0, 0, 1, 0),
    ]
    for idx, s in enumerate(secs):
        struct.pack_into("<10I", b, shoff + idx * 40, *s)

    b[0:16] = b"\x7fELF\x01\x01\x01\x00" + bytes(8)
    struct.pack_into(
        "<HHIIIIIHHHHHH",
        b,
        16,
        3,
        40,
        1,
        text_va,
        52,
        shoff,
        0x05000000,
        52,
        32,
        2,
        40,
        len(secs),
        len(secs) - 1,
    )
    struct.pack_into("<8I", b, 52, PT_LOAD, 0, base_vaddr, base_vaddr, 0x1E0, 0x1E0, 5, 0x1000)
    struct.pack_into(
        "<8I", b, 84, PT_LOAD, 0x200, base_vaddr + 0x200, base_vaddr + 0x200, 0x40, 0x40, 6, 0x1000
    )
    return bytes(b)


def main() -> None:
    checks = 0

    def ck(v: bool) -> None:
        nonlocal checks
        checks += 1
        assert v

    for phase in range(1, 7):
        r = gx(make_gx(phase, error=39))
        ck(bool(r["valid_content"]))
        ck(r["phase"] == phase)
        if phase == 6:
            ck(r["owner_error"] == 39 and r["im_start"] == 106)

    for p in (0, 7):
        ck(not gx(make_gx(p))["valid_content"])
    for n in (0, 16, 255, 257):
        ck(not gx(bytes(n))["valid_content"])
    for off in (0, 8, 16, 32, 48, 88, 224):
        b = bytearray(make_gx())
        b[off] ^= 1
        ck(not gx(bytes(b))["valid_content"])

    a = gx(make_gx(2, 2, boot="aaaaaaaa-1111-2222-3333-444444444444"))
    b_rec = gx(make_gx(1, 1, boot="aaaaaaaa-1111-2222-3333-444444444444"))
    ck(summarize(a, b_rec, str(a["boot"]))["next_source_branch"] == "CONFIRMED_same_boot")
    ck(
        summarize(a, b_rec, "bbbbbbbb-1111-2222-3333-444444444444")["next_source_branch"]
        == "publish_STARTED_then_wait_current_READY"
    )
    # Narrow 1-boot cold battery-pull retry rule: ACCEPTED(seq=2, boot=A) + STARTED(seq=3, boot=B)
    s_boot_b = gx(make_gx(1, 3, boot="bbbbbbbb-1111-2222-3333-444444444444"))
    ck(
        summarize(s_boot_b, a, "cccccccc-1111-2222-3333-444444444444")["next_source_branch"]
        == "single_cold_boot_retry_publish_STARTED"
    )
    ck(
        summarize(
            s_boot_b, a, "cccccccc-1111-2222-3333-444444444444", has_failure_artifacts=True
        )["reason"]
        == 2
    )
    # Same-boot STARTED without currentboot override (or matching boot B) restores standby
    ck(summarize(s_boot_b, a, "bbbbbbbb-1111-2222-3333-444444444444")["reason"] == 2)
    ck(summarize(gx(make_gx(1, 3)), a)["reason"] == 2)
    ck(summarize(gx(make_gx(2, 5)), a)["reason"] == 1)
    ck(summarize(gx(bytes(32)), a)["reason"] == 1)
    ck(summarize(None, None)["next_source_branch"] == "publish_STARTED_then_wait_current_READY")

    obs = bytearray(256)
    struct.pack_into("<4I", obs, 0, BO_MAGIC, 1, BO_BUILD, 256)
    struct.pack_into("<4Q", obs, 64, 1, 1, 1_000_000_000, 61_000_000_000)
    struct.pack_into("<8I", obs, 96, 36, 151, 1, 0, 128, 2, 5, 0)
    struct.pack_into("<4I", obs, 240, 1, 0, 1, 1)
    robs = observer(bytes(obs))
    ck(robs["elapsed_ms"] == 60000 and robs["restored"] == 1 and robs["guard_reason"] == 5)

    # Runtime recovery evidence (AGR1 / 0x31524741, 56 bytes)
    rec56 = struct.pack("<4I8IQ", 0x31524741, 56, 39, 1, 36, 6, 0, 1, 0, 1, 1, 0, 5)
    rrec = runtime_recovery(rec56)
    ck(rrec["magic"] == "AGR1" and rrec["explicit_error"] == 39 and rrec["restored"] == 1)
    try:
        runtime_recovery(bytes(16))
        raise AssertionError("Expected short runtime_recovery rejection")
    except ValueError:
        checks += 1

    custom_rec = bytearray(make_gx(2, 2))
    custom_rec[32:48] = bytes.fromhex("112233445566778899aabbccddeeff00")
    custom_rec[88:120] = bytes.fromhex("aa" * 32)
    custom_rec[224:] = hashlib.sha256(custom_rec[:224]).digest()
    ck(gx(bytes(custom_rec), expected_nonce=None, expected_db=None)["valid_content"] is True)
    ck(
        gx(
            bytes(custom_rec),
            expected_nonce="112233445566778899aabbccddeeff00",
            expected_db="aa" * 32,
        )["valid_content"]
        is True
    )

    with tempfile.TemporaryDirectory() as tmp:
        art = Path(tmp) / "artifacts"
        out = Path(tmp) / "headers"
        art.mkdir()
        (art / "libIMDB.candidate.so").write_bytes(b"\x7fELF\x01\x01\x01" + bytes(4096))

        # Two-stage pre-build (before liba7r_boot_owner.so exists) -> publishers (reusing active nonce)
        pre_summary = generate_headers(art, out_root=out, stage="pre-build")
        nonce_hex = str(pre_summary["nonce"])
        ck(len(nonce_hex) == 32)
        ck((out / "boot-guard/identity.h").is_file())
        ck((out / "boot-guard/configuration.h").is_file())
        ck((out / "boot-owner/core/identity.h").is_file())
        ck("FAILURE_RECORD" not in (out / "boot-owner/core/identity.h").read_text(encoding="utf-8"))

        (art / "liba7r_boot_owner.so").write_bytes(b"\x7fELF\x01\x01\x01" + bytes(8192))
        pub_summary = generate_headers(art, out_root=out, stage="publishers")
        ck(pub_summary["nonce"] == nonce_hex)
        ck((out / "publishers/commit/production_identity.h").is_file())
        ck((out / "publishers/live-update/publication_identity.h").is_file())
        ck((out / "publishers/cleanup/cleanup_identity.h").is_file())
        ck((out / "publishers/cleanup/cleanup_engine.h").is_file())

        # Test seal_manifest.py against synthetic payload ELF
        payload_path = art / "liba7r_payload.so"
        payload_path.write_bytes(make_synthetic_payload_elf(dt_relcount=0))
        manifest_path = art / "a7r_payload_manifest.bin"
        sealed = seal_payload_manifest(
            payload_path, art / "liba7r_boot_owner.so", manifest_path, nonce_hex=nonce_hex
        )
        raw_m = manifest_path.read_bytes()
        ck(len(raw_m) == 128 and raw_m[:8] == MANIFEST_MAGIC)
        vals = struct.unpack_from("<6I", raw_m, 8)
        ck(vals == (1, 128, MANIFEST_BUILD, 1, 1280, 0x100))
        ck(sealed["nonce"] == nonce_hex)

        # Reject non-zero DT_RELCOUNT, DT_INIT_ARRAY (25), and non-zero base PT_LOAD p_vaddr
        for bad_bytes in (
            make_synthetic_payload_elf(dt_relcount=3),
            make_synthetic_payload_elf(extra_dyn_tag=25),
            make_synthetic_payload_elf(base_vaddr=0x4000),
        ):
            bad_payload = art / "bad_payload.so"
            bad_payload.write_bytes(bad_bytes)
            try:
                seal_payload_manifest(
                    bad_payload, art / "liba7r_boot_owner.so", manifest_path, nonce_hex=nonce_hex
                )
                raise AssertionError("Expected fail-closed manifest sealer rejection")
            except ValueError:
                checks += 1

    print(json.dumps({"passed": True, "test": "journal_and_manifest_tools", "checks": checks}))


if __name__ == "__main__":
    main()
