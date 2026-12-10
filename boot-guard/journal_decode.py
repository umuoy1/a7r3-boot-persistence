#!/usr/bin/env python3
"""Offline decoder for boot-guard dual-slot 256B journal, observer, and runtime records."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
from pathlib import Path

NONCE = "00112233445566778899aabbccddeeff"
DB = "38579f6ca90b7b5aa5e524fcb0621fb75204de5981a754b965e593cb6ec9a6e2"
BO_MAGIC = 0x314F4241
BO_BUILD = 0x3120B101
RR_MAGIC = 0x31524741  # "AGR1"

PHASE = {
    1: "STARTED",
    2: "ACCEPTED",
    3: "RESTORE_INTENT",
    4: "READY",
    5: "DONE",
    6: "FAILURE",
}
REASON = {
    0: "none",
    1: "invalid_or_uncertain_journal",
    2: "latest_phase_not_ACCEPTED",
    3: "journal_publish_failed",
    4: "clock_or_sleep_failed",
    5: "READY_wait_expired",
    6: "authenticated_runtime_failure",
}


def gx(
    b: bytes,
    *,
    expected_nonce: str | None = NONCE,
    expected_db: str | None = DB,
) -> dict[str, object]:
    r: dict[str, object] = {
        "bytes_observed": len(b),
        "sha256": hashlib.sha256(b).hexdigest(),
        "valid_content": False,
        "errors": [],
    }
    if len(b) != 256:
        r["errors"] = ["length"]
        return r

    abi, n, seq, phase, code = struct.unpack_from("<IIQII", b, 8)
    pid = struct.unpack_from("<I", b, 120)[0]
    rawboot = b[48:88]
    boot = rawboot[:36].decode("ascii", errors="replace")
    digest_valid = hashlib.sha256(b[:224]).digest() == b[224:]
    r.update(
        magic=b[:8].decode("ascii", errors="replace"),
        abi=abi,
        declared_bytes=n,
        seq=seq,
        phase=phase,
        phase_name=PHASE.get(phase, "UNKNOWN"),
        code=code,
        nonce=b[32:48].hex(),
        boot=boot,
        candidate=b[88:120].hex(),
        pid=pid,
        extra_hex=b[124:224].hex(),
        digest_valid=digest_valid,
    )

    e: list[str] = []
    if b[:8] != b"A7GXST01" or abi != 1 or n != 256:
        e.append("framing")
    if not (0 < seq <= (1 << 64) - 5) or phase not in PHASE:
        e.append("seq_or_phase")
    if expected_nonce is not None and b[32:48].hex() != expected_nonce.lower():
        e.append("nonce")
    elif expected_nonce is None and not any(b[32:48]):
        e.append("nonce")
    if expected_db is not None and b[88:120].hex() != expected_db.lower():
        e.append("candidate")
    elif expected_db is None and not any(b[88:120]):
        e.append("candidate")
    if not digest_valid:
        e.append("digest")
    if rawboot[36:] != bytes(4) or not re.fullmatch(
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", boot
    ):
        e.append("boot")
    extra = b[124:224]
    used = 8 if phase == 4 else 12 if phase == 6 else 0
    if any(extra[used:]):
        e.append("reserved_extra")
    if phase in (4, 6):
        r["im_start"] = struct.unpack_from("<Q", extra)[0]
    if phase == 6:
        r["owner_error"] = struct.unpack_from("<I", extra, 8)[0]

    r["errors"] = e
    r["valid_content"] = not e
    r["metadata_checked"] = False
    return r


def observer(b: bytes) -> dict[str, object]:
    if len(b) != 256:
        raise ValueError("observer length")
    if struct.unpack_from("<4I", b) != (BO_MAGIC, 1, BO_BUILD, 256):
        raise ValueError("observer framing/build mismatch")
    keys = (
        "launcher_pid shell_pid observer_parent worker_pid "
        "worker_ppid_before worker_ppid_after uid ancestry_qualified"
    ).split()
    r: dict[str, object] = dict(zip(keys, struct.unpack_from("<8I", b, 32)))
    r.update(
        dict(
            zip(
                "launcher_start shell_start mono_begin_ns mono_end_ns".split(),
                struct.unpack_from("<4Q", b, 64),
            )
        )
    )
    r.update(
        dict(
            zip(
                "boot_id_bytes im_pid im_seen status flags guard_code guard_reason journal_error".split(),
                struct.unpack_from("<8I", b, 96),
            )
        )
    )
    r["im_start"] = struct.unpack_from("<Q", b, 128)[0]
    r["boot"] = b[136:172].decode("ascii", errors="replace")
    r["nonce"] = b[16:32].hex()
    r.update(
        dict(
            zip(
                "restored ready readonly attempted_rename".split(),
                struct.unpack_from("<4I", b, 240),
            )
        )
    )
    r["reason_name"] = REASON.get(int(r["guard_reason"]), "UNKNOWN")
    r["elapsed_ms"] = (int(r["mono_end_ns"]) - int(r["mono_begin_ns"])) // 1_000_000
    return r


def runtime_recovery(b: bytes) -> dict[str, object]:
    if len(b) != 56:
        raise ValueError("runtime recovery record length")
    magic, nbytes, explicit_error, monitor = struct.unpack_from("<4I", b, 0)
    if magic != RR_MAGIC or nbytes != 56:
        raise ValueError("runtime recovery record framing")
    (
        code,
        reason,
        journal_error,
        restored,
        ready,
        readonly,
        attempted_rename,
        invalid_ready,
        sequence,
    ) = struct.unpack_from("<8IQ", b, 16)
    return {
        "magic": "AGR1",
        "explicit_error": explicit_error,
        "monitor": monitor,
        "code": code,
        "reason": reason,
        "reason_name": REASON.get(reason, "UNKNOWN"),
        "journal_error": journal_error,
        "restored": restored,
        "ready": ready,
        "readonly": readonly,
        "attempted_rename": attempted_rename,
        "invalid_ready": invalid_ready,
        "sequence": sequence,
    }


def summarize(
    a: dict[str, object] | None,
    b: dict[str, object] | None,
    current_boot: str | None = None,
    *,
    has_failure_artifacts: bool = False,
) -> dict[str, object]:
    rows = [x for x in (a, b) if x is not None]
    valid = [x for x in rows if x.get("valid_content")]
    if len(valid) != len(rows):
        return {"next_source_branch": "restore", "reason": 1, "observed_only": True}
    if len(valid) == 2 and abs(int(valid[0]["seq"]) - int(valid[1]["seq"])) != 1:
        return {"next_source_branch": "restore", "reason": 1, "observed_only": True}
    if not valid:
        return {
            "next_source_branch": "publish_STARTED_then_wait_current_READY",
            "observed_only": True,
        }
    best = max(valid, key=lambda r: int(r["seq"]))
    if best["phase"] != 2:
        if len(valid) == 2 and current_boot is not None and not has_failure_artifacts:
            prev = min(valid, key=lambda r: int(r["seq"]))
            boots = {str(prev["boot"]), str(best["boot"]), current_boot}
            if (
                prev["phase"] == 2
                and best["phase"] == 1
                and prev["code"] == 0
                and best["code"] == 0
                and int(best["seq"]) == int(prev["seq"]) + 1
                and len(boots) == 3
            ):
                return {
                    "next_source_branch": "single_cold_boot_retry_publish_STARTED",
                    "highest_seq": best["seq"],
                    "observed_only": True,
                }
        return {
            "next_source_branch": "restore",
            "reason": 2,
            "highest_seq": best["seq"],
            "observed_only": True,
        }
    branch = (
        "CONFIRMED_same_boot"
        if current_boot == best["boot"]
        else "publish_STARTED_then_wait_current_READY"
    )
    return {
        "next_source_branch": branch,
        "highest_seq": best["seq"],
        "observed_only": True,
    }


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("file", type=Path)
    p.add_argument("--kind", choices=["gx", "observer", "runtime"], default="gx")
    p.add_argument("--nonce", help="Expected 32-hex installation nonce for gx journal records")
    p.add_argument(
        "--db-sha256",
        help="Expected 64-hex candidate libIMDB.so SHA-256 for gx journal records",
    )
    p.add_argument(
        "--any-identity",
        action="store_true",
        help="Accept any non-zero installation nonce and candidate SHA-256",
    )
    a = p.parse_args()
    raw = a.file.read_bytes()
    if a.kind == "observer":
        print(json.dumps(observer(raw), indent=2))
    elif a.kind == "runtime":
        print(json.dumps(runtime_recovery(raw), indent=2))
    else:
        exp_nonce = None if a.any_identity else (a.nonce or NONCE)
        exp_db = None if a.any_identity else (a.db_sha256 or DB)
        print(json.dumps(gx(raw, expected_nonce=exp_nonce, expected_db=exp_db), indent=2))


if __name__ == "__main__":
    main()
