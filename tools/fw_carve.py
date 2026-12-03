"""Carve a GS105Ev2 firmware .bin into COMMON + per-bank images for Ghidra.

Reproduces, as a script, the carving steps this project did by hand (and
re-derived ad hoc) across many analysis rounds: strip the 20-byte container
header (see ``fw_header.py`` / ``docs/FIRMWARE-FORMAT.md``), split the
payload into the 32 KiB COMMON region (``0x0000``-``0x7fff``, always
mapped) and a sequence of 32 KiB banks (``0x8000``-``0xffff`` of the
embedded 8051's logical address space, selected one at a time via SFR
``0x96`` -- see ``docs/GHIDRA-NOTES.md``), and write out the
``common_bankN.bin`` files the rest of this project's tooling (and the
Ghidra MCP import steps documented in ``GHIDRA-NOTES.md``) expect: each one
is COMMON concatenated with bank N, ready to import as
``8051:BE:16:default``.

The last bank is very often partial -- whatever bytes are left over after
the full 32 KiB banks are carved out, which can be zero bytes (meaning the
previous bank was the last one). This script reports that explicitly
rather than padding it, since padding would silently fabricate bytes that
were never in the image.

Usage:
    python tools/fw_carve.py <path-to-bin> [--out-dir DIR] [--common-only]

``<path-to-bin>`` is the *container* file (with its 20-byte header), the
same file ``fw_header.py`` takes -- not a pre-stripped payload. Pass a
payload-only file with ``--no-header`` if you already stripped it (e.g.
with ``tools/fw_header.py`` logic, or a previous run of this script).

Output, under ``--out-dir`` (default: a sibling ``<name>.carved/`` directory
next to the input file):
    payload.bin              -- the stripped payload, header removed
    common.bin                -- bytes [0x0000, 0x8000) of the payload
    bank<N>.bin                -- bytes of bank N alone (32 KiB, or less for
                                   a partial final bank)
    common_bank<N>.bin         -- common.bin + bank<N>.bin concatenated,
                                   the file to hand to Ghidra's import_file
                                   with language "8051:BE:16:default"

Never run this from inside ``downloads/`` with the firmware as the working
directory (see ``AGENTS.md`` on untrusted downloaded files) -- pass the
firmware's path as an argument instead, as the usage above does.
"""

from __future__ import annotations

import argparse
import struct
import sys
from pathlib import Path

HEADER_LEN = 20
EXPECTED_MAGIC = 0x87654321
EXPECTED_MARKER = 0x332255FF
BANK_SIZE = 0x8000  # 32 KiB: both COMMON and each banked window.


def strip_header(data: bytes, *, path_for_errors: str) -> bytes:
    """Validate and remove the 20-byte container header, returning the payload."""
    if len(data) < HEADER_LEN:
        raise ValueError(f"{path_for_errors}: shorter than the 20-byte header")
    magic = struct.unpack_from("<I", data, 0x00)[0]
    length = struct.unpack_from(">I", data, 0x04)[0]
    marker = struct.unpack_from(">I", data, 0x10)[0]
    payload = data[HEADER_LEN:]
    if magic != EXPECTED_MAGIC:
        print(
            f"warning: {path_for_errors}: magic 0x{magic:08x} != expected "
            f"0x{EXPECTED_MAGIC:08x} -- proceeding anyway, but this may not "
            "be a GS105Ev2 container",
            file=sys.stderr,
        )
    if length != len(payload):
        print(
            f"warning: {path_for_errors}: declared payload length "
            f"{length} != actual {len(payload)}",
            file=sys.stderr,
        )
    if marker != EXPECTED_MARKER:
        print(
            f"warning: {path_for_errors}: sub-header marker 0x{marker:08x} "
            f"!= expected 0x{EXPECTED_MARKER:08x}",
            file=sys.stderr,
        )
    return payload


def bank_layout(payload_len: int) -> list[tuple[int, int]]:
    """Return [(bank_index, bank_byte_length), ...] for a payload of this length.

    Bank 0 starts right after COMMON (payload offset ``BANK_SIZE``). The
    last entry may be shorter than ``BANK_SIZE`` (a partial final bank);
    if the payload ends exactly on a bank boundary, every bank is full and
    there is no partial entry.
    """
    banked_len = payload_len - BANK_SIZE
    if banked_len <= 0:
        return []
    banks = []
    remaining = banked_len
    index = 0
    while remaining > 0:
        length = min(BANK_SIZE, remaining)
        banks.append((index, length))
        remaining -= length
        index += 1
    return banks


def carve(
    bin_path: Path, *, out_dir: Path, has_header: bool, common_only: bool
) -> None:
    raw = bin_path.read_bytes()
    payload = strip_header(raw, path_for_errors=str(bin_path)) if has_header else raw

    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "payload.bin").write_bytes(payload)

    common = payload[0:BANK_SIZE]
    if len(common) < BANK_SIZE:
        print(
            f"warning: payload is only {len(payload)} bytes, shorter than "
            f"one COMMON region ({BANK_SIZE}) -- writing what there is",
            file=sys.stderr,
        )
    (out_dir / "common.bin").write_bytes(common)
    print(f"wrote {out_dir / 'common.bin'} ({len(common)} bytes)")

    if common_only:
        return

    banks = bank_layout(len(payload))
    if not banks:
        print("no banked region present (payload fits entirely in COMMON)")
        return

    for index, length in banks:
        start = BANK_SIZE + index * BANK_SIZE
        bank_bytes = payload[start : start + length]
        partial = " (PARTIAL)" if length < BANK_SIZE else ""
        (out_dir / f"bank{index}.bin").write_bytes(bank_bytes)
        combined = common + bank_bytes
        combined_path = out_dir / f"common_bank{index}.bin"
        combined_path.write_bytes(combined)
        print(
            f"wrote {combined_path} ({len(combined)} bytes = "
            f"{len(common)} common + {length} bank{partial})"
        )

    print(
        f"\n{len(banks)} bank(s), 0-{banks[-1][0]}; "
        f"last bank is {'partial' if banks[-1][1] < BANK_SIZE else 'full'} "
        f"({banks[-1][1]} of {BANK_SIZE} bytes)."
    )


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("bin_path", type=Path, help="path to the firmware .bin")
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=None,
        help="output directory (default: <bin_path>.carved/ next to the input)",
    )
    parser.add_argument(
        "--no-header",
        action="store_true",
        help="treat the input as an already-stripped payload, not a container",
    )
    parser.add_argument(
        "--common-only",
        action="store_true",
        help="only extract common.bin and payload.bin, skip per-bank files",
    )
    args = parser.parse_args(argv)

    out_dir = args.out_dir or args.bin_path.with_suffix(args.bin_path.suffix + ".carved")
    carve(
        args.bin_path,
        out_dir=out_dir,
        has_header=not args.no_header,
        common_only=args.common_only,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
