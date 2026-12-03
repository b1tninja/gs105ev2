"""Compare two GS105Ev2 firmware payloads at the byte level.

Reproduces, as a script, the manual comparison done in
``docs/GHIDRA-NOTES.md`` Round 31 ("carving 1.6.0.6, and every architectural
finding transfers"): check whether the low-memory reset/interrupt-vector
region and the bank-select stub table are the same between two builds, and
report the first differing bytes in the COMMON region generally. This is
read-only byte comparison -- it does not touch Ghidra or any running
instance, and is meant to run *before* deciding whether a new firmware
version needs its own full Ghidra pass (if the vector table and stub table
match, Round 25/26's architectural findings almost certainly transfer
directly; if they don't, that firmware needs its own look).

Usage:
    python tools/fw_compare.py <a.bin> <b.bin> [--no-header] [--full-diff]

Both arguments are *container* files (20-byte header + payload), the same
files ``fw_header.py``/``fw_carve.py`` take. Pass ``--no-header`` if either
file is already a stripped payload (e.g. the ``payload.bin`` ``fw_carve.py``
writes).

``--full-diff`` additionally reports every differing byte run across the
first 32 KiB (COMMON) of each payload, not just the known vector-table
checkpoints -- useful for spotting *where* two versions actually diverge,
not just confirming the known anchors still match.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

HEADER_LEN = 20

# (label, offset, length) -- the specific checkpoints Round 31 compared by
# hand. Length is deliberately just enough to see the instruction's opcode
# and operand; these are not meant to be disassembled, just byte-compared.
VECTOR_CHECKPOINTS: list[tuple[str, int, int]] = [
    ("RST @ 0x0000", 0x0000, 3),
    ("IE0 @ 0x0003", 0x0003, 3),
    ("bank_select_from_R7 @ 0x0006", 0x0006, 3),
    ("TF0 @ 0x000B", 0x000B, 3),
    ("IE1 @ 0x0013", 0x0013, 3),
    ("SP/watchdog init @ 0x0022", 0x0022, 9),
    ("TF2/EXF2 @ 0x002B", 0x002B, 6),
    ("decompression-loop opening @ 0x0034", 0x0034, 4),
    ("bank-select stub #0 @ 0x0100", 0x0100, 12),
]


def strip_header(data: bytes) -> bytes:
    if len(data) < HEADER_LEN:
        raise ValueError("shorter than the 20-byte header")
    return data[HEADER_LEN:]


def load_payload(path: Path, *, has_header: bool) -> bytes:
    data = path.read_bytes()
    return strip_header(data) if has_header else data


def compare_checkpoints(a: bytes, b: bytes) -> bool:
    """Print the vector-table checkpoint comparison; return True iff all match."""
    all_match = True
    print(f"{'checkpoint':<36} {'match':<7} a bytes / b bytes")
    print("-" * 90)
    for label, offset, length in VECTOR_CHECKPOINTS:
        a_bytes = a[offset : offset + length]
        b_bytes = b[offset : offset + length]
        match = a_bytes == b_bytes
        all_match &= match
        marker = "same" if match else "DIFF"
        print(f"{label:<36} {marker:<7} {a_bytes.hex()} / {b_bytes.hex()}")
    return all_match


def full_diff_common(a: bytes, b: bytes, *, common_len: int = 0x8000) -> None:
    """Report runs of differing bytes across the COMMON region of each payload."""
    a_common = a[:common_len]
    b_common = b[:common_len]
    shorter = min(len(a_common), len(b_common))
    if len(a_common) != len(b_common):
        print(
            f"note: COMMON region lengths differ ({len(a_common)} vs "
            f"{len(b_common)}); comparing the first {shorter} bytes of each"
        )
    runs: list[tuple[int, int]] = []
    run_start: int | None = None
    for i in range(shorter):
        differs = a_common[i] != b_common[i]
        if differs and run_start is None:
            run_start = i
        elif not differs and run_start is not None:
            runs.append((run_start, i))
            run_start = None
    if run_start is not None:
        runs.append((run_start, shorter))

    if not runs:
        print("\nCOMMON region is byte-identical across both payloads.")
        return

    total_diff_bytes = sum(end - start for start, end in runs)
    print(
        f"\n{len(runs)} differing run(s) in COMMON, {total_diff_bytes} bytes "
        f"total out of {shorter}:"
    )
    for start, end in runs[:50]:
        print(f"  0x{start:04x}-0x{end:04x}  ({end - start} bytes)")
    if len(runs) > 50:
        print(f"  ... and {len(runs) - 50} more runs")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("a", type=Path, help="first firmware .bin")
    parser.add_argument("b", type=Path, help="second firmware .bin")
    parser.add_argument(
        "--no-header",
        action="store_true",
        help="treat both inputs as already-stripped payloads",
    )
    parser.add_argument(
        "--full-diff",
        action="store_true",
        help="also report every differing byte run across COMMON (0x0000-0x7fff)",
    )
    args = parser.parse_args(argv)

    a = load_payload(args.a, has_header=not args.no_header)
    b = load_payload(args.b, has_header=not args.no_header)

    print(f"a = {args.a.name} ({len(a)} bytes payload)")
    print(f"b = {args.b.name} ({len(b)} bytes payload)")
    print()

    all_match = compare_checkpoints(a, b)
    print()
    if all_match:
        print(
            "All vector-table checkpoints match: almost certainly the same "
            "compiled codebase (see docs/GHIDRA-NOTES.md Round 31). "
            "Architectural findings (interrupt vectors, bank-select "
            "mechanism, NIC SFR usage) likely transfer without a full "
            "re-analysis."
        )
    else:
        print(
            "At least one checkpoint differs: this build may use a "
            "different compiled codebase, or at least a different low-"
            "memory layout, and should get its own look before assuming "
            "prior findings transfer."
        )

    if args.full_diff:
        full_diff_common(a, b)

    return 0 if all_match else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
