"""Fetch GS105Ev2 firmware/bootloader packages from NETGEAR's own CDN.

Plain HTTP GETs, a normal descriptive User-Agent (no browser impersonation,
no bypass of any kind) -- this tool stops and reports when it hits
something it can't honestly get past (a CloudFront bot-interstitial, a
captcha, a login wall); it never retries with spoofed headers.

Per downloads/firmware/HASHES.md: NETGEAR's download bucket returns a
plain 403 for a version number that doesn't exist at the expected URL
(S3-style "absent key" behavior) -- that is NOT the same thing as the one
real CloudFront bot-block this project hit in GHIDRA-NOTES.md Round 63.
This script tells the two apart by content-type/body: a bucket 403 is a
small XML/plain error body; a CloudFront bot-interstitial is an HTML page.

Known version numbers already confirmed to exist are in
downloads/firmware/HASHES.md's "do not exist" list and
docs/FIRMWARE-FORMAT.md's version-history table -- this script doesn't
duplicate that bookkeeping, it just fetches what you ask it to and tells
you honestly what happened.

Usage:
    python tools/fetch_firmware.py GS105Ev2_V1.5.0.4.zip [...]
    python tools/fetch_firmware.py --url <full-url> [--out <path>]
"""

from __future__ import annotations

import argparse
import hashlib
import sys
import urllib.error
import urllib.request
from pathlib import Path

CDN_BASE = "https://www.downloads.netgear.com/files/GDC/GS105EV2/"
USER_AGENT = "gs105ev2-research/1.0 (+local firmware archival for RE on owned hardware)"
DOWNLOADS_DIR = Path(__file__).resolve().parent.parent / "downloads" / "firmware"


def classify_failure(status: int, content_type: str, body: bytes) -> str:
    body_preview = body[:300].decode("utf-8", errors="replace").lower()
    if "html" in content_type.lower() and ("cloudfront" in body_preview or "<html" in body_preview):
        return (
            f"HTTP {status}, HTML body -- looks like a CloudFront "
            "bot-interstitial/block page, not a plain missing-file response. "
            "Not retrying with different headers -- fetch this one by hand in "
            "a real browser instead."
        )
    return (
        f"HTTP {status}, non-HTML body -- most likely this version number "
        "just doesn't exist at this URL (NETGEAR's bucket returns 403 for "
        "an absent key, same as every other missing 1.6.0.X number -- see "
        "downloads/firmware/HASHES.md)."
    )


def fetch(url: str, out_path: Path) -> bool:
    print(f"GET {url}")
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            body = response.read()
            content_type = response.headers.get("Content-Type", "")
    except urllib.error.HTTPError as exc:
        body = exc.read()
        content_type = exc.headers.get("Content-Type", "") if exc.headers else ""
        print(f"  {classify_failure(exc.code, content_type, body)}")
        return False
    except urllib.error.URLError as exc:
        print(f"  request failed: {exc}")
        return False

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(body)
    digest = hashlib.sha256(body).hexdigest()
    print(f"  saved {out_path} ({len(body)} bytes)")
    print(f"  sha256  {digest}")
    return True


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("names", nargs="*", help="filename(s) under the standard CDN path, e.g. GS105Ev2_V1.5.0.4.zip")
    parser.add_argument("--url", help="fetch one arbitrary full URL instead")
    parser.add_argument("--out", type=Path, help="output path for --url (required with --url)")
    args = parser.parse_args(argv)

    if args.url:
        if not args.out:
            parser.error("--url requires --out")
        ok = fetch(args.url, args.out)
        return 0 if ok else 1

    if not args.names:
        parser.error("give at least one filename, or use --url/--out")

    all_ok = True
    for name in args.names:
        ok = fetch(CDN_BASE + name, DOWNLOADS_DIR / name)
        all_ok = all_ok and ok
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
