# Firmware image — static analysis notes

Static analysis of the GS105Ev2 firmware images (see
[`../downloads/firmware/`](../downloads/firmware/)), using a small stdlib
scanner ([`../tools/fw_inspect.py`](../tools/fw_inspect.py)) plus **real
binwalk 3.1.0** (installed via `cargo install binwalk`, since the PyPI
`binwalk` package on this host is a non-functional legacy stub — `import
binwalk` fails with `ModuleNotFoundError: No module named 'binwalk.core'`;
ReFirmLabs' maintained binwalk is now a Rust rewrite, not a PyPI package).
Also pulled **8 total firmware versions** from NETGEAR's download CDN
(`1.6.0.4`, `.6`, `.10`, `.11`, `.15`, `.21`, `.24`, `.25`) purely to diff
across versions and separate "fixed container structure" from
"version-specific payload" — only `.4` and `.25` are kept in this repo's
`downloads/firmware/` (see that folder's `README.md`); the rest were
fetched to an isolated scratch directory for this analysis and not
preserved.

Analysis was done on extracted `.bin` files copied into an isolated scratch
directory, per this workspace's rule for untrusted downloaded files — not
in-place inside `downloads/`.

## Version history

Nine `1.6.0.X` releases are confirmed to exist on NETGEAR's own server
(every other number from `1` through `26` returns HTTP 403, not 404 —
checked directly against `downloads.netgear.com`, see
[`../downloads/firmware/HASHES.md`](../downloads/firmware/HASHES.md) for
the full list of numbers tried). Re-fetchable with
[`../scripts/download-firmware.ps1`](../scripts/download-firmware.ps1); only
`.4` and `.25` are kept long-term in this repo (see
[`../downloads/firmware/README.md`](../downloads/firmware/README.md)), but
every version's hash is recorded in `HASHES.md` so a re-download can be
verified. Dates and summaries below are each version's own release-notes
HTML (inside its own zip, not redistributed — see "Extracted web assets are
not redistributed here" below).

| Version | Zip entry date* | `.bin` size | What changed |
| --- | --- | --- | --- |
| `1.6.0.3` | 2018-10-08 | 809,220 | Multi-language GUI (German/Japanese added); new password-encryption algorithm (breaks compat with Plus Utility < 2.7.2); new access control |
| `1.6.0.4` | 2019-04-16 | 817,728 | Security fixes `PSV-2018-0538`/`0542`/`0612`; ACL bugfix (invalid IP/mask combos allowed); web GUI title change |
| `1.6.0.6` | 2019-09-16 | 819,464 | Forces an admin password change after first login; changes the default Switch Management Mode to web-browser-only |
| `1.6.0.10` | 2021-09-03 | 878,924 | Adds a TFTP enable/disable control (default disabled); "various security vulnerability fixes" |
| `1.6.0.11` | 2021-11-12 | 676,288 | Security vulnerability fixes — **a ~203 KB drop from `.10`**, the single largest size change in the whole series; worth a dedicated diff to see what was actually removed |
| `1.6.0.15` | 2024-08-19 | 678,932 | **NSDP (NETGEAR Switch Discovery Protocol) removed on-device** — the one change this project has leaned on most; NDT/UPnP becomes the only discovery path |
| `1.6.0.21` | 2025-08-14 | 678,932 | IPv6 multicast/VLAN forwarding bugfix only — **byte-identical size to `.15`** |
| `1.6.0.24` | 2026-03-30 | 682,876 | Adds per-port management-VLAN adjustment; multicast/VLAN forwarding bugfix |
| `1.6.0.25` | 2026-07-02 | 682,876 | Config-restore VLAN-ID bugfix only — **byte-identical size to `.24`** |

\* The zip entry's own modification timestamp, not necessarily NETGEAR's official release date — `1.6.0.24`'s own release notes say "March 30, 2026" while its zip entry is dated `2026-04-01`, a 2-day gap, so treat these as approximate.

**Why this matters for the Ghidra work**: every round of static analysis
in `GHIDRA-NOTES.md` so far has covered `1.6.0.25` and (for cross-checks)
`1.6.0.4` — neither is the exact build found running on the project's own
switch (`1.6.0.6`, discovered live; see `GHIDRA-NOTES.md` Round 31). A
byte-level comparison of the reset/vector/boot region between `.25` and
`.6` found them to be the same compiled codebase re-linked with a
different bank layout, not a different architecture — see that round for
the comparison table. The `.10`→`.11` size drop and the `.11`→`.15` NSDP
removal are the two most promising targets for a *binary diff* (not just
a byte-level spot-check) to find exactly which code was added/removed
between specific, release-notes-documented changes — not attempted yet.

## Chipset — confirmed

Both images contain the plaintext string **`RTL8367N`** (twice each, next to
a build-date string and a short version tag like `1.0.0`/`0.0`), and one
occurrence of **`RTL8367B`**. This confirms the switch silicon is a
**Realtek RTL8367N**, with the firmware apparently built to also recognize
an RTL8367B variant (sibling/alternate-SKU part). This resolves the open
chipset question from [`research.md`](research.md) without needing to open
the case.

```
V1.6.0.25:  0x000055f3  L,jRTL8367N
            0x00005602  L&$RTL8367N
V1.6.0.4:   0x000052de  L,jRTL8367N
            0x000052ed  L&$RTL8367N
            (RTL8367B found once in the same build-info region, offset not
             separately recorded this pass)
```

Build date strings next to this block: `Jun 09 2026` (V1.6.0.25 image —
NETGEAR's KB article date was 2026-07-02, consistent with a build shortly
before release) and `Feb 18 2019` (V1.6.0.4 image, matching that zip's
internal file timestamp exactly).

## Header — decoded (20 bytes), from an 8-version corpus

Diffing all 8 downloaded versions pinned down a **fixed 20-byte header**,
not just a magic number:

| Offset | Size | Field | Value |
| --- | --- | --- | --- |
| `0x00` | 4 | Magic | `0x87654321`, little-endian (`21 43 65 87` on disk) — **identical in all 8 versions** |
| `0x04` | 4 | Payload length, big-endian | exactly `file_size - 20` in **all 8 versions** |
| `0x08` | 4 | Unidentified; high 16 bits always `0x0000` in all 8 samples | low 16 bits range `0x0402`-`0x05c5` (1026-1477) across the 8 versions, loosely but not monotonically increasing with build recency |
| `0x0C` | 4 | Unidentified, full 32-bit range used | top byte is `0x03` or `0x04` in all 8 samples — too clustered to be a general CRC32 of the variable-length payload (those are uniformly distributed); more likely a checksum over a small/fixed-size region, a load address, or a version-encoded field |
| `0x10` | 4 | Fixed sub-header marker | `0x332255ff` (big-endian) — **identical in all 8 versions** |
| `0x14` | — | Payload starts here | |

Confirmed with a small script comparing `struct.unpack(">I", header[4:8])[0]`
against `len(data) - 20` for all 8 files — matched exactly every time. The
two unidentified 4-byte fields (offsets `0x08` and `0x0C`) were tested
against `zlib.crc32()` of the payload and did **not** match in any sample;
pinning them down further would need either more samples correlated against
known build metadata, or disassembling the bootloader/loader code that
presumably validates this header (not attempted this pass — no bootloader
image was obtainable, see below).

**Update (2026-12, `GHIDRA-NOTES.md` Round 64/68): the bootloader was obtained
and disassembled, and offset `0x0C` is very likely a checksum of this same
additive/page-sum family, though not yet an exact confirmed match.** The
loader's `bank_crosses_checksum_pass` (Round 64) computes a checksum by
summing each 256-byte page into a 16-bit page sum, then accumulating page
sums into a running 32-bit total — not a flat byte sum and not CRC32 (already
ruled out above). A quick flat-byte-sum test (`sum(payload) mod 2**32`)
against all 6 locally-held firmware images lands within a few thousand of
the `0x0C` field's actual value every time (e.g. `1.6.0.25`: field
`0x39dada2`, flat sum `0x39da045`, off by `0xd5d`) — close enough, and
consistently close across very differently-sized files, to be the same
algorithm family rather than coincidence, but not an exact match because the
real algorithm is hierarchical (per-page 16-bit sums, not a flat running
sum) and this project hasn't yet confirmed the exact byte range the loader
scans corresponds 1:1 to "the whole payload past offset 20" in the main
firmware's own file layout. Offset `0x08`'s small, narrow-range value
(1026-1477) remains unidentified; it may be the loader's separate
`header_chksum` field (a checksum over the 20-byte header itself, which
would naturally stay small) rather than anything payload-derived. Worth a
dedicated pass to reimplement the exact page-sum algorithm and confirm,
rather than left as "ruled out CRC32" — it's now a positive lead, not a
dead end.

**Tightened the discrepancy (same session): it's mathematically exactly a
flat 32-bit byte sum, and the residual is consistently ~13-14 pages
(3328-3584 bytes), independent of file size.** The hierarchical per-page
structure in the disassembly (sum 256 bytes into a 16-bit page sum, add each
page sum into a wider running total with full carry propagation) is
mathematically identical to summing every byte individually mod 2**32 —
there's no information loss from the page structure itself, so a flat
`sum(bytes) mod 2**32` *should* be exact if the byte range matches. Testing
`sum(header[0:20] + payload)` against `0x0C` across all 6 local images
leaves a residual that, divided by 256, lands at 13-14 for every file
regardless of total size (676 KB to 880 KB) — not proportional to the
payload, and not explained by the trailing partial-page remainder (checked
and ruled out: no correlation between the residual and `len(payload) % 256`
or the byte values in that final partial page). This points at a small,
roughly fixed-size region (on the order of 3.5 KB) that's either summed by
the real algorithm and missing from this test, or vice versa — plausibly
something TFTP-transfer-specific (per-packet framing/retry overhead that
the receive buffer sees but a static file dump never would), which would
mean this can't be fully pinned down from firmware files alone and needs
either tracing the loader's receive-buffer code directly or a live capture
of an actual firmware upload.

This is a vendor-custom container, not a standard one: no U-Boot `uImage`
header, no TRX `HDR0`, no SquashFS magic at offset 0 in any sample.

```mermaid
flowchart LR
    M["0x00 magic (4)<br/>0x87654321 LE<br/>fixed, all 8 versions"]
    L["0x04 payload len (4)<br/>BE, = filesize - 20<br/>fixed formula, all 8 versions"]
    U1["0x08 unknown (4)<br/>low16 0x0402-0x05c5"]
    U2["0x0C unknown (4)<br/>top byte 0x03 or 0x04"]
    K["0x10 marker (4)<br/>0x332255ff BE<br/>fixed, all 8 versions"]
    P["0x14.. payload<br/>8051 boot image, see below"]
    M --> L --> U1 --> U2 --> K --> P
```

## Payload prefix — likely CPU boot stub, and a chip-core hypothesis

The first **13 bytes immediately after the 20-byte header** (`02 10 16 02
10 09 8f 96 22 32 00 02 2e`) are **byte-for-byte identical across all 8
firmware versions**. A few version-specific bytes follow (plausibly an
address/size immediate operand that shifts with code size), then another
long run of **identical bytes across all 8 versions** (`78 7f e4 f6 d8 fd
75 ...`). This pattern — short constant runs interrupted by small
build-specific fields — is exactly what a fixed CPU reset/boot vector looks
like when it contains an absolute jump/load-immediate to the (slightly
shifting) application entry point.

**Confirmed** — see [`GHIDRA-NOTES.md`](GHIDRA-NOTES.md). The high density
of the byte `0x75` in this region (visible throughout the header dump above
and the constant runs) matches the **Intel 8051** opcode `0x75` (`MOV
direct,#data`), and pointing Ghidra's 8051 processor module at the payload
(after stripping the 20-byte container header) disassembles the real reset
vector at `CODE:0000` into a clean `LJMP 0x1016`, followed by a
self-consistent instruction chain — the standard way an 8051 image begins.
This resolves the chipset's **CPU core** (as distinct from the RTL8367N
*switch* silicon already confirmed above) as **8051-family**, not MIPS.

**Memory model — the image is BANKED, not flat (RTL8367N-VB-CG datasheet).**
The on-die 8051 has only **16 KB code + 48 KB data RAM** and uses **code
banking**, booting from the external SPI flash that holds this 683 KB image.
So the 8051's 64 KiB logical code window is *not* the first 64 KiB of the
file laid out linearly — banking swaps different flash regions into the
window. A flat 8051 import (what the Ghidra pass did) therefore only shows
whatever bank(s) happen to land in the first file 64 KiB, and glues together
regions that never share one live address space. This is the real reason the
Ghidra pass saw a "64 KiB ceiling" and could not resolve string/code
references past the window — see [`GHIDRA-NOTES.md`](GHIDRA-NOTES.md)
Round 3. A correct re-import needs overlay blocks per flash bank plus the
bank-select SFR identified; the PNGs/gzip web assets past `0x10000` are
still a data/resource region either way.

```mermaid
flowchart TB
    subgraph FILE["683 KB file, flash-offset view"]
        direction LR
        H2["0x0000-0x0013<br/>20-byte container header"]
        C2["0x0014-0x801F ish<br/>common region (32 KiB)"]
        B0["bank 0<br/>0x8020-0xFFFF ish"]
        B1["bank 1"]
        B2["bank 2<br/>httpd/login.cgi strings<br/>+ CGI/page table (Round 7)"]
        BN["... bank N<br/>(~20 banks total, most unmapped)"]
        ASSET["resource region, ~0x57000+<br/>PNGs + 11 gzip web assets"]
        H2 --> C2 --> B0 --> B1 --> B2 --> BN --> ASSET
    end
    subgraph CPU["8051 logical address space (one bank live at a time)"]
        direction LR
        COMMON["0x0000-0x7FFF<br/>common, always mapped"]
        WINDOW["0x8000-0xFFFF<br/>banked window"]
    end
    C2 -. "always mapped" .-> COMMON
    B0 -. "bank-select picks one" .-> WINDOW
    B1 -. "bank-select picks one" .-> WINDOW
    B2 -. "bank-select picks one<br/>(the image analyzed in Ghidra)" .-> WINDOW
    BN -. "bank-select picks one" .-> WINDOW
```

The bank-select mechanism itself — the SFR/port write that decides which
bank lands in the `0x8000-0xFFFF` window — was identified in Round 10 as
SFR `0x96` (high confidence from code structure, not hardware-verified);
see [`GHIDRA-NOTES.md`](GHIDRA-NOTES.md) Rounds 4-10.

## Software stack (from embedded strings)

- **Web UI server:** a small custom HTTP server, source path
  `..\..\common\src\app\web\httpd.c`, with its own strings
  (`HTTPD_MULTIPART_BOUNDARY_MAX`, `HTTPD_CLIENT_MAX`) — this is **not** a
  recognizable open-source httpd (Boa, mini_httpd, lighttpd); looks like
  part of a Realtek-supplied SDK ("common/src/app/..." tree), built on
  Windows (backslash paths embedded in the binary).
- **Network stack:** TCP state-machine strings (`LISTEN`, `SYN-SENT`,
  `ESTABLISHED`, `TIME-WAIT`, ...) plus source paths
  `..\..\common\src\lwps\icmp.c` and `..\..\common\src\lwps\tcp.c` point to
  an in-house or lwIP-derived stack referred to internally as `lwps`
  ("LightWeight Protocol Stack"?) rather than a stock upstream lwIP build —
  **not confirmed**, just the most likely reading of the path name.
- **Bootloader:** the web UI strings describe a separate "Bootloader
  Upgrade" flow expecting a file matching `GS105Ev2_loader_*`. That file
  is **not** bundled in the newer firmware zips this project checked
  early on, but it **is** bundled in the older `GS105Ev2_V1.5.0.4.zip`
  package (obtained 2026-12, via an Internet Archive snapshot of
  NETGEAR's own download server): `GS105Ev2_loader_V1.4.0.5.bin`
  (113,513 bytes, non-VB chip) and `GS105Ev2_loader_V1.4.0.5-VB.bin`
  (110,525 bytes, VB chip). Neither has this document's 20-byte
  container header — they're raw 8051 code from offset 0, a different
  artifact from the banked application-firmware images this document
  otherwise describes. See `GHIDRA-NOTES.md` Round 64: this is where
  the firmware's real "select a bank, do something, switch back"
  mechanism actually lives (bank-crossing checksum verification at
  flash time), not in the application image.
- **Embedded assets:** numerous PNG images (web UI icons/graphics) embedded
  directly in the image, at the offsets `fw_inspect.py` reports.

No RTOS name (FreeRTOS, VxWorks, uC/OS, ...) was found in a plaintext-string
search; whatever runs under the SDK is either unnamed in strings or spelled
differently than the common names checked.

## Compression / entropy — corrected with real binwalk

**Correction from an earlier pass of this document:** a first-pass scan with
the hand-written `fw_inspect.py` tool, before a working binwalk was
available, found 2-byte `\x1f\x8b` ("gzip") matches that manual
`gzip.decompress()` calls failed to open, and concluded they were false
positives from compressed PNG data. **That conclusion was wrong for most of
them.** Running real **binwalk 3.1.0** against `GS105Ev2_V1.6.0.25.bin`
found 11 genuine, individually-gzipped web UI assets, each with a valid
gzip header carrying the **original filename and a Unix build timestamp**:

```
de.js, en.js, ja.js          — localized UI strings (German/English/Japanese)
frame.js, function.js        — UI logic
help.js, help.css            — help pane
login.js, login.css          — login page (see docs/WEBUI-AUTH.md)
jquery.md5.js                — client-side MD5 (used by the login scheme)
style.css                    — main stylesheet
```

All 11 carry the identical embedded timestamp `2026-06-09 01:03:34 UTC`,
matching the `Jun 09 2026` build-date string found earlier right next to
the `RTL8367N` version block — strong corroboration that the whole image is
one coherent build. Manually decompressing all 11 at binwalk's reported
offsets (`gzip.GzipFile(...).read()`) succeeded for every one, confirming
binwalk's offsets are exact (the earlier manual test had simply used wrong
offsets, copied from the pre-binwalk magic-byte scan rather than from a
validated gzip-stream parse).

**Lesson, now correctly stated:** a 2-byte magic-byte scan without
structural validation (`fw_inspect.py`'s approach) cannot reliably
distinguish a real gzip stream from an incidental 2-byte match inside other
compressed data (several of the `fw_inspect.py` "gzip" hits genuinely were
coincidental matches inside the embedded PNGs) — but it also isn't reliable
enough to rule hits *out* without checking each one properly, which is what
went wrong the first time. Real binwalk (or any tool that parses the full
gzip header, including its length/CRC trailer) is the right tool for this,
not a hand-rolled scanner — use `fw_inspect.py` only for the
entropy/printable-string pass binwalk doesn't do by default.

The image is otherwise "mid"/"low" entropy per 4 KiB block outside these
gzip blocks and the embedded PNGs (already-compressed image data) —
consistent with a flat, mostly-uncompressed executable image plus a handful
of individually-compressed text/web assets, not a compressed filesystem
(SquashFS/JFFS2) — binwalk found no SquashFS/JFFS2 container signature
matches in either image.

## Extracted web assets are not redistributed here

The 11 decompressed JS/CSS files were extracted into the same isolated
scratch directory as the firmware itself (not this repository) to read
`login.js` for [`WEBUI-AUTH.md`](WEBUI-AUTH.md); per [`../LEGAL.md`](../LEGAL.md)
this repository does not redistribute vendor-copyrighted web assets, so
they are not committed or mirrored anywhere here.

## Conclusion for this pass

This is firmware for a small, mostly-uncompressed embedded image: a custom
SDK (web server + "lwps" network stack) running on a confirmed
**8051-family** CPU core (a code-banked RTL8367N on-die 8051, 16 KB code +
48 KB data, booting from this SPI image), driving the Realtek RTL8367N
switch fabric, with embedded PNGs and 11 gzip-compressed localized web-UI
assets as a data/resource region past `0x10000`, wrapped in a now
mostly-decoded 20-byte vendor header (magic, payload length, two
still-unidentified fields, a fixed sub-header marker). See
[`GHIDRA-NOTES.md`](GHIDRA-NOTES.md) for the disassembly that confirmed the
CPU core and the banking model, and for what's still open (re-importing with
per-bank overlays, then matching NSDP/httpd logic to code).
