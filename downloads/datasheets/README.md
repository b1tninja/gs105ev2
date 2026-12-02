# RTL8367N-VB-CG datasheet (local source)

Realtek's **RTL8367N-VB-CG datasheet**, relocated here 2026-12-02 from the
user's own research archive (not fetched by this project). Device:
[`../../docs/GS105Ev2.md`](../../docs/GS105Ev2.md); chip background:
[`../../docs/HARDWARE.md`](../../docs/HARDWARE.md).

> **Do not commit this PDF** to a public repository. It is a vendor-marked
> confidential/development-partner document (see `../../.gitignore` and
> `../../LEGAL.md`); only short, attributed facts are summarized in the
> project's own docs, never the document itself.

## File

| File | SHA-256 | Internal revision | PDF metadata date |
| --- | --- | --- | --- |
| `RTL8367N-VB-CG_Datasheet_1.0.pdf` | `582178dbf3baeddb136f38d13a1fcdba2a040982be07b3dc9be596eb71eb3ca9` | "Rev. 0.1" (printed in the page footer) | Created 2017-06-02, modified 2017-09-14 (`/CreationDate`, `/ModDate`) |

## Relation to the datasheet already cited in `HARDWARE.md`

`HARDWARE.md` already cites a different copy — **"Rev. Pre-0.9", dated
2014-02-20** — mirrored from a distributor site. This is a separate,
later copy (2017 vs. 2014), 60 pages vs. 61. Text-extracted and diffed
against `HARDWARE.md`'s existing citations on arrival: it **corroborates**
the same facts already documented (8051 feature list in section 9.17 —
256 B internal RAM, 48 KB data memory, 16 KB code memory, code-banking
support, 12 KB NIC buffer; the `DISAUTOLOAD`/`DIS_8051`/`EN_SPIF` boot-strap
table) rather than adding new ones. In particular it does **not** contain
an SFR/peripheral register map for the embedded 8051 or the switch's
internal register bus — the same gap `GHIDRA-NOTES.md` Round 9 already
hit when looking for the bank-select register's address. Still useful as
a second, independently-sourced copy of the same claims, and as the more
complete of the two filenames (`_1.0` vs. an undated draft name).

## Extracting text locally

```powershell
py -3.12 -m pip install pypdf
py -3.12 -c "from pypdf import PdfReader; r = PdfReader('RTL8367N-VB-CG_Datasheet_1.0.pdf'); print('\n'.join(p.extract_text() or '' for p in r.pages))" > extracted.txt
```

`extracted.txt` should not be committed either (same reason as the PDF;
`downloads/**` is already gitignored).
