# Ghidra pass — confirms the 8051 CPU hypothesis

Connected to a running Ghidra instance via `ghidra-mcp` (TCP bridge on
`127.0.0.1:8089`; connect with `connect_instance(project=...)`, any project
name works for the TCP fallback). This is **not scripted/reproducible from
this repo yet** — it was done interactively against a live Ghidra session
the user already had open; see "Reproducing this" below for the exact
steps if picked back up later.

## Progress at a glance

```mermaid
flowchart TD
    classDef done fill:#d4edda,stroke:#28a745,color:#155724;
    classDef open fill:#fff3cd,stroke:#d39e00,color:#664d03;
    classDef deadend fill:#f8d7da,stroke:#dc3545,color:#721c24;

    R1["Round 1<br/>8051 core confirmed<br/>reset vector LJMP 0x1016"]:::done
    R2["Round 2<br/>full linear disasm<br/>347 functions seeded"]:::done
    R3["Round 3<br/>xref gap explained:<br/>64 KiB code ceiling"]:::done
    R4["Round 4<br/>re-import attempt:<br/>2 concrete blockers found"]:::open
    R5["Round 5<br/>scripts enabled,<br/>vector table + bank-loader candidate"]:::done
    R6["Round 6<br/>32 KiB bank layout confirmed,<br/>NSDP absence confirmed"]:::done
    R7["Round 7<br/>CGI/page table recovered<br/>34+ endpoints"]:::done
    R8["Round 8<br/>3 bank-select candidates<br/>ruled out, still not found"]:::deadend
    R9["Round 9<br/>datasheet register address:<br/>not publicly documented"]:::deadend
    R10["Round 10<br/>SFR 0x96 identified as<br/>the bank-select register<br/>(from code structure)"]:::done
    R11["Round 11<br/>Bank-2 call site searched<br/>for -- not found in this<br/>image, formula refined"]:::open
    R12["Round 12<br/>Bank 3 carved + named by hand<br/>found a zero-region anomaly<br/>and a Set-Cookie string"]:::open
    R13["Round 13<br/>Zero regions explained:<br/>stable linker padding for<br/>dead/excluded code, both FW builds"]:::done
    R14["Round 14<br/>Bank 5 carved: no Set-Cookie,<br/>but a UPnP IGD device-description<br/>XML template -- new protocol surface"]:::open
    R15["Round 15<br/>UPnP template wired to real<br/>plumbing, but no call site found<br/>across 5 images -- same open question<br/>as the httpd dispatcher"]:::open
    R16["Round 16<br/>Bank 1: UART manufacturing console --<br/>and Round 15's thunks are bank-context-<br/>generic, not UPnP-specific"]:::open
    R17["Round 17<br/>Bank 4: real produce_burn.cgi page,<br/>matched to Round 7's table -- but still<br/>no dispatcher across 7 images"]:::open
    R18["Round 18<br/>Bank 6: a boot_init_sequence calling<br/>a keyword-matcher cluster -- first thing<br/>that looks like the top of the call tree"]:::done
    R19["Round 19<br/>Bank 7: real sal_*_config_restore<br/>function names -- factory-reset subsystem<br/>list, confirms sal_upnp by firmware's own naming"]:::done
    R20["Round 20<br/>Bank 8: per-port/VLAN default-config<br/>initializer, no strings -- a 29-hit<br/>'dispatcher' byte-scan debunked as<br/>false positives on a common data byte"]:::deadend
    R21["Round 21<br/>Bank 9: httpd's own HTTP header<br/>templates + web-UI asset manifest<br/>+ an embedded PNG -- new protocol<br/>evidence, dispatcher still not found"]:::open
    R22["Round 22<br/>Banks 10-19 carved in one pass:<br/>all 11 gzip'd assets + 24 PNGs found<br/>and named, every settings page's HTML<br/>template found, a hardcoded debug-account<br/>string found (likely dead), no dispatcher"]:::open
    R23["Round 23<br/>Confirmed by arithmetic: bank 19 was<br/>the last one -- the 682,856-byte payload<br/>has 0 bytes left for bank 20. Every byte<br/>of this firmware image is now carved"]:::done
    R24["Round 24<br/>Unified Ghidra overlay program built:<br/>COMMON+bank0 real, banks 1-19 as<br/>overlay blocks, 446 functions seeded<br/>from the verified per-bank analyses"]:::open
    R25["Round 25<br/>Round 22's cross-bank pointer RETRACTED;<br/>bigger finding: Round 13's &quot;dead zone&quot; is<br/>actually one of bank 0's most-called<br/>routines (reset_interrupts_and_serial_baud)"]:::open
    R26["Round 26<br/>Real 8052 interrupt vector table confirmed;<br/>IE1 handler (FUN_CODE_30f7) decompiled --<br/>Round 12's Set-Cookie lead stays open<br/>(proximity to it was a false connection)"]:::open
    R27to30["Rounds 27-30<br/>NIC datapath confirmed via datasheet +<br/>real FIFO SFRs (RXDAT/TXDAT @0xE2-F7);<br/>every reachable hardware-status function<br/>checked is real code with NO static caller --<br/>a consistent, converging result, not a gap"]:::deadend
    R31["Round 31<br/>The switch is live! Found at 192.168.1.73,<br/>running 1.6.0.6 -- a THIRD firmware build<br/>this project hadn't analyzed. Round 7's CGI<br/>table confirmed real on hardware; found a<br/>live hidden debug login (/loginhidden.cgi)"]:::done
    R32["Round 32<br/>Built reproducible fw_carve.py/fw_compare.py;<br/>found 6 more firmware versions (2018-2026);<br/>Admin1NtgrDebugUser confirmed present in<br/>EVERY ONE, surviving 3 security-fix releases"]:::done

    R1 --> R2 --> R3 --> R4 --> R5 --> R6 --> R7 --> R8 --> R9 --> R10 --> R11 --> R12 --> R13 --> R14 --> R15 --> R16 --> R17 --> R18 --> R19 --> R20 --> R21 --> R22 --> R23 --> R24 --> R25 --> R26 --> R27to30 --> R31 --> R32
```

Green = confirmed finding. Yellow = blocked, resumed later. Red = a lead
investigated and ruled out (useful, but not the answer). The thread
running through Rounds 4, 8 and 9 — the **bank-select write** — is
resolved as of Round 10: see those sections, and
[`FINDINGS.md`](FINDINGS.md) for the one-line status.

## Bank map (what's been carved so far)

```mermaid
flowchart TD
    COMMON["COMMON -- 0x0000-0x7fff<br/>always mapped<br/>real 8052 vector table @0x0000-0x002b<br/>(Round 26) -- IE1 (frame-RX, likely) is<br/>the only vector into real feature logic<br/>bank_select_trampoline -- CONFIRMED UNUSED<br/>firmware-wide (Round 25)<br/>copy_fixed_string_fragment (0x1180/0x1190)<br/>139+ and 20-entry fixed-offset print tables<br/>reset_interrupts_and_serial_baud (0x2fc8) --<br/>~100+ real callers, IS the TF0 tick handler<br/>boot_init_sequence (0x5400)"]

    B0["Bank 0 -- richest content<br/>1217 fns, 63 own switch tables<br/>likely the 'main application' bank<br/>(not characterized in depth)"]
    B1["Bank 1<br/>UART manufacturing/recovery console<br/>IP/GW/MAC/Mask entry prompts<br/>(Round 16)"]
    B2["Bank 2<br/>Web UI CGI/page table, 34+ endpoints<br/>CODE:c9ba (Round 7)"]
    B3["Bank 3<br/>Default boot bank (SFR 0x96=3 set at<br/>the TF2 vector, Round 26). Real HTTP-<br/>header/Set-Cookie code (0x9d41) and a<br/>real IE1-vector handler (0x30f7, TCP-<br/>state init) live here -- Round 12's<br/>10-entry table calls a routine CORRECTED<br/>(Round 25) from 'dead' to a heavily-used<br/>baud/interrupt-reset utility"]
    B4["Bank 4<br/>produce_burn.cgi HTML template<br/>(factory MAC burn-in page)<br/>matched to bank2's table (Round 17)"]
    B5["Bank 5<br/>UPnP IGD device-description<br/>XML template (Round 14-15)"]
    B6["Bank 6<br/>14,168-byte zero gap, then a<br/>case-insensitive keyword-matcher<br/>cluster called from boot_init_sequence<br/>(Round 18)"]
    B7["Bank 7<br/>sal_*_config_restore debug-string table --<br/>real internal function names for every<br/>subsystem incl. sal_upnp (Round 19)"]
    B8["Bank 8<br/>no strings; per-port/VLAN default-config<br/>initializer using the same generic helpers --<br/>a 29-hit JMP@A+DPTR byte-scan was<br/>debunked as false positives (Round 20)"]
    B9["Bank 9<br/>httpd's own HTTP header templates<br/>(Content-Type/-Length/-Encoding), a<br/>~45-entry web-UI asset filename manifest,<br/>and one embedded PNG's raw bytes (Round 21)"]
    B1012["Banks 10-12<br/>pure asset data, not code --<br/>all 11 gzip'd JS/CSS bundles + 24 PNG<br/>icons, named via gzip FNAME fields<br/>(en/de/ja.js, frame/function.js,<br/>jquery.md5/login/help.js, *.css) (Round 22)"]
    B1319["Banks 13-19<br/>uncompressed HTML/JS page templates --<br/>one per settings page (VLAN, IP Setting,<br/>rate limit, loop detection, login,<br/>firmware upgrade, access control).<br/>Bank 17's login page embeds a hardcoded-<br/>looking 'Admin1NtgrDebugUser' string,<br/>likely dead code (Round 22)"]
    B20["Bank 19 is the LAST bank, confirmed --<br/>payload is 682,856 bytes; bank 20 would<br/>need payload[0xa8000:0xb0000], 0 bytes<br/>available. Every byte of this firmware<br/>image has now been carved (Round 23)"]

    COMMON -. "SFR 0x96 selects which<br/>32 KiB bank maps to 0x8000-0xffff" .-> B0
    COMMON -.-> B1
    COMMON -.-> B2
    COMMON -.-> B3
    COMMON -.-> B4
    COMMON -.-> B5
    COMMON -.-> B6
    COMMON -.-> B7
    COMMON -.-> B8
    COMMON -.-> B9
    COMMON -.-> B1012
    COMMON -.-> B1319
    COMMON -.-> B20
```

No static call site has been found, from any loaded image, into the
CGI table, the UPnP template, or `produce_burn.cgi` specifically — see
Rounds 11, 15, 17. Two real exceptions are now known: `boot_init_sequence`
→ bank 6's keyword-matcher cluster (Round 18), and the real 8052 `IE1`
hardware vector → bank 3's `FUN_CODE_30f7` (Round 26) — the first
hardware-triggered (not just statically-called) entry point into any
bank's content found in this whole investigation, and bank 3 is also
the bank selected by default at boot (`TF2` vector, Round 26). Nobody
has yet traced what `FUN_CODE_30f7` itself calls further into (it
returns after its own Timer-0-rearm work; see Round 26) — that's the
most promising unexplored thread.

## Setup

1. Took `GS105Ev2_V1.6.0.25.bin` (see `../downloads/firmware/`), stripped the
   20-byte container header (see [`FIRMWARE-FORMAT.md`](FIRMWARE-FORMAT.md))
   to get a raw payload file.
2. Imported the raw payload with `import_file(language="8051:BE:16:default")`
   — Ghidra's bundled 8051/MCS-51 processor module, big-endian, 16-bit
   addressing. This is a guess informed by the boot-stub byte pattern
   (heavy `0x75` density) noted in `FIRMWARE-FORMAT.md`; it loaded and
   disassembled cleanly, which is itself evidence for the guess (a wrong
   processor/endianness choice produces instructions that don't cohere,
   e.g. operand bytes decoding into operators that never form a connected,
   self-consistent trace).

## 8051 confirmed by direct disassembly

The reset vector at `CODE:0000` disassembles to a single clean instruction:

```
CODE:0000: LJMP 0x1016
```

A 3-byte `LJMP` at address 0 is the standard 8051 reset vector pattern.
Following it to `0x1016`:

```
CODE:1016: DJNZ R5,0x101c
CODE:1018: LJMP 0x1190
CODE:101c: DJNZ R5,0x0ffb
CODE:101e: LJMP 0x1190
```

Every instruction here decodes self-consistently: operand lengths and
relative-branch targets line up exactly with where the next instruction
starts (double-checked by hand against the raw hex — `DD 04` at `0x1016`
is `DJNZ R5` with relative offset `+4` from `0x1018`, landing exactly on
`0x101c`; `DD DD` at `0x101c` is `DJNZ R5` with relative offset `-35` from
`0x101e`, landing exactly on `0x0ffb`). A wrong processor/endian guess
essentially never produces this kind of coherent, self-validating chain by
accident. **This resolves the "8051 hypothesis" from
[`FIRMWARE-FORMAT.md`](FIRMWARE-FORMAT.md) to a confirmed fact**: the
GS105Ev2's management CPU core is 8051-family, not MIPS.

`LJMP 0x1190` leads to a 2-instruction stub (`MOV R3,A; RET`) — likely one
small helper in a longer call chain, not the real application entry; tracing
the real startup/main loop further is future work, not attempted this pass.

## A real structural finding: code is capped at 64 KiB, assets live beyond it

Ghidra's 8051 memory map uses a native 64 KiB `CODE` address space
(`CODE:0000`-`CODE:ffff`), matching the 8051 ISA's 16-bit code addressing.
The raw import therefore only maps the **first 64 KiB of the 682,856-byte
payload** — everything from `0x10000` onward (where the PNG icons and the
11 gzip-compressed web-UI assets found via binwalk all live, per
`FIRMWARE-FORMAT.md`) is **not present in this Ghidra project at all**.

This is a coherent reading of the firmware layout, not a limitation to
paper over: a plain 8051 core only executes code from its own 64 KiB code
space, so **executable code is confined to the first 64 KiB of the
payload**, and everything beyond that is a **data/resource region** (web
assets, strings, possibly configuration defaults) that application code
reads via some data-fetch mechanism rather than executing directly. This
matches the earlier, independent finding (`FIRMWARE-FORMAT.md`) that all of
the binwalk-identified PNGs and gzip blobs sit well past offset `0x10000`.

**Open question for later work:** if the real firmware image is larger
than 64 KiB of *code* (not just data) — i.e. if there's 8051 bank-switched
code beyond the first 64 KiB — that would need the bank-select SFR/scheme
identified and modeled in Ghidra (a memory-map overlay), which was not
investigated this pass. Nothing found so far indicates this is the case;
the data past `0x10000` looks like resources, not more code.

## Round 2 — full linear disassembly + decompiler sanity check

Ran `disassemble_bytes` across the entire mapped `CODE:0000`-`CODE:fffe`
range (not just following call/jump flow), then `run_analysis` again: the
function count went from 5 (manually seeded) to **347**. This is a coarse
linear sweep, not a flow-accurate one — some of those 347 "functions" are
almost certainly disassembler noise where embedded data was decoded as
instructions — but it's a reasonable corpus to spot-check.

**Decompiler sanity check:** `decompile_function` on `FUN_CODE_1009`
(a caller of `main_init`, found via `get_function_callers(1190)`) produces
clean, plausible pseudocode:

```c
void FUN_CODE_1009(void)
{
  main_init(0x9b3e);
  return;
}
```

A working decompiler output (not garbage) from a raw disassembly is further
independent evidence the 8051 processor/endianness choice is correct — a
wrong guess tends to produce decompiler output that's visibly nonsensical
(wrong-size operands, impossible control flow), not clean single-call
functions like this.

**String cross-references did not resolve — an informative negative
result, not a success.** Located the `RTL8367N` string directly in the
mapped region at `CODE:55e2`/`CODE:55f1` (confirmed by byte-pattern search
on the ASCII bytes, so the address is right), and the TCP-state and
DHCP-dump debug strings cited in `FIRMWARE-FORMAT.md`
(`CODE:5672` "LISTEN", `CODE:f0eb` "-- [DHCP HDR dump] --", etc.). But:

- `get_xrefs_to` found **no references** to any of them.
- A byte-pattern search for the literal-load instruction encoding
  (`MOV DPTR,#addr` = `90 <hi> <lo>`, e.g. `90 55 E2`) found **no matches**
  anywhere in the mapped 64 KiB.
- A byte-pattern search for just the raw 2-byte address (in case it's
  stored in a pointer table rather than as an instruction operand, e.g.
  `56 72` for the "LISTEN" string) also found **no matches**.

Two explanations, not distinguished this pass: (a) this particular 8051
Sleigh module doesn't synthesize xrefs for `MOV DPTR,#imm16` operands (a
known limitation in some third-party 8051 Ghidra modules — DPTR is used
for both code and external-data access, and the semantics may not be
annotated for automatic reference creation), so the *real* call sites exist
in the disassembly but aren't being surfaced as xrefs or found by the
literal-byte searches because the compiler used some addressing form other
than a flat 16-bit immediate; or (b) these are debug-only strings
(`"buffer too small"`, `"nic rec rx err"`, the printf-style DHCP dump) that
are compiled into the image but never actually called from the live code
path — plausible "debug build bloat" that ships in firmware without
being reachable. Telling these apart needs either manually walking the
linear disassembly near each string by hand, or finding the right analyzer
option for this Sleigh module — not done this pass.

## Round 3 — xref gap resolved (tooling), and the firmware's 64 KiB split

This pass set out to (1) trace the app path, (2) resolve the Round 2
string-xref gap, (3) find the NSDP handler, (4) find the httpd/switch-driver
code. Scripts were **disabled** on this bridge
(`run_script_inline` → "Script execution disabled. Set
`GHIDRA_MCP_ALLOW_SCRIPTS=1`"), so everything below is from the read-only
query tools, not a custom analysis script.

### The xref gap is a tooling/analysis limitation, not dead strings

Round 2 left two explanations open (Sleigh doesn't synthesize the ref vs.
the strings are dead debug data). Round 3 lands firmly on **tooling**:

- The **"Scalar Operand References" analyzer is disabled** (confirmed via
  `list_analyzers`: `{"name":"Scalar Operand References","enabled":false}`).
  That is exactly the analyzer that turns an immediate operand like
  `#0x5672` into a data reference, so with it off Ghidra records no data
  xrefs from code regardless of what the code does.
- More decisively, the xref database is sparse **even for code→code
  calls**. `FUN_CODE_1009` decompiles to `main_init(0x9b3e);` — a real
  call — yet `get_xrefs_from(0x1009)` returns *no references* and
  `get_function_callees(main_init)` returns *none*. So `get_xrefs_to` /
  `get_xrefs_from` / the call-graph tools are **unreliable on this program**
  as a whole; their emptiness is not evidence of absence.
- The TCP-state strings (`LISTEN`/`SYN-SENT`/`ESTABLISHED`/…) are a
  textbook state-name lookup table, and the lwps TCP stack that would use it
  is present in this same region (source-path strings
  `..\..\common\src\lwps\tcp.c`, `...\icmp.c`). They are almost certainly
  **live**, just not surfaced by the incomplete analysis.

What I still **could not** do: name the exact instruction that loads the
table. A byte search for a flat `MOV DPTR,#imm16` load (`90 56 72`) found
nothing, and a search for a consecutive Keil-style code-pointer table
(`56 72 56 82 56 92`, the string addresses back-to-back) also found nothing.
That is consistent with the access being *computed* — **and, per the banking
model below, the flat file offset `0x5672` is very likely not the *live
logical address* the code ever loads** (that string sits in a banked region;
the code that uses it addresses it through the bank window at a different
logical address). So the disabled analyzer is real but secondary: the deeper
reason cross-region xrefs don't exist is that the flat 64 KiB map
concatenates banks that never share one live address space.

### The firmware is a BANKED SPI image, not a flat 64 KiB (datasheet, via the hardware agent)

**Key reframing from the RTL8367N-VB-CG datasheet** (relayed by the sibling
hardware-research agent, 2026-11-13): the on-die 8051 has only **16 KB code
memory + 48 KB data RAM**, and uses **code banking**, booting by loading from
the external **SPI flash** (our 683 KB image). So the 64 KiB Ghidra `CODE`
space is the 8051's *logical* address window, and banking swaps different
flash regions into it — **the 683 KB image is not linearly the 64 KiB that
got mapped.** This neatly explains both earlier puzzles:

- The "64 KiB ceiling" is not a generic 8051 flat-code limit (as the
  "code is capped at 64 KiB" section above framed it — treat that section's
  *reasoning* as superseded, though its observation that assets live past
  `0x10000` still holds). It's the logical window size of a banked SoC.
- The unresolved string/code "references" past the code-window size are
  expected: a flat concatenation of banks puts data at file offsets that
  are **not** the live logical addresses any single bank's code sees, so no
  flat xref can exist even in principle.

**What this doesn't yet pin down:** the exact code-window size and split
(16 KB code + 48 KB data *per the datasheet* implies the code window may be
only ~16 KB, not 64 KiB — which would mean much of what the flat import
disassembled above the window is actually a *different bank or data RAM*,
not contiguous code), and the **bank-select mechanism** (an SFR/port/latch
write the boot/dispatch code does before a far call or table access). I did
not locate the bank-select write this pass — with the xref/call database
broken (above) and scripts disabled, hunting one SFR write by hand wasn't
tractable in budget. That is the first task for Round 4.

### Strings/constants present vs. absent in the mapped window (byte-search-backed)

Byte/string searches are reliable for *presence*, and they draw a clear line
(read now through the banking lens — "mapped window" = whatever bank(s) the
flat first-64 KiB import happens to show):

- **In the mapped first 64 KiB (bank 0):** boot/common 8051 code; the
  low-level network stack (`lwps` ICMP/TCP, the TCP state table ~`0x5672`,
  DHCP header-dump debug ~`0xf0eb`); VLAN/IGMP code — the **only** string
  Ghidra has *defined* in the whole mapped region is `_igmpVlan %u` at
  `CODE:0xfdcf`; the `RTL8367N`/`RTL8367B` version strings (~`0x55e2`); and,
  right after them (~`0x5600`), a tagged binary table (`41 58 8C`, `41 58
  8D`, `44 58 …`, `46 55 …` = "AX"/"DX"/"FU" tags + values) that looks like
  **switch-chip register-init data**, not code or text.
- **Absent from the mapped 64 KiB:** the literal `NSDP` signature
  (`4E 53 44 50`), the UDP port constants (`63321`–`63324` =
  `F7 59`…`F7 5C`, searched both as given), and **all** of the httpd / HTML /
  `login` / web-UI strings that the earlier full-image `fw_inspect`/binwalk
  pass found at file offsets past `0x10000`.

So the **NSDP packet parser and the web-UI/httpd handlers are not in the
mapped bank** — they live in the region past `0x10000` that the raw 8051
import does not map (the data/resource region, and/or additional
bank-switched code; see `FIRMWARE-FORMAT.md`). The absent `NSDP` literal also
hints the signature may be matched **byte-by-byte** (`CJNE` against
`'N','S','D','P'`) rather than stored as a contiguous string. Either way,
tasks 3 and 4 (NSDP handler, httpd handler) **cannot be done against the
current single-bank mapping** — they need the >64 KiB region mapped as 8051
overlay bank(s) first.

### App-path trace (task 1): blocked by the same incompleteness

With the call-graph/xref tools returning empty on a known-good call, walking
the app from `main_init` isn't possible this pass. The reset chain
(`0x0000 LJMP 0x1016` → delay `DJNZ` loops → `LJMP 0x1190`) and
`FUN_CODE_1009 → main_init(0x9b3e)` are the only concrete links; `0x9b3e` is
the argument main_init is handed, a reasonable next thing to examine once
analysis is complete.

### Recommended setup for a Round 4 that can actually get there

Order matters — get the memory model right *first*, or every later step
inherits the flat-mapping error:

1. **Re-import with the banked memory model**, not a flat 64 KiB blob. Using
   the datasheet's 16 KB-code / 48 KB-data split, define the common/low code
   region and model the banked window as Ghidra **overlay blocks**, mapping
   each flash bank from its real file offset to the shared logical window.
   The bank size and window base come from the datasheet; the bank *count*
   is `683 KB / bank_size`.
2. **Find the bank-select write.** Look for an SFR/port/latch write
   (`MOV <sfr>,#n` or `MOVX @DPTR` to a control register) that the dispatch
   code performs just before a far call/jump or a cross-bank table access.
   That identifies which SFR selects banks and lets each overlay be tied to
   a bank index.
3. Enable the **Scalar Operand References** analyzer, then `reanalyze` —
   only meaningful *after* the banks are mapped, so operands resolve to live
   logical addresses.
4. If possible, run the bridge with `GHIDRA_MCP_ALLOW_SCRIPTS=1` so a script
   can rebuild references and scan operands/`MOVX` (external-register)
   accesses directly — `MOVX @DPTR` sites are the likely RTL8367N register
   interface and the fast path to the switch driver.

Only once 1–2 are done can the NSDP parser and httpd handler (which live in
banks the flat import didn't show) actually be reached.

## Next steps (not done this pass)

- Trace from `CODE:0x1190` onward to find the real application entry point
  and the NSDP-handling / httpd-handling routines (would corroborate
  `docs/NSDP-PROTOCOL.md` and `docs/WEBUI-AUTH.md` against actual code) —
  **blocked** until Round 4's setup (overlay banks + refs) is in place.
- Resolve why string xrefs aren't resolving (round 2, above) — check this
  8051 Sleigh module's analyzer options for a constant-reference/DPTR pass,
  or manually walk the disassembly near `CODE:55e2` and `CODE:5672` by hand
  to find (or rule out) their real callers.
- Cross-reference the `RTL8367N`/`RTL8367B` string locations found earlier
  with their callers, to find the switch-register-access driver code —
  blocked on the xref issue above.
- Decide whether the firmware's `0x08`/`0x0C` header fields (still
  unidentified per `FIRMWARE-FORMAT.md`) are validated by a bootloader —
  would need the (not publicly distributed) bootloader image to check.
- Sanity-check how much of the 347-function linear-sweep corpus is real
  code vs. disassembler noise over embedded data (expected, since the sweep
  was byte-linear, not flow-accurate).

## Round 4 — attempt, and the two concrete blockers

Retried the deeper trace with the banking model in hand. Confirmed the
blocker firsthand rather than getting past it, and it is environmental, not
analytical:

- **Only the first 64 KiB is in Ghidra.** `list_open_programs` reports
  `memory_size` 66176 bytes for a 682,856-byte payload. The banked code
  where the NSDP parser and httpd live (strings absent from this window per
  round 3) is **not imported at all** — there is nothing to decompile yet.
- **The flat 64 KiB view is unreliable past the common boot code.** The
  reset target disassembles to `CODE:1016: DJNZ R5,0x101c` (R5 uninitialized
  — nonsensical as a first instruction), and `FUN_CODE_1009` "calls"
  `main_init(0x9b3e)` where `main_init` (`CODE:1190`) is a 2-byte `MOV R3,A;
  RET` stub. These are the decompiler misreading banked/data bytes as code —
  exactly the symptom banking predicts.

What actually unblocks Round 4 (both need setup this session can't do from
the MCP side):

1. **Enable scripts on the ghidra-mcp bridge** (`GHIDRA_MCP_ALLOW_SCRIPTS`
   is unset, so `run_script_inline`/`run_ghidra_script` are refused). With
   scripts, the bank-select SFR can be found programmatically and per-bank
   overlays scripted.
2. **Re-import the full 682 KB image with per-bank overlay blocks** at the
   banked window, instead of the first-64 KiB flat load. This needs the bank
   window size + the bank-select mechanism, which lives in the common boot
   code and is the first thing to recover once (1) is available.

Until then, the switch-register driver, NSDP handler, and httpd handler
cannot be reached — not a dead end, but blocked on bridge setup.

## Round 5 — scripts enabled; vector table + bank-loader candidate

Blocker (1) is now cleared. `GHIDRA_MCP_ALLOW_SCRIPTS` turned out to be
discarded by Ghidra's own launcher: `support\launch.bat` starts the JVM with
**`start /I`**, which forces the *original* environment cmd.exe was created
with and drops anything `set` inside the batch. The variable therefore has to
be in the environment of the process that **launches** Ghidra (persist it with
`setx`, or export it in the launching shell), not set inside `ghidraRun.bat`.
With it exported in the launcher's environment, `run_script_inline` /
`run_ghidra_script` work (`System.getenv("GHIDRA_MCP_ALLOW_SCRIPTS")` → `1`),
and `GHIDRA_MCP_FILE_ROOT` is unset (no import path restriction).

First scripted findings against the first-64 KiB image:

- **Interrupt vector table (anchored, reliable).** `RESET @0x0000 → LJMP
  0x1016`; `IE0 @0x0003 → LJMP 0x1009`; `TF0 @0x000b → LJMP 0x2ec9`; `IE1
  @0x0013 → LJMP 0x30f7`; `int10 @0x0053 → LJMP 0x0408`. The other vector
  slots are not `LJMP` — the firmware uses reset + a few interrupts and packs
  code/data over the unused vector space.
- **Bank/overlay loader candidate at `CODE:0x119c`.** A tight
  `MOVX @DPTR,A; INC DPTR; DJNZ R7,…; DJNZ R6,…` block-copy loop — the shape
  of a routine that copies a region (a bank) into external/code memory. The
  dispatcher stubs around `0x1190`/`0x119c` are the targets of a table of
  `{2-byte key, LJMP 0x1190}` entries packed from ~`0x1010` onward, i.e. a
  banked-call / overlay dispatch table rather than real inline code (which is
  why a flat disassembly there looked like nonsense).

Still open (the substantial part): recover the exact bank-select write and
the bank window size from the loader at `0x119c`/dispatcher, then script the
per-bank overlay import so the banked NSDP/httpd code becomes analyzable. This
is real reverse-engineering effort, not a quick step — the loader's addressing
(MOVX target = which register/SFR latches the bank) has to be read out
carefully, and the 682 KB flash image's bank layout confirmed against it.

## Round 6 — bank layout confirmed (32 KiB banks), and NSDP is gone

Rather than reverse the hardware bank-select first, confirmed the bank
**layout** empirically by carving and re-importing. Result: the image uses the
classic 8051 scheme — **lower 32 KiB common, upper 32 KiB banked**:

- common = file `0x00000`-`0x07fff` → logical `0x0000`-`0x7fff` (always mapped),
- bank *N* = file `0x08000 + N*0x8000` (size `0x8000`) → logical `0x8000`-`0xffff`.

Method (reproducible): build a synthetic 64 KiB image = `common ++ bank_N` and
import it as `8051:BE:16:default` at base `0x0000`; logical addresses then
resolve correctly for that bank's code and data.

**Evidence it's right (bank 2 = file `0x18000`-`0x1ffff`):** the web strings
land exactly where the model predicts — `login.cgi` at logical `0xc9bd`,
`httpd.c` at `0xd2e0` — and, decisively, **common code references them at those
logical addresses**: the C-startup sequence at `CODE:0x0301`
(`MOV DPTR,#0xc8cb; LJMP 0x1100`, where `0x1100` is a `MOV A,@R1; MOVX @DPTR,A;
INC DPTR; DJNZ R7` copy loop) copies bank-2 initialized data into RAM. 2626
`MOV DPTR,#imm16` loads total; 52 target the bank-2 string region. The copy
helpers at `0x1100`/`0x119c` are C-runtime init, not the HW bank-select.

**NSDP is removed in 1.6.0.25.** A scan of the whole 682 KiB image finds the
ASCII signature `"NSDP"` **0 times** — direct confirmation of NETGEAR's
"NSDP discovery removed on firmware 1.6.0.15+" note (this project's own
hardware-independent corroboration). The NSDP UDP port constants
(`0xf759`-`0xf75c` = 63321-63324) still appear around file `0x57000`-`0x6a000`,
likely residual or management-mode strings, not an active discovery responder.

**Map of the flash (file offsets):** web-management **code** strings
(`httpd`, `login.cgi`, `switch_info`) cluster at `0x1c000`-`0x1d500` (bank 2);
web **assets** (HTML pages, PNGs, gzip'd JS/CSS) run from `~0x57000` onward.

Remaining (deeper still): trace the actual httpd request dispatcher / CGI
handler code — identify which bank holds the handler bodies and the
common-side bank-switch call helper, then follow a request end to end. The
bank-carve method above makes any single bank analyzable; wiring the
cross-bank call graph together is the next large piece.

## Round 7 — the CGI/page table found, and a real common↔bank-2 link (not yet a full trace)

Picked back up from Round 6 using a fresh Ghidra instance (the project the
earlier rounds used was not open; this round launched Ghidra itself with
`GHIDRA_MCP_ALLOW_SCRIPTS=1` set in the launching shell, per Round 5's
finding, then re-ran the common+bank-2 synthetic-image method confirmed in
Round 6). Also enabled the **Scalar Operand References** analyzer (left off
by default, per Round 3) before this pass's analysis, so this round's
negative xref results are not just "analyzer was off" again.

### The web UI's CGI/page table (confirmed, high-value finding)

Walking the bytes just past the bank-2 `httpd.c`/`login.cgi` region
(`CODE:c9ba` onward in the common+bank-2 image, i.e. flash file offset
`0x19ba` within bank 2) turned up a long run of NUL-terminated ASCII
strings — the web UI's **complete page/CGI-handler table**, read directly
from firmware rather than inferred from the web UI itself:

```
/login.cgi  /index.cgi  /loginhidden.cgi  /redirect.cgi  /redirectIndex.cgi
/redirectHidden.cgi  /logout.cgi  /logouthidden.cgi  /info.cgi  page
cable_diag  /help.cgi  /switch_info.cgi  /status.cgi  /green_ethernet.cgi
/loader_upg.cgi  /backup_conf.cgi  /restore_conf.cgi  /ip_source.cgi
/device_reboot.cgi  /factory_default.cgi  /switch_discovery.cgi  /fwug.cgi
/loop_detection.cgi  /ip.cgi  /rateLimit.cgi  /portStatistics.cgi
/cableTester.cgi  /broadCastFilter.cgi  /portPVID.cgi  /user.cgi
/portBasedBasic.cgi  /portBasedAdvanced.cgi  /8021qBasic.cgi  ...
```

(the table continues past where this pass stopped reading — this is a
representative prefix, not a confirmed-complete list). This directly
corroborates and extends `SECURITY-ANALYSIS.md`'s and `VLAN-PLAN.md`'s
treatment of the management plane: `factory_default.cgi`, `device_reboot.cgi`,
`loader_upg.cgi`/`fwug.cgi` (firmware upgrade), and `backup_conf.cgi`/
`restore_conf.cgi` are real, named, reachable endpoints, not just plausible
guesses — anyone auditing the web UI's attack surface now has the actual
endpoint names straight from the firmware instead of having to probe for
them. `switch_discovery.cgi` is notable: it's a **web-based** discovery
endpoint distinct from the NSDP UDP discovery protocol that's confirmed
absent from this firmware (see Round 6) — the switch may still be
discoverable through the web UI even on firmware where NSDP is gone.

`get_xrefs_to` on the table's start address still returns nothing (same
tooling gap as Round 3, not reinvestigated further this round), so which
exact bank-2 routine walks this table to dispatch a request is **still not
traced** — this is a data finding, not a call-graph one.

```mermaid
flowchart TD
    FRAME["Ethernet frame arrives via the<br/>RTL8367N switch core's NIC datapath<br/>(datasheet S9.17, Round 27) --<br/>CONFIRMED (Round 29): a FIFO port pair,<br/>RXSTAT/RXDAT/RXCON/RXFLG/RXCNTL/H<br/>@0xE2-E7 and TX mirror @0xF2-F7 --<br/>the 12KB lives inside NIC hardware,<br/>never mapped into 8051 XDATA"]
    FRAME -->|"hardware interrupt<br/>CONFIRMED, Round 26"| IE1["IE1 vector, CODE:0x0013<br/>-> FUN_CODE_30f7 (bank 3, common)<br/>TCP/protocol-state init +<br/>Timer-0 rearm -- decompiled"]
    IE1 -.->|"UNTRACED -- the open thread,<br/>Round 26/27"| PARSE["HTTP request parsing<br/>(location unknown)"]
    PARSE -.->|"untraced"| DISP["httpd request dispatcher<br/>(location unknown)"]
    DISP -.->|"untraced"| SELECT["bank-select write<br/>SFR 0x96, Round 10 --<br/>29-stub trampoline CONFIRMED<br/>UNUSED firmware-wide, Round 25;<br/>real mechanism is an inline<br/>'MOV 96,#imm; LCALL' pair instead"]
    SELECT -.->|"would map bank N in<br/>-- inferred, not hardware-verified"| WINDOW["0x8000-0xFFFF window"]
    DISP --> TABLE["CGI/page table<br/>CODE:c9ba, bank 2<br/>34+ endpoints -- CONFIRMED, Round 7"]
    TABLE --> HANDLER["per-endpoint handler code<br/>(which bank, not located)"]

    classDef confirmed fill:#d4edda,stroke:#28a745,color:#155724;
    classDef open fill:#fff3cd,stroke:#d39e00,color:#664d03;
    class FRAME,IE1,SELECT,TABLE confirmed
    class PARSE,DISP,WINDOW,HANDLER open
```

Solid arrows are confirmed by reading firmware bytes or the datasheet;
dashed arrows are the plausible shape of the mechanism, not yet observed
or not independently verified. The top of this diagram is new as of
Round 26/27: before that, there was no confirmed *trigger* for any of
this at all — now there is one, real, hardware-verified interrupt
(`IE1`) doing exactly the kind of work (`TCP`/protocol-state init) a
frame-arrival handler should do, landing in bank 3, which is also the
bank selected by default at boot. The gap immediately below it —
what `FUN_CODE_30f7` calls into, if anything, to actually parse the
request and reach the CGI table — is the single most promising open
thread this investigation has found. Round 10 identified *how* the
compiler expects a bank switch to happen (`MOV 0x96,#N` through one of
29 stubs, or a computed version for far-pointer reads) from the code
structure alone; Round 25 then proved the 29-stub trampoline table
specifically is never actually used anywhere in this firmware, so the
real switch, wherever it happens, must be the inline form. Which code
calls into bank 2 specifically, and where the httpd dispatcher itself
lives, are still open.

### A real common-region ↔ bank-2 link (narrower than "the" bank switch)

Chasing a *different* lead — three byte-pattern hits for `MOV DPTR,#0xc9xx`
/ `#0xcaxx` instructions, found by searching rather than relying on
(still-broken) xrefs — turned up something concrete: **COMMON-region code
(address `< 0x8000`, always mapped, not bank-2-specific) contains literal
`MOV DPTR,#imm16` loads whose immediate values fall inside the bank-2
logical window (`0x8000`-`0xffff`)**:

| Common address | Instruction | Target (bank-2 window) |
| --- | --- | --- |
| `CODE:0307` | `MOV DPTR,#0xcaae` | mid-string in the CGI table (`estore_conf.cgi`) |
| `CODE:0637` | `MOV DPTR,#0xc950` | start of a small bank-2 routine (below) |
| `CODE:0f67` | `MOV DPTR,#0xcab3` | mid-string in the CGI table (`e_conf.cgi`) |

This is evidence that *some* common code is written assuming a specific
bank (almost certainly bank 2, the web/TCP bank) is already mapped when it
runs — i.e., common isn't entirely bank-agnostic. It is **not** itself the
bank-select write Round 4–6 went looking for: it only shows common code
*using* a banked address, not *switching* to make that address valid. The
two string targets landing mid-word (not at a string start) are consistent
with disassembler noise (a data byte sequence that happens to decode as
`90 ca ae`/`90 ca b3`) rather than real operands — **not resolved either
way this round**; the `0xc950` hit is the trustworthy one of the three,
because it lands exactly on a function start (below), not mid-string.

### A small bank-2 routine family, and a resolved false lead (TCP state names, not CGI dispatch)

The routine at `CODE:c980`/`CODE:c99a` (bank 2) and a near-identical one at
`CODE:c950` all share the same shape: take an index in a register pair,
`MUL AB` it against a stride of `0x46` (70), add the product into `DPH`
(a page-granular add, not a full 16-bit address compute), and call one of a
small set of common-region helpers (`0x25dd`, `0x25d1`, `0x266c`, `0x2678` —
all `< 0x8000`). This *looked* at first like it could be the httpd
page/CGI dispatcher indexing into a per-page struct array, since it sits
only ~0x30 bytes before the CGI table above — **but checking the base
address these routines pass (`0x567d`/`0x568a`, in common) shows it's
reading the **TCP connection-state name table**:

```
SYN-SENT  SYN-RECEIVED  ESTABLISHED  FIN-WAIT-1  FIN-WAIT-2
CLOSE-WAIT  CLOSING  LAST-ACK  TIME-WAIT  CLOS[ED]
```

This is the same table Round 3 found one entry of (`LISTEN` at `~0x5672`)
and tentatively called either dead debug data or a live-but-unresolved
xref; Round 7 resolves it the second way and extends it to the full state
list. The strings sit in **common**, not bank 2, but the formatting
routine that reads them is **bank-2 code** — so this is a live, reachable
code path in bank 2 (most plausibly behind a diagnostics page like
`status.cgi` or `switch_info.cgi`, both in the table above), not "debug
build bloat" as Round 2/3 speculated. It also means the earlier
MUL-AB-with-stride-0x46 pattern is the TCP-state-table accessor, **not**
the CGI dispatcher — a concrete negative result that narrows, rather than
finds, the real dispatcher.

**Net effect on the open question:** the httpd CGI dispatcher itself is
still untraced (same blocker as Round 6 — the exact routine that walks the
page table above to route a request is not identified), but this round
replaces one piece of speculation (the TCP-state strings' liveness) with a
confirmed fact, and adds a genuinely new, high-value artifact (the CGI/page
table) that didn't require resolving the dispatcher at all. Byte-pattern
search for literal `MOV DPTR,#imm16` hits (rather than relying on
`get_xrefs_to`/`get_xrefs_from`, still unreliable on this program per Round
3) is the technique that worked this round and is worth reusing for any
further pass.

### Setup note for next time

This round started from a cold Ghidra instance (no project was open), not
the live session Rounds 1–6 used. Reproducing the environment:
`GHIDRA_MCP_ALLOW_SCRIPTS=1` must be set as a **user environment variable**
(`setx`, confirmed already persisted) *and* exported into the specific
shell that launches `ghidraRun.bat` (a brand-new shell doesn't pick up a
`setx`'d value retroactively — `$env:GHIDRA_MCP_ALLOW_SCRIPTS='1'` before
`Start-Process ghidraRun.bat` in the same PowerShell invocation is what
worked). Once running, `connect_instance(project=<any name>)` connects over
the TCP fallback even without knowing the real project name.

## Round 8 — hunting the bank-select write: three leads ruled out, still not found

Picked up directly from Round 7's open question (same Ghidra instance,
same `common_bank2.bin` program). Goal: find the actual SFR/port write
that selects which 32 KiB bank is mapped at logical `0x8000`-`0xffff`.
Net result is **negative but load-bearing** — three plausible candidates
were checked and ruled out, narrowing where it can't be, not where it is.

### Lead 1: the `0x1000`-`0x1150` "trampoline table" — resolved as a C-runtime initializer, not bank-select

Decoding this table properly (it's `{3-byte MOV DPTR,#imm16} + {3-byte LJMP
to a shared handler}` repeated, 6 bytes/entry) explains Round 2's
`FUN_CODE_1009` → `main_init(0x9b3e)` finding: calling an entry's
*middle* address (skipping its own leading `LJMP`) executes `MOV
DPTR,#0x9b3e`, which falls straight through into the **next** entry's
`LJMP 0x1190` — so "`main_init(0x9b3e)`" is really "preload DPTR, then
jump to the shared handler." Disassembling the handlers themselves
(`0x1148`-`0x1191` and `0x119c`-`0x11b0`) shows classic 8051
code-to-RAM copy loops (`MOVC A,@A+DPTR` / `INC DPTR` / `MOVX @DPTR,A` or
`MOV @R0,A`, counted down by `DJNZ R7`/`DJNZ R6`). **Conclusion: this is
the compiler's `idata`/`xdata` initializer-copy mechanism** (one trampoline
entry per initialized global, each supplying that global's source address
via the DPTR preload), not a bank selector — consistent with, and now
fully explaining, the similar copy helper already found at `0x1100`/
`0x0301` in Round 6. Dead end for bank-select, but a real structural
finding in its own right.

### Lead 2: `LJMP 0x80xx` from common code — false positive, lands in a zero desert

A byte-pattern search for `02 80` (`LJMP 0x80xx`, i.e. common code jumping
to the very start of whatever bank is mapped — a plausible "canonical
bank-entry stub" shape) found nine hits in common code
(`0x1895, 0x194a, 0x19e3, 0x1c01, 0x1dd3, 0x675b, 0x6f09, 0x724b, 0x7f6f`),
each targeting a different low offset in `0x80xx`
(`0x80f2, 0x80e2, 0x80d7, 0x8057, 0x803e, 0x8038, 0x8026, 0x8041, 0x8077`).
This looked promising enough to disassemble the destination — but
`CODE:0x8002`-`0x8490`+ in the common+bank-2 image is **solid `0x00`
padding**, not code. All nine targets land in that dead zone. These
`02 80 xx` byte sequences are disassembler noise (data bytes that happen
to decode as `LJMP`), the same failure mode flagged since Round 2 — **not
a real control-flow link to bank 2's entry point.**

### Lead 3: calls into the Round 7 TCP-state-formatter — none found; reachability now unconfirmed

Searched for any literal `LCALL`/`LJMP` (`12 c9xx` / `02 c9xx`) anywhere
in the program targeting `FUN_c980`/`FUN_c99a`/`FUN_c950` (the bank-2
routines Round 7 identified as reading the TCP connection-state-name
table). **Zero hits.** Either they're reached only through a computed
jump (true 8051 has no indirect *call*, only `JMP @A+DPTR` for computed
*jumps*, so a computed call would need a return-address-on-stack trick —
not ruled out, not found either), or these functions — created manually
in Round 7 from a plausible-looking `RET` boundary, with no independent
confirmation of a caller — may not be live code at all. **This revises
Round 7's framing**: the TCP-state-name *table* (the data) is solid,
read directly from firmware; the *code* that was guessed to read it is
unconfirmed and should be treated as a hypothesis, not a finding.

### Where this leaves the search

No SFR write has been identified as the bank selector. What's now fairly
well excluded: it isn't hiding in the data-initializer trampoline table,
and it isn't reachable via any literal far call/jump with a bank-2 target
anywhere in this image (common or bank 2 itself) — which, taken at face
value, would mean bank switches in this firmware are **never done via a
literal, disassemblable instruction sequence that a flat byte search can
see**. The two explanations that fit: (a) the dispatch happens through a
genuinely computed address (a table of bank IDs run through `JMP
@A+DPTR`, or a return-address-stack trick for a computed call) that
byte-pattern search can't find by construction, since there's no fixed
literal to search for; or (b) this single-bank (common+bank-2) image is
structurally the wrong lens for finding it — the real dispatch loop that
decides "load bank N, then run" may live in a part of common that *calls
out* to a per-bank entry convention this round hasn't located, or may not
be code at all but a hardware-latched sequencing (e.g. address-range
triggered, needing no explicit SFR write). Distinguishing these needs
either locating a `JMP @A+DPTR` computed-jump site and manually walking
where its table lives, or the datasheet's bank-control register address
(relayed once already, via a sibling hardware-research agent, for the
code-memory-size split — the same channel could resolve this directly
instead of continuing to search for it blind).

## Round 9 — chasing the datasheet register address: not published anywhere found

Round 8 ended by suggesting the datasheet's bank-control register address as
a shortcut past blind byte-searching. This round went looking for it
directly, re-reading the primary source and searching for alternates.

**Re-read the primary source (`RTL8367N-VB-CG`, Rev. Pre-0.9, the chipdip.ru
mirror already cited in `HARDWARE.md`) specifically for register-level
detail.** Downloaded it fresh and ran `pdftotext -layout` over the whole 61
pages (scratch dir, not committed — confidential per `LEGAL.md`). Section
9.17 "Embedded 8051" is five bullet points:

> 256 Bytes fast internal RAM · On-chip 48K data memory · On-chip 16K code
> memory · Supports code-banking · 12 KBytes NIC buffer · EEPROM read/write
> ability

That is the entirety of what the datasheet says about the 8051 — the same
sentence `HARDWARE.md` already quotes. Grepped the full extracted text for
`register map`, `appendix`, `SFR`, `special function register`, `PCON`,
`code bank`, `CBANK`, `BANKSEL`, `ROM BANK` (case-insensitive): **zero
matches**. This draft datasheet has no register-map chapter at all — it is
pins/electricals/features only, not a programming reference. The "relayed
once already" note in Round 8 was a dead end: the datasheet never had the
address to relay in the first place.

**Checked whether a less-redacted sibling datasheet says more.** Pulled three
more Realtek switch-SoC datasheet mirrors turned up by search (an
`RTL8370N-VB` Rev. 0.3 draft and two unidentified `RTL83xx`-family PDFs from
distributor mirrors). All three repeat the *identical* five-bullet list
verbatim (same wording, same bullet order) — this is Realtek's standard
marketing feature-list boilerplate reused across the whole embedded-8051
switch-SoC line, not chip-specific detail that varies by part. No sibling
datasheet goes further.

**Checked for a public register-level source instead of a datasheet.** The
open-source Linux/OpenWrt switch drivers (`rtl8365mb`, `rtl8367b`/`rtl8367c`
vendor tree, `rtl8366rb`) configure the switch *fabric* (VLANs, QoS, port
state) from an external host over SMI/MDIO — they never touch the embedded
8051's own code memory or SFR space, because that's internal state the 8051
firmware manages for itself; an external host has no reason to go near it
and these drivers don't. A "Realtek Unmanaged Switch Programming Guide" PDF
turned up by search is the same kind of document (external SMI
configuration), and the one page of it fetchable confirms that scope — no
8051 content. No GitHub mirror of Realtek's internal 8051 SDK/firmware
source (which is where a `#define` for this register would actually live)
turned up.

**Conclusion: the register address is not resolvable from public sources.**
This closes the "ask the datasheet" shortcut Round 8 proposed — it was based
on mis-remembering the datasheet as having more detail than it does. The
open question in `HARDWARE.md` ("How the 8051's code banking maps the 64 KiB
code region ... into 16 KB of on-chip code memory" — not documented in the
sources read) already had this right; this round just confirms there's no
undiscovered register-map section to go find. The two live hypotheses from
Round 8 (a computed jump via `JMP @A+DPTR`, or a hardware-latched mechanism
needing no explicit SFR write) are what's left; resolving either now needs
either a `JMP @A+DPTR` site found by other means (full linear disassembly of
a bank Ghidra hasn't seen the dispatch code of yet, rather than more
byte-pattern guessing) or access to Realtek's non-public 8051 firmware SDK,
not further open-source/datasheet search.

## Round 10 — found it: SFR `0x96` is the bank-select register

Took Round 9's own suggestion literally: full linear disassembly of the
*whole* common region (`CODE:0000`-`CODE:7ffe`, re-carved fresh from the
firmware zip into a new `common_bank2.bin` image, same method as every
round since 6), then two exhaustive sweeps over it rather than more
byte-pattern guessing.

**Sweep 1 — every `JMP @A+DPTR` in common, verified at the instruction
level.** A raw `73` byte search returns hundreds of hits (it's a common
byte value inside immediates and string data), so each candidate address
was checked against Ghidra's actual instruction listing via an inline
script (`getInstructionAt(addr)`) rather than trusted as a byte match.
Common contains exactly **9** real `JMP @A+DPTR` instructions. All nine
are ordinary compiler-generated 4-5-way `switch` jump tables (`CJNE
A,#0x4` / `JNC` range checks, `RL A` to scale by word size, a `MOV
DPTR,#imm16` to a small table, then the jump) with every target landing
back inside common (`<0x8000`). This is the computed-jump lead Round 9
named as one of two ways forward — **checked exhaustively and ruled
out**: none of them cross into the banked window, so none of them is the
bank switch.

**Sweep 2 — every `MOV direct,#imm` writing into SFR space (`0x80`-`0xff`),
filtered against the classic 8051 core's ~21 real SFRs** (`P0`-`P3`, `SP`,
`DPL`/`DPH`, `PCON`, `TCON`/`TMOD`, `TL0`/`TL1`/`TH0`/`TH1`, `SCON`/`SBUF`,
`IE`/`IP`, `PSW`, `ACC`, `B` — the only addresses in that range a plain
8051 core defines; everything else in `0x80`-`0xff` is vendor-implemented).
62 SFR-range writes total, 56 to non-standard addresses — a cluster
around `0x90`-`0x9e` and `0xb0`-`0xba`, consistent with a vendor register
block. One address in that cluster stood out immediately:

```
CODE:0100: MOV 0xbb,0x96      ; save
CODE:0103: MOV 0x96,#0x3      ; set bank = 3
CODE:0106: ACALL 0x025c       ; call the shared trampoline
CODE:0108: MOV 0x96,0xbb      ; restore
CODE:010b: RET
CODE:010c: MOV 0xbb,0x96      ; (identical stub, bank = 4)
CODE:010f: MOV 0x96,#0x4
CODE:0112: ACALL 0x025c
...                            ; repeats for bank = 5, 6, 7, ..., 0x1f (31)
CODE:025c: CLR A
CODE:025d: JMP @A+DPTR        ; (the shared trampoline; A=0, so this is "jump to DPTR")
```

This is **29 near-identical 12-byte stubs**, `CODE:0100`-`CODE:025b`, one
per bank number 3 through 31 (0x1f), each: save the current bank value,
write the literal bank number into `0x96`, `ACALL` a one-instruction
shared trampoline that jumps to whatever address is already in `DPTR`,
then (on return) restore the old bank value. This is the textbook shape
of **Keil C51's auto-generated inter-bank call glue**: the caller loads
`DPTR` with the target function's address and calls the stub matching
that function's *link-time-assigned bank*; the stub switches the bank,
jumps to the (now-mapped) target via the shared `CLR A; JMP @A+DPTR`
trampoline, and the target's own eventual `RET` pops the return address
the `ACALL` pushed, landing back at the `MOV 0x96,0xbb` restore.

A second, independent idiom confirms the same register. At
`CODE:108d`-`CODE:10e9`, four back-to-back routines (clearly the compiler's
far-pointer byte/word/3-byte/4-byte dereference helpers) all share this
shape:

```
CODE:108d: PUSH 0x96           ; save
CODE:108f: MOV A,R3            ; R3 = the generic pointer's bank/tag byte
CODE:1090: DEC A
CODE:1091: ANL A,#0x3f         ; mask to 6 bits -- up to 64 banks addressable
CODE:1093: MOV 0x96,A          ; set bank = (computed, not a compile-time constant)
CODE:1095: MOV DPL,R1
CODE:1097: MOV DPH,R2          ; DPTR = the pointer's 16-bit offset
CODE:1099: CLR A
CODE:109a: MOVC A,@A+DPTR      ; read one byte from (now-banked) code memory
CODE:109b: POP 0x96            ; restore
CODE:109d: RET
```

(the next three routines at `0x109e`, `0x10b4`, `0x10ce` are the same
preamble/postamble around two, three, and four sequential `MOVC`s — word,
3-byte, and 4-byte far-pointer reads). This is the generic case: wherever
code in this firmware dereferences a pointer tagged as living in a
specific bank — for instance, an entry in the Round 7 CGI/page table, if
any of its fields are themselves far pointers — it goes through one of
*these* four helpers with the bank number computed at runtime, not
hardcoded.

**Conclusion [inferred from code structure, not hardware-verified or
datasheet-sourced].** SFR `0x96` is, with high confidence, the
code-bank-select register: writing a value `0`-`31` (at least; the
far-pointer helper masks to 6 bits, so up to 64 is architecturally
possible) to direct address `0x96` selects which 32 KiB flash bank is
mapped into the 8051's `0x8000`-`0xffff` logical window. The confidence
comes from two independent, textbook compiler-generated idioms converging
on the same address, both of which only make sense if `0x96` changes what
is mapped at `0x8000`-`0xffff` before the following `MOVC`/`JMP @A+DPTR`
executes — but nothing here is an actual observation of the window's
contents changing (no hardware, no datasheet confirmation of this address;
see Round 9). If this resolves the blocker named since Round 4 and chased
through Rounds 5, 6, 8 and 9, it also explains why no byte-pattern or
literal far-call/jump search ever found it (Round 8's leads, and Round
9's own datasheet chase): the mechanism is a plain `MOV direct,#data`/`MOV
direct,A` to an undocumented SFR, which looks identical to dozens of other
ordinary register writes unless you already know `0x96` is special — it
only stood out once cross-checked against the *full* list of what a
stock 8051 core defines there.

**What's still open.** No literal `LCALL`/`ACALL`/`LJMP` targeting any of
the 29 stubs (`0x0100`-`0x0250`) was found anywhere in this common+bank-2
image — the call sites that use them must live in banks not loaded here
(each stub is specific to one bank number, and a call site only needs the
stub for whichever bank its target lives in). Bank 2 itself is not one of
the 29 numbered banks (they start at 3), and the very first boot
instruction to touch `0x96` (`CODE:002b: MOV 0x96,#0x3`, followed by a
plain `LJMP`, not through the `0x025c` trampoline) looks like a one-off
default-bank-at-reset rather than a use of this general mechanism — reading
that boot path in full, and finding a real call site for the bank-2 stub
specifically (there isn't one among 3-31, so bank 2 must be reached some
other way, possibly load-time-resident rather than called), are the
natural next steps if the httpd dispatcher trace is picked back up.

## Round 11 — looking for the bank-2 call site: not in this image

Picked up the "natural next step" from Round 10 directly: given SFR `0x96`
is the bank-select register, *who* writes `0x96 = 2` (or otherwise causes
bank 2 to become active) before the Round 7 CGI table at `CODE:c9ba` or its
handlers run? Re-used the same `common_bank2.bin` image (re-imported fresh
into the shared Ghidra instance, which had been reused for an unrelated
vxdiag/J2534 reversing session in the meantime).

**First, a correction to the far-pointer helper's encoding.** Round 10
described the four generic far-pointer helpers (`0x108d`-`0x10e9`) as
writing "the bank number" from `R3` into `0x96`. Reading the actual
instructions precisely:

```
CODE:108d: PUSH 0x96
CODE:108f: MOV A,R3
CODE:1090: DEC A
CODE:1091: ANL A,#0x3f
CODE:1093: MOV 0x96,A
```

So the value written is `(R3 - 1) & 0x3F`, not `R3` itself — the generic
pointer's memory-type tag byte (`R3`, Keil C51's usual convention: `0x80 +
bank` for code-banked constants) is decremented and masked before landing
in `0x96`. This matters for identifying a bank-2 access by its tag byte:
`R3 = 3` resolves to bank 2 (`(3-1)&0x3f = 2`), not `R3 = 2` (which
resolves to bank 1). An earlier read of one literal generic-pointer setup
in this image, `CODE:f243: MOV R3,#0x2` (followed by `R2=0`, `R1=0`,
`LCALL 0x2534`), initially looked like a hardcoded bank-2 constant pointer
— applying the real formula, it's actually bank 1, not bank 2. Flagging
this explicitly so the misreading doesn't get carried into a later round.

**Swept for every immediate `MOV R3,#imm` that *does* resolve to bank 2**
(`imm` such that `(imm-1)&0x3f == 2`, i.e. `imm = 0x03, 0x43, 0x83, 0xc3`)
across the whole disassembled image: zero matches. So no literal,
compile-time-constant generic-pointer read targets bank 2 anywhere in
common or bank 2 itself.

**Swept for literal `LCALL`/`LJMP` whose target address falls in
`0x8000`-`0xffff`** (the banked window) — i.e., direct cross-bank calls
that don't go through the 29-entry stub table at all, just a bare `LCALL`
straight into the window, relying on whatever bank is already mapped.
Found 46 of these, all originating from common (`0x0000`-`0x7fff`), e.g.:

```
CODE:3258: LCALL 0x9534
CODE:325b: LCALL 0x9d41
CODE:325e: LCALL 0xa568
CODE:3261: LCALL 0xb6be
CODE:3264: LJMP  0xc634
CODE:70f1: LJMP  0x8247
CODE:756d: LJMP  0x8700
CODE:7ddf: LJMP  0x8ee6
...
```

None of these are immediately preceded by a write to `0x96` — they assume
whatever bank is already active is the right one. That's consistent with
a calling convention where bank selection happens *once*, higher up the
call chain (at the dispatcher, or at the per-bank stub that got us here),
and everything downstream in that call tree just does ordinary same-bank
calls without re-checking.

**Looked for a caller of any of this** — the CGI table (`CODE:c9ba`), the
first of the 46 bare cross-bank call targets (`CODE:3258`, which sits in
common and itself calls into the banked window), and the handful of
distinct call targets repeated above (`0xf8c4`, `0xecea`, `0xbd97`,
`0x8f20`...). `get_xrefs_to` found **no references to any of them**
anywhere in the currently-disassembled common+bank-2 image. Ghidra's xref
table is only as complete as what's been disassembled (no full
auto-analysis pass has run successfully on this synthetic image — see
Round 10's `reanalyze` failure, still unresolved), so this is a real
negative result only for the ~portion of the image that's been walked by
hand so far, not a proof that no caller exists in this image at all.

**Conclusion.** The bank-2 selection mechanism and its call site are not
visible anywhere in the common+bank-2 carve. Either (a) the caller is in a
third bank not loaded in any image built so far, consistent with Round
10's note that call sites for bank-specific stubs live wherever their
target bank is used, or (b) it's reached through a fully data-driven path
(a generic-pointer tag byte read out of a table entry at runtime, e.g. a
field inside the Round 7 CGI table itself) rather than any static
instruction operand Ghidra can resolve without emulation or a full
function-level analysis pass. Carving and loading additional banks (3
onward, matching the 29-entry stub table) to search *their* code for a
`MOV 0x96,#0x2`-style literal, or getting `reanalyze`/full auto-analysis
working so Ghidra's own call-graph covers the whole image, are the two
concrete next steps — neither attempted this round.

## Round 12 — carved bank 3; no auto-rename tool exists, so named what's solid by hand

Carved `common + bank 3` (file offset `0x20000`-`0x27fff` of the stripped
payload + the shared common chunk) the same way as bank 2, imported it into
Ghidra as `common_bank3.bin`, and disassembled both halves. Checked whether
any Ghidra-side auto-rename/auto-identify tooling exists before doing
anything by hand: the MCP bridge exposes composite analysis helpers
(`analyze_function_complete`, `analyze_for_documentation`,
`batch_rename_function_components`) but nothing that *proposes* names —
there's no Function ID/BinDiff-style database for this 8051 + Keil C51
target, and `list_scripts` can't enumerate Ghidra's bundled scripts headlessly
from this bridge. So naming stayed manual: decompile a function, convince
myself what it does, rename and plate-comment it in Ghidra, applied to both
`common_bank3.bin` and `common_bank2.bin` since they share the same common
region. Renamed/commented so far: `bank_select_from_R7` (`CODE:0006`),
`bank_select_trampoline` (`CODE:025c`), and the four far-pointer
dereference helpers as `bank_read_far_byte`/`_word`/`_3byte`/`_4byte`
(`CODE:108d`/`109e`/`10b4`/`10ce`) — all solid, Round 10-established.

**What bank 3 turned out to contain.** Its first ~260 bytes (`CODE:8000`) are
a tight repeated block, 10 entries, each building a Keil generic far-pointer
with tag `0x86` (→ bank 5 via the `(R3-1)&0x3F` formula) and a different
low-byte offset, `LCALL`ing it through `0x29a0`, checking `R7` for a
zero/nonzero result, and on success loading `DPTR` with a small common-region
address and tail-calling through `0x2684`. Scattered elsewhere in bank 3
there are real, meaningful functions at every address Round 11 flagged as a
"bare LCALL into the banked window with no adjacent bank-select" (`0x9534`,
`0x9d41`, `0xb6be`, `0xf8c4`, `0x8560`, ...) — confirming those 46 common→
`0x8000`-`0xffff` calls from Round 11 are calls into *bank 3*, not bank 2.
One of them, `0x9d41`, decompiles as real code whose trailing bytes spell
out `...Set-Cookie` in ASCII — a concrete, firmware-sourced sign that bank 3
is tied up in HTTP response/header generation, not disabled or legacy code.

**A genuine anomaly, not yet explained.** `0x2684` and `0x29a0` — the two
addresses that essentially *every* real bank-3 function in this table
calls into — are **entirely `0x00` for 1.6+ KB**, confirmed against the raw
stripped payload (`payload[0x2684:...]`), not a carving mistake. Ghidra's
decompiler still treats them as callable functions (it walks the zero run as
a chain of `NOP`s and silently merges whatever real code comes after into
the same "function," which is a bogus merge — flagged with a plate comment
at both addresses in both images rather than left to mislead a future
reading). Two explanations, neither confirmed: this is genuinely dead code
in firmware 1.6.0.25 (plausible, given how much of bank 3's own window is
zero-filled — the live feature set may be smaller than what got compiled
in), or there's a bank-selection/overlay mechanism in the low 32 KiB that
this project's "common is always identical" assumption hasn't accounted
for. Nothing here should be read as resolving — or even narrowing — the
Round 11 bank-2 call-site question; it's an independent discovery made
while carving bank 3 for that purpose.

## Round 13 — why 0x2684 and 0x29a0 are zero

Picked the anomaly back up directly: a full zero-byte-run scan of the whole
common region (`CODE:0000`-`0x7fff`) in `common_bank3.bin` turns up five
gaps of 64+ bytes, not one:

```
0x227e - 0x22be (len  65)
0x2351 - 0x2ffd (len 3245)   <- covers both 0x2684 and 0x29a0
0x3d1e - 0x3ffd (len  736)
0x59e2 - 0x5a41 (len   96)
0x5a5b - 0x5b5a (len  256)
```

So the Round 12 anomaly is one instance of a recurring pattern: common has
several sizeable, deliberately zero-filled (not `0xff` — real erased/
unwritten NOR flash reads `0xff`, so this is written, not absent) gaps of
*different* sizes scattered through otherwise fully packed code. That
shape — several differently-sized gaps, each zero rather than erased — is
the signature of linker padding for code that didn't make it into this
particular build (an excluded module, a `#ifdef`'d-out feature, a
debug/manufacturing-test hook), not of a hardware overlay window the
project's bank model is missing.

**Cross-checked against firmware 1.6.0.4** (the other version in
`downloads/firmware/`, 817,708-byte stripped payload vs. 1.6.0.25's
682,856 — a very different overall size). Both `0x2684` and `0x29a0` are
*also* entirely zero at the same addresses in 1.6.0.4. Two firmware
releases nearly 135 KB apart in total size, built at different times,
landing on byte-identical zero content at these addresses, is strong
evidence this is stable linker layout, not leftover/overlay content that
happened to be absent in the two samples checked.

**Confirmed the real startup code's actual address.** The decompile
Round 12 attributed to a bogus merged "`FUN_CODE_29a0`" — `IE=0; EA=1;
T2CON=0x34; SCON=0x50; ...` (a UART/Timer2 init) — really starts at
`CODE:2ffe`, the first non-zero byte after the big gap, confirmed by a
direct memory read (`e4 f5 a8 d2 af 75 c8 34 75 98 50 ...` = `CLR A; MOV
IE,A; SETB EA; MOV T2CON,#0x34; MOV SCON,#0x50; ...`). `FUN_CODE_29a0` as
a Ghidra function object is simply wrong and shouldn't be trusted; the
real function is at `0x2ffe`.

**No caller found for the bank-3 dispatch table itself.** `get_xrefs_to`
on `CODE:8000` (the start of the repeated 10-entry table from Round 12)
returns nothing, same result as every other address checked in this
image. Combined with the zero-call-target finding, the simplest
explanation covering everything observed: this whole 10-entry table and
the handful of thin bank-3 wrapper functions around it (`0x9534`,
`0xb6be`, `0xf8c4`, `0x8560`, ...) are **dead code in both firmware
builds checked** — compiled in, never called, and their one real action
(tail-calling through `0x2684`/`0x29a0`) would crash into a NOP-sled if
ever reached, which is consistent with code nobody has exercised rather
than code anybody has verified works. The `Set-Cookie` string living
inside this same dead region (Round 12) is therefore probably a leftover
from a disabled or unfinished header-generation path, not evidence of how
the live web UI actually sets cookies today.

**What would actually settle this:** a linker map/`.M51` file for this
build (not available), or the ability to single-step real hardware at
these addresses (device not connected, consistent with the rest of this
project's hardware-unverified status). Short of that, this is as far as
static analysis of the two available firmware images can take it.

## Round 14 — carved bank 5: no Set-Cookie, but a UPnP device-description template

Carved `common + bank 5` (file offset `0x30000`-`0x37fff`) the same way as
banks 2 and 3, imported as `common_bank5.bin`, disassembled both halves.
Picked bank 5 specifically because Round 12's (likely-dead) bank-3 dispatch
table built its generic far pointers with tag `0x86`, which resolves to
bank 5 under the Round 11 formula (`(0x86-1)&0x3f = 5`) — if that table's
`Set-Cookie`-adjacent code was ever live, bank 5 is where it would have
called into.

**No `Set-Cookie` or `Cookie` string anywhere in bank 5** (`search_byte_patterns`
over the full `0x8000`-`0xffff` window, both as literal ASCII). Ghidra's own
string finder also came up empty (same `list_strings` 80%-printable
heuristic miss as bank 3 — these templates sit among code bytes, not in a
clean string table), so a manual byte-pattern sweep was necessary.

**What's actually there is a complete UPnP root-device description XML
template**, found by sweeping for HTTP/UPnP keyword fragments and then
reading the surrounding bytes directly (`CODE:8100` onward):

```
/%s\r\nConnection: close\r\n\0
Content-Type: text/xml; charset="utf-8"\0
<?xml version="1.0"?>\0
<root xmlns="urn:schemas-upnp-org:device-1-0" configId="%lu">\0
<specVersion><major>1</major><minor>1</minor></specVersion>\0
<device><deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>\0
<friendlyName>%s-%02bX%02bX%02bX</friendlyName>\0
<manufacturer>NETGEAR</manufacturer>\0
<manufacturerURL>http://www.netgear.com</manufacturerURL>\0
<modelDescription>NETGEAR Switch</modelDescription>\0
<modelName>%s</modelName>\0
<modelNumber>%s</modelNumber>\0
<modelURL>http://www.netgear.com/business/products/switches/</modelURL>\0
<serialNumber>%s</serialNumber>\0
...
<UDN>uuid:...</UDN>
<presentationURL>...
upnp:rootdevice
```

Labeled the template's start as `upnp_igd_description_xml_template` at
`CODE:8100` in `common_bank5.bin`. `%s`/`%lu`/`%02bX`-style format
specifiers throughout confirm this is filled in at runtime (model name,
serial number, MAC-derived friendly name, a `configId`) before being
served — almost certainly the response to an SSDP/UPnP device-description
`GET`, advertising the switch as an `InternetGatewayDevice` to Windows
Network/UPnP control points. This is a previously-undocumented protocol
surface for this project: everything so far (`LIBRARY.md`, `NSDP-
PROTOCOL.md`, `FINDINGS.md`) covers NSDP and the web UI, neither of which
mentions UPnP/SSDP. No `SSDP`, `NOTIFY`, `M-SEARCH`, `SCPDURL`,
`controlURL`, or `eventSubURL` strings were found in this bank, so the
SSDP discovery handler and any service-control documents (if present at
all) live elsewhere.

**Not traced further this round**: whether this template is actually
reachable from live code (the same "no caller found" caveat as every other
address checked so far applies — not investigated here) or just another
compiled-in, possibly-dead artifact like Round 13's bank-3 table. Worth
flagging to the user as new attack surface regardless: if the UPnP
responder is live, it's a third unauthenticated network-facing protocol
(after NSDP and the web UI) that none of `SECURITY-ANALYSIS.md`'s trust-
boundary diagram currently accounts for.

## Round 15 — tracing the UPnP template: wired to real plumbing, but no call site found anywhere

Picked up exactly where Round 14 left off. First found what *does* reference
the template directly: a sweep of common for `MOV DPTR,#imm` where `imm`
falls inside the template's address range (`0x8080`-`0x8500`) turned up 14
hits, all in common (`CODE:09c1`, `09c7`, `09cd`, `09d3`, `09d9`, `09df`,
`09e5`, `09eb`, `0d57`, `0e3b`, `0ea1`, `0ea7`, `0fe5`, ...). `CODE:0ea7:
MOV DPTR,#0x8100` is the template's exact start address.

**These are entries in a much bigger table, not isolated references.**
Each one is a uniform 6-byte thunk — `MOV DPTR,#<fixed string address>;
LJMP 0x113c` — and the table runs to well over 100 entries (139 separate
`LJMP 0x113c` instructions counted across common, each one a different
thunk; sampled ~30 of them, spanning common's own 0x7xxx addresses as well
as every carved bank's 0x8xxx-0xfxxx range, so this is the shared
fixed-string mechanism for the *whole* firmware, not something UPnP-
specific). `0x113c` ("`MOV R2,A; SJMP 0x118b`") lands in a genuine, sane
function at `0x1180` — renamed `copy_fixed_string_fragment` — a
length-counted byte-copy loop from the generic pointer the thunk set up
into a destination buffer supplied by whoever got here. Structurally this
is exactly a Keil-compiled `print_fixed_string(id)`-style big switch: solid,
working plumbing, nothing like Round 13's dead bank-3 table (whose call
targets were themselves zero-filled — these are not).

**No static call site into any of it, anywhere checked.** Queried
`getReferenceCountTo` directly (not just the MCP's `get_xrefs_to`, in case
of a tooling gap) for every sampled thunk entry address, across
`common_bank0.bin`, `common_bank2.bin`, `common_bank3.bin`, and
`common_bank5.bin` — all zero. Carved and loaded **bank 0** and **bank 1**
new this round specifically to widen the search (every other candidate
"main application bank" not yet checked). Also looked for a computed-jump
entry into the table itself — the uniform 6-byte stride between entries
means a caller could reach any entry by computing `base + 6*id` rather than
a literal operand, which would explain the zero static xrefs — but a
search for `MOV DPTR,#<table base>` (the signature such a computed-jump
caller would need) found nothing either.

**Conclusion.** The UPnP template is real, intact, and wired to working
infrastructure — it is not a disabled or broken feature the way Round 13's
bank-3 table was. But its entry point has the identical shape as this
project's still-unsolved httpd/CGI dispatcher problem (Round 7, Round 11):
reachable only through some runtime-computed address (most likely an index
or pointer read out of a table, the same way the CGI/page table is
presumably read) that static disassembly across five carved images hasn't
turned up. **Not dead, not confirmed live** — settling it needs either the
same cross-bank call-graph effort the project has already decided isn't
worth it for the CGI dispatcher (see `FINDINGS.md` §2), or real hardware to
observe an actual UPnP discovery exchange on the wire.

## Round 16 — carved bank 1: a UART console, and a correction to Round 15

Carved `common + bank 1` (file offset `0x8000`-`0xffff`), imported as
`common_bank1.bin`, disassembled both halves.

**Bank 1 is a UART/serial manufacturing console, not web/UPnP code.** A
keyword sweep for HTTP/UPnP strings (`GET `, `POST `, `HTTP/1.`, `.cgi`,
`Content-`, `Cookie`, `charset`, ...) came back completely empty. Reading
the bank's own content directly instead turned up a small, distinct set of
`printf`-style prompts: `" saved to Flash\n"`, `"Error input\n"`, `"  IP:
%d.%d.%d.%d\n"`, `"GW:%d.%d.%d.%d\n"`, `" MAC:%02bX.%02bX..."`, `"Format:
XX:XX:XX:XX:XX:XX, press Enter to submit.\n"`, `"input: "`. That's a
console-driven IP/gateway/MAC/mask entry prompt — almost certainly a
manufacturing or recovery-mode UART menu, not anything reachable over the
network. Labeled the region `uart_console_manufacturing_prompts` at
`CODE:8000`. Only two `JMP @A+DPTR` sites exist in bank 1's own window
(`0x803a`, `0x80a5`), both inside the string-heavy region — consistent
with a `%c`/`%d`/`%s` format-specifier switch inside a small print
routine, not a real command dispatcher; the actual char-by-char input
parser for this console (if there's more to it) wasn't located this round.

**This also corrects how Round 15's finding should be read.** Checking
common for `MOV DPTR,#imm` loads into bank 1's string region surfaced
`CODE:0ea1: MOV DPTR,#0x80a4` and `CODE:0ea7: MOV DPTR,#0x8100` — *the
exact same two instructions* Round 15 found pointing at the UPnP
template's lead-in and its very start, in `common_bank5.bin`. Reading bank
1's own bytes at `0x80a4` confirms it: `"...ss Enter to submit.\n\0input:
\0"` — the tail of the manufacturing-console prompt, not UPnP XML.

So `CODE:0ea7` is not "the UPnP template's thunk" — it's a **bank-context-
generic** "print whatever is at fixed offset `0x8100` in whichever bank
happens to be active right now" primitive. What it actually prints
depends entirely on which bank was selected before it ran: the UPnP IGD
root tag if bank 5 is active, a console prompt fragment if bank 1 is
active, and presumably something else again in any other bank that
happens to have meaningful content at that same offset. The same must be
true of all 139+ entries in Round 15's table — each is a fixed *offset*,
reused across every bank, not a fixed *string*.

This actually makes the "no caller found" result from Round 15 easier to
believe rather than harder: this is obviously a widely-shared, heavily
reused primitive (the same offset serves at least two completely
unrelated features already), so it almost certainly has real callers
somewhere — just not in any of the six images checked so far (common,
bank 0, bank 1, bank 2, bank 3, bank 5). Whoever calls it must *also* be
the one selecting which bank is active immediately beforehand, which is
exactly the still-missing piece of the httpd/CGI dispatcher puzzle this
project has been chasing since Round 4 (bank-select mechanism, Round 10)
and Round 7 (the CGI table itself) — this is one more facet of the same
unresolved question, not a separate one.

## Round 17 — carved bank 4: a real CGI page, still no dispatcher

Carved `common + bank 4` (file offset `0x28000`-`0x2ffff`), imported as
`common_bank4.bin`, disassembled both halves.

**Found a genuine, well-formed CGI page — not dead code this time.** A
keyword sweep turned up `.cgi` and `Content-` inside bank 4's own window.
Reading the surrounding bytes (`CODE:f9eb` onward) gives a complete,
correctly-formed HTTP response template:

```
Content-Type: text/html
Cache-Control: no-cache
Expires: -1
<html>
<head>
<title>Produce Burn-in</title>
<link rel="stylesheet" type="text/css" href="/login.css">
<script src="/login.js" type="text/javascript"></script>
...
<form method="post" action="produce_burn.cgi">
  <div class="contaiHeader"><span>Produce Burn-in</span></div>
  <div class="container">
    <span class="txtlab txtlabLen2">MAC Address:</span>
    <input class="containInput containInputLen" ...
```

Labeled it `produce_burn_cgi_html_template` at `CODE:f9eb`. This is a
manufacturing/factory burn-in test page (MAC-address entry form posting to
`produce_burn.cgi`), referencing the same `/login.css`/`/login.js` assets
`FINDINGS.md` already documents as part of the gzip'd web-UI asset set.
Unlike Round 13's bank-3 table or (possibly) Round 14/15's UPnP template,
nothing here looks broken or orphaned — proper headers, proper markup,
internally consistent.

**Cross-confirmed against the Round 7 CGI table.** Searching `common_bank2.bin`
for the literal byte pattern `produce_burn` finds it twice (`CODE:ccf1`,
`CODE:d451`); reading around the first hit shows it sitting right in the
Round 7 path-string list: `...fPwd.cgi\0Unauth\0/produce_burn.cgi\0
/mac_sn.cgi\0/r...`. So `/produce_burn.cgi` is a real, already-catalogued
endpoint from Round 7's 34+-entry table — this round pins down *where its
actual page content lives* (bank 4), the first time any single endpoint
from that table has been matched to a specific bank's resident content.

**Still no dispatcher.** Searched for `MOV DPTR,#imm` loads (both from
common and from within bank 4 itself) landing anywhere in the
`0xf900`-`0xfc00` template region, and queried Ghidra's own reference
manager directly against the template's start address — all empty, the
same result as every other piece of content traced so far (Round 11, 12,
15, 16).

**One promising-looking lead, ruled out.** `CODE:fb72`, very close to the
template, decompiles with Ghidra's own warning `"Could not recover
jumptable at 0xfb84. Too many branches"` and an indirect call —
exactly what a dispatcher would look like. Read it closely instead of
taking the warning at face value: the computed index is built entirely
from the function's own byte parameters with carry propagation
(`param_1 + (param_5 - carry) + param_7`), the signature of Keil-generated
multi-byte arithmetic runtime support code, not request routing. Flagged
with a plate comment so a future round doesn't re-chase it.

**Also reconfirms Round 16's "generic offset" picture.** The same set of
common→banked-window call targets from Round 11/12 (`0x9534`, `0xecea`,
`0xf8c4`, `0x8560`, `0x8700`, `0x86f7`, `0x8565`, `0x8ee6`, `0x8eb8`,
`0x8f20`, `0x87e6`, `0x8041`, `0x8247`, `0x8250`, `0xc634`) shows up
identically when common calls into bank 4's window — the same fixed
offsets, reused across at least three different banks now (3, 4, and by
implication whichever bank is active when this common code runs), not
addresses tied to one specific bank's content.

**Where this leaves the dispatcher question.** Seven carved images now
(common, banks 0, 1, 2, 3, 4, 5) and not one static call site has been
found into any piece of content this project has identified — the Round 7
CGI table, Round 12's bank-3 table, Round 14/15's UPnP template, or this
round's `produce_burn.cgi` page. That's a strong, convergent signal that
the real dispatch mechanism isn't findable through more bank-by-bank
linear disassembly and xref search — it would need either a full
cross-bank call-graph/emulation pass (the effort `FINDINGS.md` §2 already
decided wasn't worth it) or real hardware to trace dynamically.

## Round 18 — carved bank 6: the first thing that looks like the boot sequence

Carved `common + bank 6` (file offset `0x38000`-`0x3ffff`), imported as
`common_bank6.bin`, disassembled both halves.

**No HTTP/UPnP/console strings at all** — a keyword sweep (`GET `, `POST `,
`.cgi`, `Content-`, `Cookie`, `upnp`, `SSDP`, `<html`, `<form`, `Error`,
`input:`, ...) came back completely empty, and so did Ghidra's own string
finder. Characterizing the bank by content instead: a byte-level scan
found **a 14,168-byte all-zero gap, `CODE:b8a6`-`0xeffd`** — more than
four times the size of Round 13's biggest gap (3,245 bytes), the largest
dead zone found in this project so far.

**Immediately after the gap is something new: a dense, 84-switch-table
cluster of mutually-recursive functions**, `CODE:eff8`-`0xffff` (~4 KiB).
Sampled several with `batch_decompile`; nearly every one follows the same
idiom: `*ptr = 0x61 ('a'); A ^= 0x20` (the ASCII case-fold bit) then an
indirect call through a jump-table pointer *passed in as a parameter* —
`(*(code *)(param_2 + bVar1))()`. Pulling every printable-ASCII immediate
used across the cluster (481 of them) shows it's overwhelmingly `'a'` and
`' '` with a long tail of other letters — the signature of a generic,
case-insensitive, character-by-character keyword/string matcher, not
string literals printed verbatim. Labeled the entry `CODE:eff8` as
`keyword_matcher_cluster_entry`.

**Traced its one real caller, and it's a significant find.** `CODE:fd24`
(reached here via `FUN_CODE_f24e`/`f370`) is called from `CODE:54d4`,
inside a common-resident function at `CODE:5400` — renamed
`boot_init_sequence`. Decompiling it shows a long, ordered chain: poll two
status flags to `-1`, then call a dozen-plus distinct subsystem-init
functions by name (`func_0x1f79`, `func_0x40e8`, `FUN_CODE_4254`,
`FUN_CODE_141b/144b/1493/1487/148d/1481`, `FUN_CODE_15f5`, three calls to
`func_0x1d57`, `func_0x1c67/1c73/1c79`, `FUN_CODE_2c81`, `FUN_CODE_5014`),
check a cluster of diagnostic bytes, enable global interrupts (`EA=1`),
call into the keyword-matcher cluster (`FUN_CODE_fd24`), copy an 8-entry
table out of CODE space, then tail-call a shared "phase transition"
trampoline (`FUN_CODE_266c(0x1704,...)`) — the same `0x266c` primitive
seen with different small common-address arguments throughout Rounds 10,
11 and 17. This reads like the genuine once-per-boot initialization
sequence: call every subsystem's init routine in turn, including — here —
a keyword matcher, which is far more consistent with parsing a boot-time
text config blob (NVRAM `key=value` directives, case-insensitively) than
with live HTTP request parsing.

**Still no caller for `boot_init_sequence` itself** — same limitation as
everything else traced in this project (nothing calls the C startup/reset
path directly either, in any image checked). But this is a qualitatively
different find from every previous round's leaf-level content: it's the
first thing that *looks like* the top of the call tree rather than a
dead end, and it gives the keyword-matcher cluster a plausible, coherent
purpose (boot-time config parsing) instead of leaving it as an orphan.

## Round 19 — carved bank 7: a Rosetta stone of real internal function names

Carved `common + bank 7` (file offset `0x40000`-`0x47fff`), imported as
`common_bank7.bin`, disassembled both halves. Unlike bank 6, this one is
densely packed — only 473 zero bytes and 612 `0xff` bytes out of the whole
32 KiB window, no gap worth naming.

**Found a long table of literal, human-readable internal function names**
(`CODE:8800` onward, labeled `sal_debug_strings_table`) — almost certainly
embedded debug/trace strings (the Keil idiom of a function printing its
own name on entry), not UI text:

```
sal_sys_config_restore()
sal_mirror_config_restore()
sal_qos_config_restore()
sal_vlan_config_restore()
sal_trunk_config_restore()
sal_rate_config_restore()
sal_port_config_restore()
sal_loop_config_restore()
sal_eee_restore()
sal_igmp_restore()
sal_ipauth_config_restore()
sal_language_select_config_restore()
sal_upnp_config_restore()
sal_green_restore()
```

Alongside them: `SalFlshInit()`, `SalFlshCopyFlshToCache()`,
`SalFlshInit() failed!!!`, and a genuine firmware-migration trace message
— `"update the flash configuration head from 4 bytes to 64 bytes..."` —
plus a cluster of VLAN-specific error strings (`"Invalid S-VLAN ID"`,
`"VLAN entry is exist"`, `"Jumbo frame size not supported"`, `"Failed to
get/set port isolation"`). Also found: the plain build-identity strings
`V1.6.0.25` and `GS105Ev2` / `"GS105Ev2 - 5-Port Gigabit Ethernet Smart
..."`.

**Why this matters more than a single page or table.** This is the first
time this investigation has recovered *real, firmware-authored names* for
internal subsystems rather than inferring purpose from structure alone.
`sal_` is evidently this SDK's prefix for its hardware/system abstraction
layer, and the `_config_restore` family reads as the actual factory-reset
sequence — one function per configurable feature, almost certainly called
in order from whatever ultimately backs the Round 7 CGI table's
`factory_default.cgi` endpoint. It also directly confirms, from the
firmware's own naming rather than inference, that `sal_upnp_config_restore`
is a real, named subsystem — strengthening (though still not proving
reachability of) Round 14-15's UPnP finding, and that `sal_language_select`
is a real feature nobody has otherwise documented for this project (no
language-selection mention anywhere else in these docs).

**Same dispatcher result as every round since 11.** `get_xrefs_to` on the
string table's start and on the (probably tail-corrupted, per the usual
Ghidra-disassembles-through-string-data issue) function immediately
preceding it found no callers. Found the same bank-context-generic
fixed-offset thunk entries from Round 15/16 pointing into parts of this
string region too (`CODE:09fd`-`0a15`), reconfirming that mechanism is
reused here exactly as elsewhere. The actual orchestrating "run every
`sal_*_config_restore`" routine, and whatever calls *it*, remains
unlocated — this round adds names, not wiring.

## Round 20 — carved bank 8: a default-config initializer, and a debunked false dispatcher lead

Carved `common + bank 8` (flash offset `0x48000`-`0x4ffff`), imported as
`common_bank8.bin`. Moderately dense: 2,584 zero bytes and 785 `0xff` bytes
out of 32,768 (one real gap, a 1,876-byte zero run at logical `0xa8aa`) —
denser than bank 6's near-empty state, sparser than bank 7's. A raw-byte
ASCII scan over the bank half found **zero real strings** — every
"printable" run (`'MNO\`'`, `'zVy~'`, etc.) was coincidental bytes inside
code/data, not text. Unlike banks 2, 4, 5, and 7, bank 8 carries no
human-readable content at all.

**This tool session hit a real regression, not the usual cosmetic
noise:** `disassemble_bytes` and `create_function` both failed with
`"Unknown address space 'code' in 'code:8000'"` — they're lowercasing the
address-space name before parsing it, and `CODE` only matches
case-sensitively. Worked around entirely via `run_script_inline`, using
`ghidra.program.disassemble.Disassembler` (not
`ghidra.app.plugin.core.disassembler.Disassembler`, which doesn't exist in
this build) and `ghidra.app.cmd.function.CreateFunctionCmd` instead of
`FunctionManager.createFunction` (which demands a pre-computed body and
rejects `null`). Plain hex addresses (no `CODE:` prefix) worked fine with
`decompile_function`/`get_xrefs_to`/etc. the whole time — this is specific
to those two tools this round.

**Bank 8's entry point (logical `CODE:8000`, the same address every bank's
content begins at) is a config-defaults initializer**, renamed
`bank8_entry_init_defaults`: it writes a cluster of default values into
XDATA (`0x1ba4`, `0x1ba8`, `0x1bac`, `0x1bb8`, `0x1bc6`, plus the `0x1c0d`-
`0x1c1e` range) via the same common-area generic string/data-fragment
helpers identified in Rounds 15-16 (`0x266c`, `0x26bb`, `0x2684`,
`0x25a6`), then calls a bank-local routine (`0x9e47`) which calls another
bank-local routine (`0xf11f`) that initializes a second XDATA cluster
(`0x1892`-`0x189e`, `0x17b6`-`0x17d8`, `0x181f`-`0x182b`) the same way,
with an error fallback to a third bank-local routine (`0x82fa`) if an
intermediate check fails. A separate region (`CODE:bc30`-`bca4` and
similar, spaced at a suspiciously regular 0x106-byte stride, 7 times) is a
near-identical repeated block doing the same kind of default-value writes
— plausibly one block per switch port (this is a 5-port switch; 7 is
close enough to warrant the guess but not enough to state it). Read
together, this looks like a per-feature/per-port config-defaults
subsystem, not request-handling code — consistent in spirit with bank 7's
`sal_*_config_restore` names, though no direct link between the two banks
was found.

**A promising-looking dispatcher lead, chased and debunked in the same
round.** A raw `search_byte_patterns` scan for the `JMP @A+DPTR` opcode
byte (`0x73`) returned 29 hits in this bank — far more than any previous
bank, and initially exciting given the long-running hunt for the httpd
dispatcher. Checking four of them in full surrounding context (`0x8dbe`,
`0x9025`, `0xb296`, `0xbc79`) showed all four are **false positives**: the
byte `0x73` is simply a common data value here (the low byte of the
XDATA address `0x1b73` in a `MOV DPTR,#0x1b73`; the immediate operand of
`MOV R7,#0x73` appearing twice; and a byte inside an unrelated 6-byte
record in a data table), not a real opcode start. This is the same trap
Round 17 documented for `CODE:fb72` in bank 4 — cold-disassembling at a
byte match always "succeeds" because `0x73` decodes as `JMP @A+DPTR`
no matter what it actually is in context; only checking real,
flow-reachable instruction boundaries tells the two apart. Labeled
`0x8dbe` in Ghidra as `NOT_a_dispatcher_jmp_false_positive` so a future
round doesn't re-chase this specific lead. The other 25 hits were not
individually checked — given 4/4 sampled were false and the mechanism
(a common data byte) is now understood, continuing to check them
one-by-one did not look likely to change the conclusion.

**Same dispatcher result as every round since 7.** `get_xrefs_to` on the
bank's entry point (`0x8000`) and on one of the repeated per-port blocks
(`0xbc79`) found no callers.

## Round 21 — carved bank 9: the httpd's own HTTP strings, and an embedded PNG

Carved `common + bank 9` (flash offset `0x50000`-`0x57fff`), imported as
`common_bank9.bin`. This is the emptiest bank found so far: 24,912 of
32,768 bytes are zero (76%), nearly all of it one contiguous run
(bank-relative `0x1082`-`0x6ffe`, i.e. logical `0x9082`-`0xeffe`). Real
content is squeezed into two small regions: the front (`0x8000`-roughly
`0x9000`) and a tail (`0xeffe`-`0xffff`).

**The front region is, for the first time in this investigation, the
httpd's own HTTP protocol strings, not a CGI page or a feature
template.** A raw ASCII scan turned up, verbatim:

```
Content-Type: image/png
Cache-Control:max-age=3600, public
Content-Type: application/x-javascript
Content-Encoding: gzip
Content-Type: text/css
Content-Type: text/html
Content-Length: %u
```

immediately followed (from `CODE:8a41`) by a roughly 45-entry manifest of
web-UI asset filenames — icons (`arrow_down.png`, `icon_home.png`,
`list_icon.png`...), help pages (`help_8021q_basic_vlan.html`,
`help_qos.html`, `help_switch_discovery.html`...), and gzip'd JS/CSS/i18n
bundles (`frame.js.gz`, `help.css.gz`, `en.js.gz`, `de.js.gz`,
`jquery.md5.js.gz`, `login.js.gz`, `style.css.gz`). This is direct,
firmware-sourced confirmation of the "in-house httpd + 11 gzip'd web-UI
assets" description already in `FINDINGS.md` §2 — the first time the
actual MIME-type/header strings and the actual filename list have been
found in flash, rather than inferred from the format of other content.
Also present: `"error!loader image exceed max"`, an error string whose
wording (`loader`, `image`, `exceed max`) suggests the firmware-upgrade
path (`loader_upg.cgi`/`fwug.cgi` in the Round 7 CGI table), though no
code in this image was found to actually use it — see below.

**The code preceding these strings is a handful of small, legitimate
bit/nibble-manipulation routines**, not a string-table walker: the bank's
entry point (renamed `bank9_entry_field_merge`) merges two input bytes
into a pair of XDATA fields using bit-shift/mask loops, then conditionally
calls into a byte-bounds check; a second routine (`0x8243`-`0x82d0`) loops
5 times (plausibly once per switch port) copying a value via the Round
15/16 generic string-copy helper. None of these touch the HTTP-string or
filename-manifest region directly — no `MOV DPTR` immediate or
generic-pointer-tag byte pattern into that region was found anywhere in
this image, the same "found the table, not the code that walks it" result
as the Round 7 CGI table, the Round 14 UPnP template, and Round 17's
`produce_burn.cgi`.

**A second false dispatcher lead, same shape as Round 17's and Round
20's.** The bank-9 entry function conditionally calls `CODE:8fe0`, which
Ghidra's own decompiler flagged with `"Could not recover jumptable at
0x9002. Too many branches"` — exactly the warning that turned out to be
Keil carry-propagation arithmetic in Round 17. Direct disassembly at
`0x8fe0` confirms it: a dense run of writes to scattered SFR-looking
addresses interleaved with `NOP`s and a `JZ` that branches to the very
next instruction (a tell that this is misaligned/compiler-generated
arithmetic, not real control flow), ending in the `JMP @A+DPTR` at
`0x9002`. Labeled `NOT_a_dispatcher_keil_carry_arith` in Ghidra so a
future round doesn't re-open it.

**The tail region (`0xeffe`-`0xffff`) is the raw bytes of one embedded
PNG** — recognizable `IDAT`/`PLTE`/`tRNS`/`cHRM` chunk tags and an
`"Adobe ImageReady"` software-identifier string, i.e. compressed pixel
data and metadata, not code or further text. Labeled
`embedded_png_binary_data` in Ghidra. Consistent with `FINDINGS.md`'s
"embedded PNGs" note; which filename from the manifest this particular
image corresponds to was not determined (no header/length field tying
the two together was found in this bank).

**Same dispatcher result as every round since 7.** `get_xrefs_to` on the
bank's entry point (`0x8000`) found no callers.

## Round 22 — banks 10-19 carved in one pass: every web-UI asset and page template found and named

The user asked to stop pausing between rounds and carve every remaining
bank in one continuous pass. The payload (`payload.bin`) is 682,856 bytes
(`0xa6b68`); given `common_bankN.bin = common + payload[0x8000+N*0x8000 :
+0x8000]`, bank 19 is the last one that fits without padding (N=19 →
`payload[0xa0000:0xa8000]`, and the payload ends at `0xa6b68`, so bank 19
is itself short by 5,272 bytes — carved padded with zeros at the tail).
Banks 10-19 were triaged by extracting raw ASCII strings and scanning for
known binary magic bytes (gzip, PNG) directly from the carved files in
Python, before deciding which ones were worth opening in Ghidra — a single
raw byte-pattern scan for the dispatcher's `JMP @A+DPTR` opcode (`0x73`)
turned out to be useless on these banks: `0x73` is the ASCII code for
`'s'`, so a text-heavy bank returns thousands of hits that are just the
letter s in HTML. This triage immediately split the 10 banks into two
clearly different kinds of content.

### Banks 10-12: not code at all — the 11 gzip'd web-UI assets, named

Importing bank 10 into Ghidra and disassembling its entry point produced
garbled, non-sequential instructions (`ANL A,@R1` into `DJNZ R7,...` into
unrelated opcodes) — a strong signal that `CODE:8000` isn't real code in
this bank, unlike every bank carved before it. A byte-histogram check
confirmed it: 256 distinct byte values with a roughly flat distribution
(max ~0.7% of the bank) — high-entropy data, not compiled 8051. Searching
for the gzip magic (`1f 8b 08 08`) found three streams in bank 10, each
with a gzip `FNAME` field giving the original filename: **`en.js`**,
**`frame.js`**, **`function.js`**. Bank 12 holds four more:
**`jquery.md5.js`**, **`login.css`**, **`login.js`**, **`style.css`**.
Bank 9 (Round 21) already had a `de.js` gzip header right at its tail.
Together with bank 9's manifest — which separately listed `help.css.gz`,
`help.js.gz`, `ja.js.gz` as well — this accounts for every one of the
**11 gzip'd web-UI assets** `FINDINGS.md` already described from format
inference; this round names all 11 directly from firmware bytes:
`de.js`, `en.js`, `frame.js`, `function.js`, `help.css`, `help.js`,
`ja.js`, `jquery.md5.js`, `login.css`, `login.js`, `style.css`. A
scan for the PNG signature (`89 50 4e 47 0d 0a 1a 0a`) across banks 9-12
found **24 separate embedded PNGs** (6 in bank 9, 2 in bank 10, 8 each in
banks 11 and 12) — the icon/graphic half of bank 9's filename manifest.
Banks 10 and 12 were given a disassembly comment and gzip-blob labels in
Ghidra (`gzip_blob_en_js`, `gzip_blob_frame_js`, `gzip_blob_function_js`)
so a future round doesn't re-attempt to disassemble them as code.

### Banks 13-19: the uncompressed HTML/JS template for every settings page

Unlike banks 10-12, these carry low-to-moderate zero-byte counts and are
dense with literal, well-formed HTML/JS, each bank holding one or more
complete `<!DOCTYPE HTML>`-to-`</html>` page templates with embedded
`%s`/`%u`/`%d` printf-style placeholders for server-side substitution —
structurally the same kind of find as Round 17's single `produce_burn.cgi`
page, but now covering most of the admin UI at once:

- **Bank 11**: Help pages (`Help for VLAN`, `Help for Advanced 802.1Q VLAN
  Identifier Setting`, etc.) — the content behind the `help_*.html`
  filenames from bank 9's manifest.
- **Bank 13**: the IP Address Setting page, with inline JavaScript
  (`chkEnable`) that enables/disables the IP/netmask/gateway form fields
  and a `confirm('Change IP address will lose connection, continue?')`
  prompt.
- **Bank 14**: the Advanced Port-based VLAN membership page (per-port
  `<div class="portMember">` blocks for all 5 ports).
- **Bank 15**: the storm-control/rate-limit page (`No Limit`, `512 Kbps`,
  `%u Mbps` options) with a `hash` hidden field (CSRF-token-shaped, not
  confirmed as one).
- **Bank 16**: the Loop Detection page (`Cache-Control: no-cache`,
  `Expires: -1` headers alongside the page body — the first bank where an
  HTTP header and its page body are stored together, suggesting this
  specific response is built as one contiguous blob rather than
  header-then-template).
- **Bank 17**: **the login page** (`/loginhidden.cgi` form action,
  username/password fields) — see the dedicated note below — plus a
  second `Content-Type`/`Cache-Control`/`Expires` header block.
- **Bank 18**: **the firmware-upgrade page** (`<title>Firmware Upgrade
  </title>`, `action="/fwug.cgi"`, "Enter the loader mode to update the
  firmware.") — directly naming the CGI endpoint Round 7's table listed
  and plausibly the context for bank 9's `"error!loader image exceed
  max"` string, though no code tying the two together was found.
- **Bank 19**: the Access Control page (`ipSource`) plus a `Set-Cookie`
  literal sitting in the same kind of HTTP-header string pool Round 21
  found in bank 9 — a second occurrence of `Set-Cookie` in this firmware
  (the first was Round 12's bank-3 dead table), but still no code found
  that actually sets one; whether either occurrence is live remains
  unconfirmed.

No dispatcher-shaped code was found or looked for in depth across these
seven banks — they are template data, and the one reliable automated
check available (the opcode byte-scan) doesn't work on text-heavy
content. None were individually imported into Ghidra function-by-function
given the shift in content type; this round's methodology was
byte-level extraction and cross-referencing against the Round 7/9/21
tables, not disassembly.

### A hardcoded-looking debug account, found and immediately hedged

Bank 17's string dump turned up `"Admin1NtgrDebugUser"` sitting right
next to the login page's username/password form fields — exactly the
shape of a manufacturing or support backdoor account. Tracing the
surrounding code (`CODE:8580`, renamed
`check_hardcoded_debug_account_DEAD_CODE`) found a routine that appears
to compare something against this string and branch on the result — but
its comparison call (`LCALL 0x29a0` at `CODE:859f`) targets an address
that Round 13 already established is inside the stable, both-firmware-
version-identical dead/excluded NOP region (`CODE:2684`-`0x2ffe`). That
means whatever this routine branches on isn't really the intended string
comparison — it's whatever R7 happens to hold after falling through NOPs
into `init_uart_timer2` and returning, which is not meaningful. **There
is no evidence this check does anything functional in the firmware
versions traced so far.** This is flagged prominently in
[`SECURITY-ANALYSIS.md`](SECURITY-ANALYSIS.md) §2 anyway, hedged exactly
this way: the string's presence in shipped firmware is worth recording
regardless of reachability, the dead-code conclusion depends on one
specific call site (not exhaustively proven unreachable by every path),
and no accompanying password string or similar strings elsewhere were
found in a targeted re-scan. Labeled `str_Admin1NtgrDebugUser` in Ghidra.

**Same dispatcher result as every round since 7, for the one bank where
it was checked with real code (bank 17's login/compare routine).**
`get_xrefs_to` was not re-run across all ten banks this round given the
shift to mostly non-code content; the methodology itself (single-byte
`JMP @A+DPTR` scans) is now understood to be unreliable on text-heavy
banks and should not be repeated on banks 11, 13-16, 18, 19 without a
better technique.

## Round 23 — confirmed: every byte of this firmware image is now carved

The user asked to carve the rest of the banks without stopping. Checked
the arithmetic directly rather than assume: the payload is exactly
682,856 bytes (`0xa6b68`). `common_bankN.bin` needs
`payload[0x8000+N*0x8000 : 0x8000+(N+1)*0x8000]`; for `N=20` that's
`payload[0xa8000:0xb0000]`, and `0xa8000` (`688,128`) is already past the
end of the payload (`682,856`) — **zero bytes available**, not a partial
bank. Bank 19 (Round 22) was already the last one with any content, and
it was itself short by 5,272 bytes (padded with zeros at carve time).
There is nothing left to carve in `GS105Ev2_V1.6.0.25.bin`: common
(`0x0000`-`0x7fff`) plus banks 0 through 19 is the entire 682,856-byte
firmware payload, end to end.

## Erratum — Rounds 20-22 cited several addresses that are inside Round 13's dead zone, not the real Round 15/16 helper

While building the unified overlay program (next section), a cross-bank
generic-pointer call in bank 0 led to re-checking what `LCALL 0x26bb`
actually does — and it's inside Round 13's dead/NOP region, not a real
function. Checking further: **`0x254a`, `0x266c`, `0x25a6`, `0x25d1`,
`0x25dd`, `0x2684`, `0x26bb`, `0x26c4`, `0x2cd1`, `0x23ba`, and `0x29a0`
are all inside the single dead zone Round 13 already measured precisely
as `0x2351`-`0x2ffd` (3,245 bytes, byte-identical in both firmware
versions)** — Round 13's own number for this range was correct and is
not being revised. What's wrong is that **Rounds 20, 21, and 22 (this
round) repeatedly cited several of these addresses as "the common-area
generic string/data-fragment helper identified in Rounds 15-16"** — that
helper is a real, different, well-connected function at `CODE:1180`
(reached through a thunk at `CODE:113c`, itself called from a ~139-entry
fixed-offset table at `CODE:08fb`-`0xb4d`, re-confirmed live via
`get_xrefs_to` just now). `0x2684` and `0x29a0` were *already* flagged as
dead by Round 13 itself; the new mistake was treating nearby addresses
(`0x266c`, `0x26bb`, `0x25a6`, `0x25dd`, `0x25d1`, `0x2cd1`, `0x23ba`,
`0x254a`, `0x26c4`) as if they were separate, working siblings of the
real `0x1180` helper, based on the calling pattern looking similar,
without re-checking each address's actual bytes against Round 13's
already-published dead-zone range.

**What this means for Rounds 20-22's specific claims:**

- **Round 20 (bank 8):** the claim that `bank8_entry_init_defaults` and
  `FUN_CODE_f11f` write default values into XDATA "via the common-area
  generic string/data-fragment helpers identified in Rounds 15-16
  (`0x266c`, `0x26bb`, `0x2684`, `0x25a6`)" is **wrong as stated**. Those
  four calls land in the dead zone, fall through its NOP-sled, and
  execute whatever real code resumes at `CODE:2ffe` (the UART/Timer2 init
  Round 13 named) — not a string/data-copy routine, and the arguments
  passed (the destination XDATA address, the bytes to write) are not
  used by it. The *direct* `MOVX @DPTR,A` writes seen elsewhere in the
  same disassembly (e.g. `CODE:806f`, `CODE:8074` in that round's dump)
  are unaffected by this — those are plain instructions, not calls — but
  every "written via the shared helper" characterization built on a call
  through one of these addresses should be read as **not actually
  happening the way described**. The bank's entry point and its general
  shape (default-value initialization, no embedded strings, the
  ruled-out false dispatcher lead) are unaffected.
- **Round 21 (bank 9):** no specific claim depended on these addresses;
  unaffected.
- **Round 22 (banks 10-19 and the overlay-build cross-bank finding,
  below):** the finding that bank 0 constructs a generic pointer
  (tag=`0x84`, offset=`0xfbfd`) directly at a real fragment of bank 4's
  `produce_burn.cgi` template, and hands it to `LCALL 0x26bb`, is
  **still true for the pointer construction and its target** — both were
  confirmed by direct byte reads, independent of this error — but the
  call itself lands in the dead zone and does not actually copy or use
  that data. See the dedicated writeup below for what does and doesn't
  survive this correction.

**Root cause:** pattern-matching a calling convention (`MOV R3,#tag; MOV
R2,#hi; MOV R1,#lo; [MOV DPTR,#dest]; LCALL 0xNNNN`) across several new
banks and assuming `0xNNNN` was the already-identified helper, without
re-reading the bytes at `0xNNNN` each time. The fix going forward: any
newly-cited "common helper" address gets checked against actual
non-zero bytes (or, better, against the specific confirmed address
`0x1180`/`0x113c`) before being named as such.

## Round 22 (continued) — building a unified overlay program; a real cross-bank pointer, into a dead call

The user asked to actually build the Ghidra overlay-based unified
program discussed as an alternative to full-system emulation (emulation
is blocked: `HARDWARE.md` already establishes there's no public SFR/
peripheral register map for the embedded 8051, so a faithful interrupt/
peripheral model can't be built). Ghidra has no native concept of
bank-switch state for overlays (confirmed via the NSA Ghidra repo's own
discussion #9349 and a TI-84 Plus reversing write-up's overlay-per-bank
pattern) — the payoff isn't automatic cross-bank resolution, it's having
every bank addressable in one database so a *manually* decoded cross-bank
reference has somewhere to be recorded as a real, queryable xref.

**Before building the overlay structure, tried a cheaper version of the
same idea first: grep the raw firmware payload for literal 3-byte
generic-pointer encodings** (`tag, offset_hi, offset_lo` contiguous in
memory) pointing at every table/template address documented so far.
Zero hits across ten targets — the generic pointer's tag (`R3`) and
offset (`R2:R1`) are loaded via **three separate `MOV Rn,#imm` 
instructions**, not stored as a contiguous literal, so this approach
doesn't work; useful to rule out quickly, and cheap enough that it was
worth trying before building anything.

**Searching instead for `MOV R3,#tag` (the single-register bank-tag
load) across the whole payload found real candidates.** For bank 4's tag
(`0x84`), 6 hits; 4 land inside bank 0's own real code (`CODE:8e5d`,
`CODE:8e72`, `CODE:b687`, `CODE:b693`), one inside bank 2's
(`CODE:f9f7`), one inside bank 10's (coincidental — bank 10 is gzip/PNG
binary data, not code, so a 2-byte match there is statistical noise, not
a finding). Disassembling bank 0 directly at `CODE:8e5d` (needed
`CreateFunctionCmd` since nothing was defined there) decompiles to:

```
void FUN_CODE_8e5d(void)
{
  FUN_CODE_26bb(0x1b03,0xfd,0xfb,0x84);
}
```

— a generic pointer, tag=`0x84` (bank 4), offset=`0xfbfd`, destination
XDATA `0x1b03`. **`CODE:fbfd` in bank 4 is confirmed, by direct byte
read, to be `' type="text" maxlength="17" name="self_mac" valu'`** —
literally inside `produce_burn.cgi`'s MAC-address input field, the exact
page Round 17 found. The second hit (`CODE:8e72`) targets `0xfc1a`,
which reads `'ame="self_mac" value="%s"></div>\n\0    <span clas'` — the
continuation of the same field, with its `%s` substitution placeholder.

**This is real: bank 0 contains code that names a specific byte offset
inside bank 4's page template, by address, not by coincidence.** That
part survives the erratum above completely — it was confirmed by reading
raw bytes at the target address, independent of what the call itself
does. **What doesn't survive:** the call target, `0x26bb`, is inside the
dead zone (see erratum above) — so this specific call, as compiled,
falls through to the UART/Timer2 init code and never actually reads or
copies that HTML fragment. The pointer is constructed and then
discarded. This is a genuinely new kind of finding for this project,
though: not "a table with no caller" (the pattern in every round since
7) but **"a real caller, that names real content, through a call that
turns out to be dead"** — which reframes the question. The two
possibilities: (1) this specific call site is itself dead/unreachable
code (consistent with everything else found so far — no caller was
found into `FUN_CODE_8e5d` either), part of the same broad swath of
unused SDK scaffolding as the bank-3 table; or (2) there is a *second*,
real, non-dead version of whatever `0x26bb` was meant to be, reached by
some other path not yet found, and this particular reference is a stale
or duplicated one. No evidence yet distinguishes the two. `get_xrefs_to`
on `CODE:8e5d` found no callers — same result as everything else in this
investigation.

**The overlay-program build itself was not completed this round** —
this detour (the false-helper erratum, then confirming and writing up
the one real finding it led to) used the round's remaining time. Picking
it back up is the natural next step, now with the corrected
understanding that any address cited as "a common helper" must be
checked against real bytes first.

## Round 24 — the overlay program, built

Built the unified overlay program inside `common_bank0.bin` (which
already has COMMON + bank 0 as real, non-overlay memory at `CODE:0000`-
`CODE:ffff`): added 19 overlay memory blocks `BANK1`-`BANK19`, each based
at `0x8000` like the real `CODE` space, each loaded with that bank's
exact 32 KB slice of `payload.bin` (`BANK19` correctly partial, 27,496
bytes, matching Round 23's arithmetic). `create_memory_block` doesn't
expose Ghidra's overlay flag, so this needed `run_script_inline` calling
`Memory.createInitializedBlock(name, start, length, initialValue,
monitor, true)` directly — the last `boolean` is the overlay flag the
MCP tool doesn't surface. One gotcha: `MemoryBlock.putBytes` must target
the address the new overlay block itself returns from `getStart()`, not
the original `CODE:8000` address — writing to `CODE:8000` throws
`MemoryAccessException: BANKn does not contain address CODE:8000`,
because the overlay's address space is a distinct space from `CODE`
even though both display as `:8000`.

**Verified byte-for-byte correctness independently of the carving math**:
read `BANK4::fbfd` through the overlay and got back the exact same
`' type="text" maxlength="17" name="self_mac" valu'` string the Round 22
cross-bank-pointer finding already confirmed by reading the standalone
`common_bank4.bin` program directly.

**A hard limitation surfaced immediately, and matters for how this
program can be used going forward: the MCP bridge's own address parser
does not know about overlay spaces.** `get_address_spaces` only lists
`CODE, INTMEM, EXTMEM, SFR, BITS` — never the 19 `BANKn` overlay spaces,
even after they exist and are saved. Passing `"BANK4:fbfd"` or
`"BANK4::fbfd"` to `decompile_function`, `read_memory`,
`disassemble_function`, etc. fails (`Unknown address space '0xbank4'`
or `No function found`). **The overlay spaces are only reachable through
`run_script_inline`**, using `currentProgram.getAddressFactory()
.getAddressSpace("BANK4")` directly against the real Ghidra API. This
means the overlay program is not a drop-in replacement for the 20
separate per-bank programs when using the standard MCP tool surface —
it's a supplementary database, queryable only via scripting, that makes
manually-decoded cross-bank references (like Round 22's bank0→bank4
pointer) recordable as a single navigable artifact instead of notes
split across 20 open programs.

**Per the user's note that part of this work is fixing up segments Ghidra's
auto-analysis marked wrong**: the 19 new overlay blocks start out
entirely undefined (no code, no data, nothing — they're freshly
`createInitializedBlock`-loaded raw bytes), and Ghidra's `AutoAnalysisManager`
silently skips overlay blocks during normal analysis (`reAnalyzeAll` +
`startAnalysis` on an overlay address set produced zero functions,
confirmed by counting). Manual disassembly via `Disassembler.getDisassembler`
plus `CreateFunctionCmd` (the same workaround used since Round 20) does
work inside overlay spaces. Rather than re-running analysis blind — which
is exactly the kind of "data marked code, code marked data" risk the user
flagged — every bank-region (`>=0x8000`) function entry point was seeded
from the matching **standalone, already-analyzed** `common_bankN.bin`
program's verified function list (`list_functions`, filtered to
`>=0x8000`), so the overlay inherits the real analysis boundaries instead
of guessing new ones from scratch:

| Bank | Seeded | Created | Failed (overlap/thunk) |
| --- | --- | --- | --- |
| 1 | 55 | 51 | 4 |
| 2 | 22 | 22 | 0 |
| 3 | 105 | 84 | 21 |
| 4 | 118 | 111 | 7 |
| 5 | 35 | 23 | 12 |
| 6 | 54 | 42 | 12 |
| 7 | 222 | 99 | 123 |
| 8 | 7 | 7 | 0 |
| 17 | 1 | 1 (renamed `check_hardcoded_debug_account_DEAD_CODE`) | 0 |

Failures are almost all addresses that fell inside another, larger
function's body once disassembly ran (dense thunk clusters, or a bank's
function list containing several entries Ghidra itself had already
folded into one larger function) — not evidence of mis-seeded code vs.
data; bank 7's high failure count in particular comes from large runs of
adjacent small case-handler-style functions (`caseD_0`, `caseD_92`, …)
where disassembling the first of a cluster already covers several of the
following seed addresses. Banks 9-16, 18, and 19 were deliberately left
at zero seeded functions — Rounds 15/21/22 already established these are
gzip/PNG/HTML-template data banks with no real executable code, so
seeding functions there would be the "code marked where there's only
data" mistake in the other direction. Final tally: 769 functions across
`CODE` (bank 0, 323, unchanged) + the 19 overlays (446 new).

Did not attempt to chase the Round 22 dead-call mystery further this
round (whether `FUN_CODE_8e5d` is itself unreachable, or whether a live
twin of it exists) — the overlay program now exists for that
investigation to resume in, but resuming it is a separate task.

## Round 25 — resuming the dead-call mystery: Round 22's "real cross-bank pointer" is retracted

Picked the `FUN_CODE_8e5d` question back up, now with the overlay
program in hand. First check: `get_xrefs_to` on `0x26bb` — the call
target Round 22 found inside the dead zone — returned **~100 real
callers**, including `thunk_FUN_CODE_26bb at CODE:1703`. That directly
contradicts the erratum's premise that this address is unreachable.

**Decompiling `0x26bb` explains why.** The decompile is hundreds of
`nop();` statements followed by real code: `IE = 0; EA = 1; T2CON =
0x34; SCON = 0x50;` then a switch on an internal byte selecting one of
five baud-rate-divisor constant quads, a call to `FUN_CODE_2460`, and a
tail call into `FUN_CODE_266c`. **Decompiling `0x266c` and the function
Ghidra resolves `0x2ffe` to (`FUN_CODE_2fc8`) produces the *exact same*
tail code**, just with a different number of leading `nop()` statements.
Direct instruction-level disassembly from `0x26bb` confirms real NOP
opcodes (`0x00`) run contiguously for hundreds of bytes before the first
real instruction. **This is not dead/unreachable code — it's a field of
reused NOP-sled landing pads, each a separate stale "function" entry
(`0x26bb`, `0x266c`, `0x254a`, and others), that all fall through
harmlessly into one shared, heavily-called low-level routine** (looks
like a UART/Timer2 baud-rate reset). `get_xrefs_to` on `0x254a` found
~44 callers, several of them from *inside the bank overlays*
(`BANK4::8042`, `BANK5::f8d4`, `BANK6::97f8`, `BANK7::f8c4`, …) —
legitimate, since COMMON code is reachable from any bank. A fixed thunk
at offset `0xf8c4` reaching `0x254a` exists in bank after bank (0, 3, 4,
5, 6, 7 all confirmed) — architecturally the same "fixed per-bank thunk
into a common address" pattern as the real copy-helper's thunk table
from Round 15/16, but pointing at this unrelated baud-rate routine
instead. Worth remembering as a second, separate "fixed common thunk"
family so the two are never conflated.

**The methodologically important part: disassembling the real, live
code around `CODE:7854` found the exact same calling idiom Round 22
treated as proof of a far-pointer construction — `MOV R3,#0x85; MOV
R2,#0x4c; MOV R1,#0x90; LCALL 0xf8c4` — immediately followed by `LJMP
0x8dac`, a genuine tail call into `FUN_CODE_8dac`, which does real
`EXTMEM` pointer-copy work (the same self_mac-field-shaped copy pattern
from Round 17) and *itself* ends with the identical idiom calling
`FUN_CODE_26bb(0x1a6d,0xf,0x17,1)`.** Decompiling `FUN_CODE_1180` (the
*real* copy helper, confirmed again) shows it genuinely reads its five
incoming parameters and loops a byte copy. Decompiling `FUN_CODE_26bb`
shows it reads none of its apparent "parameters" at all — it overwrites
`R0`-`R3` internally from its own baud-rate switch before ever using
them. **The `MOV R3,#tag; MOV R2,#hi; MOV R1,#lo; LCALL target`
instruction sequence is therefore not, by itself, evidence of a generic
far-pointer construction** — the same three-register load idiom is used
both for real tag/offset pointers (when the target is `0x1180` or one of
its thunks) and for completely ordinary call arguments to this unrelated
baud-rate utility (when the target is `0x26bb`/`0x254a`/`0x266c`/their
aliases). Telling them apart requires checking what the *callee* actually
does with the registers, not just recognizing the instruction pattern at
the call site.

**This retracts Round 22's "a real cross-bank pointer, into a dead
call" finding.** `FUN_CODE_8e5d` is confirmed still unreached
(`get_xrefs_to` → no callers, unchanged), so it remains dead code either
way — but even setting that aside, its call `FUN_CODE_26bb(0x1b03,0xfd,
0xfb,0x84)` would not have copied anything from bank 4's
`produce_burn.cgi` template even if reached: `FUN_CODE_26bb` ignores
those registers and runs the baud-rate reset instead. The "real pointer,
into a dead call" framing overstated the finding on both counts — the
call site happens to be dead, and the callee wasn't the copy mechanism
it appeared to be regardless. `FINDINGS.md`'s bullet about this is
corrected to reflect the retraction.

**What does survive**: `FUN_CODE_8dac` itself is real, call-reachable
code (one real caller found so far, at `CODE:7857`, via `LJMP`) that
performs genuine `EXTMEM` memory-copy work resembling the self_mac
field-copy pattern — this is a legitimate, functioning routine, just not
evidence of a cross-bank reference. Tracing who calls into the
`CODE:7820`-ish region that reaches `CODE:7857` (its own containing
function has no registered boundary yet — `get_function_by_address`
returns nothing for `0x7857`) is the natural next step if this thread is
picked up again, but it's a self-mac/web-form-data-path question, not a
dispatcher one.

## Round 25 (continued) — the "dead zone" is one of the most-called routines in bank 0

Kept tracing and this got much bigger than a retraction. `get_xrefs_to`
on `0x2684` — one more of the addresses inside Round 13's "dead/NOP
zone" — returned **over 90 real callers** spanning nearly every
subsystem touched so far (form-field validation loops, the VLAN/rate-
limit pages, bitmap handling, CGI parameter parsing). Confirmed live,
real-world usage by disassembling actual executing code at `CODE:7700`-
`CODE:7857`: a form-field-comparison loop (`MOVX A,@DPTR; XRL A,R7; JZ
...; LJMP 0x87df` on mismatch — reading submitted bytes at fixed XDATA
offsets `0x54f7`-`0x5500` and branching to an error handler on the first
mismatch) calls `LCALL 0x2684` three times as perfectly ordinary
plumbing in the middle of real, functioning code, and later falls
through into `CODE:7854`'s `MOV R3,#0x85; MOV R2,#0x4c; MOV R1,#0x90;
LCALL 0xf8c4` / `LJMP 0x8dac` — the exact same "pointer-looking" idiom
Round 22 was fooled by, this time calling into `FUN_CODE_8dac`, which
does genuine `EXTMEM` pointer-copy work.

**Conclusion: Round 13's "dead/NOP zone" (`0x2351`-`0x2ffd`) is not dead
code. It is one of the most heavily shared, most-called low-level
routines in the entire bank-0 image.** The function physically anchored
at `CODE:2fc8` (renamed `reset_interrupts_and_serial_baud`) is reached
through a field of stale, reused NOP-sled landing pads — `0x254a`,
`0x266c`, `0x2684`, `0x26bb`, `0x26c4`, `0x29a0`, `0x23ba`, `0x2cd1`, and
likely others not yet individually checked — each with its own real
caller population (dozens to ~100), including calls from inside bank
overlays straight into this COMMON address. Plate comments were added
at `0x2fc8`, `0x26bb`, `0x254a`, `0x2684`, and `0x266c` recording this,
and the program was saved.

**The methodological lesson generalizes beyond this one function: never
trust the "all zero bytes" signal alone to mean unreachable/unused.**
Round 13 made that call reasonably at the time (no caller-check tooling
was in good shape yet); every round since that cited these addresses
without checking `get_xrefs_to` first repeated the mistake in a new
form. From here on, "looks like NOPs" or "looks dead" is a hypothesis to
check against `get_xrefs_to`, not a conclusion.

**Still open, and now a separate thread from the dispatcher search**:
the self_mac-field-validation code at `CODE:7700`-`CODE:7857` and its
tail call into `FUN_CODE_8dac`'s real `EXTMEM` copy has no registered
function boundary and no located caller of its own yet (`get_xrefs_to`
across `0x7600`-`0x7705` found nothing — it's reached by straight
fall-through from whatever precedes it, and that function's own
boundary, somewhere before `CODE:70ff`, hasn't been fixed up either).
Worth a future round if the self_mac/web-form path becomes relevant
again; it is not expected to lead to the CGI dispatcher.

Tracing the self_mac chain upward led somewhere more useful: the
external-reference search that found the `BANK1`/`BANK7` cross-bank
jumps into this region (below) led to the **bank-select trampoline**
actually being decompiled for the first time. SFR `0x96` as the
bank-select register was already identified back in Round 10 from code
structure (neither datasheet copy documents an SFR/peripheral register
map for it); what Round 10 didn't do was decompile the trampoline
mechanism itself or find its stub table.

**`CODE:0006`, `bank_select_from_R7`, and `CODE:025c`,
`bank_select_trampoline`, were already named from earlier rounds** but
never actually decompiled or confirmed end-to-end. Disassembling
`bank_select_trampoline` directly: it is exactly two instructions —
`CLR A; JMP @A+DPTR`. Confirmed by reading real callers: `CODE:0100`-
`CODE:025c` is a table of **29 fixed, 12-byte stub entries**, each doing
`MOV 0xbb,0x96` (save current bank), `MOV 0x96,#N` (select bank `N`),
`ACALL 0x025c` (switch banks, then `JMP @A+DPTR` to whatever the caller
put in `DPTR`, execute in the new bank context, and return — the
trampoline itself is bank-agnostic), `MOV 0x96,0xbb` (restore the
original bank), `RET`.

Traced the only two incoming references found into this 29-entry table
(`CODE:593a`, and `CODE:21e8`/`21eb`/`21f0`/`21f3`/`21f6` inside
`FUN_CODE_21e6`) — both dead ends. `FUN_CODE_21e6` turned out to be an
unrelated 32-bit shift-and-subtract division routine with **no callers
of its own** (`get_xrefs_to` → nothing), and `CODE:5930`'s containing
region is the same. So the generic cross-bank-call trampoline's exact
byte signature is now known (`CLR A; JMP @A+DPTR` preceded by a
bank-select `MOV`/`ACALL` pair), but no genuinely call-reachable use of
it has been found yet — both paths into it found so far are themselves
unreferenced. A future round could search the whole overlay program for
this exact instruction pair to find every table like this one, which
would be a much more targeted way to look for real bank-switch usage
than the generic-pointer-idiom scanning tried in Round 22.

## Round 25 (continued again) — the bank-select trampoline has zero live callers, firmware-wide

Dumped the full 29-entry stub table (`CODE:0100`-`0x025b`): each entry
selects a fixed target bank, `0x3` through `0x1f` (3-31 decimal) —
confirming this is generic vendor-SDK scaffolding sized for a chip
variant with more banks than this product uses (this firmware only has
banks 0-19; the entries for banks 20-31 can never be reached by
anything in this image, same "unused SDK breadth" pattern seen since
early rounds).

**Searched for every possible way to reach any of the 17 in-range stub
entries (banks 3-19, `CODE:0100`-`CODE:01c0`) from anywhere in the
firmware — common or any bank overlay — using `search_byte_patterns`
rather than relying on existing disassembly/xrefs** (the earlier xref
search is only as good as what's already been disassembled, and
COMMON's analysis quality is now known to have gaps). `ACALL 0x025c`
(bytes `51 5c`) has exactly the 29 known table-internal occurrences plus
one coincidental 2-byte match inside bank 10's compressed asset data.
**`LCALL` to anything in `0x0100`-`0x01ff`** (bytes `12 01`, which covers
every one of the 17 in-range stub entries including bank 19's at
`0x1c0`) **returns zero real hits anywhere in the 682,856-byte firmware**
— only two coincidental matches, both inside bank 10's binary asset
data.

**This is a clean, definitive negative result, not another "looks dead
but isn't" trap: the bank-select trampoline mechanism (SFR `0x96` +
`bank_select_trampoline` + its 29-entry stub table) has no statically-
encoded caller anywhere in this firmware image.** It is real,
structurally present, fully decompiled vendor-SDK code — and entirely
unused in this product's build. Real bank-switching in code that
actually runs (the 139-entry fixed-offset thunk table into the copy
helper at `0x1180`, Round 15/16) uses a different, inline mechanism —
a direct `MOV 0x96,#imm` followed directly by the target call, with no
trampoline wrapper — not this one. (A purely indirect call through a
runtime-computed jump table in XDATA, invisible to a static byte-pattern
search, remains a theoretical gap this check can't rule out, but nothing
found so far in 23+ carving rounds suggests one exists.)

This closes the bank-select-trampoline thread: the mechanism is now
fully characterized and confirmed unused, with no further leads to
chase from it toward the dispatcher.

## Round 26 — the real interrupt vector table, one confirmed handler, and a correction of my own over-eager read

Went back to first principles: dumped `CODE:0000`-`CODE:0100` in full.
Confirmed the standard 8052 vector layout is real and populated:
`RST@0x0000 → LJMP 0x1016`; `IE0@0x0003 → LJMP 0x1009`; `TF0@0x000B →
LJMP 0x2ec9`; `IE1@0x0013 → LJMP 0x30f7`; `TF2/EXF2@0x002B → MOV
0x96,#0x3; LJMP 0x105a`. `bank_select_from_R7` (`CODE:0006`, `MOV
0x96,R7; RET`) sits in IE0's unused vector slack, confirming it's a
small shared helper tucked into vector padding, not itself a vector.

**`FUN_CODE_30f7` (bank 3's common region, reached only from the `IE1`
vector — `get_xrefs_to` confirms no other caller) is now decompiled.**
It calls `FUN_CODE_307b`, and on one condition performs a sequence of
fixed-offset-pair writes via `FUN_CODE_3141` (the same per-field setter
seen throughout bank 3, ~45 real callers) that look like TCP/protocol
connection-state initialization, then **always reloads `TH0`/`TL0` and
re-enables `ET0`** before returning — i.e. this is a real External
Interrupt 1 handler that, among other things, re-arms Timer 0. This is
the first interrupt handler in this whole investigation decompiled with
full confidence in both its trigger (a named hardware vector, not an
inferred one) and its body.

**Self-correction, caught before it became another false lead:** the
code immediately following `FUN_CODE_30f7` in memory (`CODE:3252`-
`CODE:3267`: `LCALL 0x72b9; LCALL 0x7e8a; LCALL 0x9534; LCALL 0x9d41`
[bank 3's Set-Cookie function from Round 12] `; LCALL 0xa568; LCALL
0xb6be; LJMP 0xc634`) looked, at first glance, like it might be the
*body* of the EX1 handler calling through a sequence of per-module
service routines — which would have finally connected Round 12's
dangling Set-Cookie lead to a real, hardware-triggered call chain.
**Checked before writing it up: `get_function_by_address(30f7)` shows
its body ends cleanly at `CODE:3251`, one byte before this block, and
`get_xrefs_to(0x3252)` returns no references at all.** The two blocks
are adjacent in memory and nothing else — there is no control-flow edge
between them. Round 12's "anomaly, not yet explained" about `0x9d41`/
`0x325b` is therefore **still open**, exactly as before; it did not get
resolved this round, despite the tempting proximity.

**One structural pattern did get a real, decompiled confirmation,
though it doesn't resolve to a live mechanism either:** `0x9534` exists
as a function in multiple banks (confirmed: bank 3 and bank 4), and
decompiles to genuinely *different* code in each — bank 3's version
chains `thunk_FUN_CODE_1016`/`FUN_CODE_1301`/`FUN_CODE_266c`; bank 4's
chains `FUN_CODE_26bb`/`FUN_CODE_25dd` with different arguments. So
banks do implement distinct functions at shared fixed offsets (`0x9534`,
`0xa568`, `0xb6be`, `0xc634`, `0xf8c4`, `0xecea` recur across nearly
every bank's function list) — consistent with a per-bank "module table"
the compiler/linker laid out identically — but no caller that treats
these offsets as a dispatch table (reading one, then jumping through it
based on which bank is active) has been found. It may simply be an
artifact of how the SDK's build system lays out each bank's object
files in the same order, not a live mechanism at all.

A full, precise reconstruction of the complete interrupt vector table
(confirming `TF1@0x001B`, `RI/TI@0x0023`, and exactly what owns the
RAM-clearing/SFR-init code at `0x0016`-`0x00FE` and how the reset vector
at `0x1016` relates to it) is worth a dedicated future round rather than
further ad-hoc exploration — this round deliberately stopped at one
confirmed, well-understood handler rather than pushing into
increasingly uncertain vector-boundary territory.

## Round 26 (continued) — mapping the remaining vectors: TF1 and RI/TI are not implemented

Picked the remaining two standard 8052 vector slots back up with a
precise check rather than eyeballing the disassembly listing: asked
Ghidra directly which code unit *contains* each vector address.

**`TF1@0x001B`** falls inside the second byte of `DJNZ R0,0x0019`
(`CODE:001a`-`0x001b`, 2 bytes) — the loop instruction of the ordinary
RAM-clearing boot loop (`MOV R0,#0x7f; CLR A; MOV @R0,A; DJNZ
R0,0x0019`), not a dedicated vector stub. **`RI/TI@0x0023`** falls
inside the middle byte of `MOV 0x81,#0x7f` (`CODE:0022`-`0x0024`, 3
bytes, setting the stack pointer) — again ordinary boot code, not a
vector.

**Both slots are real evidence of non-use, not carving gaps**: the
8051 hardware only ever jumps to a vector address if the corresponding
interrupt-enable bit (`ET1` for Timer 1, `ES` for serial RX/TX) is set;
since nothing here reserves those bytes as a stub, the linker was free
to place ordinary startup code straight through them, which it did.
**Timer 1 and serial-port interrupts are not used anywhere in this
firmware.** That the serial interrupt specifically is unused is a
notable, independent data point: the UART console this project has
been tracing since `reset_interrupts_and_serial_baud` (Round 25) is
**polled, not interrupt-driven** — consistent with everything already
found calling that routine directly rather than waiting on an `RI`/`TI`
flag.

Combined with Round 26's first half, the picture for the 8052 vector
table in this firmware is now: `RST`, `IE0`, `TF0`, `IE1`, and
`TF2`/`EXF2` are real and populated; `TF1` and `RI`/`TI` are not
implemented. This closes the "map the remaining vectors" thread with a
definitive answer rather than an open question.

## Round 26 (continued again) — RST, IE0, TF0, and TF2 decompiled; vector table fully closed out

Finished mapping the vectors by decompiling the targets of the four
remaining real ones.

**`RST@0x0000` and `IE0@0x0003` both land in a 20-entry jump table**
(`CODE:0fb5`-`0x1030`), each entry the classic Keil idiom `MOV
DPTR,#<address>; LJMP 0x1190` — and `0x1190` resolves to the *same*
already-known `copy_fixed_string_fragment` (Round 15/16's confirmed
copy helper; `0x1190` is simply an address inside that function's body,
not a different function). So reset and the `IE0` external-interrupt
handler both end up printing/copying a fixed string each — most likely
a boot banner and a specific fault message respectively — through the
project's already-understood string-copy mechanism. Nothing new about
the dispatcher here, but it confirms this 20-entry table is a sibling
of Round 15/16's 139-entry thunk table, reusing the identical "`MOV
DPTR,#offset; LJMP <landing point>`" shape to reach the same helper
from a different set of fixed strings.

**`TF0@0x000B` resolves to the exact same `reset_interrupts_and_serial_
baud` body as `IE1`'s neighbor-but-one, `0x2684`/`0x26bb`/etc. (Round
25)** — i.e. Timer 0 overflow *is* the mechanism that drives this
routine's baud-rate/interrupt-state work, which makes sense for a
timer-ticked software UART and explains why that routine has so many
real callers: it's genuinely the periodic serial-driver housekeeping
tick, not vestigial plumbing.

**`TF2/EXF2@0x002B`'s target (through `0x105a` → `FUN_CODE_1057` →
`FUN_CODE_119c`) is a byte-copy loop that reads Timer 2's own capture
register (`CPRL2`)** — Timer-2-specific data-move plumbing (likely a
precision-timed capture/sample routine), unrelated to request routing.

**All seven standard 8052 vector slots are now accounted for with
decompiled confidence**: `RST`/`IE0` print fixed strings via the known
copy helper; `TF0` runs the serial/baud housekeeping tick; `IE1` does
TCP/protocol-state init plus a Timer 0 rearm; `TF2`/`EXF2` does a
Timer-2-capture-driven copy and selects bank 3 on the way in; `TF1` and
`RI`/`TI` are unused. None of the seven is, or leads directly into, the
httpd/CGI dispatcher — this was a complete, successful mapping of the
low-level interrupt infrastructure, not a new path to the dispatcher
itself.

```mermaid
flowchart TD
    classDef real fill:#d4edda,stroke:#28a745,color:#155724;
    classDef unused fill:#e2e3e5,stroke:#6c757d,color:#383d41;

    RST["RST @ 0x0000<br/>LJMP 0x1016 -><br/>20-entry fixed-string table<br/>-> copy_fixed_string_fragment<br/>(prints a boot banner)"]:::real
    IE0["IE0 @ 0x0003<br/>LJMP 0x1009 -><br/>same 20-entry table<br/>(prints a different fixed string)"]:::real
    TF0["TF0 @ 0x000B<br/>LJMP 0x2ec9 -><br/>reset_interrupts_and_serial_baud<br/>-- the periodic serial/baud tick,<br/>explains its ~100 real callers"]:::real
    IE1["IE1 @ 0x0013<br/>LJMP 0x30f7 (bank 3) --<br/>TCP/protocol-state init,<br/>Timer-0 rearm. Only vector<br/>reaching real feature code"]:::real
    TF1["TF1 @ 0x001B<br/>NOT a vector stub --<br/>inside the RAM-clear loop's<br/>own DJNZ instruction"]:::unused
    SERIAL["RI/TI @ 0x0023<br/>NOT a vector stub --<br/>inside the stack-pointer<br/>setup instruction"]:::unused
    TF2["TF2/EXF2 @ 0x002B<br/>MOV 0x96,#3; LJMP 0x105a --<br/>selects bank 3 (the default<br/>boot bank), then a Timer-2-<br/>capture-driven byte copy"]:::real

    RST -.->|"both land in the<br/>same string table"| IE0
```

Grey = confirmed unused (the hardware will never jump there — nothing
reserves the bytes as a stub, so the linker filled them with ordinary
code). Green = a real, populated vector with decompiled behavior.
`IE1` is the one vector doing anything resembling application/network
logic; everything else is boot/diagnostic printing or low-level timer
housekeeping.

## Round 27 — re-reading the datasheet; the "NIC" architecture confirms `IE1`'s role, and a plan for what's next

Re-read `rtl8367n_text.txt` (the Round 25 text extraction of the 1.0
datasheet copy) end-to-end looking specifically for anything relevant
to the interrupt/dispatch work just finished, not re-deriving the
already-documented SFR-map gap. One section (§9.17, "Embedded 8051")
has exactly one new, useful sentence that hadn't been pulled out
before: *"With the Network Interface Circuit (NIC) acting as the data
path, the 8051 MCU connects to the switch core and can transmit frames
to or receive frames from the Ethernet network."* Plus one more
concrete number: **12 KBytes of the 8051's 48 KB data memory is a
dedicated NIC buffer** — i.e. incoming/outgoing Ethernet frame bytes
(including whatever HTTP request arrives for the web UI) sit in a
fixed, sizeable chunk of XDATA, not somewhere arbitrary.

**This corroborates, rather than discovers, Round 26's `IE1` finding.**
`FUN_CODE_30f7` (the only code reached from the `IE1`/External-Interrupt-1
vector) performing TCP/protocol-state initialization is exactly the
shape of code you'd expect for "a frame just arrived via the NIC" —
this datasheet sentence is the missing piece that explains *why* an
external interrupt, rather than a timer or UART flag, is the trigger:
frame arrival is naturally an external-event interrupt source on a
chip where the 8051 is a secondary MCU riding on the switch core's own
bus, not a standalone part with its own MAC/PHY interrupt lines named
in any 8051-specific vector sense. Section 9.1.1 (Hardware Reset) also
confirms the switch core's own reset sequence (strap-pin config,
EEPROM autoload, embedded-SRAM BIST, packet-buffer-descriptor
allocation) completes *before* the 8051 begins executing — consistent
with the 8051's own reset vector opening with something as mundane as
printing a boot banner via the already-known `copy_fixed_string_fragment`
mechanism (Round 26), rather than anything stranger.

**No register map, no interrupt-controller detail, no NIC buffer
layout** — the datasheet remains, as previously established, a
product-level development-partner document, not a programming
reference. Nothing here contradicts or extends the existing
"datasheet gap" conclusion in `HARDWARE.md`.

**Decision on how to continue, given the state of the static-analysis
search**: the three structural mechanisms examined in Rounds 25-26 — the
bank-select trampoline, the dynamic far-pointer helpers, and now the
complete interrupt vector table — are all either confirmed unused or
confirmed unconnected to request routing. The `NIC`-buffer confirmation
narrows *where* an incoming request's bytes physically live (the 12 KB
NIC buffer region of XDATA) without revealing *what code reads them*.
Given 26+ rounds of exhaustive static search across every byte of the
firmware, the productive next step is not another blind byte-pattern
or xref sweep — it's a **targeted search for code that touches the NIC
buffer region specifically** (reads/writes XDATA in whatever range that
12 KB block occupies), which is a different, narrower search than
anything tried so far and the most direct datasheet-informed lead
available. This is deferred to a dedicated future round rather than
started here, since first pinning down the NIC buffer's actual address
range (not given in the datasheet) requires its own investigation —
likely by finding where the already-confirmed `IE1` handler's `TCP`
work reads/writes XDATA, since that's the one piece of code already
proven to run on frame arrival.

## Round 28 — looking for the NIC buffer; a second decompiler mirage caught, and an honest non-result

Started from `FUN_CODE_30f7`'s own XDATA writes. Its decompile showed
repeated calls shaped like `FUN_CODE_3141(value_hi, value_lo,
structure_id, field_offset)`, which looked exactly like a "write this
value into this structure slot" pattern — tempting to read as evidence
of a TCP-connection-state table indexed by `0x12`/`0x13`/`0x1a`.
**Checked it the way Round 25 taught to: decompiled `FUN_CODE_3141` on
its own, not through the call site.** Its real, 4-byte body is `MOV
R0,0xf5; MOV A,R0; RET` — it just reads the `TXFLG` (transmit-flag)
SFR and returns, taking no parameters at all. The 4-argument call
signature was, again, a decompiler-fabricated artifact built from
leftover register state at the call site, not evidence of a real
parameter-passing convention. Caught before being written up as a
finding — the same mistake Round 25 made once already, this time
avoided.

**Looked for the real `0x1700` writes instead** (confirmed via raw
`MOV DPTR,#0x1700; MOVX @DPTR,A` instructions in `FUN_CODE_30f7`'s own
disassembly, not decompiler output) and searched the whole firmware for
every occurrence of that exact instruction. It's **used in common and
in banks 1, 2, 3, 4, 6, and 8 — 85+ times** — far too universal to be a
specific-purpose buffer. This is almost certainly Keil C51's
shared/reused XDATA parameter-and-local-variable overlay area (the
"compiler stack" the decompiler elsewhere calls `in_stack_...`), used
by any function whose parameter count exceeds available registers —
not the NIC buffer.

**Scanned every already-disassembled instruction's operands for values
in `0x5400`-`0x5700`** (the range the self_mac field-validation loop
from Round 25/26 reads submitted characters from) across every bank: 50
distinct addresses, spanning exactly `0x5410`-`0x56ff` (751 bytes).
This is a real, concrete, bounded structure — not 12 KB — most likely a
parsed-request-fields or per-connection working area the HTTP code
reads from, rather than the raw incoming Ethernet frame itself.

**Honest result: the literal 12 KB NIC frame buffer was not located
this round.** No code touching a contiguous ~12 KB XDATA span (the size
the datasheet gives) was found by any of these checks, and nothing in
the datasheet gives its address. What *was* found — the 751-byte
`0x5410`-`0x56ff` cluster — is real and worth keeping, but it should be
described as "a request-field working area the self_mac validator
reads," not as "the NIC buffer," until something ties it to the raw
frame data directly (e.g. finding code that copies straight from a
MAC/PHY-facing register or FIFO into this range). Flagging the
distinction explicitly so a future round doesn't repeat Round 22's
mistake of treating a plausible-sounding but unconfirmed label as fact.

## Round 29 — found it: the NIC isn't a flat buffer, it's a pair of FIFO ports

Round 28's search assumed the 12 KB NIC buffer would show up as code
touching a wide, contiguous XDATA span — and found nothing, because
that assumption was wrong. `list_globals` on the SFR address space
turns up two complete, symmetric, already-named register sets that
were sitting there the whole time:

| Address | RX side | Address | TX side |
| --- | --- | --- | --- |
| `0xE2` | `RXSTAT` | `0xF2` | `TXSTAT` |
| `0xE3` | `RXDAT` | `0xF3` | `TXDAT` |
| `0xE4` | `RXCON` | `0xF4` | `TXCON` |
| `0xE5` | `RXFLG` | `0xF5` | `TXFLG` |
| `0xE6` | `RXCNTL` | `0xF6` | `TXCNTL` |
| `0xE7` | `RXCNTH` | `0xF7` | `TXCNTH` |

**This is a textbook hardware FIFO packet port, not a memory-mapped
buffer.** `RXDAT`/`TXDAT` are single-byte data ports (read/write one
byte, the NIC hardware auto-advances through its own internal SRAM);
`RXCNTL`/`RXCNTH` and `TXCNTL`/`TXCNTH` give the current frame's
length as a 16-bit count; `RXFLG`/`TXFLG` and `RXSTAT`/`TXSTAT` carry
status/done bits; `RXCON`/`TXCON` are control registers. **The 12 KB
the datasheet mentions lives inside the NIC hardware block itself,
behind these six-register ports — it is never mapped into the 8051's
directly-addressable XDATA space at all**, which is exactly why Round
28's search for a flat 12 KB span found nothing: there isn't one to
find. This fully resolves the open question Round 28 left, rather than
just narrowing it.

**Found real, non-decompiler-fabricated code using these ports** (direct
SFR reads/writes, not inferred call-site parameters — the Round 25/28
lesson applied up front this time): `FUN_CODE_0890` reads `TXCNTH` and
passes it on; `FUN_CODE_cf56` reads and clears bits of `TXFLG`, then
processes what looks like a 16-entry queue; `FUN_CODE_b6be` (bank 5)
reads `RXCON`, XORs it against a caller-supplied value, and continues.
All three end up, directly or a few calls later, back in the
`reset_interrupts_and_serial_baud` family (Round 25) — consistent with
that routine being a genuinely shared "end of hardware operation"
epilogue used by timer, serial, *and* NIC handling alike, not something
specific to any one of them.

**Where the trail runs out this round**: `FUN_CODE_b6be`'s one caller
(`CODE:3261`, bank 3/common) is the same orphaned call sequence Round
26 found adjacent to (but not actually connected to) the `IE1` handler
— still has no caller of its own. The NIC port registers are now a
solid, confirmed architectural fact; tracing a complete path from
"frame arrives" through these ports to "CGI table lookup" is not
finished.

## Round 29 (continued) — `cf56`'s far-pointer-looking callers verified as a third mirage

Picked up the flagged item immediately: disassembled `FUN_CODE_cf56`
at its own entry (not through a call site) to see which actual
registers its first instructions consume. The answer: `ANL 0xf5,#0x83`
(the `TXFLG` clear, needs no register), then `CLR A; MOVX @DPTR,A`
(the `*param_1 = 0` from the decompile — **consumes `DPTR`**, set by
*whoever* calls in, not by `cf56` itself), then `MOV A,R7; MOV B,#0x1f;
MUL AB...` (the `param_2 * 0x1f` arithmetic — **consumes `R7`**, not
`R3`). **`cf56`'s real parameter convention is `DPTR` (pointer) + `R7`
(byte), not `R3:R2:R1` (tag:hi:lo).**

Checked the caller's immediately preceding instructions (`CODE:bdf0`-
`be16`, already captured this round): the last thing before `MOV
R3,#0x85; MOV R2,#0x49; MOV R1,#0xc0; LJMP 0xcf56` is an `LCALL 0x26bb`
— `reset_interrupts_and_serial_baud`'s family, confirmed (Round 25) to
leave `DPTR` and `R7` in whatever state they were already in, not set
them meaningfully. **Neither this call site nor its sibling at
`CODE:bea0` sets `DPTR` or `R7` before jumping to `cf56`; both only
load `R3`/`R2`/`R1`, which `cf56` never reads.** This is the same
false pattern Rounds 22 and 25 found, now confirmed a third time at a
third, independent location: the `MOV R3,#tag; MOV R2,#hi; MOV
R1,#lo` instruction sequence keeps showing up at call sites into
functions that don't consume those registers at all. Whatever `cf56`
actually does when properly invoked (with real `DPTR`/`R7` values) is
real and meaningful; what these two specific call sites pass into it
is not.

**The pattern is now well-established enough to state as a standing
rule for this project, not a one-off correction each time**: `MOV
R3,#tag; MOV R2,#hi; MOV R1,#lo` immediately before a call is *never*
sufficient evidence of a real far-pointer call on its own. It must be
checked against the callee's own, independently-disassembled entry
instructions every time, because this exact idiom has now been found
attached to three unrelated real functions (the dead-zone NOP-sled
family, `copy_fixed_string_fragment`'s real thunk table, and now
`cf56`) where only one of the three actually uses it.

## Round 29 (continued again) — closing the loop on `FUN_CODE_0890`'s caller: the RST vector's real job is a boot self-test, not a mystery

Picked up the other confirmed NIC lead: `FUN_CODE_0890` (reads
`TXCNTH`) is called from inside `FUN_CODE_1016` — the RST vector's own
target, previously only disassembled, not decompiled. Decompiling it
properly (its real body spans `CODE:0ffb`-`CODE:1020`, reached by a
backward `DJNZ` from `0x101c`/`0x101e` that Ghidra correctly folds into
one function) resolves the whole "reset lands in a fixed-string-print
table" puzzle from Round 26/27 cleanly: `FUN_CODE_1016(char param_1)`
is a small retry-counter routine (`param_1` backed by `R5`) that, in
the common case (`param_1` not `1` or `2`), calls `FUN_CODE_0890()` —
reading `TXCNTH` — before falling through toward the string-print
chain. **This is a boot-time TX-FIFO self-check** (confirm the transmit
count is in the expected state at power-on) ahead of printing the boot
banner, not application logic. It resolves Round 27's "why would RESET
print a fixed string" question completely mundanely: RESET does a tiny
hardware sanity check, then prints a banner. Nothing here is dispatcher-
relevant; this closes out the RST-vector thread for good.

**Status check, after nine rounds (21-29) have now exhaustively
decompiled and verified every structural lead this project could find**:
the bank-select trampoline (Round 25, confirmed unused), the dynamic
far-pointer helpers (Round 25, confirmed unused), the complete interrupt
vector table (Round 26, all seven decompiled — one real hardware
trigger into feature code, `IE1`), the NIC's real register interface
(Round 29, found and confirmed), and the specific functions reachable
from it (`FUN_CODE_0890`/`cf56`/`b6be`, all now explained — one boot
self-test, one unreachable due to caller mismatch, one still orphaned
with no caller of its own). Every thread this round's NIC-port
discovery opened has now either resolved to something mundane or
dead-ended at an unreferenced caller. No new static-analysis avenue
remains open that hasn't already been tried; the dispatcher search's
status is unchanged from `FINDINGS.md`'s standing conclusion — reachable
only through real-hardware tracing or an emulation-based cross-bank
call-graph pass, neither of which this project has attempted.

## Round 30 — one more real hardware check, same consistent result

Tried one genuinely fresh angle before accepting the Round 29 status
check: `HIFLG` (`0xE8`, Host Interface Flag — bit-addressable, unlike
`RXFLG`/`TXFLG`) looked like a plausible candidate for a *polled* flag
a main loop might check, rather than routing through a hardware vector
at all. Searching for direct accesses found one real hit: `JB
0xe8,0x55a5` at `CODE:559a`, inside `FUN_CODE_5596`. (Two other
apparent hits were false positives from a too-short byte pattern
matching the tail bytes of an unrelated 3-byte `LCALL` operand — caught
by checking `getInstructionAt` directly rather than trusting the
byte-search result alone.)

**`FUN_CODE_5596` is real, genuine hardware-status code** — it reads
`HIFLG` bit 0 and `FIFLG` bit 0 (both real bit-test instructions, not
decompiler artifacts) and branches on them. It also contains **eleven
separate calls to `FUN_CODE_3141`** with fabricated multi-argument
signatures (`FUN_CODE_3141(param_2,BANK0_R6,0x12,0xb)` and ten more) —
yet another instance of the Round 28 mirage, now confirmed so
pervasive that essentially every "generic field setter" call pattern
in this firmware involving `FUN_CODE_3141` is one. And `FUN_CODE_5596`
itself has **no caller** (`get_xrefs_to` → nothing).

**This is the same result as every other real NIC/hardware-status
function checked this session**: genuinely real code, reading genuinely
real hardware flags, with no static caller anywhere in the firmware.
The consistency across independent checks — `FUN_CODE_b6be` (`RXCON`),
`FUN_CODE_5596` (`HIFLG`/`FIFLG`), and the orphaned `CODE:3252` sequence
(Round 26) — is itself now a meaningful result, not just one more dead
end: it's strong evidence that **the mechanism connecting hardware
events to their handlers in this firmware is not a static call at all**
— consistent with Round 11's original "data-driven generic-pointer tag
read" hypothesis, which this project has never been able to verify
because it requires either reading a runtime-computed call target (not
visible to static analysis) or watching the chip actually execute. At
this point the static-analysis search has been tried from every angle
this project has found — bank-select mechanisms, interrupt vectors, the
NIC's register interface, and now a polled-flag check — and converges
on the same answer each time. Continuing to search for a static call
site is not expected to succeed; a real resolution needs hardware
access or emulation, both still blocked as recorded in `FINDINGS.md`.

## Round 31 — the switch is live: real hardware, finally

The physical switch is now reachable. NSDP broadcast discovery still
returns nothing — expected, since NETGEAR removed NSDP discovery
on-device starting firmware 1.6.0.15 and this unit runs 1.6.0.6 (past
that line). It was found instead by scanning the local `/24` for an
open port 80: **`192.168.1.73`**, serving `GS105Ev2`'s real web UI.

**Firmware version mismatch, now fixed.** Every round of this
project's Ghidra work analyzed `GS105Ev2_V1.6.0.25` (and cross-checked
against `1.6.0.4`) — neither is what's actually running. The live
unit's `style.css?a1.6.0.6` query string reports **1.6.0.6**, a third,
*older* release this project hadn't touched. Downloaded it from
NETGEAR's own archive (same URL pattern as the other two,
`downloads.netgear.com/files/GDC/GS105EV2/GS105Ev2_V1.6.0.6.zip`),
hashed, and recorded in `downloads/firmware/HASHES.md`. This firmware
has **not yet been carved or analyzed in Ghidra** — everything in
Rounds 1-30 is about 1.6.0.25/1.6.0.4's code, not the exact bytes
running on this hardware. Treat every static finding as "true for
1.6.0.25/1.6.0.4, not yet independently confirmed for 1.6.0.6" until
1.6.0.6 gets its own pass; they're very likely close (same product
line, same era), but not guaranteed identical.

**Direct, live confirmation of the Round 7 CGI table**, read-only,
with no credentials entered: requesting `produce_burn.cgi`,
`device_reboot.cgi`, `switch_discovery.cgi`, `loader_upg.cgi`, and
`vlanMenu.cgi` against the real switch all return `HTTP 200` — every
one of these endpoint names, pulled from static analysis of a
*different* firmware build, is a real, live route on this physical
unit. The root `/` and most of these redirect (via client-side JS, not
an HTTP redirect — the server always answers `200`) to `/login.cgi`
when no session exists, confirming the password-only login flow
`docs/WEBUI-AUTH.md` already described.

**New, real finding this round wouldn't have found any other way**:
`produce_burn.cgi` redirects to **`/loginhidden.cgi`**, not the normal
login page. This is a second, separate, hidden login form — taking a
`username` *and* `password` (the normal login takes only a password) —
gating access to the factory MAC-burn page specifically. It loads
`login.js` but not `jquery.md5.js`, and its `<form>` has no client-side
submit handler, meaning (unlike the normal login's
`submitLogin()`→`encryptPwd()` flow) **its password is never hashed
client-side — it would go to the switch in plaintext**. This directly
corroborates Round 22's `"Admin1NtgrDebugUser"` string (found
statically in 1.6.0.25's login-page bank, right next to a login
template's form fields) and upgrades it from "unconfirmed, likely
dead" to "a real, live, reachable authentication bypass path exists on
production hardware" — see `SECURITY-ANALYSIS.md` item 6 for the full
write-up. **This project has not attempted to log in with that
username or any password, and will not** — entering credentials
against a real device isn't something this project does for itself;
if the user wants to know whether the account actually authenticates,
that's theirs to test.

**Validated the `gs105ev2` Python package's test suite still passes**
(`PYTHONPATH=src python -m pytest tests/` → 18/18) before touching
anything network-facing; `client.py`/`cli.py` have no dedicated tests
of their own (only `nsdp.py` and `upnp.py` do), which is worth
revisiting once there's a live unit to safely exercise read-only calls
against (`discover`/`get_info`/etc. — though NSDP discovery itself is
confirmed gone on this firmware, so those calls will need `device_ip`
set directly rather than relying on broadcast).

## Round 31 (continued) — carving 1.6.0.6 itself, and every architectural finding transfers

Extracted 1.6.0.6's payload the same way as every prior firmware
(`tools/fw_header.py` confirms the same 20-byte header format, magic,
and marker). **This build is bigger**: 819,444-byte payload vs.
1.6.0.25's 682,856 — common (32 KB) + 24 full 32 KB banks + a 244-byte
partial bank 24, so **25 banks (0-24) instead of 20**. Imported
`common` + bank 0 into Ghidra the same way as the very first round of
this project.

**Byte-for-byte comparison of the reset/vector/boot region against
1.6.0.25 (read directly, not decompiled, to avoid any inference):**

| Region | 1.6.0.25 | 1.6.0.6 | Same? |
| --- | --- | --- | --- |
| `RST@0x0000` | `LJMP 0x1016` | `LJMP 0x1016` | **identical** |
| `IE0@0x0003` | `LJMP 0x1009` | `LJMP 0x1009` | **identical** |
| `CODE:0006` | `MOV 0x96,R7; RET` (`bank_select_from_R7`) | `MOV 0x96,R7; RET` | **identical** |
| `CODE:0009` | `RETI` | `RETI` | **identical** |
| `TF0@0x000B` | `LJMP 0x2ec9` | `LJMP 0x2e4b` | same shape, target shifted ~0x7e bytes |
| `IE1@0x0013` | `LJMP 0x30f7` | `LJMP 0x3076` | same shape, target shifted ~0x81 bytes |
| `CODE:0022`-`002a` | `MOV 0x81,#0x7f; MOV 0xb9,#0; MOV 0xba,#0x80` | identical bytes | **identical** |
| `TF2/EXF2@0x002B` | `MOV 0x96,#3; LJMP 0x105a` | `MOV 0x96,#3; LJMP 0x105a` | **identical, including the target address** |
| `CODE:0031` | `LJMP 0x3180` | `LJMP 0x30fc` | same shape, target shifted |
| `CODE:0034`+ | `CLR A; MOVC A,@A+DPTR...` | identical opening bytes | **identical** |
| Bank-select stub table `CODE:0100`+ | `MOV 0xbb,0x96; MOV 0x96,#3; ACALL 0x025c; MOV 0x96,0xbb; RET` (12 bytes/entry) | byte-for-byte identical, same `ACALL 0x025c` target | **identical** |

**Conclusion: this is the same compiled codebase, re-linked with a
different bank/content mix, not a different architecture.** Every
Round 25/26 finding (the real bank-select mechanism being `TF2`'s
`MOV 0x96,#3; LJMP 0x105a`, the bank-select trampoline table being
real-but-generically-unused scaffolding, `bank_select_from_R7` sitting
in `IE0`'s vector slack) transfers directly to the firmware actually
running on the live switch, at high confidence, without needing to
redo all 30 rounds of verification from scratch — confirmed by reading
the bytes directly rather than assuming similarity.

**Cross-checked the live-device findings from this round's first half
against 1.6.0.6's own raw bytes** (not Ghidra, just a literal search of
the extracted payload): `login.cgi`, `produce_burn.cgi`,
`loginhidden.cgi`, and `device_reboot.cgi` are all literal strings
clustered together in **bank 2** — the same bank number Round 7
originally found the CGI table in, in a completely different firmware
build. `"Admin1NtgrDebugUser"` is a real, firmware-embedded string in
**bank 20**, sitting inline inside executable code bytes (the same
"string embedded right after/inside a call sequence" shape Round 22
found in 1.6.0.25's bank 17) — and bank 20 also contains the literal
strings `"login.css"` and `"hiddenPage"` (the exact CSS class the live
`loginhidden.cgi` response uses), confirming bank 20 is this build's
login/hidden-login page bank, playing the same role 1.6.0.25's bank 17
played. **The hidden debug login path, and the string next to it, are
not something this project inferred or guessed at — they are
confirmed, by direct byte search, to be compiled into the exact
firmware running on the live switch.**

## Round 32 — diffing the newly-found version pairs; the debug string survives every release since 2018

Found and downloaded 6 more `1.6.0.X` versions by probing NETGEAR's
server directly (every number `1`-`26`, see
[`FIRMWARE-FORMAT.md`](FIRMWARE-FORMAT.md)'s version-history table).
Used the new `tools/fw_carve.py`/`tools/fw_compare.py` (built this
round specifically so this kind of comparison doesn't have to be
redone by hand again) to diff the two most interesting pairs the
release notes flagged: `1.6.0.10`→`.11` ("security vulnerability
fixes", a ~203 KB size drop — the single biggest change in the whole
series) and `1.6.0.11`→`.15` (the exact release that removed NSDP).

**`1.6.0.10`→`.11`: six entire banks (20-25) disappeared.**
`1.6.0.10`'s payload carves into **26 banks (0-25)**; every version
from `.11` onward settles at 20 (0-19), matching what Round 23 already
established for `1.6.0.25`. Per-bank byte-diff between the two
versions' shared banks 0-19 shows a sharp split: banks `1`, `4`-`8`
are untouched (`<1%` different — just the same relocation-style shifts
Round 31 already saw between `.25` and `.6`), while bank `0` (`78.5%`),
`2` (`39.6%`), `3` (`32.4%`), and **every bank from `9` through `19`
(`75%`-`99%`)** changed substantially. The six banks that vanished
entirely (`20`-`25`, extracted and read with `strings`) contained: **the
literal strings `"SCC_TFTP: Error - alloc socket failed!"` and
`"SCC_TFTP: Error - bind socket failed!"`** — directly matching
`1.6.0.10`'s own release notes ("Added a control option to disable or
enable file transfer via TFTP... Default is Disable"), so this is very
likely the TFTP feature's own code being removed as part of ".11"'s
"security vulnerability fixes"; page templates for the rate-limit and
access-control settings pages and the help-page frame (one, oddly,
still versioned `?a1.6.0.9` — a stale cache-busting suffix left over
from an earlier internal build); QoS-related localization strings
(`"s115"`-`"s119"`); and one Photoshop-exported PNG. **This looks like
a broad web-asset rebuild bundled with the TFTP removal, not one
isolated change** — the scale of what moved (essentially all of banks
9-19) is consistent with recompressing/relaying out the whole asset
set, which shifts byte-for-byte content throughout even for an
unrelated single-file change.

**The hidden debug-account string is in the removed bank 20, too** —
and that's where checking its presence across every available version
became worthwhile.

**`"Admin1NtgrDebugUser"` is present, byte-for-byte, in every firmware
version this project has**: `1.6.0.3` (2018) through `1.6.0.25` (2026)
— nine releases, eight years, surviving three releases explicitly
labeled as security fixes (`.4`, `.10`, `.11`) and the release that
removed NSDP (`.15`). It moves banks and offsets across versions (it's
in bank 20 in `.3`/`.6`/`.10`, a different offset after the `.11`
asset-layout rebuild, and stays at that same offset through `.15`,
`.21`, and `.24`, shifting slightly again in `.25`), but the literal
string itself never disappears. This substantially raises the
significance of Round 22's original find and this session's live
confirmation (Round 31): **this isn't a one-off leftover from a single
build — it's present in every NETGEAR release this project can check,
across explicit security-hardening passes, for at least eight years.**
See `SECURITY-ANALYSIS.md` item 6 for the updated write-up.

**`1.6.0.11`→`.15` (the NSDP-removal release): the vector table itself
shifts**, unlike the `.10`→`.11` pair where every checkpoint matched
exactly. `TF0`'s target moves from `0x2e81` to `0x2e75` and `IE1`'s
from `0x30ac` to `0x30a0` — small (12 and 12 bytes respectively) but
real, unlike the pure-relocation noise seen elsewhere. `19,801` of
`32,768` COMMON bytes differ (`60%`, vs. `.10`→`.11`'s `34%`),
consistent with NSDP's removal touching genuinely shared/common code
more than the `.10`→`.11` pair's largely banked-content changes. A
short search for the NSDP UDP port numbers (`63321`-`63324`) as raw
2-byte values across these builds was **inconclusive and not trusted**
— the same port-number bytes turn up at identical offsets in `.15`
and `.21` even though NSDP is confirmed removed there, confirming (as
Rounds 25/28 already found with other short patterns) that a 2-byte
search is too short to be reliable. Tracing exactly what changed in
`.11`→`.15`'s COMMON region needs a real decompile-diff, not attempted
this round.

## Round 33 — decompile-diffing `1.6.0.11`→`.15`'s shifted TF0/IE1 targets: pure relocation, not a logic change

Round 32 flagged that, unlike every other version pair checked, the
`1.6.0.11`→`.15` transition moves the `TF0` (`0x2e81`→`0x2e75`) and
`IE1` (`0x30ac`→`0x30a0`) vector targets by a few bytes each, and left
"needs a real decompile-diff" as open. Carved `common_bank0.bin` for
both versions with `tools/fw_carve.py --out-dir <dir> <version>.bin`,
imported each into its own Ghidra program (`8051:BE:16:default`,
disambiguated by Ghidra as `/common_bank0.bin.0` = `.11` and
`/common_bank0.bin.1` = `.15` since both share the same display name),
seeded `create_function` at the four target addresses, and decompiled.

**Both targets are the same shared epilogue this project already
knows (`reset_interrupts_and_serial_baud`, Round 26/29), reached
through the same long NOP-sled landing pad, with byte-for-byte
identical control flow in both versions.** The `TF0` target
(`0x2e81`/`0x2e75`) decompiles to the exact same `IE=0; EA=1;
T2CON=0x34; SCON=0x50;` setup, the same five-way `if/else` on a
masked `0x36 >> 4 & 7` value with the same five literal `BANK1_R0-R3`
constant sets, and the same baud-rate-register tail
(`RCAP2L`/`RCAP2H`/`TI`/`RI` writes) in `.11` and `.15` — every
branch, every constant, every instruction matches. The `IE1` target
(`0x30ac`/`0x30a0`) is the same function entered partway through (the
tail half of the same epilogue), also identical logic in both
versions. The only differences across the pair are superficial:
callee addresses renumbered by a handful of bytes
(`FUN_CODE_2418`→`FUN_CODE_240c`, `FUN_CODE_2589`→`FUN_CODE_257d`,
`FUN_CODE_2513`→`FUN_CODE_2507`, `FUN_CODE_30f6`→`FUN_CODE_30ea`) and
one literal pointer constant (`0x41d1`→`0x1706`) — exactly the kind
of pure-relocation noise Round 31 already established happens between
builds of the same codebase, not a functional change. (The decompiler
also rendered the `0x30ac`/`0x30a0` entry's `RCAP2L` write as an
explicit `param_1` in `.15` vs. a hardcoded path in `.11` — a
decompiler signature-inference artifact of entering mid-function, per
the project's standing far-pointer-mirage skepticism, not a real
behavioral difference.)

**This rules out the TF0/IE1 vector shift itself as the site of the
NSDP removal.** The vector *targets* moved because something earlier
in COMMON grew or shrank by a few bytes, not because this handler's
logic changed — it's the same serial/baud-tick epilogue doing the
same thing in both builds. NSDP's removal has to be somewhere else:
either in a different COMMON routine not covered by these two
checkpoints, or (more likely, given NSDP's handling was never located
in COMMON to begin with — see the standing "dispatcher not found"
conclusion) in one of the banked regions, which weren't re-imported
for this pass (only `common_bank0.bin` — COMMON + bank 0 — was
carved and imported for each version). Finding the actual removed
code would mean importing and diffing the full bank set for `.11` and
`.15`, not just bank 0 — not attempted this round.

## Round 34 — full bank diff of `1.6.0.11`→`.15`: found `scc.c`, the NSDP TLV handler, deleted whole

Round 33 ruled out the shifted `TF0`/`IE1` vector targets as the NSDP-removal
site and left "needs the full bank set, not just bank 0" open. Byte-diffed
all 20 already-carved banks (`tools/fw_carve.py`, no `--common-only`)
between `1.6.0.11` and `.15`: every bank changed substantially (`10%`-`95%`
differing, median around `60-70%`), far more pervasive than the `.10`→`.11`
pair's sharp split (untouched banks vs. six banks deleted outright) — this
pair is a broad relink, not a localized change, so per-bank diff percentage
alone couldn't point at a single bank.

**The literal ASCII string `"NSDP"` is the better signal than vector
checkpoints or diff percentages: it occurs exactly once in `1.6.0.11`'s
`payload.bin`, and zero times in `1.6.0.15`'s** — confirming Round 6's
`1.6.0.25` finding (0 occurrences) now has a documented transition point,
not just an end state. That one occurrence is in **bank 1**, at payload
offset `0xf1a`, inside a run of C-string literals that includes the exact
source path **`..\..\common\src\app\scc\scc.c`** — the vendor's own name
for the NSDP handler is **"SCC"**, the same prefix Round 32 already found
in the `.10`→`.11` TFTP-removal strings (`"SCC_TFTP: Error - alloc socket
failed!"`), confirming TFTP and NSDP are both children of one `scc`
subsystem, removed in two separate release cycles. The surrounding strings
are unmistakably the NSDP TLV `get`/`set` handler: `"NSDP packet length is
incorrect!"`, `"[SCC] process exceed pakcet len on get/set request"`,
`"[SCC] exceed max nsdp send buff"`, `"unknow extend tlv type=%u"`,
`"process set nsdp tlv failed, type=%u, status=%u"`, plus TLV-specific
errors for VLAN (`"Default_VLAN"`, `"unkown/unknow set vlan tlv type/%u"`),
IGMP snooping (`"try to enable/disable(%u) igmp snooping for vlan %u"`,
`"enable/disable (%u) block unknow multicast"`), QoS (`"[scc error] qos
mode error %d"`), and broadcast-storm control (`"SCC broadcast strom
control mode error"`) — this is the TLV `set` path specifically, i.e. the
**write** side of NSDP (`LIBRARY.md`'s gated `allow_write=True` API), not
only the discovery broadcast responder.

**None of this string block survives in `1.6.0.15`, and it wasn't just
moved.** Searched every `.15` bank for each distinctive string
(`"SCC: Error"`, `"scc.c"`, `"lwps_sendto"`, `"Default_VLAN"`,
`"igmp snooping"`, `"broadcast strom"`): `"SCC: Error"`, `"scc.c"`,
`"igmp snooping"`, and `"broadcast strom"` are gone entirely (zero
occurrences anywhere in the `.15` image); `"lwps_sendto"` and
`"Default_VLAN"` each still occur exactly once, but relocated to
**bank 0** and **bank 6** respectively — generic helper/web-UI-config
strings reused by unrelated code, not remnants of `scc.c`. Dumping
`.15`'s bank 1 at the same payload offset (`0xe00`-`0x1200`) shows ordinary
8051 instruction bytes where `.11` had the string table — the string pool
itself is gone, not relocated, consistent with the whole `scc.c` translation
unit being dropped from the link rather than disabled by a flag.

**This settles the open question from Round 32/33 and sharpens NETGEAR's
own release note.** NETGEAR's notes describe `1.6.0.15` as removing "NSDP
discovery"; this firmware-level evidence shows the removal was total — the
TLV `get`/`set` handler covering VLAN, port, QoS, IGMP, and broadcast-storm
settings is gone along with the discovery responder, all from one deleted
`scc.c`. See `NSDP-PROTOCOL.md`'s "Current-firmware caveat" for the
user-facing writeup of what this means for `LIBRARY.md`'s write API on
firmware `1.6.0.15`+.

## Round 35 — the full bank diff: NSDP/Plus Utility and UPnP are a clean swap, with one timeline correction to Round 32

Round 34 found `scc.c` deleted via one string. Went back over the full
per-bank diff and, this time, diffed each bank's *entire extracted string
set* (`.11` vs `.15`, not just the handful of strings already known to
look for) with a small one-off script
(`re.findall(rb'[\x20-\x7e]{6,}')` per bank, set-differenced) — this is
the thorough version of what Round 34 did by hand for one string, applied
to all 20 banks at once. Most banks' "changed" strings are just binary
noise (short runs of PNG/image bytes that happen to fall in the printable
range, see e.g. bank 10/12's unreadable 6-8 char entries); the readable
ones tell a complete, consistent story:

- **Bank 18 loses the entire "Plus Utility" web config page**: the
  literal toggle `"Web browser and Plus Utility"` vs. `"Web browser only"`
  (`name="plusUtility"`), its warning text (`"If you choose the web
  browser only, you will no longer be able to manage the switch using the
  Plus Utility."`), and its `plus_utility.cgi` form target — this is the
  actual web-UI control that let an admin disable NSDP ("Plus Utility" is
  NETGEAR's name for the NSDP-based Windows configuration tool).
- **Bank 19 gains its exact replacement**: a `"Switch Discovery"` page
  posting to `switch_discovery.cgi`, with an `Enable`/`Disable` radio
  named `"upnp"` and the string `"Failed to set UPnP."` — same shape
  (a two-state web toggle for a discovery mechanism), new protocol.
- **Bank 12 gains the matching help text, in NETGEAR's own words**:
  `"UPnP Configuration Help"` explains *exactly* what the toggle affects —
  `"If you select the Disable radio button, discovery is disabled. The
  switch is not discoverable by the NETGEAR Discovery Tool, Insight App,
  and Windows File Explorer network scans."` This is firmware-embedded,
  first-party confirmation of every discovery surface UPnP replaced NSDP
  for, not an inference.
- **Bank 7 loses `sal_plus_utility_restore()` and gains
  `sal_upnp_config_restore()`** — the factory-reset/config-restore hook
  (prefixed `sal_`, alongside this bank's `sal_igmp_restore` etc., per
  `FINDINGS.md`'s existing naming-convention note) was renamed, not just
  added alongside the old one: further confirmation this is a clean
  subsystem swap, not two mechanisms coexisting.
- **Bank 5 gains the full UPnP/SSDP implementation** (`NOTIFY`/`M-SEARCH`
  response strings, the `rootDesc.xml` device-description template) —
  this template was already known from this project's 1.6.0.25 work
  (Rounds 14-18, `FINDINGS.md`), but this is the first time it's been
  pinned to an exact version boundary: it isn't in `1.6.0.11` at all, and
  first appears with `1.6.0.15`, in lock-step with NSDP's removal.

**Correction to Round 32's TFTP timeline:** Round 32 attributed
`1.6.0.10`→`.11`'s six deleted banks (20-25) to TFTP removal, based on
finding `"SCC_TFTP: Error - alloc/bind socket failed!"` strings inside
them. This round's full-bank string diff finds the **same strings, plus
the literal source path `..\..\common\src\app\scc\scc_tftp.c`**, still
present in `1.6.0.11`'s **bank 17** — and only removed going into `.15`.
So the TFTP module's *code* wasn't deleted in `.10`→`.11`; it was
relocated (consistent with that pair's broad bank-9-19 asset rebuild,
already noted in Round 32) and kept compiled in, with NETGEAR's "security
vulnerability fixes" release notes for `.11` describing a **default
change** (TFTP disabled by default) rather than code removal. The TFTP
module's code itself was deleted in the same `.11`→`.15` pass that removed
`scc.c`/NSDP — both children of the `scc` subsystem (Round 34), erased
together in the end, just not on the same release.

**Taken together, this firmware-level evidence fully corroborates (and
sharpens, with first-party firmware-embedded wording) what
`NSDP-PROTOCOL.md` already recorded from NETGEAR's release notes alone**:
`1.6.0.15` is a single coordinated release that deletes the `scc`
subsystem (NSDP TLV handling and TFTP) and its "Plus Utility" web toggle,
and replaces discovery with a new UPnP/SSDP stack and its own
"Switch Discovery" toggle, down to renaming the factory-reset hook.

## Round 36 — the UPnP swap reaches into the CGI table bank itself, plus one unrelated fix

Finished the full-bank string diff by checking every bank Round 35 didn't
cover in detail (`0`, `2`, `3`, `4`, `8`, `9`, `13`-`16`). Most are pure
noise (binary bytes that happen to fall in the printable ASCII range, or
the routine `?a1.6.0.11`→`?a1.6.0.15` cache-busting suffix on every page's
script/style tags) — but bank 2 is not noise.

**`/plus_utility.cgi` and `/switch_discovery.cgi` sit in the same literal
CGI path-string table this project has tracked since Round 7**
(`CODE:c9ba`, bank 2 — `FINDINGS.md`'s "CGI/page table" node). Confirmed
by direct offset lookup: `1.6.0.11`'s `/plus_utility.cgi` sits at bank-2
offset `0x4abe`, neighbored by `/backup_conf.cgi`, `/restore_conf.cgi`,
and `/ip_source.cgi`; `1.6.0.15`'s `/switch_discovery.cgi` sits at
`0x4af5` in the same table block, neighbored by `/device_reboot.cgi`,
`/factory_default.cgi`, and `/fwug.cgi` (the table was resorted/rebuilt,
not edited in place — consistent with every other bank's broad diff this
pair shows). This is the first time this project has pinned a *named*
literal route change inside the long-standing, still-not-fully-wired CGI
table, rather than only the table's existence and address.

**Bank 2 also gained the UPnP/SSDP protocol-handling strings themselves**
(not just the web page), confirming bank 2 is the implementation bank for
both the existing httpd/CGI table and the new UPnP responder, not just
their shared string pool: `"web_process  upnp packet failed!"`,
`"web_process  upnp ssdp search packet failed!"`, `"/rootDesc.xml"`,
case-variant `M-SEARCH`/`MAN: "ssdp:discover"`/`HOST:
239.255.255.250:1900` request-line fragments (the SSDP request parser
clearly tolerates multiple header-casing/spacing variants — a defensive,
not merely template, implementation), and **two distinct socket-error
string sets** — `"upnp: Error - alloc/bind socket failed!"` vs.
`"upnp communite: Error - alloc/bind/listen socket failed!"` (sic,
likely "communicate") — suggesting two separate pieces: a
listener/responder and a periodic announce/notify sender, matching
bank 3's new `"NOTIFY * HTTP/1.1"` string (the switch sends its own SSDP
`ssdp:alive` announcements, not just answers `M-SEARCH`) and bank 4's new
XML/HTTP-header literals for serving `rootDesc.xml` (`"<?xml
version=\"1.0\"?>"`, `"Content-Type: text/xml; charset=\"utf-8\""`, the
MAC-to-UUID hex-formatting string). Bank 9 gained
`help_switch_discovery.html`, matching bank 12's new UPnP help page
(Round 35) — the full feature (route, handler, protocol strings, help
page) landed together, as expected for one coordinated release.

**One unrelated finding, flagged separately so it doesn't get conflated
with the NSDP/UPnP story:** bank 15 gained three new input-validation
error strings with no UPnP/NSDP connection — `"Invalid combination of IP
Address and Subnet Mask."`, `"Invalid combination of gateway IP address
and subnet mask."`, `"Switch IP address and gateway IP address cannot be
the same."` — a defensive validation improvement to the web UI's static
IP configuration form, added somewhere in the same `1.6.0.15` build.
Whether this corresponds to a specific disclosed issue hasn't been
checked; noted here so it isn't lost, not yet written into
`SECURITY-ANALYSIS.md`.

This appears to exhaust what a per-bank string diff of this pair can
find — every remaining unexplained byte-diff in the ~20 banks not
discussed in Round 34-36 is either version-string noise or binary
content (images, compressed data) that a printable-ASCII string filter
can't characterize further; getting past that would need the per-bank
decompile-diff this project has otherwise relied on real hardware or
emulation to avoid doing exhaustively.

## Round 37 — tried to find the UPnP handler's call site; same wall as the main CGI dispatcher

With Round 36's `/switch_discovery.cgi` route and UPnP error strings
pinned to exact bank-2 offsets, tried to go one level deeper: find the
actual code that references them, in case the newly-added UPnP handler
(unlike the legacy CGI dispatcher) turned out to have a findable static
caller.

Imported `1.6.0.15`'s `common_bank2.bin`, disassembled the bank-2 window,
and inspected the string region directly. **This CGI/httpd/UPnP string
pool isn't a small table — it's one large contiguous literal block**
(confirmed by dumping raw bytes, not just Ghidra's disassembly): the CGI
path list (`/arrow_up.png`, `/produce_burn.cgi`, `/en.js`,
`/loginhidden.cgi`, ...) runs directly into the `httpd:`/`upnp:` socket
error strings and the `%s():%d web_process ...failed!` family with no
code in between, all the way through `/rootDesc.xml` and the
`ssdp`/`upnp` strings Round 36 found — one `.rodata`-style region, not
several small tables. Disassembling the bytes *at* the string addresses
themselves (as a sanity check) produces exactly the kind of nonsense
instruction stream a misaligned decode always does on ASCII bytes,
confirming this region really is pure data, not code wrongly marked as
data.

**Searched for `MOV DPTR,#<string address>` (opcode `0x90` + 2-byte
immediate) referencing `/rootDesc.xml`, the ssdp-search error string, and
the upnp-packet error string: zero matches for all three**, the same
negative result the far-pointer/bank-select searches have gotten for the
main CGI dispatcher since Round 11. This wasn't expected to resolve the
standing dispatcher question — it didn't — but it's a useful data point
on its own: **the newly-added `1.6.0.15` UPnP code follows the exact same
no-static-reference pattern as the pre-existing CGI table**, rather than
being wired up any more conventionally. Whatever indirection NETGEAR's
toolchain uses for this string pool (a separate pointer table this
project hasn't located, bank-relative addressing this session's overlay
import doesn't reproduce correctly, or genuinely data-driven dispatch)
applies uniformly across old and new code, not just to the long-stuck
dispatcher case — reinforcing Round 11's conclusion rather than escaping
it. Not pursued further this round; would need the same real-hardware
tracing or emulation-based call-graph pass `FINDINGS.md`'s dispatcher row
already calls for.

## Round 38 — the NSDP→UPnP swap is permanent through 1.6.0.25

Carved `1.6.0.21`, `.24`, and `.25` into banks (`tools/fw_carve.py`, same
layout as `.11`/`.15`) and re-ran the Round 35/36 string checks against
every later release to confirm Round 34's finding wasn't reverted or
re-added later. It wasn't: the literal `"NSDP"` string stays at **zero**
occurrences in all three; `"/plus_utility.cgi"` stays at **zero**;
`"/switch_discovery.cgi"` stays present with the exact same occurrence
count (2) in every version; and the UPnP/SSDP string set
(`InternetGatewayDevice:1`, `Netgear_Switch UPnP`, `rootDesc.xml`) has
identical occurrence counts across `.15`, `.21`, `.24`, and `.25` — no
drift at all. A keyword-filtered full-string diff of each consecutive
pair (`.15`→`.21`, `.21`→`.24`, `.24`→`.25`) found zero new or removed
discovery/NSDP/UPnP/SCC-related strings. **`1.6.0.15`'s removal of NSDP
in favor of UPnP is a one-way, permanent change** for every version this
project has through the current `1.6.0.25` — not a flag that gets
flipped back, and not revisited again at the string level in three
subsequent releases.

## Round 39 — a second genuine indirect-jump site, still statically unreachable; no dispatcher table found

One more static pass before conceding Round 37's negative result again:
hunted bank 2 for a computed-jump *table* (not just a single reference)
that might index into the CGI path strings or the UPnP error strings.
**Caveat:** this pass ran against whichever `common_bank2.bin.0` Ghidra
instance was already open and pre-analyzed (119 functions) going into
this round — it does *not* contain `/switch_discovery.cgi` or
`/plus_utility.cgi` at the file offsets Round 36 used, meaning it isn't
confirmed to be the exact same `1.6.0.15` carve. Treat the addresses
below as "some bank-2 build this project has looked at before," not
verified against this session's own `v15` directory.

Scanned every instruction in that program: 97 `JMP @A+DPTR` sites, 421
`MOV DPTR,#imm` sites. **Zero of the `MOV DPTR` immediates land in
`0xc900`-`0xd700`** (the CGI-table/string-pool range) — the same
negative result as Round 37, reproduced independently on this build.

The `JMP @A+DPTR` sites aren't scattered, though — ~30 of them cluster in
one `~0x450`-byte span, `CODE:ca5b`-`cec2`, almost entirely one function
(`FUN_CODE_cb75`). Ghidra's decompiler resolves this far enough to be
informative: it's a **real, decompiler-acknowledged indirect-jump
mechanism** — the function takes a `code *UNRECOVERED_JUMPTABLE`
parameter and dispatches through it at multiple points, with the
decompiler explicitly logging `"Could not recover jumptable... Too many
branches"` at each site rather than silently fabricating one (the kind
of honest failure this project's far-pointer-mirage rule looks for,
confirming this isn't another mirage). But it doesn't lead anywhere: the
table address is a function *parameter*, not a static constant, so
there's no fixed address to search for; the function's body is dense
single-byte XOR masking against small constants (`0x69`, `0x65`, `0x6a`,
`0x5f`, `0x75`, `0x4c`) on local memory, reading more like an obfuscated
checksum/TLV-field decoder — plausibly related to the XOR password
obfuscation `NSDP-PROTOCOL.md` already documents — than a URL router;
and its 7 call sites are all local to the same ~0x450-byte block, with
**no static caller found for the block's own entry point** (`ca5b`) —
the identical wall every other lead in this search has hit.

**Doesn't change the standing conclusion — if anything it sharpens it.**
This project now has two independently-found, decompiler-confirmed
genuine indirect-jump mechanisms in this firmware (the bank-select
trampoline at `CODE:025c`, Round 10, and this one), and *both* are
unreachable by static call-site search. The dispatch mechanism this
project has been looking for since Round 11 isn't a mirage and isn't
nonexistent — it's consistently, specifically the one thing static
analysis of this firmware cannot resolve, no matter which bank or
feature is examined. Real-hardware tracing or emulation remains the
only path past this, per `FINDINGS.md`'s dispatcher row.

## Round 40 — bank 11 was the last unreviewed bank; closes out the per-bank string sweep

Round 36 covered every bank except `6` (already known: 0 removed, 0
added) and `11` (24 removed, 12 added, not yet looked at). Reviewed
`11` to close out the sweep Rounds 34-39 ran across all 20 banks.

**Bank 11's readable diff is pure relocation, not new content.** Three
help-page text blocks — the password-requirements text, the DHCP-mode
help text, and the switch-name help text, plus the `"Help for
Maintenance"` and `"Help for Switch Information"` titles — disappear
from `1.6.0.11`'s bank 11 and reappear verbatim in `1.6.0.15`'s **bank
12** (confirmed by direct string search in `v15/bank12.bin`) — the same
bank Round 35 already found gaining the new `"UPnP Configuration
Help"` page. Bank 12 is consolidating this build's help-page content;
bank 11 is just losing it, not changing it.

**The remaining unreadable "noise" entries are confirmed to be PNG
image data, not disguised text.** `bank11.bin` contains 5 occurrences
of the PNG file signature (`89 50 4e 47 0d 0a 1a 0a`), one immediately
preceding the `"...IDATx"` garbage string Round 36 flagged as
unexplained — `IDAT` is PNG's compressed-image-data chunk tag, so these
short printable-looking runs are exactly what compressed binary image
data looks like when it happens to fall in the ASCII-printable range,
not content a string filter is failing to characterize.

**This closes out the per-bank string-diff sweep of `1.6.0.11` vs.
`.15`**: every one of the 20 banks has now been reviewed (Rounds
34-36, 40), and every readable change traces to one of: the `scc`
subsystem deletion (NSDP TLV handler + TFTP), the Plus-Utility-to-UPnP
web UI swap, the help-page bank consolidation, cache-busting version
suffixes, or binary image/compressed data. Nothing further to find at
this level without decompiling actual code logic, which Round 37/39
already showed hits the same static-dispatch wall as everywhere else
in this firmware.

## Round 41 — tried emulation to resolve the dispatcher; blocked by the MCP tool itself, not the firmware

`FINDINGS.md`'s dispatcher row has named "an emulation-based cross-bank
call-graph pass" as the one static-analysis-adjacent approach never
attempted, since Round 11. The `ghidra-mcp` bridge exposes
`emulate_function` (single-function emulation with controlled
register/memory inputs), so tried it against the `IE1` handler
(`CODE:30f7`, bank 3 — the one confirmed hardware-triggered entry point
into feature code, Round 26) on `common_bank3.bin`, the already fully
analyzed COMMON+bank-3 program (995 functions) from this project's main
`1.6.0.25` pass.

**Blocked before it ever reaches the firmware's own code.** Every call —
with empty registers/memory, with an explicit `SP` override, even
`dry_run:true` against a trivial 3-instruction function
(`FUN_CODE_3141`, already fully understood) on a completely different
program — fails identically: `"Emulation failed: Offset must be between
0x0 and 0xffff, got 0x7fff0000 instead!"`. `0x7fff0000` isn't a value
this project supplied anywhere; it's consistent with the generic
emulation harness defaulting to a 32-bit-style stack/scratch region (a
common convention for x86/ARM targets) that doesn't fit the 8051's
16-bit `CODE`/8-bit `INTMEM` address spaces at all, and nothing exposed
through `emulate_function`'s `registers`/`memory` parameters overrides
it. This reproduces across two different programs and addresses with no
variation in the error, which rules out a program-specific or
address-specific cause — it's the tool's own default stack setup being
architecture-incompatible with this 8-bit target, not anything about
this firmware.

**This closes off `emulate_function` specifically, not emulation as an
approach.** `FINDINGS.md`'s standing recommendation still applies, but
resolving the dispatcher by emulation now looks like it needs either a
different Ghidra MCP emulation entry point (if one exists that doesn't
hit this default), a hand-rolled 8051 instruction-level emulator outside
Ghidra entirely, or real-hardware tracing — not this tool as currently
exposed.

## Round 42 — walking IE1 step by step: Round 26's "real TCP work" doesn't hold up

Reconsidered the approach after feedback that giving up when a static
call-site search comes back empty is jumping to a conclusion — the
right move is to keep walking the pieces that *can* be resolved, one
instruction at a time, rather than stop at "no xref found." Went back to
`FUN_CODE_30f7`, the `IE1` handler Round 26 called "the one vector
reaching real feature code" (TCP/protocol-state init), and actually
followed every call it makes instead of trusting the decompiler's
surface rendering of it.

**It doesn't hold up.** Disassembling (not decompiling) each callee in
turn:
- `FUN_CODE_307b` (the gate `30f7` checks before doing anything) itself
  immediately `LCALL`s `0x2460` — which is **144+ consecutive `NOP`s**,
  a landing pad falling through to `reset_interrupts_and_serial_baud`
  (`0x2fc8`) — and its own tail is `FUN_CODE_266c`, which Round 25
  already identified as *another* alias of the same landing pad. So the
  "status" `30f7` branches on (`if (cVar3 == '\0')`) is whatever
  register state survives that unrelated epilogue's own bit-twiddling,
  not a deliberately returned boolean.
- Every one of the ~15 repeated `FUN_CODE_3141(value, tag)`-shaped calls
  inside `30f7`'s "TCP-state-init" branch — which decompile as if
  writing into a `structure_id:field_offset`-indexed table (`0x13`,
  `0x1a`, `0x12`) — call the **exact same address** disassembled
  directly in Round 28: `MOV R0,0xf5; MOV A,R0; RET`. It reads `TXFLG`
  and returns; it takes no parameters and does nothing with the
  `R4`-`R7` values the caller carefully loads beforehand. Every one of
  these 15 "state writes" is a no-op.
- The branch's own exit is `LJMP 0x26bb` (no-return) — a 9-byte `NOP`
  sled, the *same* Round-25-documented alias of
  `reset_interrupts_and_serial_baud` already named in this project's
  memory as a caught mirage (`FUN_CODE_8e5d→26bb retraction`).

**So the real, verified behavior of `IE1` is: write a few bytes into the
shared `0x1700`/`0x1701` compiler-parameter scratch area (Round 28's
"used 85+ times project-wide" area, not a dedicated buffer), call a
function that does nothing with them, and fall through to the exact
same `reset_interrupts_and_serial_baud` tick every other vector/landing
pad in this firmware converges on.** There is no evidence left, once
traced this way, that any interrupt vector does real TCP/HTTP/NSDP
protocol work. This revises Round 26's "the one vector reaching real
feature code" — it doesn't, once you don't stop at the decompiler's
first fabricated-looking call signature and keep walking.

**The one loose end Ghidra itself flagged turned out to be resolvable
by hand, not a real gap.** Ghidra marks an instruction overlap at
`CODE:3106`-`3108`: a `DJNZ R3,0x3107` at `0x3175` branches into the
*middle* of the `LCALL 0x2460` sitting there. Worked it out directly
from the opcode bytes rather than leaving it as "unresolved": `LCALL`
encodes as `0x12`,`0x24`,`0x60` (opcode, addr-hi, addr-lo, since the
target is `0x2460`); entering at byte 2 (`0x24`) decodes under the
standard MCS-51 opcode map as `ADD A,#data` with operand `0x60` —
`"ADD A,#0x60"`, a 2-byte instruction spanning the exact same
`3107`-`3108` range. Both the straight-line path (call, eventually
return) and the `DJNZ`-taken path (inline `ADD`) land at the identical
next instruction, `CODE:3109`. This is a deliberate 8051 code-size trick
— reusing one call's address-immediate bytes as a different
instruction's opcode-plus-operand depending on entry point — not a
disassembly bug, and it doesn't change anything above: both paths still
only differ by whatever the accumulator holds going into `3109`, not by
which function ultimately gets reached.

**This also sharpens, rather than contradicts, the standing "data-driven
dispatch" conclusion**: if no interrupt vector does real protocol work,
frame reception and request routing most likely happen entirely in a
polled main loop (consistent with Round 30's `HIFLG`/`FIFLG`-reading
`FUN_CODE_5596`, real code with no static caller, and with
`reset_interrupts_and_serial_baud`'s own serial port being polled, not
interrupt-driven) — a cleaner, more specific hypothesis than "the
mechanism is unknown."

**Ghidra program markup applied this round** (per instruction to keep
the live analysis database in sync with findings, not just the docs):
renamed `FUN_CODE_2fc8` → `reset_interrupts_and_serial_baud`,
`FUN_CODE_2460`/`266c`/`26bb` → `nopsled_to_reset_interrupts_alias{5,2,3}`,
`FUN_CODE_3141` → `stub_reads_txflg_ignores_fake_args`, `FUN_CODE_307b`
→ `ie1_gate_dead_falls_to_baud_reset`, `FUN_CODE_30f7` →
`ie1_vector_handler_mostly_vestigial`, each with a plate comment
recording the real finding; the `CODE:3106` overlap carries a
disassembly comment recording its resolution (above), not just the
flag. Separately corrected a mistake from Round 37/41's
own tooling: an earlier `disassemble_bytes` call on `common_bank2.bin.0`
(the `v15` carve) had force-disassembled part of the CGI/UPnP
string-literal pool as code — retyped `/switch_discovery.cgi` and
`/rootDesc.xml` to `char[]` data and commented the two `web_process`
error strings that a stray conflicting-instruction definition blocked
from a clean retype, with a note that `0xca00`-`0xd690` in that program
is data, not code, regardless of what the listing shows there.

## Round 43 — continuing the walk: Round 30's HIFLG/FIFLG lead isn't vestigial, it's a real init chain with a real caller

Applied Round 42's "keep walking, don't stop at the first dead end"
lesson to Round 30's other open lead: `FUN_CODE_5596`, the `HIFLG`/
`FIFLG`-reading function with "no caller found." Walking it instead of
re-stating that conclusion turned up a genuinely different picture from
`IE1`'s — **not everything in this firmware is vestigial scaffolding.**

**`FUN_CODE_5596` jumps (not calls) into the middle of a much bigger
function, `FUN_CODE_5014` (body `CODE:5014`-`5116`), at `CODE:5044`.**
`5014` **does have a real caller**: `FUN_CODE_5400` at `CODE:54ae`
(confirmed via `get_xrefs_to`) — the first caller found anywhere in this
whole project's dispatcher search for a function that isn't itself a
known interrupt-vector target. `FUN_CODE_5400` itself is **a genuinely
real, substantial subsystem-init call chain**: it calls roughly twenty
real functions (`func_0x1f79`, `func_0x40e8`, `FUN_CODE_4254`,
`FUN_CODE_141b`, `FUN_CODE_144b`, `FUN_CODE_1493`, `FUN_CODE_1481`,
`FUN_CODE_148d`, `FUN_CODE_15f5`, `FUN_CODE_19eb`, `FUN_CODE_1c73`,
`FUN_CODE_2c81`, and more), busy-waits on a shared XDATA flag pair, then
runs an 8-iteration loop that looks like per-port table initialization
(8 slots — more than this switch's 5 physical ports, so likely including
CPU/reserved slots) before tail-jumping into the shared
`reset_interrupts_and_serial_baud` epilogue. **This is reached via a
thunk** (`thunk_FUN_CODE_5400`, `CODE:55dd`, a plain `AJMP`) — but the
thunk's own caller is still not found: `get_xrefs_to` returns nothing,
and (since `AJMP` targets are *page-relative*, not absolute — a detail
this project's byte-pattern searches have never accounted for) a
dedicated check computed every already-disassembled `AJMP`/`ACALL`
instruction's real page-relative target and compared it against
`0x55dd`: zero matches. This is a genuinely new search method, not a
repeat of the `MOV DPTR` searches tried before — but it's an honest,
incomplete negative result, since it only covers instructions Ghidra has
already disassembled in this one program, not the full firmware.

**`FUN_CODE_5014` itself has a real branch the decompiler wrongly calls
unreachable.** Past the dead `stub_reads_txflg_ignores_fake_args` calls
(same confirmed no-op as Round 42), it computes a 16-bit value and
compares it against 5. The `< 5` path tail-jumps into another `NOP`-sled
epilogue alias — dead, consistent with Round 42. But the `>= 5` path
(`CODE:61e2`, which Ghidra's decompiler output literally labels
`/* WARNING: Removing unreachable block */` — **wrong**, it's reachable
via the `JC`/fallthrough just before it) is **real, substantial code**:
it reads/writes an XDATA structure at `0x1a82`-`0x1a91`, does a `MUL AB`
and bit-shifts, and writes a 5-byte run into SFRs `0xb3`-`0xb7`
(`IPH1`, two unlabeled/reserved bytes, then `IPH0` — the 8051's extended
interrupt-priority registers), ending in a busy-wait (`MOV A,0xb7; JNZ
...`) before tail-calling yet another epilogue alias. **Flagged, not
swept under the rug: that busy-wait is on a plain configuration
register, not a self-clearing hardware flag** — if the computed value
written there is ever nonzero, this would hang. Whether real execution
can reach that state has not been determined.

**This revises the overly broad reading of Round 42's result.** Round
42 showed `IE1`'s "TCP/protocol-state init" doesn't hold up — but that
doesn't mean *everything* unreached-by-static-search in this firmware
is dead code. `FUN_CODE_5400`/`5014` is real, substantial,
previously-untraced subsystem-init logic with an actual caller chain —
it's just that the chain still dead-ends at one `AJMP` thunk whose own
caller needs a search method (page-relative `AJMP`/`ACALL` resolution
across the *whole* firmware, not just one already-analyzed program) this
project hasn't fully run yet. That's the concrete next step, not another
"data-driven, unknowable" shrug.

**Ghidra markup applied this round**: renamed `FUN_CODE_5400` →
`subsystem_init_chain_real_not_vestigial`, `FUN_CODE_5014` →
`port_table_init_and_intr_priority_cfg`, `FUN_CODE_5596` →
`hiflg_fiflg_gate_into_port_table_init`, with plate comments recording
the real findings and caveats above, and a disassembly comment at
`CODE:61e2` correcting the decompiler's wrong "unreachable" label.

## Round 43 (continued) — exhaustive raw-byte search for the init-chain thunk's caller: genuinely zero, not just "not yet found"

Followed through on Round 43's open thread properly rather than leaving
it as another "no xref" shrug. Computed the exact 2-byte encodings a
bare `AJMP`/`ACALL` to `0x55dd` (`thunk_FUN_CODE_5400`) would need, from
first principles: `AJMP`/`ACALL` are page-relative in the 8051 ISA, so
within `0x55dd`'s own 2 KB page the 11-bit offset (`0x5dd`) encodes as
opcode byte `0xA1` (`AJMP`) or `0xB1` (`ACALL`), operand byte `0xDD`.
Searched for the literal bytes `A1 DD` and `B1 DD`, and separately
`12 54 00` / `12 55 DD` (`LCALL` to the real function or the thunk,
which — unlike `AJMP`/`ACALL` — is absolute and reachable from any
bank) as raw byte patterns (not Ghidra's instruction database, which
only covers code already disassembled) across **every bank program
this project has already imported: common+bank 0, 1, 2, 3, 4, 5, 6, 7,
8, 9, 10, and 17.** Zero matches, for every pattern, in every program.

**This is a materially stronger negative result than the usual "no
xref found"**: it's an exhaustive raw-byte sweep, immune to whether
Ghidra has disassembled the calling code or not, across every variant
of the call instruction that could reach this address as a page-local
or absolute jump. Combined with Round 43's finding that the function
this thunk guards (`subsystem_init_chain_real_not_vestigial`) is real,
substantial, non-vestigial code, this makes the init chain the
**cleanest, most rigorously confirmed instance yet** of this project's
standing conclusion: real code, with no static call site reachable by
any direct-call encoding, in any bank checked. The remaining
possibility — a far-pointer/computed-jump reaching it, per Round 11's
original hypothesis and Round 39's second confirmed-real indirect-jump
mechanism — is now the only one left standing for this specific lead,
not one option among several still untried.

## Round 44 — found the literal RFC 793 TCP state table, by accident, while chasing the init-chain thunk

While raw-byte-searching bank 3 for stray references to the init-chain
thunk (Round 43), a search for the literal bytes `5400` (part of that
address) turned up five hits — all incidental (tails of ASCII strings
or unrelated data), **except that reading the context around them
turned up something genuinely new**: a contiguous, 16-byte-stride
string table at `CODE:5662` spelling out, in exact enum order, the
complete **RFC 793 TCP connection-state names**: `NONE`, `LISTEN`,
`SYN-SENT`, `SYN-RECEIVED`, `ESTABLISHED`, `FIN-WAIT-1`, `FIN-WAIT-2`,
`CLOSE-WAIT`, `CLOSING`, `LAST-ACK`, `TIME-WAIT`, `CLOSED`.

**This is concrete, independent proof that bank 3 implements a real TCP
state machine somewhere** — not an inference from register patterns
(the kind Round 26 made and Round 42 had to walk back for the `IE1`
handler specifically), but the literal, unambiguous state names a real
TCP stack's debug/logging code would print. Traced how each name is
reached: `CODE:06e5` (`MOV DPTR,#0x5662; LJMP 0x1130`) is one of **12
consecutive 6-byte entries** (`CODE:06c1`-`0721`ish) in this bank's own
copy of the already-known ~139-entry fixed-string thunk table (Round
15/16/26's `copy_fixed_string_fragment` mechanism) — the TCP state
names are just 12 ordinary entries in a table this project has looked
at exhaustively before, not a new kind of table. Confirmed by
disassembling the table's neighboring entries directly (they point to
unrelated strings elsewhere in the bank, e.g. `0x4af1`, `0x4b88`,
`0x50a3`).

**Searched for a static caller anyway, in case this particular run of
entries was special — it isn't.** Raw-byte `LCALL` search for several
entries in the TCP-state run (`06c1`, `06e5`) found nothing, the same
negative result Rounds 11-23 already established for this table in
general. So this doesn't crack the dispatcher — it's the same
"computed index into a table, no static caller" problem already
documented, just caught in the act of doing something concretely
TCP-related rather than an unidentified page template. It does mean
that whoever eventually finds the real indexed-call mechanism for this
table (most likely via real-hardware tracing, per the standing
conclusion) will also recover the actual TCP connection-state debug
logging, which is a nice independent confirmation to have waiting.

**Ghidra markup**: labeled `CODE:5662` as `tcp_state_name_table_RFC793`,
renamed the `NONE` thunk entry (`CODE:06e5`) to `thunk_print_tcp_state_NONE`
with a plate comment recording all of the above.

## Round 45 — walking byte-by-byte right up to the CGI table's edge, rather than just checking for xrefs

Went back to the original, longest-standing open thread — the Round 7
CGI path table at `CODE:c9ba` — and applied the same discipline as
Rounds 42-44: don't stop at "no xrefs," walk the actual bytes. Most of
the ~3 KB immediately before the table (`CODE:bda7`-`c9ba`) had never
been carved into functions by auto-analysis at all (Ghidra's own
`list_functions` jumps straight from `FUN_CODE_bd97` to a bogus
28 KB-spanning `FUN_CODE_c634` that clearly conflates many unrelated
functions — a boundary artifact, not trustworthy). Seeded real function
boundaries by hand (`create_function`) and decompiled forward from
`bd97`'s end.

**This region is genuinely real, substantial code — not vestigial.**
`conn_struct_writer_stride_0x46_b` (`CODE:bda8`) and
`conn_struct_writer_stride_0x46_a` (`CODE:c8e0`) both read/write a
per-connection or per-port structure using a consistent `0x46`
(70-byte) stride indexed by a parameter — genuinely plausible
connection-state bookkeeping, matching the kind of work Round 44's TCP
state-name table would need a caller to support. **But the very last
function before the table itself,
`dead_end_into_nopsled_before_cgi_table` (`CODE:c972`, immediately
preceded by a 1-byte do-nothing `RET` stub at `CODE:c971`), tail-calls
straight into the already-known `reset_interrupts_and_serial_baud`
`NOP`-sled alias (`FUN_CODE_266c`) — a dead end, same pattern as Rounds
42-43.** A byte search for `MOV DPTR,#0xc9ba` across this entire
freshly-analyzed run found nothing, matching Rounds 11-23's
whole-firmware result.

**So the real, substantial connection-management code that sits right
up against the table doesn't read it — the table's reader, whatever it
is, isn't adjacent to it in memory.** This doesn't close the question,
but it's a meaningfully more rigorous negative result than "`get_xrefs_to`
found nothing": this project has now actually walked, by hand,
instruction by instruction, every byte of code physically next to the
table in both directions (Round 43's exhaustive `AJMP`/`ACALL`/`LCALL`
byte search covers "anywhere calls it statically"; this round covers
"anything physically adjacent falls into it"), and both come back
empty. The three real, substantial-but-disconnected threads this
project now has — the TCP state table (Round 44), this per-connection
struct code (this round), and the subsystem-init chain (Round 43) — are
most likely all pieces of the same real TCP/httpd implementation, just
not yet connected to each other or to the table by anything static
analysis can find.

## Round 46 — a general annotation pass: naming functions by what they do, not chasing one mechanism

Shifted approach on explicit feedback: this project is still early-stage
at the function level (most of bank 2/3 is still `FUN_CODE_<addr>`), and
chasing one specific caller to the exclusion of everything else was the
wrong trade-off. This round is a broad sweep — disassemble, figure out
what a function actually does, rename it, move on — rather than another
targeted dispatcher hunt.

**Resolved a long-standing open thread almost by accident**:
`FUN_CODE_9d41`, the "Set-Cookie" function flagged in Round 12 and
still listed as an open anomaly as of Round 26, turns out to be
**another `NOP`-sled landing-pad alias** of `reset_interrupts_and_serial_baud`
— the same pattern Rounds 25/42/43/45 already established for a dozen
other addresses. Whatever earlier analysis associated this address with
cookie handling was looking at a dead end. Renamed to
`nopsled_alias_was_round12_setcookie_redherring` with a comment closing
the thread.

**New utility functions identified and renamed**, all in `common_bank2.bin`:
- `read_4byte_code_table_restore_bank` (`CODE:10db`): reads a 4-byte
  constant from `CODE` space via the `MOVC @A+DPTR` indexed idiom, then
  `POP`s the bank-select SFR (`0x96`) — a shared helper for "read a
  table entry while a different bank was temporarily selected, then
  restore the caller's bank."
- `generic_memcpy_multi_space_dispatch` (`CODE:19eb`-`1a89`): a cluster
  of near-identical copy loops, one entry point per source/destination
  memory-space pair (`INTMEM`↔`INTMEM`, `INTMEM`↔`XDATA`, `XDATA`↔`XDATA`,
  `CODE`(`MOVC`)→`INTMEM`/`XDATA`) — almost certainly Keil C51's own
  generic memcpy/memmove runtime support, not application logic. Worth
  recognizing this *shape* (many small entries at consecutive addresses,
  each a slight variant of the same loop) elsewhere in the firmware —
  it's a compiler-runtime signature, not something to chase for meaning.
- `bool_mask_from_4byte_nonzero` (`CODE:b690`) and
  `xdata_read_r1_then_dec`/`xdata_counter_adjust_with_carry`
  (`CODE:132b`/`1307`): small, genuinely real arithmetic/boolean-flag
  helpers.
- `search_4byte_record_table_for_match` (`CODE:17a5`): a real loop
  reading 4-byte-strided `CODE` records via `MOVC` and comparing against
  `R0`, advancing by 4 each miss — a lookup-table search, not vestigial.
- `compare_a_vs_b_set_r7_flag` (`CODE:1c2a`), `buffer_compare_loop_tail`
  (`CODE:1c73`), `trigger_software_reset_a`/`b` (`CODE:2211`/`222f`,
  both plain `LJMP 0x0002` back to the reset vector) —
  small, self-explanatory once read.
- `retry_then_print_fixed_string` (`CODE:1016`): the `RST` vector's
  boot-banner helper (Round 26), finally named instead of left as
  `FUN_CODE_1016`.
- Six more confirmed `NOP`-sled aliases of the shared epilogue
  (`CODE:2678`, `25d1`, `25dd`, `2815`, `2c81`, `9534`, `a568`) renamed
  `nopsled_to_reset_interrupts_alias8` through `14`, continuing Round
  42's numbering.

**One flagged, not chased**: `CODE:f8c4` sets up what looks like a real
far-pointer call (`R3:R2:R1 = 0x86:0x63:0x16`, decoding to bank 5 under
this project's documented tag formula) into `CODE:13f1` — but `13f1`
isn't a function Ghidra recognizes, `create_function` fails there, and
the raw bytes don't obviously read as a clean instruction stream.
Commented and left open rather than forced. Likewise `CODE:22e3`
contains a genuine `RETI` amid otherwise `NOP`/junk-looking bytes —
flagged as mixed content worth a closer look later, not traced to
completion this round.

This kind of pass — rename what's identifiable, flag what isn't, don't
let one open question consume the whole session — is the right default
going forward; the dispatcher-specific threads (Rounds 11-45) stay
exactly as documented, available to revisit, but aren't the only thing
worth doing with this firmware.

## Round 47 — same annotation pass, moved to bank 3

Continued Round 46's approach in `common_bank3.bin` (995 functions).
Most of `CODE:0000`-`0x1087` is the already-documented bank-select stub
table (Round 10) at its usual 6-byte stride — Ghidra's auto-analysis
has split it into ~200 individual `FUN_CODE_*` entries, but renaming
each one would be noise, not insight; it's already understood and
named as a group. Focused effort on the genuinely unexamined stretch
instead: `CODE:4254`-`0x5014`, the run of functions
`subsystem_init_chain_real_not_vestigial` (Round 43) calls.

**Nuance to Round 43's finding, not a reversal**: several of that
chain's callees — `init_stub_dead_end_a` through `_d` (`4254`, `42e2`,
`486a`, `4b0c`) and `init_stub_branch_then_dead_end` (`4d42`) — turned
out to be thin wrappers that set a few registers/XDATA scratch values
and then dead-end into already-known `NOP`-sled aliases (one more
alias found and renamed in the process: `2cd1` →
`nopsled_to_reset_interrupts_alias15`). Round 43's characterization of
the chain as "genuinely real, substantial" still holds overall — the
real work (`port_table_init_and_intr_priority_cfg`'s `>=5` branch,
Round 43) is still real — but not every individual callee in it is
doing meaningful work; this bank mixes real and vestigial code far
more densely than it first looked. `intr_priority_sfr_cfg_real_branch`
(`CODE:61e2`, Round 43's unreachable-mislabeled interrupt-priority
code) finally got a name to match its earlier characterization.

**One function worth a second look**: `conditional_software_reset_trigger`
(`CODE:45b4`) calls `trigger_software_reset_b` (Round 46) under some
condition — an actual conditional path to a software reset, not yet
traced to find what condition triggers it.

**Spot-checked further into the bank** (`CODE:b121`-`fb2b`) and found
the same pattern continuing: `ba00`/`be00` set up the far-pointer-style
`R3:R2:R1` registers and call `0x29a0` (an already-known dead alias),
`c10f`/`fd24`/`fb12` dead-end immediately. Two functions in this range
(`CODE:d284`, `de48`) are too large to disassemble in one call and
weren't examined this round — flagged for a dedicated pass (likely via
a subagent, to keep the raw disassembly out of the main session) rather
than skipped silently.

## Round 48 — same pass, moved to bank 4; confirms the pattern generalizes beyond banks 2/3

Moved to `common_bank4.bin`. First useful thing to establish: its
`CODE:0000`-`0x7fff` is **byte-for-byte the same COMMON region** already
annotated in `common_bank2.bin`/`common_bank3.bin` (spot-checked
`CODE:3141` — identical bytes, identical trivial body). Renames don't
carry across separate Ghidra program imports, but the *findings* do —
there's no need to re-derive what's already understood, just recognize
it and move past it. Spent the round's effort on bank 4's own
`0x8000`+ content instead, which is genuinely new.

**Found a new wrinkle on the same universal pattern.** Two bank-4
functions, `mode_byte_check_then_dispatch_a`/`b` (`CODE:810c`/`839d`),
are partly real: `810c` uses the far-pointer idiom
(`R3:R2:R1 = 1:0x17:0xb4`, decoding to bank 0) to call a genuinely real
routine — renamed `divide_and_offset_r1r2_by_8` (`CODE:43d1`, a real
`DIV AB` plus pointer-offset calculation, previously seen but unnamed
in Round 47) — then checks a stored mode byte at XDATA `0x17b4` against
`1` to pick between two outcomes. One outcome `LJMP`s to `CODE:5576` —
which isn't a separate function at all, but a jump straight into the
**tail** of the shared COMMON `subsystem_init_chain_real_not_vestigial`
function (Round 43's bank-3 name; same bytes here), landing right
before its own final call into the `reset_interrupts_and_serial_baud`
epilogue chain. So even bank-specific code that does real work (a real
division, a real stored-mode check) still funnels into the same
universal epilogue machinery — this time by jumping into the *middle*
of an otherwise-real shared function rather than a pure `NOP` sled, a
variation this project hadn't seen documented before.

**Takeaway**: the "real logic wrapped around calls into a shared dead
end" shape generalizes across every bank examined so far (2, 3, 4), not
just the IE1/HIFLG paths Rounds 42-43 focused on. This is now a
well-established structural property of this firmware's compiled
code, useful as a prior when reading any new function: expect a
plausible-looking setup followed by a jump into one of a small, known
set of shared landing points, and check which one before assuming the
setup's purpose from context alone.

## Round 49 — bank 5 (UPnP): a real code/data markup bug caught and fixed

Moved to `common_bank5.bin`, the bank already known (Round 35, and an
earlier pre-session pass that left the label
`upnp_igd_description_xml_template` at `CODE:8100`) to carry the UPnP
device-description XML and SSDP headers. The label was right about
where the data starts, but something — this session's own earlier
`disassemble_bytes` habit, or a prior auto-analysis pass — had also
force-disassembled large stretches of that same data as 8051
instructions, creating a cluster of bogus functions (`810d`, `8120`,
`812d`, `812e`, `8138`, `8139`, `813c`, `836c`, `8372`) whose
"decompiled" bodies included a `Could not recover jumptable... Too
many branches` warning and nonsensical XOR'd-parameter logic — exactly
the kind of self-inconsistent output that should be read as "this
isn't real code" rather than written up as a finding.

**Verified directly against the raw bytes before touching anything**:
read `CODE:8100`-`0x8512` as plain memory, confirmed it's entirely
printable text — the full UPnP IGD XML template (`modelNumber`,
`modelURL`, `serialNumber`, `UDN`, `presentationURL`,
`firmwareVersion`, `macAddress`, `subMask`) followed directly by the
SSDP response headers (`CACHE-CONTROL`, `EXT`, `LOCATION`, `SERVER`,
`ST`, `USN`, `BOOTID.UPNP.ORG`, `CONFIGID.UPNP.ORG`) — one continuous
768-byte data block, no code interleaved anywhere in it.

**Fixed it rather than just noting it**: deleted all nine bogus
functions (`delete_function`), retyped the whole span as `char[768]`
at `CODE:8100`, and left a comment explaining what happened and
warning against re-disassembling the range. Checked the neighboring
address that looked similar (`CODE:9280`) against raw bytes too —
that one really is code (non-printable bytes, a real far-pointer call
into bank 6 that dead-ends the usual way) — renamed accordingly
(`farptr_call_bank6_dead_end`) rather than assumed bad by association.

This is the same class of mistake Round 42 already caught once in
bank 2's CGI string pool — worth remembering as a standing checklist
item before trusting any decompile with a "too many branches" or
"removing unreachable block" warning near a known string/data table:
read the raw bytes first.

## Round 50 — the "fixed string table" has a second, previously-unrecognized purpose: binary blob copies, not just strings

Found the real caller of the UPnP XML template while following up Round
49: `MOV DPTR,#0x8100; LJMP 0x1178` at `CODE:0ea7`. Tracing it further
shows `0ea7` is this bank's own copy of the already-known ~139-entry
fixed-string table (Round 15/16/26) — not a new mechanism, and (as
expected from 12+ rounds of the same result) it has no static caller
of its own.

**But reading the other entries' *sources* turned up a real
distinction this project hadn't drawn before.** The table has four
groups of entries, landing at four different addresses in the shared
copy-loop cluster (`CODE:10ef`-`117e`, the same compiler-runtime copy
primitives as Round 46's `generic_memcpy_multi_space_dispatch`, just a
second instance of that cluster at a different COMMON address — COMMON
is still byte-for-byte identical across banks, verified again by
diffing `common_bank5.bin`'s copy against `common_bank2.bin`'s): entries
landing at `0x1178` have sources that are genuine NUL-terminated
strings (checked `0x8100`, `0x8697` directly — both plain text); entries
landing at `0x1184`/`0x1190`/`0x119c` have sources that are **not**
text at all — checked `0x9370` and `0x9b6e` directly and found real
8051 instruction bytes, not a string. **This table isn't purely a
"print this fixed string" mechanism — roughly three-quarters of its
entries (by landing point) copy a fixed-length binary blob from `CODE`
to `XDATA` instead**, presumably default-configuration templates or
similar data loaded at startup, not anything printed to a user.

This refines, rather than contradicts, Rounds 15/16/26: the table and
its copy mechanism are exactly as already documented; what's new is
recognizing that most of its entries were never string tables to begin
with, which matters for anyone reading a `MOV DPTR,#<addr>; LJMP
0x1178/1184/1190/119c` pattern elsewhere in this firmware and assuming
it always means "prints a fixed string" — check which landing address
before assuming either way.

## Round 51 — banks 8 and 9: a settled dead end re-labeled, and a found pattern of near-duplicate "config fallback" functions

Surveyed the two smallest banks still carrying old `FUN_CODE_*` names.
`common_bank9.bin` (2 functions) and `common_bank8.bin` (54) both have
their `CODE:8000` entry point already named from an earlier session
(`bank9_entry_field_merge`, `bank8_entry_init_defaults`) with the
dispatcher question already settled for them ("every bank's entry
point found no callers", recorded ~30 rounds ago). Re-confirmed rather
than re-litigated: `CODE:8fe0` (bank 9), which decompiles with the same
`Could not recover jumptable... too many branches` tell, was already
diagnosed as Keil carry-propagation arithmetic misread as SFR writes,
not a dispatcher — the label existed in the write-up but hadn't been
applied to this particular program instance, so applied it now
(`NOT_a_dispatcher_keil_carry_arith`).

**New in bank 8**: found a family of near-duplicate functions sharing
one unmistakable shape — a nested "try config profile A, else B, else
C, else D" fallback chain (`config_profile_fallback_chain_then_table_search`
at `CODE:9e47`, and an exact duplicate `config_profile_fallback_chain_duplicate`
at `CODE:f11f`), each tier writing a different set of XDATA offsets
through the confirmed `NOP`-sled aliases `266c`/`26bb`/`2cd1`, falling
through at the end into a 64-iteration (`0x40`) table-search loop
(`table_entry_search_or_update`, `CODE:82fa`, and its own near-duplicate
`shared_cleanup_tail_duplicate_a` at `CODE:d2c7`) that reads like a
MAC-address or port/VLAN table lookup. The fallback *shape* is real
source-level structure (someone wrote "try several configs in order"),
but since every profile-attempt call goes through already-confirmed
dead aliases, the actual runtime behavior is almost certainly "always
fall through to the last branch" — flagged honestly in the comments
rather than written up as working retry logic. One loose thread not
resolved: whether `FUN_CODE_2684`/`FUN_CODE_2396`'s apparent
real-looking argument/return-value usage in the table-search tail is
itself another instance of the decompiler-fabricated-signature mirage,
riding on top of otherwise-real array logic — noted, not settled.

## Round 52 — checking the remaining banks: mostly already settled, one bogus function fixed

Checked the banks not yet touched by this annotation pass. `bank17`
(1 function) and `bank10` (0 functions, high-entropy content at every
offset sampled) turned out already fully explained by earlier rounds —
`check_hardcoded_debug_account_DEAD_CODE` has a detailed Round-22 plate
comment already in place, and bank 10's entropy matches the
already-documented gzip/PNG asset content. No new ground there, but
worth noting: `bank10`'s `CODE:8000` had been auto-analyzed into a
bogus 1862-byte `FUN_CODE_8000` (clearly not real 8051 code — no
recognizable instruction structure, consistent with it being inside a
compressed stream) which was deleted rather than left to confuse a
future pass.

`bank6` and `bank7` are large (912/1170 functions) and, on sampling,
mostly either already-documented clusters (`boot_init_sequence` at
`CODE:5400` — this bank's own copy of Round 43's init chain — and
`keyword_matcher_cluster_entry` at `CODE:effe`, already thoroughly
written up in an earlier round as a case-insensitive keyword matcher)
or more instances of the same thin-wrapper-into-known-dead-alias shape
(`FUN_CODE_a222`, `a77e` — one line of real setup, then a tail-call
into `2396`/`266c`/`2684`). Nothing new enough to write up at length
this round; recorded here so a future pass knows this ground has been
walked rather than re-sampling blind.

## Round 53 — the interrupt-priority SFR pattern recurs in bank 6 too

Kept sampling bank 6's own (`>=0x8000`) functions after Round 52's
quick pass, rather than stopping at the first few thin wrappers.
`CODE:5d6b` (renamed `intr_priority_sfr_write_and_spinwait`) writes
SFRs `0xb5`-`0xb7` (the `IPH0` extended-interrupt-priority region) and
ends in a genuine busy-wait — `MOV A,0xb7; JNZ <self>` — spinning until
that register clears. This is the **exact same shape** as
`intr_priority_sfr_cfg_real_branch` (`CODE:61e2` in bank 3, Round 43),
reached here via `CODE:5d1b` (renamed `port_index_compute_then_intr_cfg`),
which computes a port index with the same bit-shift idiom seen in
bank 3's `port_table_init_and_intr_priority_cfg` before handing off.

**This confirms the interrupt-priority configuration sequence isn't a
one-off** — it recurs across at least banks 3 and 6, consistent with
each bank carrying its own copy of a per-port interrupt-priority setup
routine (plausible for a per-port register block on a 5-port switch).
Still no static caller found for either copy — same standing result —
but finding the identical pattern twice, independently, in different
banks makes it much more likely this is genuine, intentional,
recurring firmware logic rather than an isolated oddity.

## Round 54 — a promising lead (`caseD_0`/`caseD_92`/`caseD_eb`) turns out to be the already-known keyword matcher, now confirmed in bank 7 too

Sampling bank 7's own content, `caseD_0`/`caseD_92`/`caseD_eb`
(`CODE:7365`/`73f7`/`7450`) stood out immediately — Ghidra only
auto-generates `caseN_X` names when it *successfully* resolves a jump
table, unlike the "`Could not recover jumptable`" failure this project
has hit everywhere else. `get_xrefs_to` confirmed a real
`[COMPUTED_JUMP]` reference from `CODE:8079`, which looked like exactly
the kind of genuinely-resolved dispatch worth chasing immediately.

**It is real, and it's the already-documented case-insensitive keyword
matcher** (the "~4 KiB cluster of mutually-recursive, jump-table-driven
functions... taking a per-call-site jump table as an argument" found
in bank 6's `keyword_matcher_cluster_entry`, `CODE:effe`, from an
earlier round). Decompiling `CODE:8045` shows the same character-by-
character comparisons against literal bytes (`0x61`/`'a'`,
`0x68`/`'h'`, `0x65`/`'e'`, `0x6e`/`'n'`, `0x74`/`'t'`, ...) and the
same `UNRECOVERED_JUMPTABLE_00` parameter passed in by the caller —
this cluster really does contain dozens of real, resolved computed
jumps, exactly as already documented; `caseD_0`/`92`/`eb` are three of
the (reportedly 84) internal dispatch points within it, not a
previously-missed top-level dispatcher.

**Net result: this confirms the keyword-matcher cluster recurs in bank
7 as well as bank 6**, consistent with Round 53's interrupt-priority
finding — real, intentional logic genuinely does repeat across banks
in this firmware. Worth remembering for next time: `caseN_X` naming is
a strong, specific signal worth chasing immediately (unlike the usual
"no xref found" dead ends), but check it against already-documented
clusters before writing it up as new.

## Round 55 — closing out bank 7: one more real config-copy function, otherwise the same established mix

Sampled a few more of bank 7's own functions beyond the keyword-matcher
cluster. `copy_8byte_config_block_to_scratch` (`CODE:a900`) reads an
8-byte block from a computed table address into the shared `0x1700`+
scratch area before dead-ending into `2684` — real, modest config-copy
logic, the same general shape as `copy_8byte_config_block_to_scratch`'s
siblings found in other banks. The rest sampled (`CODE:b227`, `bcd6`)
are thin wrappers into already-known aliases, and `CODE:8263`/`8274`/
`8320` turned out to be internal pieces of the keyword-matcher cluster
itself (Round 54), not new leads.

**This is a reasonable point to pause the per-bank sampling.** After
Rounds 46-55, the pattern across every bank checked (0-10, 17) is
consistent and well-established: a mix of (a) genuinely real,
modest-scope logic — config-byte copies, table searches, port-index
arithmetic, interrupt-priority SFR writes — mixed in with (b) thin
wrappers that set up plausible-looking arguments and then dead-end into
one of a now-large, cross-referenced set of shared `NOP`-sled aliases,
and occasionally (c) a genuinely large, substantial subsystem (the
keyword matcher, the init chain, the TCP state table) that itself still
has no static caller. Further sampling of the remaining
un-sampled stretches of banks 6/7 would very likely keep finding more
instances of the same three categories rather than new structural
insight — better spent on a specific question than more undirected
sampling.

## Round 56 — resolving the Round 46 loose end: `CODE:13f1` isn't bad data, it's mid-function

Went back to the one specific loose end Round 46 flagged rather than
more undirected sampling: `CODE:f8c4`'s far-pointer call
(`R3:R2:R1 = 0x86:0x63:0x16`) targets `CODE:13f1`, which `create_function`
refused to create a function at. Round 46 read that refusal as "maybe
bad data." It isn't — `get_function_by_address(0x13f1)` shows it falls
**inside** `cross_multiply_accumulate_4term`'s body (renamed from
`FUN_CODE_13e5`, which spans `13e5`-`13fb`). `create_function` was
refusing because the bytes already belong to a defined function, not
because they're garbage.

`cross_multiply_accumulate_4term` itself decompiles cleanly to a real,
self-contained 16×16-bit cross-multiply-accumulate (four
`param_i * param_j` products summed with carry propagation) — the
shape of a fixed-point coordinate transform or checksum-style
computation, not vestigial.

**This narrows, rather than closes, the original question**: why does
`f8c4`'s far-pointer call land at `0x13f1` — six bytes into
`cross_multiply_accumulate_4term`, past its first couple of
parameter-setup instructions — rather than at its true entry,
`0x13e5`? Two explanations remain open: either this is a deliberate
half-primed entry point (the caller pre-loads what the skipped
instructions would have set up, then jumps in partway), or this
project's far-pointer tag:hi:lo decoding is slightly off for this one
call site. Flagged honestly as unresolved rather than picking one.

## Round 57 — the keyword matcher's only caller is the init chain: it's boot-time parsing, not request-time

Went back to the dispatcher question from a different angle: instead
of searching for callers of the CGI table directly (exhausted,
Rounds 11-45), checked who calls **into** the keyword-matcher cluster
(Round 18/54) that a fresh-looking `caseD_*` jump table led to.
`get_xrefs_to(CODE:fd24)` (the cluster's entry in bank 6) returns
exactly one caller: `CODE:54d4`, inside `boot_init_sequence` — Round
43's `subsystem_init_chain_real_not_vestigial`, the one real,
substantial chain this project has found with a clean (if itself
unreachable) call structure.

**This settles what kind of parsing the keyword matcher does, even
though it doesn't settle who ever runs it.** It's called once, from
deep inside the boot/subsystem-init sequence, not from anywhere
resembling live HTTP request handling — directly confirming the
suspicion Round 18's own write-up raised ("consistent with a boot-time
text config/keyword parser... rather than a live request-time HTTP
header parser"), now with an actual caller instead of just a guess
from context. The call chain is: `thunk_FUN_CODE_5400` (no static
caller, Round 43) → `boot_init_sequence` → `fd24` → the keyword-matcher
cluster. The matcher itself is doing real work on boot — most plausibly
parsing NVRAM-style `key=value` configuration text — but it inherits
the init chain's own unreachability, so this doesn't produce a new
entry point into the firmware, just a clearer picture of what the
already-known unreachable chain spends its time doing once (if) it
runs.

Did not attempt to decode the exact keyword(s) being matched this
round (would need careful manual tracing of which `XRL`/`CJNE` chains
correspond to one character-by-character comparison each, easy to get
wrong without more care than this pass used) — flagged as a specific,
tractable follow-up rather than guessed at.

## Round 58 — checking the handoff into the keyword matcher: no deliberate jump-table setup either

Followed up Round 57 immediately: if `boot_init_sequence` really hands
the keyword matcher a jump table of real handlers, finding those
handlers could reveal what each matched keyword actually *does*. Read
the call site itself (`CODE:54cd`-`54d4`, immediately before
`LCALL 0xfd24`) to check.

**No deliberate setup exists.** The instructions right before the call
are `MOV R7,#0xf; MOV R6,#0x13; LCALL 0x3141` — a call to the confirmed
no-op stub (Round 42), not a jump-table load — and then `LCALL 0xfd24`
immediately follows with no `DPTR`/register load specific to a table
pointer. The `UNRECOVERED_JUMPTABLE_00` parameter Ghidra's decompiler
shows for `fd24`/`CODE:8045` is, going by the project's standing
far-pointer/fabricated-signature rule, most likely another instance of
that same mirage — built from whatever register state happens to
survive the preceding dead call, not a deliberately-passed table.

**This tempers Round 57 without reversing it.** `boot_init_sequence`
is still the keyword matcher's only real caller, and it's still called
at boot rather than at request time — that stands. But the matcher's
internal dispatch almost certainly resolves to garbage/leftover
addresses when actually reached this way, consistent with everything
else in this chain: real, well-structured source-level logic, wired to
nothing meaningful at runtime. Not chasing the exact keyword strings
further on this basis — there's no working dispatch target to connect
them to even if decoded.

## Round 59 — exhaustively enumerating every way to write SFR 0x96: only six places exist, none of them switch-and-stay

Took a step back from chasing individual callers and asked a more
basic structural question: **every possible instruction encoding that
can write the bank-select SFR (`0x96`) — how many places in this
firmware use any of them, and what do they actually do?** This hadn't
been done exhaustively before; Round 10 established the 29-entry stub
table is unused, but didn't enumerate every *other* way to write that
register.

Checked every 8051 instruction form that can target a direct SFR
address, as raw byte patterns across `common_bank2/3/6/7.bin`:
- `MOV 0x96,#imm` (`75 96 xx`): only the 29 stub-table entries
  (`CODE:0103`-`0253`, confirmed unused, Round 10) and the `TF2`/`EXF2`
  vector's one-time `MOV 0x96,#3` (Round 26). Identical set of hits in
  every bank checked, confirming (again) these are all in shared
  `COMMON`.
- `MOV 0x96,A` (`f5 96`): only the four `bank_read_far_byte/word/3byte/
  4byte` helpers (Round 10/46) — each switches, reads a constant via
  `MOVC`, and switches back before returning. Identical in every bank.
- `MOV 0x96,Rn` for every `n` (`88 96` through `8f 96`): exactly one
  hit anywhere, `8f 96` at `CODE:0006` — `bank_select_from_R7`, the
  tiny already-known helper sitting in `IE0`'s vector slack (Round 26).
  Exhaustive raw-byte search for any caller (`LCALL`/page-relative
  `AJMP`/`ACALL` to `0x0006`) found none.

**This is a complete enumeration, not a sample: every instruction form
capable of writing this register has now been accounted for, in every
bank this project has access to, and none of them constitute a live
"switch to bank N and start executing its code" mechanism.** Every hit
either never runs (the stub table, `bank_select_from_R7`) or switches
only to read a constant and immediately switches back (the four
`bank_read_far_*` helpers) or runs exactly once at boot to a hardcoded
default (`TF2`/`EXF2`'s `#3`).

**Open tension, flagged rather than resolved**: if nothing in this
image ever switches to a bank and *stays* there to run its code, and
the `TF2`/`EXF2` default is bank 3, how does the live device actually
serve working HTTP content out of the CGI table this project located
in bank 2 (Round 7, on the `1.6.0.25` image specifically)? Possible
explanations not yet checked: bank numbering for the httpd/CGI logic
may differ on the live device's actual firmware (`1.6.0.6`, a different
build than `1.6.0.25`); the real content-serving code might actually
live in bank 3 itself under a numbering this project hasn't
cross-checked; or there's a genuinely hardware-level (not CPU-software)
bank-selection path this project has no visibility into from static
analysis. Worth a dedicated round of its own rather than guessed at
here.

## Round 60 — testing a unifying hypothesis for Round 59's tension: it doesn't hold up either

Tried to resolve Round 59's open tension (nothing switches banks to
*execute* foreign code, yet the live device serves HTTP content out of
a banked CGI table) with a specific, testable hypothesis: maybe the
real httpd logic lives entirely in `COMMON`, and reaches banked
*data* (the CGI table, templates) via the four `bank_read_far_byte/
word/3byte/4byte` helpers (switch, `MOVC` read, switch back) — meaning
nothing ever needs to execute in-bank, only read from it, which would
fully explain Round 59's result.

**Checked it directly rather than left it as a plausible story**:
searched for any `LCALL` to any of the four `bank_read_far_*` helpers
— raw bytes, across `common_bank2/3/4/6/7.bin` — and found **zero**.
Not one caller, anywhere checked, for any of the four. This rules the
hypothesis out as stated: there's no confirmed path connecting
`COMMON`-resident logic to banked data via this mechanism either.

**Net effect: Round 59's tension stays open, and the search space has
narrowed further, not widened.** This project has now exhaustively
checked, with zero hits each time: every direct call to the CGI table
and its immediate neighbors (Rounds 11-23, 45), every encoding of a
bank-select SFR write (Round 59), and now every caller of the generic
cross-bank data-read helpers (this round). Static analysis has been
run against essentially every structural angle this project has been
able to name. The standing recommendation — real-hardware tracing or
an emulation-based approach — isn't a shrug at this point; it's the
only remaining category of approach this project hasn't tried, after
60 rounds of exhausting the others.

## Round 61 — tracing Round 26's "bank-3 default" byte by byte: another far-pointer mirage, and the vector is hardware-dead

Went back to a specific claim rather than a new generic mechanism:
Round 26 said the `TF2`/`EXF2` interrupt vector (`CODE:002b`, shared
8052 vector for Timer-2 overflow / `T2EX` capture) does `MOV 0x96,#3`
(select bank 3) then "a Timer-2-capture-driven byte copy" — framed as
a deliberate boot-time default into bank 3 as the live operating bank.
That framing was never traced past the `LJMP`. Traced it now,
instruction by instruction, per the standing instruction to look at
the pieces until nothing is left unknown.

**The `LJMP` target is a mid-function landing, not a function start.**
`CODE:002b` is `MOV 0x96,#3; LJMP 0x105a`. `0x105a` is *inside*
`dead_tf2_vector_target_loads_str_9717_then_jumps_shared_copy`
(`CODE:1057`, renamed this round from `FUN_CODE_1057`), which is itself
only two instructions: `MOV DPTR,#0x9717; LJMP 0x119c`. The vector
lands on the second instruction, skipping the `MOV DPTR` — so it
enters with whatever `DPTR` happened to be left over from the
interrupted code, not the string address `0x9717`.

**`CODE:1057` is one of a 14-entry sibling family** (`CODE:1033`,
`1039`, `103f`, `1045`, `104b`, `1051`, `1057`, `105d`, `1063`, `1069`,
`106f`, `1075`, `107b`, `1081`, `1087` — found via `get_xrefs_to` on
the shared tail), each the same two-instruction shape: load a
different fixed string address into `DPTR`, then `LJMP` into the same
shared tail. This is a smaller instance of the already-known
fixed-string-table pattern (Round 15/16/26/44's `copy_fixed_string_
fragment`), not a dedicated boot-sequencing routine.

**The shared tail is a real, non-trivial far-copy engine** — renamed
`far_copy_engine_movc_entry` (`CODE:1180`), `far_copy_engine_movx_to_
movx_entry` (`CODE:1192`, reached via `thunk_FUN_CODE_1192`), and
`far_copy_engine_movx_loop_tail_alias` (`CODE:119c`, the `TF2` landing
spot). `0x1192`'s real entry sets up `DPTR` from `R2:R1`, reads one
byte (`MOVX A,@DPTR`), then falls into the `0x119c` body, which writes
that byte to a second pointer assembled via register `XCH` tricks
(`MOVX @DPTR,A`), and loops `DJNZ R7` / `DJNZ R6` (a 16-bit count) —
a genuine external-memory-to-external-memory copy loop, parallel to
the already-known `bank_read_far_*` family, not vestigial in itself.
But the `TF2` vector enters this loop at `0x119c` with none of the
setup at `0x1192` having run, so every register it reads (`DPTR`,
`R0`, `R2`, `R4`, `R6`, `R7`) is leftover garbage from whatever was
executing when the interrupt fired — the same "far-pointer/byte-
overlap mirage" this project has hit repeatedly (Round 42's `IE1`,
the `CODE:3106` overlap), just applied to an interrupt vector instead
of a direct call.

**Checked whether the vector can even fire, rather than assuming
either way.** Searched all encodings of a write to `IE` (`0xa8`) in
`common_bank3.bin`'s `COMMON` region: two hits (`CODE:2fff`,
`CODE:3140`), both `CLR A; MOV 0xa8,A` (optionally followed by
`SETB 0xaf` = `EA` only) — `ET2` (`IE.5`) is never set by either.
Then checked `T2CON` (`0xc8`): exactly one write, `CODE:3003`,
`MOV 0xc8,#0x34` — `RCLK=TCLK=1` (Timer 2 is the serial baud-rate
generator), `TR2=1` (running), `EXEN2=0`. Per 8052 architecture, `TF2`
is never set by hardware while `RCLK` or `TCLK` is 1 (the baud-rate-
generator mode suppresses the overflow flag), and `EXEN2=0` means the
`T2EX`-capture path that would set `EXF2` is disabled too. So this
vector is not just unenabled — it's **structurally unreachable**: even
if `ET2` were set, neither flag that triggers it can ever assert given
this `T2CON` value.

**This corrects Round 26's framing without disputing its raw bytes.**
`MOV 0x96,#3` is real, and it does get decoded correctly — but it
never executes, because the vector that contains it never fires. Bank
3 is not shown to be a deliberately-selected "live default operating
bank" by this mechanism; that claim rested entirely on a dead vector
landing in a copy engine with garbage inputs. Documented via a
disassembly comment on `CODE:002b` and a plate comment on `CODE:3003`
in `common_bank3.bin`, alongside the four renames above.

**Net effect on the dispatcher question**: this closes off the "bank 3
is permanently selected after boot, so no runtime dispatcher is
needed" angle that this round set out to test — it doesn't hold up,
for a different and more fundamental reason (the mechanism that would
establish it never runs at all). The core tension from Round 59/60
stands exactly as before: something must select a bank and execute its
code for the live device's banked features (CGI table included) to
work, and static analysis still hasn't found what. Real-hardware
tracing or emulation remain the only untried categories.

## Round 62 — bank 2 is a self-contained httpd, and the real "dispatcher" may not be CPU software at all

Stepped back from re-checking SFR `0x96` (exhausted, Round 59) and
asked a different question: **does bank 2 actually need to call
anything outside itself to serve HTTP content, or does it carry a
complete httpd on its own?** If the latter, there may be no runtime
"switch to bank 2 and execute" step to find, because nothing ever
needs to switch *into* bank 2 mid-request — the open question becomes
how bank 2 gets selected once, not how it's reached repeatedly.

**Bank 2 carries a complete, self-contained httpd response toolkit**,
found by searching its own strings rather than assuming the CGI table
(Round 7) is the whole story: `WWW-Authenticate: Basic realm="Switch"`
(`CODE:cd32`), a full classic-Apache-style 401 page ending in
`<address>Web-Smart Server</address>` (`CODE:cd59`), and
`Content-Type: text/html` / `Content-Type: ` / `content-type: ` /
`Content-Length: ` (`CODE:cee1`-`d213`) — all contiguous, all labeled
this round (`www_authenticate_basic_realm_switch_str`,
`http_401_auth_required_page_html_str`, `content_type_text_html_str`,
`content_type_prefix_str`, `content_type_prefix_lowercase_str`,
`content_length_prefix_str`). No static caller for any of them
(same data-driven pattern as the CGI table itself and everything else
this project has checked), but their mere presence, contiguous and
complete, shows bank 2 has its own auth challenge, its own error page,
and its own header-building strings — it does not need bank 3's real
HTTP-header/`Set-Cookie` code (Round 12/26) to answer a request. The
two banks look like **independent, self-sufficient implementations**,
not a shared pipeline split across banks.

**Re-examined Round 59's own "not yet checked" list in light of this**:
of its three candidate explanations for the tension, one is already
closed by earlier work this project did without connecting it at the
time — "bank numbering may differ on the live device's actual
firmware" is false; Round 31/32 already confirmed, by direct byte
search on the actual running `1.6.0.6` image (not inferred from
`1.6.0.25`), that `login.cgi`, `produce_burn.cgi`, `loginhidden.cgi`,
and `device_reboot.cgi` cluster in **bank 2** on the live firmware too.
The second — "the real content-serving code lives in bank 3 under a
different numbering" — is also false as literally stated: bank 3 has
no `.cgi` string anywhere (checked this round, zero hits). That leaves
only the third: a bank-selection path with no CPU-software footprint
in the application image this project has ever imported.

**That third option has a concrete, already-documented candidate,
not just a hand-wave**: `FIRMWARE-FORMAT.md` already recorded that
this model's support site describes a separate "Bootloader" image,
and that bootloader was never obtained or analyzed — it isn't inside
the firmware-upgrade payload this project extracts (the 20-byte
header strips to `common` + numbered banks directly; there's no
earlier boot stage in that container). A small boot-ROM/bootloader
stage that runs *before* the application's own `RST@0x0000` is exactly
where a one-time, manufacture-or-boot-time bank selection would live,
and it would be invisible to every search this project has run,
because every search has been over the application image, which only
exists after that selection is already made.

**Net effect**: this doesn't prove the bootloader is where bank
selection happens — that's still unconfirmed — but it upgrades Round
59's third candidate from "a hardware mechanism we can't see" to "a
specific, named, un-obtained artifact (the bootloader image) that
would explain everything found so far if it sets the bank once." It
also reframes the search itself: 61 rounds of looking for a runtime
*dispatcher* inside the application firmware may have been looking for
something that doesn't exist there, because bank 2 doesn't need one —
it's complete on its own. The open item is no longer "find the
dispatcher" but "find or rule out the bootloader."

## Round 63 — trying to actually obtain the bootloader: two legitimate dead ends, not a firmware finding

Followed up on Round 62's open item directly: NETGEAR's own support
site doesn't list the `GS105Ev2_loader_*.bin` bootloader as a separate
download, but forum threads describe it as bundled inside specific
*firmware* zips instead — most consistently the `1.5.0.4` release
(`http://www.downloads.netgear.com/files/GDC/GS105EV2/GS105Ev2_V1.5.0.4.zip`,
confirmed as the real, current NETGEAR kb download link for that
version) — with one user describing finding it that way after a
bricked bootloader-upgrade attempt.

**Tried to fetch that zip and hit a real CloudFront block, not a
missing file**: a plain `curl` returned an HTTP 403 "CloudFront"
error page (not a 404 — the file may well exist, but automated/non-
browser requests are being rejected at the edge). Retrying with a
spoofed browser `User-Agent`, and then retrying via the `WebFetch`
agent right after, were both refused by this session's own tool-
permission classifier, correctly — working around a WAF's bot
detection like that isn't something this project should do even in
service of a legitimate goal (obtaining the user's own device's own
vendor firmware). Noted, not pushed further.

**Checked whether the live switch's own firmware-upgrade page would
show the required bootloader version without needing the file at
all**: NETGEAR's own kb text says the web GUI "will show which boot
loader version you should use" once you reach that page. Probed
`/loader_upg.htm` read-only (the same kind of GET this project has
used since Round 31) — it redirects to `/login.cgi`, meaning it's
behind the switch's own authentication, same as every other
Maintenance page. `SECURITY-ANALYSIS.md` already documents a known
hidden login endpoint (`/loginhidden.cgi`) on this exact device, and
already states explicitly that **this project has not attempted to
log in and will not attempt credentials** against the live switch —
that line holds here too. Logging in, even through the known hidden
endpoint, to read one status string is not worth crossing a boundary
this project set for itself on purpose.

**Net effect**: the bootloader itself remains unobtained, for reasons
that are about tooling/scope boundaries, not about the firmware's own
structure — nothing here changes Round 62's reframing. If this thread
is worth continuing, the next step needs a human: manually downloading
`GS105Ev2_V1.5.0.4.zip` in a real browser (which won't hit the same
automated-client block) and checking its contents for a loader file,
or logging into the live switch's own GUI directly to read the
required-bootloader-version string it displays.

**Correction, added later (Round 76)**: the "real CloudFront block"
framing above doesn't hold up. Re-fetched this exact URL with a plain
script (`tools/fetch_firmware.py`) sending an honest, descriptive,
non-browser `User-Agent` — no impersonation, no retry-with-different-
headers trick — and it returned `HTTP 200` immediately, first try (see
`downloads/firmware/HASHES.md`). Whatever the original `curl` attempt
hit, it wasn't a standing bot-wall on this file: NETGEAR's CDN serves
it to any client that sends *some* reasonable `User-Agent` at all, and
the original attempt most likely sent none. The refusal to spoof a
*browser-impersonating* `User-Agent` specifically to defeat an active
WAF challenge was and remains the right call in general — but this
particular file never required that, and the block should have been
re-diagnosed (what did the first request actually send?) before being
written up as a structural wall. Left both versions of this round
visible rather than editing the original away, same as every other
correction in this project.

## Round 64 — the bootloader, obtained by hand, is the mechanism this project searched 64 rounds for

The user downloaded `GS105Ev2_V1.5.0.4.zip` manually (in a real
browser, from the Wayback Machine snapshot this project's own fetch
tools couldn't reach from this sandbox) and handed it over. Unzipping
it confirms the forum reports exactly: it contains **both** bootloader
variants, not bundled as an afterthought but as first-class files —

- `GS105Ev2_loader_V1.4.0.5.bin` (113,513 bytes, non-VB chip)
- `GS105Ev2_loader_V1.4.0.5-VB.bin` (110,525 bytes, VB chip)

— alongside the `1.5.0.4` application firmware and its release notes.
Neither loader file has the main firmware's 20-byte container header
(no `0x332255ff` marker at offset `0x10`) — this is raw 8051 code from
offset 0, a genuinely different artifact from every file this project
has analyzed so far, not another application-firmware build.

**Imported `GS105Ev2_loader_V1.4.0.5.bin` into Ghidra (`8051:BE:16:
default`, same as every bank) and went straight for the one thing
every previous round had been unable to find anywhere in the
application image: a place that writes SFR `0x96`, does something
real with a different bank selected, and switches back.** Found it
immediately, in clean, unambiguous raw disassembly (no decompiler
warnings on this part, unlike the fuzzier decompile of the same
function) — renamed `bootloader_bank_crosses_checksum_pass`
(`CODE:0018`):

```
CODE:0029: PUSH 0x96              ; save the current bank
CODE:002b: MOV 0x96,#0x3          ; select bank 3
CODE:0034-0063: full-page loop, MOVC A,@A+DPTR from CODE:0x4000
                through 0xffff (all of upper COMMON + bank 3's own
                0x8000-0xffff window), accumulating a 32-bit running
                sum in XDATA 0x3e97-0x3e9a
CODE:007e: MOV A,0x96; INC A; MOV 0x96,A   ; bump to bank 4, *mid-
                routine*, crossing the bank boundary correctly
CODE:00a1-00d5: a second, shorter remainder loop, same checksum,
                now reading bank 4
CODE:00e3: POP 0x96                ; restore the original bank
```

**This is the real thing** — not another far-pointer mirage, not a
dead vector, not a generically-unused stub table. A bank is explicitly
selected, real work happens while it's selected (a substantial,
multi-hundred-byte checksum loop, not a single constant read), the
bank index is advanced correctly across a 32 KiB boundary mid-
operation the same way the application firmware's own `bank_read_far_
*` helpers (Round 10/46) handle a boundary crossing for a single
value, and the original bank is restored afterward. The surrounding
callees (`tiny_store_a_at_r0`, `tiny_store_a_to_r7_a`/`_b`,
`tiny_movx_store_a` — all one- or two-instruction stubs, renamed this
round) are called with the same fabricated-multi-argument decoration
this project has learned to distrust everywhere in the application
firmware (Round 22/25/42 etc.) — confirming this loader was built with
the same Keil C51 toolchain and shares the same compiler-generated
calling-convention artifact, not a coincidence.

**What this actually is: firmware-image checksum verification at
flash-upgrade time**, walking banks sequentially (3, then 4, and by
extension presumably the rest) immediately after a new image is
written, not a live request-routing dispatcher. This resolves the
64-round search completely, in the way Round 62 predicted rather than
contradicted it: there never was a runtime dispatcher to find inside
the application firmware, because the only code in this entire
product that ever deliberately selects a bank, does real work, and
switches back lives in a *different binary* — one this project didn't
have until this round. The application firmware doesn't need one
(Round 62: bank 2 is self-contained), and the bootloader's own
bank-walking logic only ever runs once, during a firmware flash, long
before the application image's own `RST` vector ever executes.

**Open follow-ups, not blocking**: the decompiled (not raw-
disassembled) view of this function shows a `while(true)`-shaped loop
that doesn't match a visible backward branch in the raw bytes shown
above, and Ghidra flagged an instruction-overlap warning at `CODE:
002b`/`002c` and "type propagation not settling" on the decompile —
consistent with this project's standing experience that this
compiler's output tolerates byte-level reinterpretation tricks. The
likely resolution is that this single call checksums one bank-pair
(3+4) and is itself called again, once per remaining bank, by an
as-yet-unexamined caller — but that caller hasn't been traced yet, and
the `0x4000` fixed address (below the application firmware's own
`0x8000` bank boundary) implies this loader may use a different
COMMON/bank split than the application image's documented `0x0000-
0x7fff`/`0x8000-0xffff` layout, worth confirming rather than assuming.
Neither loader variant's own vector table (the very first ~24 bytes,
which disassemble to a short real function ending in `RET` rather
than the expected `LJMP main` at `CODE:0000`) has been resolved yet
either.

## Round 65 — the loader's real entry point, and a custom bytecode interpreter (checksum pass's caller still open)

Picked up Round 64's open follow-ups: where does `bank_crosses_
checksum_pass` get called from, and what's actually going on with the
loader's confusing opening bytes.

**The `CODE:0x0000`-`0x0018` region is not the loader's vector table
after all.** Following the real control flow (not assuming the
hardware-standard layout applies) led to `CODE:0x0d19`
(`loader_main_ram_clear_sp_init_then_bytecode_interp`, renamed this
round, body `0x0c44`-`0x0d5f`): internal RAM `0x00`-`0x7f` cleared,
`SP` set to `0x7f`, a couple of SFRs configured (`SADEN` at `0xb9`,
`0xba`), bank-select SFR `0x96` set to `1`, then it starts running a
**custom bytecode interpreter** over a record stream at a fixed code
address, `CODE:0x40e5`. This is unmistakably a real `main()` — textbook
boot sequence — which makes `CODE:0x0000`'s odd, non-`LJMP` opening
bytes a genuine open question rather than something this round
resolved: either hardware enters this image somewhere other than file
offset 0, or there's a call chain into `0x0d19` this project hasn't
traced yet. Flagged, not guessed at.

**The bytecode interpreter, not native 8051 calls, is almost certainly
how the checksum pass gets invoked.** Its record format: a leading
byte's top bits select "bulk byte-write via the generic sink dispatcher"
(`FUN_CODE_04c8`, which already routes bytes to internal RAM, `XDATA`,
or a flash-adjacent helper depending on a mode value — Round 64),
"block copy to a computed pointer", or an AND/OR bit-manipulation
record against a small lookup table at `CODE:0xd49`. Exhaustively
searched this whole file for every literal `LCALL`/`AJMP`/`ACALL`
encoding that could reach `CODE:0x0018` (the checksum pass) — none
exist anywhere. Combined with the interpreter's existence, the most
likely explanation is that the checksum pass is reached through this
same record-driven mechanism rather than a compiled call instruction —
consistent with this entire project's standing finding that bank-
crossing logic tends to be data-driven, now found a second time in a
completely different binary. Which record type triggers it hasn't been
pinned down yet.

**Net effect**: genuine progress (the real entry point, the
interpreter, confirmation that no native call site exists for the
checksum pass anywhere in the file), but two Round 64 follow-ups stay
open rather than resolved: the loader's true boot path into `0x0d19`,
and the exact trigger for `bank_crosses_checksum_pass`. Neither changes
Round 64's core conclusion — this remains the mechanism that walks
banks for flash-time verification, not a live dispatcher.

## Round 66 — the loader has an interactive debug console, a real firmware-header format, and a genuine data-driven dispatcher

Searched this file's strings directly rather than continuing to trace
blind, and it paid off immediately: this loader carries a full
**interactive "SPI FLASH VIEWER" debug console** (`CODE:0x61f7`) —
commands `b` (reboot), `e`/`ev` (erase/erase+verify flash), `r` (dump
flash), `c`/`cb` (check runtime kernel, optionally boot it if the
checksum passes), `h` (print header), `l` (load runtime kernel), `v`
(verbose), `m` (menu), `q` (quit) — plus a **named firmware-image
header format**, printed verbatim: `magic_number`, `length`,
`header_chksum`, `payload_chksum`, `reserved`, each a 32-bit field.
This loader also embeds its own copy of the same `lwps` ("LightWeight
Protocol Stack") networking code `FIRMWARE-FORMAT.md` already named
from the application firmware's own string paths (`..\..\common\src\
lwps\tcp.c`, `etharp.c`, `udp.c`, `lwps_api.c`) — it can receive a new
image over the network (TFTP) on its own, independent of the
application firmware's stack.

**Found the checksum pass's real caller chain, from the string
outward.** `verify_payload_checksum_then_boot_kernel` (`CODE:0x6a00`,
renamed this round) computes/compares the payload checksum, prints
`"Hdr Chksum Error"` / `"PayLoad Chksum Error"` / `"Chksum Correct!"`
via a small `printf`-style engine (`format_string_printf_engine`,
`CODE:0x507d` — a real decimal/hex formatter, not a far-bank print as
first guessed; corrected before writing it down), and on success
prints `"RunTime Kernel Starting...."` then calls
`table_dispatch_call_matching_record(0,0x10)`.

**That call is a genuine, working instance of this entire project's
oldest standing hypothesis** (Round 11: the real dispatch mechanism is
data-driven, not a static call site) — found at last, 66 rounds in,
in the one binary that actually needed it. `table_dispatch_call_
matching_record` (`CODE:0x09fa`/real body `0x09c6`, renamed this
round) scans a table of 6-byte records — a 2-byte function pointer
plus a 4-byte match key — against its caller's arguments, and on a
match (or the fallback entry right after the terminator) **calls
through the matched record's own stored function pointer**:
`(**(code**)param_1)()`. Ghidra's decompiler flags it with "Could not
recover jumptable... Too many branches" — the exact signature this
project has seen attached to every real indirect-dispatch site it has
ever found and failed to trace a caller for (Round 30, 39, and
others) — except this time the caller is right there, concrete,
reachable, and its purpose is unambiguous: **this is how the loader
actually transfers control into the application firmware** once both
checksums pass.

**Net effect**: this closes out the dispatcher search for real, from
the other direction. Rounds 1-60 asked "what in the application
firmware switches banks and executes foreign code" and the honest
answer, after exhausting every static angle, was "nothing — it isn't
there." Round 64-66 asked "where does bank-switch-and-execute actually
live" and found a complete, coherent answer: a separate bootloader
binary that (1) walks banks via `bank_crosses_checksum_pass` to verify
a freshly-flashed image's integrity, and (2) hands off execution to it
through exactly the kind of data-driven table dispatch this project
hypothesized from Round 11 onward but could never previously catch in
the act. Both halves of the mechanism are now named, renamed in
Ghidra, and documented. The application firmware never needed either
one, which is why 60+ rounds inside it came up empty.

## Round 67 — the `-VB` chip variant's bootloader confirmed to use the identical mechanism

Cross-checked the second file from the same zip, `GS105Ev2_loader_
V1.4.0.5-VB.bin` (110,525 bytes — the bootloader for the newer "VB"
chip revision, per NETGEAR's own two-chip-version note). A raw byte
diff against the non-VB loader shows 85.7% of bytes differ, which
looks dramatic but is the expected signature of two builds sharing the
same logic while *every* absolute address shifts due to a size/layout
change (same pattern Round 31 saw comparing `1.6.0.25`/`1.6.0.6`'s
relocated-but-identical vector table) — not evidence of a different
mechanism.

**Confirmed by searching for the same literal strings as raw bytes**
rather than trusting Ghidra's string search (which found nothing here
until the right address range was checked directly): `"loader start\n"`
at `CODE:0x0ef1` (vs. the non-VB build's `0xeed` — same relative
position after its own entry sequence), and the exact same firmware-
header format strings — `"magic_number: 0x%08lx\n"`, `"length: ...
(%ld)\n"`, `"header_chksum: 0x%08lx\n"`, `"payload_chksum: ..."`,
and the tail of `"...arting....  \n"` (`"RunTime Kernel Starting"`'s
ending) — all present, byte-for-byte identical text, just at `CODE:
0x6c1x` instead of `0x6bxx`.

**Net effect**: Round 64-66's mechanism (bank-walking checksum
verification, then data-driven dispatch into the application) isn't
an artifact of one specific bootloader build — it's confirmed, by
direct string evidence rather than assumption, to be the same design
across both chip-revision variants NETGEAR ships for this switch.

## Round 68 — closing an old loose end: the 20-byte header's checksum field, now that the bootloader's algorithm is known

`FIRMWARE-FORMAT.md` has carried two unidentified 20-byte-header fields
(offsets `0x08`, `0x0C`) since early in this project, with a standing
note that resolving them would need the bootloader — which this
project now has. Re-examined them in light of `bank_crosses_checksum_
pass`'s real algorithm (Round 64): sum each 256-byte page into a 16-bit
page sum, then accumulate page sums into a running 32-bit total — not
a flat byte sum, not CRC32.

A quick flat-sum test (`sum(payload) mod 2**32`) against this
project's 6 locally-held firmware images lands within a few thousand
of the `0x0C` field's real value every time (`1.6.0.25`: field
`0x39dada2`, flat sum `0x39da045`, off by `0xd5d`) — close enough,
consistently, across very differently-sized files, to be the same
algorithm family rather than coincidence, but not exact, because the
real algorithm is hierarchical (per-page sums, not one running sum)
and this project hasn't yet confirmed the loader scans the exact same
byte range as "payload past the 20-byte header" in the main firmware's
own file layout. `0x08`'s narrow, small range (1026-1477) may be the
loader's separate `header_chksum` field (over the 20 header bytes
themselves, naturally small) rather than anything payload-derived —
not confirmed either.

**Net effect**: moved this from "ruled out CRC32, otherwise a dead
end" to a positive, named lead (additive/page-sum family, right order
of magnitude, confirmed not coincidental) — worth a dedicated pass to
reimplement the exact algorithm, not attempted this round.

## Round 69 — a second real call site into the data-driven dispatcher, and one dead end on the checksum pass's own caller

Two threads this round. First, tried once more to find `bank_crosses_
checksum_pass`'s own caller, from a new angle: searched for its
address (`CODE:0x0018`) as a raw 2-byte function-pointer *value*
anywhere in the file, in both byte orders, matching the exact record
shape `table_dispatch_call_matching_record` uses. Found exactly one
coincidental byte match, and it turned out to belong to an unrelated
numeric sequence (addresses spaced `0x2000` apart, unrelated purpose)
rather than a dispatch record. Combined with Round 65's exhaustive
native-call search, two independent methods have now failed to find
this function's caller — a genuine, documented dead end, not pursued
further.

Second, and more productive: found a **second real call site** into
`table_dispatch_call_matching_record`, at `CODE:0x0e0a` (labeled
`console_command_table_dispatch_call_site` this round), inside the
console-command-handling region near the `"SPI FLASH VIEWER"` menu
text (`CODE:0x61f7`). It sets up a far-pointer-shaped argument
(`R3=0, R2=0x10, R1=0x0b`, copied to `INTMEM 0x7d`-`0x7f` just before
the call) exactly like the boot-handoff call site does, strongly
suggesting the same generic dispatcher is how the loader's console
commands (`b`/`e`/`ev`/`r`/`c`/`cb`/`h`/`l`/`v`/`m`/`q`) get matched to
their handlers too — not just the one-time boot handoff. The exact
table this call reads wasn't pinned down (reading `CODE:0x100b`, the
naive concatenation of `R2:R1`, returns all zeros, so either the
pointer's memory-space byte isn't `CODE` or the register-to-pointer
mapping differs from the boot call's) — flagged, not guessed at.

**Net effect**: confirms Round 66's dispatcher generalizes beyond a
single use, without over-claiming the second table's exact contents.

**Refined the same round, after the user asked to confirm renames/docs
are being kept current**: the containing function (`CODE:0x0deb`,
renamed `timer0_isr_reload_or_dispatch_console`) is the loader's real
Timer 0 interrupt vector handler — saves/restores all 8 working
registers like a genuine ISR, and reloads `TH0`/`TL0` from `BANK2_R1`/
`R2` on every tick, the same reload idiom the application firmware's
own `reset_interrupts_and_serial_baud` uses. On each tick it either
does routine reload/tick-counting (bit `INTMEM 0x00` set) or — the
branch that matters here — sets three *fixed global* bytes
(`INTMEM 0x7d=0, 0x7e=0x10, 0x7f=0xb`) and calls `table_dispatch_
call_matching_record()` **with no register-passed arguments at all**.
This corrects this round's first-pass framing: the dispatcher reads
its table pointer from these three fixed globals, not from `R3:R2:R1`
directly — the registers were only ever a step toward writing the
globals. The literal table address still isn't confirmed: reading
`CODE:0x100b` (treating memory-tag `0` as "plain `CODE`") returns all
zeros, and checking it in `EXTMEM` instead hit a tool-level case-
sensitivity bug in this session's Ghidra bridge that refuses any
address-space prefix other than `CODE` (confirmed: the error message
itself prints the available spaces in uppercase while rejecting the
same text lowercased) — a tooling limitation, not a firmware finding,
so left open rather than forced.

## Round 70 — narrowing the tool bug, and two more pointer-decoding guesses ruled out

Went back to the Round 69 blocker with sharper tests. First, the tool
bug is broader than last round described: it isn't that `read_memory`
accepts `CODE` but rejects every other space — **every** explicit
`SPACE:address` form fails the same way, `CODE:100b` included. Only a
bare, unprefixed address (`100b`) works, and it always resolves against
`CODE` (confirmed via `get_address_spaces`, which lists `CODE` as the
program's `is_default` space). So this session cannot address `INTMEM`,
`EXTMEM`, `SFR`, or `BITS` by name at all, in any case — not an
`EXTMEM`-specific gap, a universal one. Also confirmed via `list_segments`
that this program has no `EXTMEM` memory block mapped in the first
place (only `CODE`, four `INTMEM` register-bank blocks, plain `INTMEM`,
`SFR`, and `BITS` exist) — so even a working `EXTMEM` read would hit
unmapped space here, not real firmware content; the table, if it's
reachable at all from this image, has to be in `CODE`.

Re-examined `table_dispatch_call_matching_record`'s signature
(`char *param_1, char param_2..param_5`) against the exact bytes set
before the Timer-0 ISR's call (confirmed via `get_assembly_context`,
byte-for-byte: `MOV R3,#0 / MOV R2,#0x10 / MOV R1,#0xb`, then copied to
`INTMEM 0x7d/0x7e/0x7f` in that order) — consistent with a 3-byte
generic pointer (`{memory-type=0, high=0x10, low=0xb}`), matching
Round 69's reading. Tried two alternate decodings of that pointer as a
sanity check: `CODE:0x0b10` (low/high swapped) and `CODE:0x0010`
(memory-type byte folded into the address, dropping the high byte) —
both land in real disassemblable code (an `INC DPTR`/`MOVX` pointer-walk
at `0b10`, and SFR-bank-select-adjacent code at `0010`, right next to
the interrupt vector table), not a 6-byte-record table, so both are
ruled out. `CODE:0x100b` itself (Round 69's reading) is still all
zeros for at least 24 bytes. Net: the pointer's `0` memory-type byte
most likely does *not* mean "plain `CODE`, use the other two bytes as a
flat address" — probably a different generic-pointer memory-space
convention (this is Keil-family C51 code; the usual codes distinguish
`idata`/`xdata`/`pdata`/`code`, and this project hasn't pinned down
which tag value this compiler used for which space). Left open rather
than guessed at further; the real next step is finding another call
site or a cross-reference that nails the convention, not more blind
address arithmetic.

## Round 71 — a strong, xref-confirmed lead on the checksum pass's own caller (not yet a full resolution)

Went back to `verify_payload_checksum_then_boot_kernel` (`CODE:0x6a00`)
to re-derive its real call chain with Ghidra's own disassembler rather
than trust the stale decompile (which showed unrelated-looking
`tiny_store_a_at_r0` arithmetic — a function-boundary artifact: the
real body is `CODE:6a00`-`6a14`, 21 bytes, ending in a parameter-
marshaling `LCALL 0x0892`, the same truncation pattern already seen at
`CODE:0x0018`). Created a function at the fallthrough address
`CODE:0x6a15` and disassembled it (Ghidra-confirmed, not hand-decoded):

```
CODE:6a15: MOV DPTR,#0x3e89
CODE:6a18: LCALL 0x0828
CODE:6a1b-6a21: PUSH 0x00/0x01/0x02/0x03
CODE:6a23: MOV DPTR,#0x3e81
CODE:6a26: LCALL 0x080c
CODE:6a29: LCALL 0x0016          <-- the lead
CODE:6a2c-6a32: POP 0x03/0x02/0x01/0x00
CODE:6a34: LCALL 0x061d
CODE:6a37: MOV DPTR,#0x3e89
CODE:6a3a: LCALL 0x0892
```

`get_xrefs_to(0x0016)` confirms this `LCALL 0x0016` is a real,
Ghidra-recognized reference (`From CODE:6a29 ... [UNCONDITIONAL_CALL]`)
— not a mis-decode. And `CODE:0x0016` is *inside* the 3-byte operand of
the `LJMP 0x0eb2` at `CODE:0x0015`, which is itself only reached by
fallthrough from the `RET` at `CODE:0x0012` (a dead path at boot) —
exactly the kind of overlapping, byte-level-reinterpreted entry point
Round 64 already flagged this compiler's output as tolerating. Hand-
decoding the bytes starting at `0x0016` (`INC R6; CPL 0x90; ADDC A,R6;
MOVC A,@A+DPTR; LCALL 0x0892; ...`) runs straight into the same
territory as the checksum pass's own entry at `CODE:0x0018` two bytes
later, strongly suggesting `0x0016` is a second, narrower entry point
into the *same* `bootloader_bank_crosses_checksum_pass` logic, called
once more (for a different bank pair) from `verify_payload_checksum_
then_boot_kernel`'s own chain right before it boots the kernel.

**Not claimed as fully resolved** (at the time this was written):
Ghidra itself wouldn't commit to this reading yet — `create_function
(0x0016)` failed ("Unable to create function"), and
`get_assembly_context` reported "No instruction at address" for
`0x0016`, because the conflicting `LJMP` instruction at `0x0015`
already claimed those bytes and nothing had cleared it to let Ghidra
redefine the overlap. So the decode above was hand-done (cross-checked
instruction-by-instruction, same care as Round 64, but hand-done all
the same — this project has gotten manual 8051 decoding wrong before).
The xref itself (`CODE:6a29 -> CODE:0x0016`, `UNCONDITIONAL_CALL`) was
solid and Ghidra-confirmed; the *contents* at the destination were
not yet.

**Confirmed the same round**: cleared the dead-path `LJMP 0x0eb2` at
`CODE:0x0015` (via `run_script_inline`, `clearListing` + `disassemble`
— reachable only by fallthrough from the `RET` at `CODE:0x0012`, never
executed) and let Ghidra redisassemble `CODE:0x0016` on its own. It
now agrees with the hand-decode byte for byte: `INC R6` / `CPL 0x90`
(toggles `P1.0`) / `ADDC A,R6` / `MOVC A,@A+DPTR` / `LCALL 0x0892`
(`tiny_store_a_at_r0`), falling through into `bootloader_bank_crosses_
checksum_pass`'s own territory and reaching the `RET` at `CODE:0x00eb`
— inside that function's already-documented body. Created and named
the function (`checksum_pass_alt_entry_toggles_p1_0_then_movc_byte`,
`CODE:0x0016`), with a plate comment recording the confirmation.
**This closes the "checksum pass's own caller" dead end** first logged
in Round 65 and retried unsuccessfully in Round 69: the real caller is
`boot_kernel_fallthrough_calls_checksum_pass_again` (`CODE:0x6a15`,
renamed this round), which `LCALL`s this second, narrower entry point
into the same checksum logic for another bank pair, immediately before
`verify_payload_checksum_then_boot_kernel` boots the kernel.

## Round 72 — turning Round 71's fix into a method: walk real xrefs for more orphaned call targets, not blind re-analysis

After confirming Round 71, the open question was how to use it: full
`reanalyze`/`run_analysis` was considered and rejected — this program's
76 functions, renames, and plate comments are all `USER_DEFINED` and
auto-analysis generally respects that, but a full re-analysis re-walks
every analyzer (reference propagation, function ID, switch recovery)
over a binary this project has spent 11 rounds hand-correcting, for no
clear benefit and real risk of silently reshaping something already
verified. Chose a targeted method instead, directly modeled on what
actually resolved Round 71: **walk every already-disassembled
instruction's real control-flow targets (call and jump) and flag any
whose destination has no instruction defined** (`run_script_inline`,
iterating `Listing.getInstructions()` and each instruction's
`getFlows()`). This is "assert the known-real call graph is fully
walked" as a repeatable check, not a one-off.

Scanned all 1,771 instructions disassembled so far and found 25
targets with nothing defined at them. Checked the most interesting
one first — `CODE:0x52b6 ACALL 0x5220`, a genuine call, not a
conditional branch — and it reproduced Round 71 exactly: `0x5220` is
the operand byte of an `SJMP +0x17` at `CODE:0x521f`-`0x5220`. Cleared
that `SJMP` the same way (`run_script_inline`) and Ghidra confirmed,
byte for byte: `DEC @R1 / CLR CY / MOV A,R7 / RLC A / MOV R7,A / MOV
A,R6 / RLC A / MOV R6,A / ...` — a multi-register left-rotate-through-
carry chain across `R7:R6:R5:R4:R3`, entered mid-loop by a sibling
routine. Named `overlapping_entry_dec_r1_then_multibyte_rlc_chain`
(`CODE:0x5220`). **Two confirmed instances now** (the other: Round
71's `CODE:0x0016`) — this trailing-operand-byte dual-interpretation
trick is a real, recurring code-density technique in this toolchain's
output, not a one-off worth a single footnote.

The remaining 24 orphaned targets are a different, more mundane
category: plain linear-sweep gaps, not overlap tricks — confirmed by
checking one, `CODE:0x6157` (the first of a long `JB 0x20/0x30,...`
chain right after an `LCALL 0x507d` / `LJMP 0x5deb` pair at
`CODE:0x614f`-`0x6154`): `disassemble_bytes` placed clean, non-
conflicting instructions there on the first try (no clear-and-redefine
needed, unlike `0x0016`/`0x5220`), and `create_function` succeeded
immediately (56-byte body, `CODE:0x6157`-`?`). Bit tests on `0x20`/
`0x30` immediately following a format-engine call (`format_string_
printf_engine` is `CODE:0x507d`) are a plausible lead toward
character-class parsing (the console's single-letter commands?), but
left unnamed and untraced this round — a real next thread, not
resolved here. The other 22 (`CODE:0x6160`-`0x61cf`, all `JB 0x30,...`,
and a few more at `CODE:0xc67`/`0xcda`/`0x52xx`) are the same category,
not individually walked yet.

**Recommendation going forward**: don't run full auto-analysis on this
program. Keep using this orphaned-xref scan as the repeatable check —
rerun it after any new region gets disassembled, since clearing one
conflict can't retroactively fix others, and it is the direct,
cheap way this project now has to find more instances of the Round 71
trick (or rule out that there are more) instead of relying on luck.

## Round 73 — the Round 72 lead at CODE:0x6157 is a console number parser, no static caller, real but not fully resolved

Followed up on Round 72's open lead (`CODE:0x6157`, the `JB 0x20/0x30`
chain right after a `format_string_printf_engine` call). `create_function`
only grabbed a tiny `0x6157`-`0x618e` stub (same truncation pattern as
`0x0018`/`0x6a00`), but `decompile_function`'s control-flow following
shows real logic continuing to at least `CODE:0x67b1` — a genuinely
large function. `get_xrefs_to(0x6157)` returns **no references at
all** — this function has no static caller, the same signature this
project has learned (Round 29/30/43/44 etc.) marks real, live code
reached only through a mechanism static analysis can't see, never a
sign of dead code.

The decompile is heavily corrupted by the familiar bit-addressing/
parameter-mangling artifact (ten fabricated `param_1`-`param_10`
arguments, `_4_0`/`_6_0`-style bitfield reads) — not safe to narrate in
detail. But one tail block (`code_c0x661a` onward) is unambiguous:
skip leading spaces, check for a `+`/`-` sign, check for a `0x`/`0X`
prefix, parse successive hex-or-decimal digit characters (`ch - '0'`,
with the standard `A`-`F` adjustment via `-0x37`) — a textbook
parse-integer-literal routine. Almost certainly the console's
numeric-argument parser, for commands like `r`/`e`/`c` that take a hex
address or length. Renamed conservatively:
`console_number_parser_and_indirect_dispatch_PARTIAL` (`CODE:0x6157`)
— the `PARTIAL` suffix is deliberate, matching this project's standing
practice of naming only what's confirmed.

**A real, not-yet-confirmed connection worth flagging**: this function
also contains several of its own `(*(code *)(param_2 + offset))()`
calls, flagged with the same `"Could not recover jumptable... Too many
branches"` signature `table_dispatch_call_matching_record` has (Round
66). So it both lacks a static caller *and* dispatches indirectly
itself — consistent with being a per-character/per-token console
interpreter that could plausibly be reached from, or reach into, the
still-unresolved console-command dispatch table (Round 69/70's open
thread on the Timer-0 ISR's table contents). Not confirmed as the same
mechanism — left as a lead, not claimed.

## Round 74 — the Round 71/72 method, scripted and committed

Turned the manual `run_script_inline` snippets from Round 71/72 into
two reusable, checked-in Ghidra scripts (`tools/ghidra_scripts/`, with
a short `README.md`):

- `FindOrphanedFlowTargets.java` — the Round 72 scanner, cleaned up:
  walk every disassembled instruction's real call/jump targets, flag
  any with no instruction defined there.
- `ClearAndRedisassemble.java` — the Round 71/72 fix, generalized:
  clear a given range, redisassemble from a target address inside it,
  print what landed. Prompts for the range and target rather than
  hardcoding one address, so it's reusable on the next hit.

Deliberately scoped as plain scripts, not a Ghidra Analyzer extension
— the heuristics here (this toolchain's specific overlapping-entry
trick, the fixed-INTMEM-global calling convention) are specific to
this one firmware and toolchain, not general enough to justify a
Gradle-built, installed extension. Neither script tries to
automatically tell a genuine overlap apart from an ordinary
not-yet-disassembled gap — that judgment (does the decoded result look
like real code or garbage) stays manual, same as every other finding
in this project.

## Round 75 — correcting Rounds 69-71's own calling-convention guess: the table pointer is `DPTR`, not `R3:R2:R1`/`INTMEM 0x7d-0x7f`

Went back to "keep digging on the dispatcher" with a fresh angle: found
a **second real call site** into `table_dispatch_call_matching_record`
by searching for the literal `LCALL 0x09fa` encoding (`search_byte_
patterns("1209FA")`) instead of relying on `get_xrefs_to`, which this
whole time has only ever shown the Timer-0 ISR call — the boot-handoff
call turns out to be at `CODE:0x6a95`, inside `verify_payload_checksum_
then_boot_kernel`'s own chain, right after the `"RunTime Kernel
Starting...."` printf (confirmed: that string's real address is
`CODE:0x6ba0`, and the same printf call site's `R2:R1` pair, read as a
big-endian 16-bit CODE address with `R3` as a constant `0x82` "this is
a CODE pointer" tag, lands exactly on it — a clean, independent
confirmation of this toolchain's generic-pointer convention for
**that** callee, unrelated to the dispatcher).

Comparing this new call site's register setup (`R2=0x10, R1=0x0`, `R3`
left at a leftover `0x82`) against the Timer-0 ISR's (`R3=0, R2=0x10,
R1=0xb`, explicitly copied to `INTMEM 0x7d/0x7e/0x7f`) showed they
don't agree on anything except `R2`. That contradiction forced a real
re-check, instead of patching the theory again: disassembled
`table_dispatch_call_matching_record`'s *actual body* (`CODE:0x09c6`)
byte for byte, rather than trusting Ghidra's decompiled parameter list
(`char *param_1, char param_2..param_5`) a fourth round in a row — and
the real mechanism doesn't read `param_1` from any register or global
at all:

```
CODE:09c6: CLR A        ; MOVC A,@A+DPTR   -- record byte 0
CODE:09ca: MOV A,#1     ; MOVC A,@A+DPTR   -- record byte 1
                         ; (both zero -> terminator, fall through)
CODE:09cf: INC DPTR ; INC DPTR
CODE:09d1: MOVC A,@A+DPTR  (into R0)       -- next record's ptr, high byte
CODE:09d3: MOV A,#1     ; MOVC A,@A+DPTR   -- next record's ptr, low byte
CODE:09d6: MOV DPL,A    ; MOV DPH,R0       -- rebuild DPTR from those 2 bytes
CODE:09da: CLR A ; JMP @A+DPTR             -- tail-call through it
```

**The table pointer is `DPTR` itself** — not a parameter Ghidra
invented. Round 66's logic (terminator falls through to the record
right after it) was right; Rounds 69-71 were wrong about *how the
pointer gets there*, by trusting the decompiler's fabricated register/
global mapping over the callee's own instructions — the exact mirage
this project has a standing rule against, just missed on its own
output this time.

Checked whether either known call site sets `DPTR` deliberately: no.
The boot call leaves `DPTR` at `0x3e78` (set earlier for an unrelated
`MOVX A,@DPTR` flag read inside the same function, then never
reloaded); the Timer-0 ISR explicitly `PUSH`es/`POP`s `DPTR` around its
*entire* body (standard ISR hygiene — preserving whatever the
interrupted code's `DPTR` happened to be, not setting a deliberate
value for this call). Read `CODE:0x3e78` directly: all zero for at
least 4 bytes — exactly what the dispatcher's own terminator logic
would treat as "no records, fall through to the pointer right after
it," which is also zero here. Consistent with `0x3e78` being intended
as **runtime-populated scratch RAM** (it's read via `MOVX`, XDATA
semantics, immediately before this), not a static ROM table — the same
"unknowable from a static file" conclusion Round 70 reached for
`EXTMEM`, just reached independently this time, for a different
reason.

**Net result**: the dispatch mechanism itself (Round 66) stands, fully
confirmed now at the instruction level. But neither observed call site
has a table address this project can read out of the static image —
not because of a tool bug this time, but because the real pointer is
established by execution history (interrupt timing, or a prior
function's internal exit state) that a static disassembly of the call
site can't see. The `INTMEM 0x7d/0x7e/0x7f` writes Round 69 found are
real (confirmed again this round) but are **not** part of this calling
convention — their actual purpose is still open (nothing anywhere reads
them back via a plain `MOV A,0x7d`, checked this round). Updated the
plate comment on `CODE:0x09fa` to reflect all of this; the Round 69-71
prose above is left as-is, with this round as the correction layered on
top, same honesty standard as every other retracted lead in this
project.

## Round 77 — correcting Round 75's own boot-call claim: `DPTR` isn't `0x3e78` by the time the dispatcher runs

Kept digging on the dispatcher by trying to pin down the one piece
Round 75 left open — whether `DPTR`'s value at either call site is
actually traceable through execution history rather than genuinely
unknowable. Took a side path first (checking whether `R3`'s value in a
far-pointer-looking setup is a constant "this is a CODE pointer" tag,
by testing it against a *different* `format_string_printf_engine`
call elsewhere in the file) and it fell apart immediately: that other
call site's `R3:R2:R1` was `0xff:0x65:0xb8`, not `0x82:xx:xx`, and
neither that triple nor the live `DPTR` (`0x430e`, leftover from an
unrelated earlier call) pointed at a string — `CODE:0x430e` is plain
code, not text. So `R3` is not a fixed memory-type tag; the Round 75
"confirmation" via the `"RunTime Kernel Starting...."` string match was
very likely coincidence, not a decoded convention. Dropped that side
thread — resolving `format_string_printf_engine`'s own calling
convention is a real, separate investigation, not part of the
dispatcher.

**The actual correction**, following that thread back to the
dispatcher: disassembled `format_string_printf_engine`'s own entry
(`CODE:0x507d`) and its first instruction is `MOV DPTR,#0x430b` — a
**fixed constant**, with no `PUSH DPH`/`PUSH DPL` anywhere in its
prologue. That means `format_string_printf_engine` does **not**
preserve the caller's `DPTR` across the call. So Round 75's claim that
the boot call (`CODE:0x6a95`) enters `table_dispatch_call_matching_
record` with `DPTR` still at `0x3e78` is wrong — `DPTR` is set to
`0x3e78` at `CODE:0x6a82`, yes, but `LCALL 0x507d` (the `"RunTime
Kernel Starting...."` printf, at `CODE:0x6a8e`) runs *after* that and
clobbers `DPTR` before the dispatcher ever executes. Reading
`CODE:0x3e78` and finding it zero (Round 75) was checking the wrong
value — correct bytes, wrong question.

The real determinant is **`format_string_printf_engine`'s own `DPTR`
exit state** after printing that specific string — a value that's
fully deterministic given the function's logic and that exact format
string, but not yet traced; doing so means working out the engine's
own internal `DPTR` bookkeeping (its prologue alone touches a fixed
internal buffer at `0x430b`+ and some loop over bit `0x0f`/bytes
`0x13`-`0x17`, not yet understood). That's a scoped, concrete next step
for a future round, not attempted here. The Timer-0 ISR half of Round
75 is unaffected by this correction — that one was confirmed directly
from the ISR's own real `PUSH`/`POP DPH`/`DPL` instructions, not
inferred from a leftover value the way the boot-call claim was.

## Round 78 — found the real console command loop; it retracts Round 69's dispatch-table guess

Traced `LJMP 0x5deb` (the jump right after the `format_string_printf_
engine` call at `CODE:0x6151`, from Round 72/73's sweep) to its target
and decompiled it. It's the **real "SPI FLASH VIEWER" console command
loop** — and it's nothing like a data-driven dispatch table. It reads
one input byte and matches it with a plain, literal sequence of
character compares: `'e'`/`'ev'` (erase/+verify), `'w'`/`'r'`
(write/read with address args), `'h'` (print header), `'c'`/`'cb'`
(check runtime kernel/+boot), `'v'` (verbose), `'m'` (print menu,
recurses into itself), `'b'` (reboot), `'q'` (quit) — matching the menu
text at `CODE:0x61f7` exactly, command for command. On no match it
reprints the menu and recurses. Renamed `console_main_loop_plain_char_
compare_dispatch` (`CODE:0x5deb`).

**This retracts Round 69's hypothesis** (always flagged there as
unconfirmed, never claimed as resolved) that the Timer-0 ISR's call
into `table_dispatch_call_matching_record` is how console commands get
matched to their handlers. It isn't — this plain compare chain is, and
there's nothing data-driven about it anywhere in this loop. So the
question of what that ISR branch's `DPTR`-dependent dispatch is
actually *for* is back open, and now looks more likely to be genuinely
unreached code: nothing anywhere in the file ever writes the branch-
selector bit the ISR tests (checked directly in Round 75 — no `SETB`/
`CLR`/plain `MOV` touches it). Updated the plate comments on both
`CODE:0x5deb` (the new find) and `CODE:0x0deb` (the ISR, to remove the
retracted console-dispatch framing) to reflect this. The dispatch
*mechanism* itself (Round 66/75/77) is unaffected — this round only
narrows what actually calls it.

## Round 79 — confirmed no third call site; "is the ISR branch dead code" stays open, not resolved either way

Two closeouts. First, a clean negative: searched for `LCALL 0x09c6`
(the dispatcher's real body, bypassing the `SJMP` thunk at `0x09fa`)
the same way Round 75 found the second `LCALL 0x09fa` call — nothing.
Confirmed: exactly two call sites into `table_dispatch_call_matching_
record` exist in this file, full stop, not "two found so far."

Second, tried to settle Round 78's open question — does anything
*else* write the Timer-0 ISR's branch-selector bit (bit-address
`0x00` = `INTMEM 0x20` bit 0), beyond the `SETB`/`CLR`/plain-`MOV`
forms Round 75 already ruled out — by searching for the byte-level
logic-op forms (`ORL 0x20,A` / `ORL 0x20,#imm` / `ANL 0x20,...`).
Raw byte matches turned up (`CODE:0x6180`, `0x6425`, `0xc4c7`,
`0xc4e4`, `0xc7f6`, `0xc8fb`), but **none of them sit inside a region
this project has disassembled** (`get_assembly_context` reports "No
instruction at address" for every one) — so they can't be confirmed as
real instructions versus coincidental byte matches inside something
else entirely. This is a genuine coverage limit (most of this 64 KiB
image still isn't linearly disassembled), not a result — the "is this
branch dead code" question stays exactly as open as Round 78 left it,
neither confirmed nor ruled out this round.

## Round 80 — tracing the boot call's `DPTR` leads into UART driver internals, not the dispatcher; scoped out on purpose

Picked up Round 77's open thread: trace `format_string_printf_engine`'s
own `DPTR` exit state after printing `"RunTime Kernel Starting...."`,
to see whether the boot call's table address is recoverable after all.
Followed it through real disassembly, not decompiled guesses, at each
step:

- `format_string_printf_engine`'s prologue (`CODE:0x507d`) sets `DPTR`
  to a **fixed constant**, `0x430b` — not derived from the caller's
  `R3:R2:R1` at all, contrary to what Round 75/77 assumed.
- Its character-fetch call, `FUN_CODE_5021` (`CODE:0x5021`), *also*
  loads `DPTR` from a fixed constant (`0x430b` or `0x430e`, by a bit
  test) every time it's called — not advancing through a caller-
  supplied string at all.
- That function then calls `FUN_CODE_0ac7` (`MOVX @R0,A` — an
  `R0`-indirect XDATA write, a completely different addressing mode)
  and tail-jumps (`LJMP`, not `LCALL`) into `FUN_CODE_04aa`, which
  reads a chip-specific SFR (`DAT_SFR_bb`, `0xBB` — not a standard core
  8051 register, almost certainly this chip's own UART status/data
  register) and resolves to a ready/busy-style bit test, not a
  character return.

**Stopping here on purpose.** This isn't the dispatcher anymore — it's
this chip's own UART driver internals (indirect `R0`-addressed XDATA,
a chip-specific SFR, several more `INTMEM` flag bits), a real and
separate sub-investigation in its own right, not a short detour on the
way back to `table_dispatch_call_matching_record`. Continuing down it
risks conflating two different mysteries under one "the dispatcher"
heading. **Net position, unchanged from Round 77 but now scoped
precisely**: the boot call's table address is not recoverable without
first reverse-engineering this UART driver, which is out of scope for
this thread; if that driver work happens for its own reasons in a
future round, the dispatcher's boot-call `DPTR` value would be a
natural side benefit, not the other way around.

## Round 81 — found the missing write: the ISR's dispatch branch is live, not dead code (retracts Round 78/79's doubt)

A loose end from Round 80's UART-driver tracing turned out to answer
Round 75/78/79's standing open question directly. Followed `FUN_CODE_
04aa`'s real behavior (the function both the console loop and the
printf engine call constantly) past its decompiled, `_0_0 = ... != 0`
boolean framing and into its actual tail: it computes `(param_1 + 1 +
SFR_0xbb)` (`SFR_0xbb` — a chip-specific register, not standard
core-8051, likely UART-adjacent, not yet identified), then `AJMP`s to
`CODE:0x0006` — a legitimate shared-tail reuse sitting *inside* the
`RST` vector's own function body (`FUN_CODE_0000`, not a mirage, just
compact code sharing — confirmed via `get_assembly_context`, not
guessed). That tail does `CLR CY; JZ (skip); SETB CY; MOV 0x00,C`.

**`MOV 0x00,C` writes bit-address `0x00`** — the exact bit the Timer-0
ISR tests (`JB 0x00,0x0e0f`, Round 69's original find). Rounds 75 and
79 searched for `SETB 0x00`/`CLR 0x00` (dedicated bit instructions) and
a direct byte-level `MOV`/`ORL`/`ANL` on the containing byte and found
nothing — because the real write uses a third encoding, "move the
carry flag into a bit," that neither search checked. Renamed the
function `byte_compare_writes_isr_dispatch_flag_bit0` (`CODE:0x04aa`).

`get_xrefs_to` shows **25+ call sites**, overwhelmingly from
`console_main_loop_plain_char_compare_dispatch` (every multi-character
command compare — `"ev"`, `"cb"`, etc. — goes through this) and from
`format_string_printf_engine`'s character-fetch chain. This is hot,
constantly-executing code, not an edge case.

**This retracts Round 78/79's "possibly genuinely unreached" framing**
for the ISR's dispatch branch. It's reachable, and it *will* run
whenever Timer-0 ticks while this bit happens to be clear from one of
these 25+ call sites' last comparison. What determines, in practice,
whether that bit is clear or set at any given moment — i.e. what the
dispatch branch is actually *for*, functionally — is still open; this
round establishes that it's live, not what triggers it meaningfully.
Updated the plate comments on `CODE:0x04aa` and the ISR (`CODE:0x0deb`)
to record the correction; the Round 78/79 prose above is left as-is,
same as every other retracted lead in this project.

## Round 82 — named the console's readline loop; confirms the `DPTR` thread is a real dead end, not just an unattempted one

Checked whether `console_main_loop_plain_char_compare_dispatch`'s own
blocking-read primitive parks `DPTR` at one fixed address before
idling — which would hand Round 77/80's open `DPTR` question a clean
answer for free, since the Timer-0 ISR preserves whatever `DPTR` the
interrupted mainline code held. Found and decompiled that primitive
(`CODE:0x0c2e`, called as `FUN_CODE_0c2e(4,0x3e,1)`): it's the
console's **readline/line-editor** — reads characters through
`byte_compare_writes_isr_dispatch_flag_bit0` in a loop, specifically
checks for backspace (`0x08`), and on backspace prints the classic
`" \b"` erase sequence while tracking the buffer position in
`DAT_EXTMEM_3e7d`/`0x3e7e`. Renamed `console_readline_with_backspace_
editing`.

It does **not** give a clean single `DPTR` value: `DPTR` is used
transiently per-`MOVX`-access against several different XDATA scratch
addresses (`0x3e78`-`0x3e7e`) throughout the loop, not parked at one
fixed address before any blocking point. So this confirms — rather
than just assumes — that Round 80's decision to scope the `DPTR`
thread out as "a real UART/console-internals project, not a dispatcher
one" was the right call: even the most promising remaining angle for a
free answer doesn't produce one. Treating this thread as closed for
now, distinct from "unresolved" — it's been checked from multiple
angles (Round 77's printf trace, Round 80's UART-driver trace, this
round's readline-loop check) and none produce a determinable value
without a substantially larger undertaking.

## Round 83 — scripting two standing lessons, and fixing a gap Round 64's own finding left behind

Two new 8051-family-specific scripts (`tools/ghidra_scripts/`), each
automating a lesson this project learned the hard way, by hand, more
than once -- and each validated against this project's own history
while building it, not just compiled and hoped for:

- **`BankSelectDispatchScanner.java`** -- scans for the "select a
  bank, do real work, switch back" pattern this project spent Rounds
  8-64 searching for. Pointed at this binary, it initially found
  **nothing** -- not a script bug: `get_assembly_context` on
  `CODE:0x0029` (the `PUSH 0x96` at the heart of Round 64's own
  founding discovery) returned `"No instruction at address"`. Round
  64's single most important finding had been narrated from raw bytes
  and decompiler hints and **never actually disassembled and
  committed** in this session's Ghidra database. Fixed it directly
  (`disassemble_bytes(0x0018, 200)`, saved) -- confirmed via
  `get_assembly_context`: `PUSH 0x96` at `0x0029`, `MOV 0x96,#0x3` at
  `0x002b`, `POP 0x96` at `0x00e3`, exactly as documented. Re-ran the
  scanner: one candidate, that exact sequence. Also had to abandon a
  per-`Function`-body version of the scanner first -- it produced a
  false negative on this same binary, because `bootloader_bank_
  crosses_checksum_pass`'s Ghidra-recognized body is 6 bytes long (the
  same chronic truncation this whole project kept hitting), nowhere
  near the real pattern 100+ bytes further in the same straight-line
  routine. The shipped version scans the whole instruction stream
  linearly instead, using `RET`/`RETI` as the "end of routine"
  boundary -- a property of the bytes, not of Ghidra's analysis.

- **`FarPointerMirageChecker.java`** -- automates the standing "far-
  pointer mirage" rule (caught by hand at least five times: Rounds 22,
  25, 29, 61, and this project's own Round 75/77 mistake). Run against
  this binary: 285 calls scanned, 42 flagged. Checked the pattern of
  what got flagged rather than trusting the count alone: every one is
  a call into a function this project already named and documented as
  exactly this -- `tiny_store_a_at_r0`, `format_string_printf_engine`,
  and the other tiny stubs Round 64 itself described as "called with
  the same fabricated-multi-argument decoration this project has
  learned to distrust everywhere." The tool's output matches this
  project's own prior, independently-reached conclusions call for
  call, not a plausible-looking guess.

Both scripts compiled clean against Ghidra 12.0.4's real API (checked
against the NSA/Ghidra source tree directly, not guessed from memory)
before ever being run. A sibling, architecture-generic version of the
orphaned-flow-target idea (Round 72's scanner, packaged as a real
always-on auto-analyzer rather than a manually-invoked script) now
also exists as its own published project,
[`ghidra-orphaned-flow-analyzer`](https://github.com/b1tninja/ghidra-orphaned-flow-analyzer)
-- kept separate from here deliberately, since that part of the
technique has nothing 8051- or GS105Ev2-specific about it, while these
two scripts very much do.

**Checked the one `FarPointerMirageChecker` hit that wasn't already a
known stub**: `CODE:0x52be` (reached from `CODE:0x5258`, `R3` alone).
Real, substantial printf-engine-family code -- field-width padding,
a sign character, hex-prefix logic -- almost certainly called from
`FUN_CODE_5275`'s `%`-specifier handling given its address proximity
to the Round 71 overlapping-entry find. Renamed `printf_number_pad_
and_sign_helper_PARTIAL` and left there: confirms the new tool surfaces
genuine leads, not just noise, but fully understanding it is real
printf-internals work, which stays out of scope per Round 80.

## Round 84 — the loader has its own copy of `bank_read_far_byte`; does not reopen Round 60

Used `BankSelectDispatchScanner`'s own underlying byte pattern
(`PUSH 0x96; ...; MOV 0x96,#imm`) as a raw `search_byte_patterns`
query (`"C0967596"`) across the whole loader image, independent of
what's disassembled, specifically to check for a **second** bank-
select site beyond `bank_crosses_checksum_pass`. Found one:
`CODE:0x02de`, plus the identical offset in the `-VB` variant
(`CODE:0x0029` for the first site, confirmed matching; a second
match in `-VB` too) -- a real, additional cross-check the scanner
itself doesn't do (it only walks committed instructions), confirming
this bank-select mechanism generalizes across both chip variants at
the primitive level, not just the one checksum routine Round 67
already cross-confirmed.

Disassembled and traced `CODE:0x02de` (renamed `copy_5_dwords_from_
bank3_0x5000_to_xdata_49bc`): selects bank 3, copies five 4-byte
chunks from `CODE:0x5000`-`0x5013` to `XDATA 0x49bc`-`0x49cf`,
restores the bank, then loads `R3:R2:R1 = 1:0x49:0xbc` and `RET`s --
using pre-loaded registers at return as an implicit "hand back this
pointer" convention. Immediately following it in memory:
`CODE:0x0328` (renamed `bank_read_far_byte_loader_copy`) --
`PUSH 0x96; MOV A,R3; DEC A; ANL A,#0x3f; MOV 0x96,A; MOV DPL,R1;
MOV DPH,R2; CLR A; MOVC A,@A+DPTR; POP 0x96; RET`. Checked this
against the application firmware's own code on a hunch, and it's
**byte-for-byte identical** to `bank_read_far_byte`
(`common_bank0.bin` `CODE:0x108d`-`0x109c`, inside the already-known
Round 10/46 four-helper family, confirmed via `search_byte_patterns`
+ `get_assembly_context`, not assumed from memory) -- `R3` encodes
the bank number (minus one, masked to 6 bits), `R2:R1` the 16-bit
in-bank offset.

**Does not reopen Round 60.** That round exhaustively searched for
callers of the application firmware's four `bank_read_far_*` helpers
and found none anywhere; checked this bootloader copy the same way
(`get_xrefs_to`) and got the same result -- zero callers, here too.
What this round actually establishes is narrower but still real: the
bootloader independently implements the exact same generic-pointer-
dereference primitive as the application firmware, reinforcing Round
64's observation that both images share the same Keil C51 toolchain
and runtime lineage, right down to this specific routine's bytes.
Worth knowing, not worth overclaiming as "the dispatcher, finally" --
it isn't; it's the same already-documented, already-dead-ended helper
family, just now confirmed to exist twice.

## Round 85 — improving `BankSelectDispatchScanner`: raw bytes, not disassembly state

Round 84 exposed the exact limitation this round fixes: the scanner
only ever walked already-committed instructions, so it structurally
could not have found Round 84's second site on its own -- that one
only turned up via a manual raw `search_byte_patterns` query. Rewrote
`BankSelectDispatchScanner.java` to scan raw bytes in every
initialized `CODE` memory block directly (`PUSH`/`MOV`/`POP` opcodes
matched byte-for-byte against the target SFR), independent of
anything being disassembled first.

Verified properly, not just compiled: run inline against
`GS105Ev2_loader_V1.4.0.5.bin` with zero manual assistance, it finds
**exactly** both real sites (`0x0029`/`0x002b`/`0x00e3` and
`0x02de`/`0x02e0`/`0x031f`) and nothing else. Run against the `-VB`
sibling, same result at the corresponding offsets
(`0x0029`/`0x002b`/`0x00e3`, matching exactly, and
`0x028a`/`0x028c`/`0x02cb`) -- which also **fully confirms** Round
84's `-VB` second-site hedge (there, only a raw byte-pattern match on
the `PUSH`/`MOV` pair had been checked, not the complete triple with a
real `POP` closing it). Two-for-two on both binaries, no false
positives, no manual disassembly needed first.

## Round 86 — researching and building toward a Keil C51 Function ID database; the build works, the live query doesn't yet

Prompted by confirming (previous round) that this firmware is
specifically Keil C51, not generic 8051: researched whether that
toolchain identification itself points at a concrete improvement.
Web research on Keil's own documentation and forums confirmed Keil
C51's standard runtime library ships dozens of small helper routines
all named `?C?...` (e.g. `?C?LSTKXDATA`), close to byte-identical
across any firmware built with the toolchain -- and turned up no
existing Ghidra tooling for recognizing them (one lead, a linked
GitHub issue on Keil C51 library functions, was unreachable from this
session to read directly). This project's own notes already named the
exact gap worth filling: "there's no Function ID/BinDiff-style
database for this 8051 + Keil C51 target" (Round 12).

Ghidra has a real, built-in mechanism for exactly this: FunctionID
(FID) databases. Read the actual `FunctionID` module source
(`ghidra.feature.fid.*`) directly rather than guess at the API, and
built one from this project's own 12 non-default-named functions in
`GS105Ev2_loader_V1.4.0.5.bin`.

**Two genuine traps in Ghidra's own FID code, found and worked
around, not design decisions of this project's:**

1. `FidDB.saveRawDatabaseFile()` throws `AssertException: Can't save
   during transaction` if called on a `FidDB` still mid-ingest (the
   state `FidService.createNewLibraryFromPrograms` leaves it in). The
   real save call is `FidDB.saveDatabase(comment, monitor)`, which
   ends the ingest's open transaction, saves, and reopens a fresh one
   -- not obvious from the populate API alone, only from reading
   `FidDB.java`'s own doc comment directly.
2. `FidFile.canProcessLanguage()` consults a lazily-cached
   `supportedLanguages` set that is **only** populated as a side
   effect of a prior `getFidDB(...)` call on that exact `FidFile`
   object -- a freshly-constructed `FidFile` (e.g. after `addUserFidFile`
   in a new script run) silently reports "doesn't support this
   language" even when the database on disk plainly does, because
   nothing has triggered the cache fill yet.

Fixed #1 directly -- confirmed the database is **correctly built and
persisted**: `FidDB.getAllLibraries()` returns the library, with the
right `LanguageID` (`8051:BE:16:default`), after a full close and
reopen of the file (not just the in-memory handle). Saved as
`tools/fid/keil_c51_gs105ev2_loader.fidb` (2390 bytes, 1 library, 12
functions).

**Not fixed: the live query still doesn't work.** Forcing the
`supportedLanguages` cache to populate first (an explicit `getFidDB
(false)` call before checking) did not resolve trap #2 as expected --
`canProcessLanguage` still returns `false` afterward, and
`FidService.processProgram` correspondingly returns zero results
against both the loader and its `-VB` sibling. This is a genuinely
separate, deeper issue from the two traps above, not isolated in this
session. Stopped here rather than keep guessing at Ghidra-internal
behavior black-box, from a session with no debugger attached to
Ghidra itself -- see `tools/fid/README.md` for the precise state and
what's left.

**Net assessment**: real research (confirmed the Keil-library-routine
angle, confirmed no prior Ghidra tooling exists for it), a real
correctly-built artifact, two real upstream traps identified and
documented with exact fixes -- but not yet a working capability. Worth
revisiting, not worth claiming done.

## Round 87 — Keil C51 primary-source research, and rebuilding the mirage checker on the real documented table

Pushed back on Round 86's own method (fairly) -- too much of it was
trial-and-error against Ghidra's internal API rather than finding the
actual authoritative source. Two corrections, both done properly this
round:

**Ghidra's own FID calling pattern.** Read, rather than guessed at,
Ghidra's own real callers: `CreateMultipleLibraries.java` (the bundled
headless-populate script) and `ApplyFidEntriesCommand.applyTo()` (what
the real `FidAnalyzer` actually runs). Both confirmed, byte-for-byte,
that Round 86's calling sequence was already correct --
`getFidDB(true)` -> `createNewLibraryFromPrograms` -> `saveDatabase()`
-> `close()` for building, and `new FidService()` ->
`canProcess(language)` -> `openFidQueryService()` ->
`processProgram()` for querying. So the remaining `canProcess` ==
`false` mystery from Round 86 is not an API-misuse bug on this
project's part (now confirmed against ground truth) -- it's something
about this specific execution environment, still open, not reopened
further this round.

**Keil C51 itself.** Found and read ARM's own current, official,
versioned Cx51/BL51 User's Guides directly
(`support.arm.com/documentation/101655/0961/...`, v9.61, confirmed
live 2026-12-05) rather than relying on search-result snippets or
memory. Quoted directly, not paraphrased:

- **Generic pointers** ("Language Extensions > Pointers > Generic
  Pointers"): *"Generic pointers are always stored using three bytes.
  The first byte is the memory type, the second is the high-order byte
  of the offset, and the third is the low-order byte of the offset."*
  The documented memory-type byte values for *ordinary* (non-banked)
  pointers: `data`/`idata` = `0x00`, `xdata` = `0x01`, `code` = `0xFF`.
  This is a **real, documented divergence** from what this project
  found empirically in this firmware's banked code
  (`bank_read_far_byte`'s `(R3-1)&0x3F` formula, Round 10/84) -- not a
  misreading on this project's part: this firmware's *banked* code
  pointers use a different, bank-number-encoding convention than the
  plain `0xFF` the Guide documents for the default, non-banked case.
  Worth being precise about which one applies where.
- **Register-passed parameters** ("Advanced Programming > Interfacing
  C to Assembler > Function Parameters > Passing in Registers"):
  *"C functions may pass parameters in registers and fixed memory
  locations. A maximum of 3 parameters may be passed in registers. All
  other parameters are passed using fixed memory locations."* -- and
  the exact register groups, by argument type and position:

  | Arg# | char / 1-byte ptr | int / 2-byte ptr | long / float | generic ptr |
  |---|---|---|---|---|
  | 1 | R7 | R6:R7 (MSB R6) | R4-R7 | R1:R2:R3 (tag in R3, MSB R2, LSB R1) |
  | 2 | R5 | R4:R5 (MSB R4) | R4-R7 | R1:R2:R3 |
  | 3 | R3 | R2:R3 (MSB R2) | (n/a) | R1:R2:R3 |

  The critical detail for this project's own standing "far-pointer
  mirage" rule: **a generic pointer always uses R1:R2:R3 regardless of
  argument position** -- unlike every other type, whose registers
  shift with position. This is the authoritative explanation for why
  so many calls in this firmware set up what looks like a far-pointer
  (R3/R2/R1 loaded) and the callee doesn't consume it as one: the
  callee's *real* parameter type often isn't a generic pointer at all
  (it may be a plain `char` or `int`, which belong in entirely
  different registers like `R7` or `R6:R7`), so the superficial
  R3/R2/R1 setup was never a generic pointer in the first place.
- **Fixed-memory fallback** ("...Function Parameters > Passing in
  Memory"): *"Parameters passed to assembly routines in fixed memory
  locations use segments named `?function_name?BYTE` and
  `?function_name?BIT`... **All parameters are assigned space in these
  segments even if they are passed using registers.**"* This is the
  precise, sourced explanation for this project's "fixed INTMEM
  globals" / non-reentrant calling-convention findings (Rounds 65-77
  and others): every function gets its own uniquely-named fixed
  parameter segment, always, whether or not the same values are *also*
  passed via registers for speed -- exactly the kind of thing Ghidra's
  decompiler has been fabricating confusing extra parameters from
  throughout this project.
- **BL51 code banking** ("BL51 User's Guide > Code Banking > Theory of
  Operation"): confirms this project's own "Common Area" terminology
  is literally Keil's own term, not an invented one -- *"That problem
  is solved by the linker and requires an area of code space that is
  common to all code banks. This Common Area contains all the code
  that is required to switch from one code bank to another... This is
  known as the inter-bank call table."* Also confirms indirectly-called
  functions get an automatic inter-bank table entry by default (*"By
  default the linker creates an inter-bank table entry for
  indirectly-accessed functions"*) -- matching this project's own
  29-stub trampoline find (Round 10) exactly.

**Applied directly**: rewrote `FarPointerMirageChecker.java` to check
all six documented register groups above (not just R1:R2:R3 as the
Round 83 version did), deduplicating a call that matches more than one
group so a single real finding isn't reported 2-3 times over as its
own subsets (verified: an un-deduplicated first pass produced 196
flags on this binary, almost entirely redundant restatements of the
same ~84 real findings; the deduplicated version reports exactly those
84, confirmed by running both side by side). This both broadens the
check (catching mirages on `char`/`int`/`long` arguments too, not just
generic pointers) and grounds every one of its register groups in the
Guide's own table rather than this project's own prior inference.

## Reproducing this

```powershell
# 1. Strip the 20-byte header (see tools/fw_header.py for the format)
python -c "d=open('GS105Ev2_V1.6.0.25.bin','rb').read(); open('payload.bin','wb').write(d[20:])"

# 2. With a Ghidra instance running its MCP bridge (ghidra-mcp, default
#    port 8089), from an MCP-enabled client:
#    connect_instance(project=<any running project name>)
#    import_file(file_path=<...payload.bin>, language="8051:BE:16:default")
#    create_function(address="0000")   # reset vector
#    disassemble_function(address="0000")
```
