# GS105Ev2 deep-dive — consolidated findings

A capstone summary of what this project has established about the NETGEAR
GS105Ev2, with pointers to the detailed docs. Scope and legal framing are in
[`../LEGAL.md`](../LEGAL.md); everything here concerns a switch the author
owns, for configuring/auditing it and for understanding what it runs.

**Overall status:** desk research, firmware analysis, a working management
library, and a VLAN plan are done. **The physical switch is now live and
reachable** (found 2026-12-02 at `192.168.1.73` — see `docs/GHIDRA-NOTES.md`
Round 31), running firmware **1.6.0.6**, a third build this project hadn't
analyzed statically (every prior round covered 1.6.0.25/1.6.0.4). Read-only
HTTP probing has already confirmed the Round 7 CGI table is real on live
hardware and surfaced one new finding (a hidden debug login endpoint); no
config write or credential entry has been attempted against it.

```mermaid
flowchart TD
    DEV["1. Device & silicon<br/>RTL8367N + on-die 8051 -- CONFIRMED"]
    FW["2. Firmware<br/>container + bank layout -- CONFIRMED<br/>CGI table + bank-select SFR found<br/>full interrupt vector table decompiled --<br/>one real hardware trigger (IE1, likely<br/>frame-RX) found into bank 3's live code;<br/>dispatcher itself -- still OPEN<br/>-- analyzed 1.6.0.25/.4, NOT yet 1.6.0.6<br/>(the version actually running, Round 31)"]
    PROTO["3. Protocol & library<br/>NSDP reimplemented, unit-tested<br/>NSDP discovery CONFIRMED gone on 1.6.0.6<br/>(Round 31, live); reads/writes still<br/>unverified against hardware via NSDP<br/>UPnP/SSDP client added, unverified"]
    SEC["4. Security posture<br/>known CVEs patched by 1.6.0.25<br/>mgmt-plane design weak by nature<br/>+ hidden debug login CONFIRMED LIVE,<br/>plaintext password (Round 31) --<br/>debug-account string present in ALL 9<br/>known fw versions, 2018-2026 (Round 32)"]
    VLAN["5. VLAN isolation plan<br/>drafted -- blocked on infra answers"]
    LIVE["6. Live switch<br/>FOUND, 192.168.1.73, fw 1.6.0.6<br/>(Round 31) -- read-only HTTP probing<br/>only so far, no NSDP reply, no writes.<br/>1.6.0.6 carved + byte-compared to<br/>1.6.0.25: same codebase, confirmed"]

    DEV --> FW
    FW --> PROTO
    PROTO --> SEC
    PROTO --> VLAN
    SEC --> VLAN
    FW -.->|"CGI table confirmed live"| LIVE
    VLAN -. "needs the live switch to apply/verify" .-> LIVE
```

Each box is one section below. With the switch now live, the main open
items are: analyzing 1.6.0.6 itself (the exact running firmware), continuing
the httpd/CGI dispatcher trace with real hardware now available, and
deciding whether/how to exercise the NSDP library's write path (still
gated, still unverified, and NSDP discovery is now confirmed entirely
absent on this firmware).

## 1. Device & silicon — [`GS105Ev2.md`](GS105Ev2.md), [`HARDWARE.md`](HARDWARE.md)

- **NETGEAR GS105Ev2**, 5-port gigabit "Smart Managed Plus"/ProSAFE Plus
  switch. 802.1Q VLANs (tagged/untagged + per-port PVID), port-based VLANs,
  web UI + NSDP management.
- **Switch SoC: Realtek RTL8367N** — confirmed from firmware strings and
  corroborated by the chip's own datasheet (single-chip 5-port 10/100/1000M
  controller, QFN-88).
- **Management CPU: an 8051 core *on-die* in the RTL8367N** — confirmed two
  ways: Ghidra disassembled the firmware's reset vector into a clean 8051
  instruction stream, and the datasheet documents an embedded 8051 (16 KB code
  memory, 48 KB data RAM, **code banking**, boots from external SPI flash).
- **No FCC ID exists** for this model (radio-less device → Part 15 Subpart B
  SDoC, no type-approval grant); the only regulatory doc is NETGEAR's EU DoC.
  A physical teardown is the only route to internal photos / a flash dump.

## 2. Firmware — [`FIRMWARE-FORMAT.md`](FIRMWARE-FORMAT.md), [`GHIDRA-NOTES.md`](GHIDRA-NOTES.md)

- **Container header decoded** (from an 8-version corpus diff): a 20-byte
  header — magic `0x87654321`, big-endian payload length (`= file_size − 20`,
  verified across all 8 versions), a fixed `0x332255ff` marker, and two
  still-unidentified 4-byte fields. Parser: [`../tools/fw_header.py`](../tools/fw_header.py).
- **Code-banking layout confirmed (32 KiB banks):** lower 32 KiB common, upper
  32 KiB banked; bank *N* = flash offset `0x8000 + N·0x8000` mapped at logical
  `0x8000`. Proven by carving a `common + bank N` image and re-importing — web
  strings land at predicted logical addresses and common C-startup code copies
  bank data from them. This makes any single bank analyzable.
- **NSDP discovery is removed in firmware 1.6.0.25:** the `"NSDP"` signature
  appears **0 times** in the 682 KiB image — a hardware-independent
  confirmation of NETGEAR's "removed on 1.6.0.15+" note. The web UI (not NSDP)
  is the management path on current firmware.
- **Software stack:** a custom Realtek SDK — an in-house httpd
  (`common/src/app/web/httpd.c`) and a TCP/IP stack called "lwps", plus
  embedded PNGs and 11 gzip'd web-UI assets past flash `~0x57000`.
- **The full web UI CGI/page table recovered from bank 2** (34+ endpoints,
  including `factory_default.cgi`, `device_reboot.cgi`, `loader_upg.cgi`/
  `fwug.cgi`, `backup_conf.cgi`/`restore_conf.cgi`, `switch_discovery.cgi`) —
  a direct, firmware-sourced attack-surface inventory for the web management
  interface, not inferred by probing. See "Round 7" in
  [`GHIDRA-NOTES.md`](GHIDRA-NOTES.md).
- **Open (deliberately stopped here):** tracing the httpd request dispatcher
  that walks the CGI table above to route a request — the bank-carve method
  makes it possible, and Round 7 narrowed the search (ruled out one
  candidate routine, which turned out to be a TCP-state-name formatter, not
  the dispatcher), but wiring the cross-bank call graph is a large further
  effort with little practical payoff (the device isn't present and the
  management goals are met).
- **New, previously-undocumented protocol surface: UPnP.** Bank 5 contains a
  complete UPnP root-device description XML template (`<deviceType>urn:
  schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>`,
  manufacturer `NETGEAR`, `%s`-templated model/serial fields, `UDN`,
  `presentationURL`, `upnp:rootdevice`) — the switch apparently advertises
  itself over SSDP/UPnP in addition to NSDP and the web UI. Traced one step
  further (Round 15): it's wired to a real, working shared string-copy
  mechanism used firmware-wide (not dead the way Round 13's bank-3 table
  was), but no static call site into that mechanism was found across five
  carved bank images — the same open "where's the dispatcher" problem as
  the CGI table (Round 7, Round 11), not resolved. Still unconfirmed
  whether it's actually reachable on real hardware. See "Round 14"/"Round
  15" in
  [`GHIDRA-NOTES.md`](GHIDRA-NOTES.md).
- **One CGI endpoint's page content located: `produce_burn.cgi` lives in
  bank 4** (Round 17) — a factory/manufacturing burn-in test page (MAC
  address entry form), well-formed and matched directly against its
  listing in the Round 7 CGI table. Same unresolved dispatcher problem as
  everything else here: no static call site into it found despite checking
  seven carved images (common + banks 0, 1, 2, 3, 4, 5) — strong evidence
  the dispatcher isn't findable by more bank-by-bank static analysis alone.
- **First thing that looks like the actual boot sequence** (Round 18, bank
  6): a function renamed `boot_init_sequence` calls a long, ordered chain
  of per-subsystem init routines and, among them, a dense case-insensitive
  keyword-matching cluster (bank 6) — plausibly a boot-time text config
  parser, not a live request parser. Still no caller found for
  `boot_init_sequence` itself, but it's the first find in this whole
  investigation that looks like the top of the call tree rather than a
  dead end.
- **Real internal function names recovered, firmware-authored** (Round 19,
  bank 7): a debug-string table names the factory-reset subsystem directly
  — `sal_sys_config_restore`, `sal_vlan_config_restore`,
  `sal_qos_config_restore`, `sal_port_config_restore`,
  `sal_igmp_restore`, `sal_upnp_config_restore`,
  `sal_language_select_config_restore`, and others — confirming, from the
  firmware's own naming rather than structural inference, that UPnP is a
  real named subsystem, and surfacing a previously undocumented
  language-selection feature. Same unresolved dispatcher problem as
  everything else: no caller found for the orchestrating restore sequence.
- **Bank 8 carved** (Round 20): a config-defaults initializer (no embedded
  strings at all, unlike banks 2/4/5/7). **Correction (Round 22):** the
  calls this round described as going "via the same generic helpers seen
  since Round 15" actually land in Round 13's documented dead/NOP zone
  (`0x2351`-`0x2ffd`), not the real Round 15/16 helper at `0x1180` — see
  `GHIDRA-NOTES.md`'s Round 22 erratum. The bank's general shape (default-
  value initializer, no strings, the ruled-out false dispatcher lead) is
  unaffected; the specific "written via the shared helper" framing is not
  accurate. A raw
  byte-pattern scan for the dispatcher's `JMP @A+DPTR` opcode found 29
  hits — far more than any prior bank — but sampling showed all four
  checked are false positives on a common data byte (`0x73`), the same
  trap Round 17 flagged for bank 4; not the dispatcher. Same unresolved
  "no caller found" result as every bank since Round 7.
- **Bank 9 carved** (Round 21): contains the httpd's own HTTP strings for
  the first time — literal `Content-Type`/`Content-Length`/
  `Content-Encoding` header templates and a ~45-entry manifest of the
  web-UI's gzip'd JS/CSS/help-page/icon filenames, directly confirming
  this project's existing "in-house httpd + 11 gzip'd web-UI assets"
  description from firmware content rather than inference. Also contains
  one embedded PNG's raw compressed bytes. No code referencing either the
  header-template block or the filename manifest was found; a second
  false dispatcher lead (Keil carry-propagation arithmetic, same shape as
  Round 17's) was identified and ruled out. Same unresolved "no caller
  found" result as every bank since Round 7.
- **Banks 10-19 carved in one pass** (Round 22, at the user's request to
  stop pausing between rounds): this is the firmware's entire static
  web-asset and page-template region. Banks 10-12 are not executable code
  at all — they're the raw bytes of **all 11 gzip'd web-UI assets** this
  project previously only inferred (`de.js`, `en.js`, `frame.js`,
  `function.js`, `help.css`, `help.js`, `ja.js`, `jquery.md5.js`,
  `login.css`, `login.js`, `style.css`, each confirmed by its gzip
  `FNAME` field) plus **24 embedded PNG icons**. Banks 13-19 are
  uncompressed HTML/JS page templates, one or more per admin settings
  page (VLAN, IP Setting, rate limit, loop detection, login, firmware
  upgrade, access control) — the same kind of find as Round 17's single
  `produce_burn.cgi`, but covering most of the web UI at once. Bank
  18's firmware-upgrade page directly names `/fwug.cgi`, matching the
  Round 7 CGI table. **A hardcoded-looking debug-account string,
  `"Admin1NtgrDebugUser"`, was found in the login page's bank (17)** —
  flagged in [`SECURITY-ANALYSIS.md`](SECURITY-ANALYSIS.md) §2, but its
  comparison routine calls into the same dead/excluded code region Round
  13 identified, so there's no evidence it's functional in the firmware
  traced so far. Dispatcher still not found; the single-byte opcode scan
  used in Rounds 17/20/21 turned out to be unusable on these mostly-text
  banks (the byte in question is just the ASCII letter `'s'`).
- **Firmware carving is complete** (Round 23): the 682,856-byte payload
  is exactly common (`0x0000`-`0x7fff`) plus banks 0 through 19 — bank 20
  would need bytes past the end of the payload, and there are none. Every
  byte of `GS105Ev2_V1.6.0.25.bin`'s payload has now been imported into
  Ghidra and at least triaged. The dispatcher was searched for across all
  of it and not found; see the "Open" row below.
- **Round 13's "dead/NOP zone" was never dead — it's one of bank 0's
  most-called routines** (Round 25, superseding Round 22). Round 22 read
  bank 0 code (`CODE:8e5d`) constructing what looked like a generic
  pointer into bank 4's `produce_burn.cgi` template and concluded the
  pointer was real even though the call was dead. Chasing that further,
  Round 25 found the call's target (`FUN_CODE_26bb`) has ~100 real
  callers, and a sibling address (`0x2684`) has over 90 — both resolving
  to the exact same function, renamed `reset_interrupts_and_serial_baud`
  (`CODE:2fc8`), reached through a field of stale NOP-sled landing pads
  (`0x254a`, `0x266c`, `0x2684`, `0x26bb`, `0x26c4`, `0x29a0`, `0x23ba`,
  `0x2cd1`, …) that fall through hundreds of bytes of NOP into it. This
  routine is real, called constantly throughout ordinary code (form-field
  validation, CGI parameter parsing, bitmap/VLAN pages), and **ignores
  every register passed to it**, overwriting them internally before use.
  So the `MOV R3,#tag; MOV R2,#hi; MOV R1,#lo; LCALL` idiom Round 22
  treated as proof of a far-pointer construction is used for two
  unrelated things in this firmware: real tag/offset pointers (target
  `0x1180`, the confirmed copy helper) and ordinary call arguments to
  this baud-rate utility (target one of the NOP-sled aliases).
  `FUN_CODE_8e5d` itself remains unreached, so the dispatcher search is
  unaffected, but "all zero bytes" turned out to mean "NOP-padded, not
  unreachable" rather than "dead" — a lesson that applies to any future
  byte-level dead-code call in this project. See `GHIDRA-NOTES.md`
  Round 25.
- **The bank-select trampoline decompiled, then confirmed entirely
  unused** (Round 25). SFR `0x96` as the bank-select register was
  already known (Round 10, from code structure — neither datasheet copy
  documents it). New this round: `bank_select_trampoline` (`CODE:025c`)
  is exactly `CLR A; JMP @A+DPTR`, reached through a table of 29 fixed
  12-byte stubs (`CODE:0100`-`0x0260`) selecting target banks `3`-`31`
  — far more than this product's 20 banks, confirming it's unused
  vendor-SDK scaffolding. A firmware-wide byte-pattern search for every
  way to call any of the 17 in-range stub entries (not just an xref
  check, which depends on existing disassembly) found **zero real
  callers anywhere in the 682,856-byte image** — a clean negative
  result, not another "looks dead but isn't" case. Real bank-switching
  in code that actually runs (the 139-entry thunk table into the copy
  helper at `0x1180`) uses a different, inline mechanism instead.
- **The real 8052 interrupt vector table confirmed, one handler fully
  decompiled** (Round 26). `RST@0x0000`, `IE0@0x0003`, `TF0@0x000B`,
  `IE1@0x0013 → FUN_CODE_30f7`, and `TF2/EXF2@0x002B` (which selects
  bank 3 before jumping on) are all populated with real targets.
  `FUN_CODE_30f7` — confirmed reachable only from the `IE1` vector, no
  other caller — does TCP/protocol-state initialization on one
  condition and always re-arms Timer 0 before returning: the first
  interrupt handler in this project decompiled with full confidence in
  both its trigger and its body. A tempting-looking adjacent call chain
  (ending in bank 3's Round-12 Set-Cookie function) turned out, on
  checking, to have no control-flow connection to this handler at all —
  Round 12's dangling Set-Cookie lead remains open, not resolved.
- **The two remaining vector slots mapped: unused, not vector stubs**
  (Round 26). Checking exactly which instruction contains `TF1@0x001B`
  and `RI/TI@0x0023` (not eyeballing a listing) found both inside the
  middle of ordinary boot instructions (a RAM-clear loop and the stack-
  pointer setup) — real evidence those two interrupt sources are unused,
  not a carving artifact. The serial port being interrupt-free means the
  UART console is polled, consistent with everything calling
  `reset_interrupts_and_serial_baud` directly rather than waiting on a
  flag. The 8052 vector table for this firmware is now fully mapped:
  `RST`, `IE0`, `TF0`, `IE1`, `TF2`/`EXF2` real; `TF1`, `RI`/`TI` unused.
  All seven decompiled with confidence: `RST`/`IE0` print fixed strings
  through the already-known copy helper (a sibling 20-entry thunk table
  to Round 15/16's 139-entry one); `TF0` drives the serial/baud
  housekeeping tick directly, explaining its huge caller count; `IE1`
  does TCP/protocol-state init; `TF2`/`EXF2` does a Timer-2-capture-
  driven copy and selects bank 3 on the way in. None of the seven leads
  to the httpd/CGI dispatcher — a complete, closed-out mapping of the
  interrupt infrastructure, not a new path to the dispatcher itself.
- **Unified overlay-based Ghidra program built** (Round 24): COMMON + bank
  0 as real memory, banks 1-19 as 19 overlay blocks in one program, each
  byte-verified against the already-carved per-bank images. 446 bank-region
  functions seeded from the standalone programs' own verified analyses (769
  total with bank 0). Lets a manually-decoded cross-bank reference (like the
  bank0→bank4 pointer above) be recorded as one navigable artifact instead
  of split across 20 programs — but the MCP bridge's own address parser
  doesn't know about Ghidra overlay spaces, so querying it needs
  `run_script_inline`, not the standard decompile/xref tools. See
  `GHIDRA-NOTES.md` Round 24.

## 3. Management protocol & library — [`NSDP-PROTOCOL.md`](NSDP-PROTOCOL.md), [`LIBRARY.md`](LIBRARY.md), [`WEBUI-AUTH.md`](WEBUI-AUTH.md)

- **NSDP** (UDP 63321-63324) packet/TLV format documented and reimplemented as
  the stdlib-only **`gs105ev2`** Python package: discovery, status, version,
  port speeds, 802.1Q + port-based VLANs, PVIDs, port stats, QoS/IGMP/
  bandwidth/mirror. Reads are safe; **writes are gated** (`allow_write=True` +
  password) and **hardware-unverified**. 16 deterministic wire-format tests.
- **UPnP/SSDP client added** (`gs105ev2.upnp`, `gs105ev2 upnp-discover` CLI
  subcommand): standard SSDP M-SEARCH discovery and device-description
  parsing, unit-tested without hardware. Exists specifically to answer the
  open question from the firmware side (Round 14-15): does a real switch
  actually respond to SSDP with a description matching the template found
  in flash. Not yet run against a real device.
- **Web UI login** hashes `MD5(interleave(password, rand))` client-side over
  **plain HTTP** — a weak, replayable-on-LAN scheme, not transport security.

## 4. Security posture — [`SECURITY-ANALYSIS.md`](SECURITY-ANALYSIS.md), [`research.md`](research.md)

- All vendor-acknowledged CVEs/advisories (CVE-2017-18862, CVE-2019-20699 /
  PSV-2018-0538, PSV-2018-0542, PSV-2018-0612, the 2016 Westermann cluster)
  are **fixed by firmware 1.6.0.25** — so update to it before trusting the unit.
- The **management plane is weak by design** and cannot be patched away (plain
  HTTP, client-side-only password hashing, historically weak NSDP auth). The
  realistic attacker is anyone on the same L2 broadcast domain.
- **Treat the switch as a VLAN tagger, not a security boundary.** Keep its
  management interface on a trusted VLAN only, never on an untrusted/personal
  segment or the internet.
- **A hardcoded-looking debug-account string, `"Admin1NtgrDebugUser"`,
  is present in every firmware version this project has** — nine
  releases, `1.6.0.3` (2018) through `1.6.0.25` (2026), surviving three
  releases explicitly labeled as security fixes and the release that
  removed NSDP (Ghidra Rounds 22, 31, 32). A real, live, reachable hidden
  login endpoint (`/loginhidden.cgi`, plaintext password) gating the
  factory MAC-burn page was confirmed on the live device (Round 31) —
  whether this specific username authenticates is still unconfirmed (this
  project has not attempted a login). See
  [`SECURITY-ANALYSIS.md`](SECURITY-ANALYSIS.md) §2 item 6.

## 5. VLAN isolation plan — [`VLAN-PLAN.md`](VLAN-PLAN.md)

- Goal: isolate a work computer from personal devices. Design: two VLANs
  (work/personal) with a tagged trunk to **`router`** (the inline Arch bridge),
  which does the L3 routing + firewalling — the ISP gateway can't firewall
  intra-LAN, so the switch alone can't enforce isolation.
- Switch side is scriptable/auditable with the `gs105ev2` library once connected.
- **Blocked on infra answers** (coordinated with the infra session):
  physical insertion point, whether router becomes the VLAN enforcer, the
  host→VLAN map, addressing, and the 5-port budget. See the shared coordination
  note.

## What's done vs. open

| Area | State |
| --- | --- |
| Legal framing, provenance, hashed firmware | Done |
| Chipset + CPU identification | Done (confirmed) |
| Firmware container + bank layout | Done (decoded/confirmed) |
| `gs105ev2` library (reads) | Done, unit-tested; live reads unverified |
| `gs105ev2` library (writes) | Implemented, **gated + hardware-unverified** |
| Security analysis | Done |
| VLAN plan | Drafted; **waiting on infra answers** |
| Httpd/CGI handler trace | **Resolved** (Round 66); CGI/page table recovered (Round 7); bank-select register identified as SFR `0x96` from code structure (Round 10); searched for a static call site into the CGI table, the UPnP template, every page template, and every bank's own entry point across **the entire firmware image, common + all 20 banks** (Rounds 11-23, confirmed complete) — not found anywhere by static call-site search. The full 8052 interrupt vector table is now decompiled (Round 26): six of seven vectors are boot printing / low-level timer housekeeping, but `IE1` reaches real TCP/protocol-state-init code in bank 3 (the default boot bank) — the one confirmed hardware-triggered entry point into any bank's feature code found so far. The "12 KB NIC buffer" question (Round 27-28) is fully resolved (Round 29): it's not a flat XDATA span at all — it's hardware SRAM behind a 6-register FIFO port pair (`RXSTAT`/`RXDAT`/`RXCON`/`RXFLG`/`RXCNTL`/`RXCNTH` at `0xE2`-`0xE7`, mirrored for TX at `0xF2`-`0xF7`), confirmed via real (non-decompiler-fabricated) code reading/writing these SFRs directly. One promising callee's far-pointer-looking call sites were checked and confirmed to be a third instance of the same mirage (Rounds 22 and 25 found the first two): `FUN_CODE_cf56`'s real parameters are `DPTR`+`R7`, but its two found callers only load `R3`/`R2`/`R1` (the far-pointer idiom) and never set `DPTR`/`R7` at all. This idiom is now a standing rule for this project — never trust it without checking the callee's own entry instructions. The RST vector's own TX-count check (`FUN_CODE_0890`, inside `FUN_CODE_1016`) turned out to be a mundane boot-time self-test, not application logic, closing that thread. **Round 30 tried one more fresh angle** (`HIFLG`, a bit-addressable "Host Interface Flag" that might be a main-loop-polled flag rather than a hardware vector) and found the same result as every other real hardware-status function checked this session: genuinely real code (`FUN_CODE_5596`, reading `HIFLG`/`FIFLG` bits) with **no static caller anywhere in the firmware**. This convergence — real NIC/hardware-status code existing but being reached by nothing findable statically, across every independent check tried (bank-select mechanisms, interrupt vectors, the NIC register interface, a polled flag) — is now treated as a meaningful result in itself: strong evidence the real dispatch mechanism is **data-driven** (Round 11's original hypothesis), not a static call site, which static analysis alone cannot resolve. Reachable only through real-hardware tracing or an emulation-based cross-bank call-graph pass, neither attempted. **Round 36** found a concrete, named change inside the table itself while diffing `1.6.0.11` vs. `.15`: `/plus_utility.cgi` is replaced by `/switch_discovery.cgi` in the same bank-2 path-string table, and bank 2 also carries the new UPnP/SSDP request-parsing and socket-error strings — confirming bank 2 implements both the httpd/CGI table and the new UPnP responder, though the dispatch mechanism connecting a parsed URL to its handler is still not found statically (see `GHIDRA-NOTES.md` Round 36). **Round 39** found a second genuine, decompiler-confirmed indirect-jump mechanism (`FUN_CODE_cb75`, bank 2) with the same property — no static caller for its own entry point. **Round 41** tried the `emulate_function` approach this row names and found it blocked at the tool level, not the firmware level: `ghidra-mcp`'s emulator defaults to a 32-bit-style stack region incompatible with this 8-bit target, failing identically on every address/program tried, including trivial already-understood functions — real-hardware tracing or a different emulation tool remain the only untried paths. **Round 42 revises the `IE1`/`FUN_CODE_30f7` finding itself** — walked every call it makes (not just its own decompiled body) and found its apparent "TCP/protocol-state init" is calls to a stub that ignores its arguments (`FUN_CODE_3141`, verified by direct disassembly: `MOV R0,0xf5; MOV A,R0; RET`, no real parameters) wrapped around tail-jumps into `reset_interrupts_and_serial_baud` landing-pad aliases already known from Round 25. **No interrupt vector in this firmware does real protocol work, once traced step by step rather than taken at the decompiler's word** — frame reception and request routing are most likely entirely main-loop/polling driven (`GHIDRA-NOTES.md` Round 42). **Round 43 shows that conclusion doesn't generalize to "everything is dead code":** walking Round 30's other lead (the `HIFLG`/`FIFLG`-reading function) found it jumps into a much bigger function that **does have a real caller** — a substantial, genuine subsystem-init call chain (`subsystem_init_chain_real_not_vestigial`, ~20 real callees) reached through one `AJMP` thunk whose own caller is still unfound. That thunk is the new, concrete target — a page-relative `AJMP`/`ACALL` search across the *whole* firmware (not yet run) is the next step, not another "data-driven" shrug. **Round 44 found independent, concrete confirmation that real TCP code exists in bank 3**: the literal RFC 793 state names (`NONE`, `LISTEN`, `SYN-SENT`, ... `CLOSED`) sitting in bank 3's own copy of the already-known ~139-entry fixed-string thunk table — proof a real TCP state machine exists, even though (same as every other entry in that table, Rounds 11-23) no static caller selects which state name gets printed. **Round 45 walked byte-by-byte right up to the table's edge** (most of the ~3 KB before it had never been carved into functions by auto-analysis at all) and found real, substantial per-connection struct-management code immediately adjacent — but the very last function before the table is itself a dead end into the shared `NOP`-sled epilogue, and nothing in that freshly-walked run references the table. The table's reader isn't adjacent to it in memory, whatever it is. **Round 57** found the one caller of the keyword-matcher cluster (Round 18/54): it's called once, from inside the init chain (`boot_init_sequence`/`subsystem_init_chain_real_not_vestigial`, Round 43), not from anything resembling live request handling — confirming the matcher parses boot-time config text (most plausibly NVRAM `key=value` directives), not HTTP headers. This clarifies what the chain does without resolving who ever calls it. **Round 59 exhaustively enumerated every instruction form that can write the bank-select SFR (`0x96`)** across multiple banks and found only six locations total: the already-known unused stub table, the `TF2`/`EXF2` vector's one-time boot default (bank 3), four helpers that switch only to read a constant and immediately switch back, and one more small unreferenced helper (`bank_select_from_R7`). **None of them switch to a bank and stay there to run its code** — this firmware has no live CPU-software mechanism for executing another bank's code after boot, as far as every instruction encoding capable of writing that register can show. This sharpens the open question into a real tension: if that's true, how does the live device serve HTTP content out of bank 2's CGI table? Not yet resolved. **Round 60** tested the most obvious resolution — that `COMMON`-resident logic reaches banked data via the generic `bank_read_far_*` helpers without ever needing to execute in-bank — and ruled it out directly: zero callers found for any of the four helpers, anywhere checked. After 60 rounds, this project has exhausted every static angle it has been able to name (direct calls, every bank-select SFR write encoding, the generic cross-bank read helpers); real-hardware tracing or emulation are the only remaining categories of approach. **Round 61 traced Round 26's "TF2/EXF2 defaults to bank 3" claim byte by byte** and found it was never actually load-bearing: the vector's `LJMP` target is a mid-function landing in a 14-entry fixed-string-loader family, falling into a real far-copy engine (renamed `far_copy_engine_*`) with garbage register state — the same far-pointer mirage pattern seen elsewhere, just applied to a vector this time. Worse, the vector is **structurally unreachable**: `T2CON=0x34` puts Timer 2 in baud-rate-generator mode, which per 8052 architecture suppresses `TF2` regardless of overflow, `EXEN2=0` disables the `EXF2`/capture path, and `ET2` (`IE.5`) is never set anywhere in `COMMON` either. So "bank 3 is the live default operating bank" was never established by this mechanism. This doesn't change the Round 59/60 tension (something still must select-and-execute a bank for the CGI table to work; still not found statically) but removes one candidate explanation (a boot-time default that simply persists) from consideration. **Round 62 reframes the whole search**: bank 2 turns out to carry a complete, self-contained httpd response toolkit of its own (`WWW-Authenticate`, a full 401 page, `Content-Type`/`Content-Length` prefixes, labeled this round) alongside the CGI table -- it does not need bank 3's HTTP/`Set-Cookie` code to answer a request, so there may be no runtime cross-bank call to find at all. Two of Round 59's three candidate explanations are now closed (bank numbering is confirmed identical on the live `1.6.0.6` firmware by Round 31/32; bank 3 has zero `.cgi` strings, so it isn't a differently-numbered CGI bank), leaving only a bank-selection mechanism with no footprint in the application image -- and `FIRMWARE-FORMAT.md` already names a concrete, un-obtained candidate for that: this model's separate bootloader image, never analyzed, which runs before the application's own reset vector and would be invisible to every search run so far. The open item is no longer "find the dispatcher inside the firmware" but "find or rule out the bootloader". **Round 63 tried and hit legitimate tooling/scope walls** (a CloudFront block this project correctly declined to route around, and its own no-login policy on the live switch). **Round 64 resolves it**: the user obtained `GS105Ev2_V1.5.0.4.zip` by hand and it contains both bootloader variants NETGEAR never lists as a standalone download. Imported `GS105Ev2_loader_V1.4.0.5.bin` into Ghidra and found, in clean raw disassembly, exactly the mechanism 63 rounds of searching the application firmware couldn't produce: `PUSH 0x96` (save bank) → `MOV 0x96,#3` (select bank 3) → a real multi-hundred-byte checksum loop reading `CODE:0x4000`-`0xffff` via `MOVC` → `INC 0x96` mid-routine to cross into bank 4 → a second checksum pass → `POP 0x96` (restore). This is firmware-image checksum verification at flash-upgrade time, not a live dispatcher -- confirming Round 62's reframing directly: the application firmware never needed one, and the only bank-walking logic in this product lives in a separate binary this project didn't have until this round. **Round 65-66 close the loop**: the loader has a full interactive debug console, a named firmware-header format (`magic_number`/`length`/`header_chksum`/`payload_chksum`), and its own embedded `lwps` network stack for TFTP transfers. Traced the checksum pass's real caller: `verify_payload_checksum_then_boot_kernel` checks the payload checksum, prints `"RunTime Kernel Starting...."` on success, and calls `table_dispatch_call_matching_record` -- a genuine, working instance of this project's oldest hypothesis (Round 11: dispatch is data-driven), which scans a table of {function-pointer, match-key} records and calls through whichever one matches. This is how the loader actually hands off execution to the application firmware. **Dispatcher search fully resolved**: the mechanism lives entirely in the bootloader (bank-walk-and-checksum, then data-driven dispatch into the app), never in the application image, which is why 60+ rounds searching there came up empty |
| Physical teardown / flash dump | **Not started** — device is now in hand and live on the network (Round 31, `GHIDRA-NOTES.md`), but no teardown/JTAG/flash-dump has been attempted yet, only read-only HTTP probing |
