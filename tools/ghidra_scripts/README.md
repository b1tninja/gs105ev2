Ghidra scripts (not Python like the rest of `tools/` -- Ghidra's own
script runner compiles `.java`), written for the loader/application
firmware RE work logged in `../../docs/GHIDRA-NOTES.md`.

- `FindOrphanedFlowTargets.java` -- walks every disassembled
  instruction's real call/jump targets and flags any with no
  instruction defined there. Repeatable health check for "is the known
  call graph actually real", not a one-shot fix (Round 72).
- `ClearAndRedisassemble.java` -- clears a small conflicting range and
  redisassembles from a target address inside it. This is the move
  that resolves a genuine overlapping-entry hit from the scanner above
  (Round 71/72): a far call targets a byte that's currently the
  trailing operand of some other instruction, and Ghidra won't commit
  a real instruction there until the conflict is cleared first.

The two above are generic (any architecture); they also exist as a
published, reusable Ghidra auto-analyzer --
[`b1tninja/ghidra-orphaned-flow-analyzer`](https://github.com/b1tninja/ghidra-orphaned-flow-analyzer)
-- which runs the orphaned-target detection automatically on every
import instead of needing to be invoked by hand. Install that if you
want it always-on; keep using `ClearAndRedisassemble.java` here either
way, since resolving a confirmed hit is this project-specific and not
generalizable.

The two below are not generic, but not both specific in the same way
-- worth distinguishing, since it decides how far each one's heuristic
travels to a different firmware:

- `BankSelectDispatchScanner.java` -- **chip/vendor-specific**, scans
  for the "select a bank, do real work, switch back" pattern
  (`PUSH <SFR>; MOV <SFR>,#imm; ...; POP <SFR>`, default SFR `0x96`,
  this switch family's bank-select register). This is the mechanism 63
  rounds of searching the application firmware never found, because it
  only exists in the bootloader (Round 64) -- this script would have
  shown that directly. The SFR address is this specific chip's
  bank-select register, not an 8051-architecture constant (configurable
  for that reason); the `PUSH`/`MOV`/`POP` shape itself is just a
  natural save-switch-restore idiom, not something only Keil's compiler
  would emit. Scans raw bytes in every initialized CODE block directly,
  not anything already disassembled -- two earlier versions (per-
  `Function` body, then per-committed-`Instruction`) each produced a
  real, demonstrated false negative on this project's own loader
  binary: the founding example's body is 6 bytes long in Ghidra's own
  analysis (the real pattern is 100+ bytes further in, same routine by
  straight-line execution), and a *second* real site (Round 84) was
  undisassembled entirely at the time. The byte-level version
  independently finds both, on both chip variants, with no manual help
  (verified: 2-for-2 on `GS105Ev2_loader_V1.4.0.5.bin` and its `-VB`
  sibling, matching what Round 64/84 found by hand).
- `FarPointerMirageChecker.java` -- **Keil C51-specific**, not generic
  8051: automates the single most-repeated manual lesson in this
  project (Rounds 22, 25, 29, 61, 75/77 -- "GHIDRA-NOTES.md"'s
  "far-pointer mirage" rule). Checks all six register groups ARM's own
  current Cx51 User's Guide documents for passing up to 3 parameters
  in registers (`support.arm.com/documentation/101655/0961/...`,
  "Passing in Registers" -- read directly, Round 87, not inferred):
  `R7`; `R5`; `R3`; `R6:R7`; `R4:R5`; `R2:R3`; `R4-R7`; and `R1:R2:R3`
  for a generic pointer specifically, which per that same table is
  used for a generic-pointer argument **regardless of its position**
  (every other type's registers shift by position; a generic pointer's
  never do). For every call where one of these groups is fully set by
  immediate loads but the callee's own first several instructions
  never reference the whole group, it's flagged -- deduplicated so a
  call matching more than one overlapping group (e.g. `R3` and
  `R2:R3` and `R1:R2:R3` all at once) is reported once, under its
  largest matching group, not three times over. Run against this
  project's own loader binary: 84 deduplicated findings, all matching
  calls this project already identified by hand as fabricated/
  irrelevant register setups (`tiny_store_a_at_r0`, `format_string_
  printf_engine`, and others) -- a real, specific confirmation, not a
  guess at what it should find. Pointed at 8051 firmware built with a
  different toolchain (SDCC, IAR, Raisonance, hand-written assembly),
  expect noise, not signal -- this exact register table is Keil's, not
  the 8051 ISA's.

## Running these

Either:

- Copy into your Ghidra user scripts directory (where `run_script_inline`
  via `ghidra-mcp` also writes its own temp scripts) and run from
  Ghidra's Script Manager, or
- Add this directory as a script bundle in Ghidra's Script Manager
  (the folder icon / "Script Directories..."), so they show up without
  copying.

All four scripts print to the Ghidra console. None of them guess at
the final judgment call for their own category of hit (genuine overlap
vs. ordinary gap; genuine bank-switch vs. register preservation;
genuine far pointer vs. mirage) -- that's still manual, same as every
other finding in this project.
