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

The two below are 8051-family-specific, not generic, and encode
lessons this project learned the hard way, by hand, more than once:

- `BankSelectDispatchScanner.java` -- scans for the "select a bank, do
  real work, switch back" pattern (`PUSH <SFR>; MOV <SFR>,#imm; ...;
  POP <SFR>`, default SFR `0x96`, this switch family's bank-select
  register). This is the mechanism 63 rounds of searching the
  application firmware never found, because it only exists in the
  bootloader (Round 64) -- this script would have shown that directly.
  Deliberately scans the whole instruction stream linearly rather than
  trusting Ghidra's own function bodies, after verifying directly that
  doing it per-function produces a false negative on this exact
  binary's own founding example (its Ghidra-recognized body is 6 bytes
  long; the real pattern is 100+ bytes further in, same straight-line
  routine).
- `FarPointerMirageChecker.java` -- automates the single most-repeated
  manual lesson in this project (Rounds 22, 25, 29, 61, 75/77 --
  "GHIDRA-NOTES.md"'s "far-pointer mirage" rule): flags any call
  preceded by an `R3`/`R2`/`R1` immediate-load setup whose callee never
  references those registers in its own first several instructions.
  Run against this project's own loader binary, it flags exactly the
  calls this project already identified by hand as fabricated/
  irrelevant register setups (`tiny_store_a_at_r0`, `format_string_
  printf_engine`, and others) -- a real, specific confirmation, not a
  guess at what it should find.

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
