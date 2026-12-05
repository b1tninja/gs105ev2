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

## Running these

Either:

- Copy into your Ghidra user scripts directory (where `run_script_inline`
  via `ghidra-mcp` also writes its own temp scripts) and run from
  Ghidra's Script Manager, or
- Add this directory as a script bundle in Ghidra's Script Manager
  (the folder icon / "Script Directories..."), so they show up without
  copying.

Both scripts print to the Ghidra console. Neither one guesses which
orphaned targets are genuine overlaps versus ordinary not-yet-
disassembled gaps -- that judgment call (checking whether the decoded
bytes look like real code or garbage) is still manual, same as every
other finding in this project.
