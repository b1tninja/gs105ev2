# `keil_c51_gs105ev2_loader.fidb`

A Ghidra FunctionID (FID) database, seeded from the 12 non-default-named
functions this project identified by hand in `GS105Ev2_loader_V1.4.0.5.bin`
(language `8051:BE:16:default`). Built via `FidService.createNewLibraryFromPrograms`,
properly persisted (verified: survives close + reopen with the library and
all function records intact).

## Why this exists

Keil C51's standard runtime library ships dozens of small, fixed helper
routines (all named `?C?...`, e.g. `?C?LSTKXDATA`) that are close to
byte-identical across any firmware built with that toolchain. A FID
database is Ghidra's own mechanism for recognizing exactly this kind of
thing automatically on import -- this project's own `GHIDRA-NOTES.md`
flagged the gap directly: "there's no Function ID/BinDiff-style database
for this 8051 + Keil C51 target" (around Round 12). This is a first,
small step toward filling it -- not the Keil library itself (which this
project hasn't obtained separately), but this binary's own named helpers,
as a seed.

## Known limitation -- not yet usable for live queries

Building and persisting the database works and is verified correct at
the data level. **Querying against it does not work in this session**:
`FidService.canProcess(language)` / `FidFile.canProcessLanguage(language)`
consistently return `false` for this database and this language, even
after:

- Confirming the library record is actually persisted (`FidDB.
  getAllLibraries()` returns it, with the correct `LanguageID`, after a
  full close and reopen of the file).
- Working around two real traps in Ghidra's own FID code hit while
  building this: `FidDB.saveRawDatabaseFile()` throws `AssertException:
  Can't save during transaction` if called on a `FidDB` still mid-
  ingest (the actual correct call is `FidDB.saveDatabase(comment,
  monitor)`, which ends the open transaction, saves, and reopens one);
  and `FidFile.canProcessLanguage()`'s lazy `supportedLanguages` cache
  is only ever populated as a side effect of a prior `getFidFile.
  getFidDB(...)` call on that same `FidFile` object, not by reading the
  database fresh -- a stale/empty cache on a newly-constructed `FidFile`
  silently reports "doesn't support this language" even when the
  database plainly does.
- Forcing that cache to populate first (calling `getFidDB(false)` once
  before checking) did **not** resolve it either -- `canProcessLanguage`
  still returns `false` after that, for a reason not isolated in this
  session. Not investigated further: this is a genuinely separate,
  deeper issue from the two traps above, and chasing it further hit
  diminishing returns.

So: this file is real, correct, and a legitimate seed for future work,
but **don't expect `Tools > Function ID > ...` or a scripted query to
recognize it yet** without resolving this last piece first. Worth
revisiting with a debugger attached to Ghidra itself (not reachable
from this session's MCP-bridge/script-based tooling) rather than more
black-box guessing.
