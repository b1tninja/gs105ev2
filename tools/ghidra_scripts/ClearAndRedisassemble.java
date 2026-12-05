// Clears a small conflicting code range and lets Ghidra redisassemble from
// a target address inside it, then reports what landed there.
//
// This is the exact move that resolved GHIDRA-NOTES.md Round 71 and 72:
// a real xref (a far call) targets a byte that is currently the trailing
// operand of some other, unrelated instruction (usually a short
// unconditional jump dead-reached only by fallthrough from a RET).
// create_function and disassemble_bytes both refuse or silently no-op on
// that conflict -- clearing the listing first is what lets Ghidra commit
// a real instruction at the overlapping address.
//
// This does not decide whether a hit from FindOrphanedFlowTargets.java is
// a genuine overlap worth this treatment, or just an ordinary
// not-yet-disassembled gap (try a plain disassemble() at the target first;
// if that cleanly succeeds with no conflict, you don't need this script).
// Always re-run FindOrphanedFlowTargets.java after, and sanity-check the
// result against the call site's own evidence (does the decoded sequence
// look like real code, or garbage?) before trusting it -- this project has
// gotten manual 8051 decoding wrong before, and an automated clear is no
// more trustworthy than a manual one if the target address itself is a
// guess.
//
// Prompts for: the start of the range to clear, the end of the range to
// clear, and the address to redisassemble from (normally inside that
// range). Clear only as much as you need -- clearing too wide can delete
// real, already-verified instructions nearby.
//
//@category GS105Ev2.Firmware
//@menupath Analysis.GS105Ev2.Clear And Redisassemble

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;

public class ClearAndRedisassemble extends GhidraScript {

    @Override
    protected void run() throws Exception {
        Address clearStart = askAddress("Clear range start", "First address to clear (inclusive)");
        Address clearEnd = askAddress("Clear range end", "Last address to clear (inclusive)");
        Address target = askAddress("Redisassemble from", "Address to redisassemble from (usually inside the cleared range)");

        clearListing(clearStart, clearEnd);
        boolean ok = disassemble(target);
        println("disassemble(" + target + ") returned: " + ok);

        Listing listing = currentProgram.getListing();
        Instruction instr = listing.getInstructionAt(target);
        if (instr == null) {
            println("No instruction committed at " + target + " -- inspect manually.");
            return;
        }

        println("Confirmed instructions from " + target + ":");
        int shown = 0;
        while (instr != null && shown < 12) {
            println("  " + instr.getMinAddress() + ": " + instr.toString());
            instr = instr.getNext();
            shown++;
        }
    }
}
