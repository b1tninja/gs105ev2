// Walks every disassembled instruction's real call/jump flow targets and
// reports any target that has no Instruction defined at it.
//
// Context (see ../../docs/GHIDRA-NOTES.md Round 71/72): this toolchain's
// output deliberately reuses the trailing operand byte(s) of a short
// unconditional jump as the entry opcode of a different, real routine,
// reached only via a far call that targets that overlapping address.
// Ghidra's own analyzers won't follow that on their own -- the conflicting
// jump already claims those bytes -- so every genuine instance looks
// exactly like this scan's output: a real xref whose destination has no
// instruction. The remaining, much larger share of hits are just ordinary
// not-yet-disassembled code (confirm by checking whether `disassemble()`
// at the target succeeds cleanly, with no clear needed first); this script
// does not try to tell the two apart automatically, because the
// disassemble_bytes-style "success" flag Ghidra reports is not
// trustworthy on its own (it can report success while silently declining
// to commit an instruction) -- always verify what actually landed.
//
// Found two real overlapping-entry instances this way (CODE:0x0016,
// CODE:0x5220); use ClearAndRedisassemble.java to resolve a hit once you've
// decided it's a genuine overlap rather than an ordinary gap.
//
// Usage: run against the program you want to check (no arguments). Rerun
// after disassembling any new region -- clearing one conflict can't
// retroactively surface others.
//
//@category GS105Ev2.Firmware
//@menupath Analysis.GS105Ev2.Find Orphaned Flow Targets

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.symbol.FlowType;

public class FindOrphanedFlowTargets extends GhidraScript {

    @Override
    protected void run() throws Exception {
        Listing listing = currentProgram.getListing();
        int scanned = 0;
        int hits = 0;

        Instruction instr = listing.getInstructions(true).hasNext()
                ? listing.getInstructions(true).next()
                : null;

        while (instr != null && !monitor.isCancelled()) {
            FlowType flowType = instr.getFlowType();
            if (flowType.isCall() || flowType.isJump()) {
                for (Address target : instr.getFlows()) {
                    if (listing.getInstructionAt(target) == null) {
                        println(instr.getMinAddress() + " (" + instr.toString()
                                + ") -> " + target + "  [NO INSTRUCTION DEFINED]");
                        hits++;
                    }
                }
            }
            scanned++;
            instr = instr.getNext();
        }

        println("Scanned " + scanned + " instructions. Orphaned call/jump targets: " + hits);
    }
}
