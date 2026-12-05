// Keil C51-specific, NOT generic 8051: automates this project's single
// most repeated lesson -- "the MOV R3/R2/R1 far-pointer-loading idiom
// often doesn't mean what it naively looks like; verify the callee's own
// entry instructions before trusting it." Caught by hand at least five
// times this project (Rounds 22, 25, 29, 61, 75/77 -- the last one on
// this project's OWN output, not just the firmware's), each time costing
// a round of manual disassembly to catch.
//
// Specifically Keil's, not 8051-the-ISA's: this only means anything
// because Keil C51's classic SMALL/non-reentrant calling convention
// passes a generic far pointer as three bytes in R3:R2:R1 (R3 the
// memory-type/bank tag, R2:R1 the 16-bit offset -- confirmed in this
// project against Keil's own documented L51 banked-linker trampoline
// shape, GHIDRA-NOTES.md around "auto-generated inter-bank call glue"),
// and because that convention's non-reentrant, fixed-storage-location
// parameter passing is exactly what produces the "looks like a real
// argument, isn't" decompiler mirages this project keeps re-discovering.
// A different 8051 toolchain (SDCC, IAR, Raisonance, hand-written
// assembly) uses a different calling convention entirely, and this
// heuristic would likely be noise, not signal, against its output.
//
// For every LCALL/ACALL whose immediately preceding instructions set R3,
// R2 and/or R1 to literal immediates (the idiom), this checks whether the
// callee's own first several real instructions ever reference those same
// registers directly. If none of them do, it's flagged as a likely
// mirage: the setup looks like a far-pointer call, but the callee isn't
// actually consuming R3:R2:R1 as one (it may use DPTR, fixed INTMEM
// globals, or something else entirely -- this script doesn't try to guess
// which; it only flags the mismatch for a human to resolve the way every
// prior instance in this project was resolved, by disassembling the
// callee directly).
//
// False negatives are expected and fine: a real far-pointer callee that
// happens to touch R3/R2/R1 indirectly (through a sub-call, say) within
// the lookahead window won't be flagged. This is a lead generator, not a
// verdict.
//
//@category GS105Ev2.Firmware
//@menupath Analysis.GS105Ev2.Check For Far-Pointer Mirages

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.symbol.FlowType;

public class FarPointerMirageChecker extends GhidraScript {

	private static final int LOOKBACK_INSTRUCTIONS = 6;
	private static final int CALLEE_LOOKAHEAD_INSTRUCTIONS = 10;

	@Override
	protected void run() throws Exception {
		Listing listing = currentProgram.getListing();
		int scanned = 0;
		int flagged = 0;

		Instruction instruction = listing.getInstructions(true).hasNext()
				? listing.getInstructions(true).next()
				: null;

		while (instruction != null) {
			if (monitor.isCancelled()) {
				break;
			}

			FlowType flowType = instruction.getFlowType();
			if (flowType.isCall()) {
				scanned++;
				boolean[] registersSetByImmediate = findImmediateLoadsBefore(instruction);
				boolean anySet =
					registersSetByImmediate[0] || registersSetByImmediate[1] || registersSetByImmediate[2];

				if (anySet) {
					for (Address target : instruction.getFlows()) {
						if (!calleeReferencesRegisters(target, registersSetByImmediate)) {
							println(instruction.getMinAddress() + " (" + instruction
									+ ") sets "
									+ describeRegisters(registersSetByImmediate)
									+ " by immediate right before calling " + target
									+ ", but that callee's first "
									+ CALLEE_LOOKAHEAD_INSTRUCTIONS
									+ " instructions never reference " + describeRegisters(
										registersSetByImmediate)
									+ " -- possible far-pointer mirage, verify the callee directly.");
							flagged++;
						}
					}
				}
			}

			instruction = instruction.getNext();
		}

		println("Scanned " + scanned + " call instructions. Possible far-pointer mirages: " + flagged);
	}

	/** Index 0 = R3, 1 = R2, 2 = R1 -- the classic far-pointer triple, high to low. */
	private boolean[] findImmediateLoadsBefore(Instruction call) {
		boolean[] result = new boolean[3];
		Instruction current = call.getPrevious();
		for (int i = 0; current != null && i < LOOKBACK_INSTRUCTIONS; i++, current =
			current.getPrevious()) {
			String text = current.toString();
			if (!current.getMnemonicString().equalsIgnoreCase("MOV")) {
				continue;
			}
			if (text.matches("(?i).*\\bR3,#.*")) {
				result[0] = true;
			}
			else if (text.matches("(?i).*\\bR2,#.*")) {
				result[1] = true;
			}
			else if (text.matches("(?i).*\\bR1,#.*")) {
				result[2] = true;
			}
		}
		return result;
	}

	private boolean calleeReferencesRegisters(Address calleeEntry, boolean[] registersToCheck) {
		Listing listing = currentProgram.getListing();
		Instruction current = listing.getInstructionAt(calleeEntry);
		for (int i = 0; current != null && i < CALLEE_LOOKAHEAD_INSTRUCTIONS; i++, current =
			current.getNext()) {
			String text = current.toString();
			if (registersToCheck[0] && text.matches("(?i).*\\bR3\\b.*")) {
				return true;
			}
			if (registersToCheck[1] && text.matches("(?i).*\\bR2\\b.*")) {
				return true;
			}
			if (registersToCheck[2] && text.matches("(?i).*\\bR1\\b.*")) {
				return true;
			}
			// A return before any reference means the callee itself never
			// touches these registers in its own body at all.
			FlowType flow = current.getFlowType();
			if (flow.isTerminal() && !flow.isCall()) {
				break;
			}
		}
		return false;
	}

	private String describeRegisters(boolean[] registers) {
		StringBuilder sb = new StringBuilder();
		if (registers[0]) {
			sb.append("R3");
		}
		if (registers[1]) {
			sb.append(sb.length() > 0 ? ":R2" : "R2");
		}
		if (registers[2]) {
			sb.append(sb.length() > 0 ? ":R1" : "R1");
		}
		return sb.toString();
	}
}
