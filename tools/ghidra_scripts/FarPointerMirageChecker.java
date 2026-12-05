// Keil C51-specific, NOT generic 8051: automates this project's single
// most repeated lesson -- "the MOV R3/R2/R1 far-pointer-loading idiom
// often doesn't mean what it naively looks like; verify the callee's own
// entry instructions before trusting it." Caught by hand at least five
// times this project (Rounds 22, 25, 29, 61, 75/77 -- the last one on
// this project's OWN output, not just the firmware's), each time costing
// a round of manual disassembly to catch.
//
// Grounded directly in Keil's own current documentation (not inferred),
// read primary-source rather than taken from memory or search snippets:
// "Cx51 User's Guide > Advanced Programming > Interfacing C to Assembler
// > Function Parameters > Passing in Registers"
// (https://support.arm.com/documentation/101655/0961/Cx51-User-s-Guide/
// Advanced-Programming/Interfacing-C-to-Assembler/Function-Parameters/
// Passing-in-Registers), confirmed live 2026-12-05. Quoted directly:
// "C functions may pass parameters in registers and fixed memory
// locations. A maximum of 3 parameters may be passed in registers. All
// other parameters are passed using fixed memory locations." The exact
// register groups it documents, by argument type and position:
//
//   Arg#   char/1-byte-ptr   int/2-byte-ptr        long/float   generic ptr
//   1      R7                R6:R7 (MSB R6,LSB R7)  R4-R7       R1:R3
//   2      R5                R4:R5 (MSB R4,LSB R5)  R4-R7       R1:R3
//   3      R3                R2:R3 (MSB R2,LSB R3)  (n/a)       R1:R3
//
// (generic pointer: R3 = memory-type tag, R2 = MSB, R1 = LSB -- note the
// table's own "R1:R3" notation means the 3-byte group R1,R2,R3 together,
// not a range; this project's own empirical finding, that this specific
// firmware's banked code uses (R3-1)&0x3F as a bank number rather than
// the plain idata=0x00/xdata=0x01/code=0xFF tag the same guide documents
// for ordinary generic pointers, stands as a real documented divergence,
// not a reading error -- see GHIDRA-NOTES.md on Keil C51 primary-source
// research).
//
// Note a generic pointer ALWAYS uses R1:R2:R3 regardless of which
// argument position it's in -- unlike every other type, whose registers
// shift with position. This script checks every one of the six distinct
// register groups above (not just R1:R2:R3 as an earlier version did),
// since any of them being loaded by immediates right before a call and
// then never referenced by the callee is the same mirage, just for a
// different argument type.
//
// For every LCALL/ACALL immediately preceded by a full register group
// from the table above being set to literal immediates, this checks
// whether the callee's own first several real instructions ever
// reference every register in that same group. If none do, it's flagged
// as a likely mirage -- the setup looks like a real parameter, but the
// callee isn't actually consuming it that way (it may use DPTR, fixed
// INTMEM globals named `?function?BYTE` per the same Guide's "Passing in
// Memory" page, or something else entirely -- this script doesn't try to
// guess which; it only flags the mismatch for a human to resolve the way
// every prior instance in this project was resolved, by disassembling
// the callee directly).
//
// False negatives are expected and fine: a real parameter-consuming
// callee that happens to reference the group indirectly (through a
// sub-call, say) outside the lookahead window won't be flagged. This is
// a lead generator, not a verdict.
//
//@category GS105Ev2.Firmware
//@menupath Analysis.GS105Ev2.Check For Far-Pointer Mirages

import java.util.ArrayList;
import java.util.List;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.symbol.FlowType;

public class FarPointerMirageChecker extends GhidraScript {

	private static final int LOOKBACK_INSTRUCTIONS = 8;
	private static final int CALLEE_LOOKAHEAD_INSTRUCTIONS = 10;

	/**
	 * The six distinct register groups Keil's own documentation lists for
	 * passing up to 3 parameters in registers (see the file header for the
	 * exact citation). Each group is checked independently and as a whole
	 * -- a mirage is "this entire group was set, but none of it is used",
	 * not "any one register of it".
	 */
	private static final String[][] PARAMETER_REGISTER_GROUPS = {
		{ "R7" }, // char / 1-byte ptr, arg 1
		{ "R5" }, // char / 1-byte ptr, arg 2
		{ "R3" }, // char / 1-byte ptr, arg 3 (overlaps the generic-pointer group below)
		{ "R6", "R7" }, // int / 2-byte ptr, arg 1
		{ "R4", "R5" }, // int / 2-byte ptr, arg 2
		{ "R2", "R3" }, // int / 2-byte ptr, arg 3
		{ "R4", "R5", "R6", "R7" }, // long / float, arg 1 or 2
		{ "R1", "R2", "R3" }, // generic pointer, any arg position
	};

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
				List<String[]> matchedGroups = findFullyImmediateLoadedGroups(instruction);

				for (String[] group : matchedGroups) {
					for (Address target : instruction.getFlows()) {
						if (!calleeReferencesAllRegisters(target, group)) {
							println(instruction.getMinAddress() + " (" + instruction
									+ ") sets " + describeGroup(group)
									+ " by immediate right before calling " + target
									+ ", but that callee's first "
									+ CALLEE_LOOKAHEAD_INSTRUCTIONS
									+ " instructions never reference all of " + describeGroup(group)
									+ " -- possible mirage (Keil parameter-register group set but"
									+ " unused), verify the callee directly.");
							flagged++;
						}
					}
				}
			}

			instruction = instruction.getNext();
		}

		println("Scanned " + scanned + " call instructions. Possible register-group mirages: " + flagged);
	}

	/** Which of the documented parameter-register groups were fully set by immediate MOVs before this call. */
	private List<String[]> findFullyImmediateLoadedGroups(Instruction call) {
		boolean[] setByImmediate = new boolean[8]; // index: R0..R7
		Instruction current = call.getPrevious();
		for (int i = 0; current != null && i < LOOKBACK_INSTRUCTIONS; i++, current =
			current.getPrevious()) {
			if (!current.getMnemonicString().equalsIgnoreCase("MOV")) {
				continue;
			}
			String text = current.toString();
			for (int r = 0; r < 8; r++) {
				if (text.matches("(?i).*\\bR" + r + ",#.*")) {
					setByImmediate[r] = true;
				}
			}
		}

		List<String[]> matched = new ArrayList<>();
		for (String[] group : PARAMETER_REGISTER_GROUPS) {
			boolean allSet = true;
			for (String reg : group) {
				int r = Integer.parseInt(reg.substring(1));
				if (!setByImmediate[r]) {
					allSet = false;
					break;
				}
			}
			if (allSet) {
				matched.add(group);
			}
		}

		// Several groups overlap (R3 within R2:R3 within R1:R2:R3) -- when a
		// bigger group fully matches, reporting its subsets too is pure noise
		// about the exact same call, not a second finding. Keep only groups
		// that aren't a proper subset of another matched group.
		List<String[]> maximal = new ArrayList<>();
		for (String[] candidate : matched) {
			boolean isSubsetOfAnother = false;
			for (String[] other : matched) {
				if (other == candidate || other.length <= candidate.length) {
					continue;
				}
				if (isSubset(candidate, other)) {
					isSubsetOfAnother = true;
					break;
				}
			}
			if (!isSubsetOfAnother) {
				maximal.add(candidate);
			}
		}
		return maximal;
	}

	private boolean isSubset(String[] smaller, String[] bigger) {
		for (String reg : smaller) {
			boolean found = false;
			for (String other : bigger) {
				if (reg.equals(other)) {
					found = true;
					break;
				}
			}
			if (!found) {
				return false;
			}
		}
		return true;
	}

	private boolean calleeReferencesAllRegisters(Address calleeEntry, String[] group) {
		Listing listing = currentProgram.getListing();
		boolean[] referenced = new boolean[group.length];

		Instruction current = listing.getInstructionAt(calleeEntry);
		for (int i = 0; current != null && i < CALLEE_LOOKAHEAD_INSTRUCTIONS; i++, current =
			current.getNext()) {
			String text = current.toString();
			for (int g = 0; g < group.length; g++) {
				if (text.matches("(?i).*\\b" + group[g] + "\\b.*")) {
					referenced[g] = true;
				}
			}

			boolean allReferenced = true;
			for (boolean b : referenced) {
				allReferenced &= b;
			}
			if (allReferenced) {
				return true;
			}

			// A return before every register in the group is referenced means
			// the callee's own body never touches the full group at all.
			FlowType flow = current.getFlowType();
			if (flow.isTerminal() && !flow.isCall()) {
				break;
			}
		}
		return false;
	}

	private String describeGroup(String[] group) {
		return String.join(":", group);
	}
}
