// Chip/vendor-specific, not generic 8051 and not quite Keil-C51-specific
// either (contrast FarPointerMirageChecker.java, which really is tied to
// Keil's calling convention): scans for the "select a bank, do real
// work, switch back" pattern -- PUSH <bank-select SFR>; MOV <SFR>,#imm;
// ... ; POP <bank-select SFR> -- that this project spent 60+ rounds
// looking for by hand in the application firmware before finding it in the
// bootloader instead (GHIDRA-NOTES.md Round 10 for how SFR 0x96 was
// identified, Round 59 for the exhaustive "only six writes, none switch-
// and-stay" negative result in the app image, Round 64 for finding the
// real thing in the loader). If this script had existed on day one, it
// would have shown Round 64's finding directly instead of taking 63 rounds
// of elimination to get there.
//
// The SFR address (0x96) is this specific chip's bank-select register,
// not an 8051-architecture constant -- a different chip in this NETGEAR
// switch family, or a different vendor's banked 8051, would plausibly
// wire bank selection to a different SFR, hence the configurable prompt.
// The PUSH/MOV/POP *shape* itself is just a natural save-switch-restore
// idiom any compiler targeting a banked SFR like this would likely
// produce (Keil's own inter-bank-call linker glue uses exactly this
// shape, per GHIDRA-NOTES.md's "auto-generated inter-bank call glue"
// finding) -- but unlike FarPointerMirageChecker's heuristic, this one
// isn't specifically betting on Keil's calling convention, just on this
// chip's SFR and a generic save/select/restore pattern.
//
// Scans RAW BYTES in every initialized CODE-space memory block directly
// (PUSH direct = 0xC0, MOV direct,#imm = 0x75, POP direct = 0xD0, matching
// <sfr> as the direct-address operand) -- it deliberately does NOT depend
// on anything being disassembled first. Two earlier versions of this
// script did (first per-Function body, then per-committed-Instruction),
// and both produced a real, demonstrated false negative: Round 64's own
// bank_crosses_checksum_pass was undisassembled at the time (narrated from
// raw bytes, never actually committed to Ghidra's database), and Round
// 84 found a second, genuinely real bank-select site purely via a raw
// search_byte_patterns query that the instruction-walking version would
// never have reached on its own. Scanning bytes directly closes both
// gaps at once, at the cost of needing the window-size bounds below
// instead of a real "where does this routine end" boundary -- a
// deliberate trade given how often this project's own function/
// instruction boundaries have turned out to be wrong independent of the
// bytes.
//
//@category GS105Ev2.Firmware
//@menupath Analysis.GS105Ev2.Scan For Bank-Select Dispatch Pattern

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;

public class BankSelectDispatchScanner extends GhidraScript {

	private static final int DEFAULT_BANK_SELECT_SFR = 0x96;
	private static final int PUSH_DIRECT = 0xC0;
	private static final int MOV_DIRECT_IMMEDIATE = 0x75;
	private static final int POP_DIRECT = 0xD0;

	/** How far past a PUSH to look for the matching MOV <sfr>,#imm ("select"). */
	private static final int SELECT_WINDOW_BYTES = 32;
	/** How far past the select to look for the matching POP <sfr> ("restore"). */
	private static final int RESTORE_WINDOW_BYTES = 512;

	@Override
	protected void run() throws Exception {
		int bankSelectSfr = DEFAULT_BANK_SELECT_SFR;
		String input = askString("Bank-select SFR address",
			"Direct address of the bank-select SFR to look for (hex, no prefix)",
			Integer.toHexString(DEFAULT_BANK_SELECT_SFR));
		try {
			bankSelectSfr = Integer.parseInt(input.trim(), 16) & 0xFF;
		}
		catch (NumberFormatException e) {
			println("Could not parse '" + input + "' as hex -- using default 0x"
				+ Integer.toHexString(DEFAULT_BANK_SELECT_SFR));
		}

		Memory memory = currentProgram.getMemory();
		int hits = 0;
		long bytesScanned = 0;

		for (MemoryBlock block : memory.getBlocks()) {
			if (monitor.isCancelled()) {
				break;
			}
			if (!block.isInitialized() || !isCodeSpace(block)) {
				continue;
			}

			Address blockStart = block.getStart();
			Address blockEnd = block.getEnd();
			long blockLength = block.getSize();
			bytesScanned += blockLength;

			for (long offset = 0; offset < blockLength - 1; offset++) {
				if (monitor.isCancelled()) {
					break;
				}
				Address pushAddr = blockStart.add(offset);
				if (readUnsignedByte(block, pushAddr) != PUSH_DIRECT) {
					continue;
				}
				if (readUnsignedByte(block, pushAddr.add(1)) != bankSelectSfr) {
					continue;
				}

				Address selectAddr =
					findMatch(block, pushAddr.add(2), blockEnd, SELECT_WINDOW_BYTES,
						MOV_DIRECT_IMMEDIATE, bankSelectSfr);
				if (selectAddr == null) {
					continue;
				}

				Address afterSelect = selectAddr.add(3); // opcode + direct-addr + immediate
				Address restoreAddr = findMatch(block, afterSelect, blockEnd,
					RESTORE_WINDOW_BYTES, POP_DIRECT, bankSelectSfr);
				if (restoreAddr == null) {
					continue;
				}

				println("Candidate (bank-select dispatch pattern):");
				println("  " + pushAddr + ": PUSH 0x" + Integer.toHexString(bankSelectSfr)
					+ "  (save)");
				println("  " + selectAddr + ": MOV 0x" + Integer.toHexString(bankSelectSfr)
					+ ",#imm  (select)");
				println("  " + restoreAddr + ": POP 0x" + Integer.toHexString(bankSelectSfr)
					+ "  (restore)");
				hits++;
			}
		}

		println("Scanned " + bytesScanned + " bytes across all initialized CODE blocks. "
			+ "Bank-select dispatch candidates: " + hits);
	}

	/** Raw byte-pattern search for a 2-byte opcode+direct-address pair within a window. */
	private Address findMatch(MemoryBlock block, Address from, Address blockEnd, int windowBytes,
			int opcode, int directAddress) {
		Address limit = from.add(windowBytes);
		if (limit.compareTo(blockEnd) > 0) {
			limit = blockEnd;
		}
		Address current = from;
		while (current.compareTo(limit) < 0) {
			if (readUnsignedByte(block, current) == opcode
				&& readUnsignedByte(block, current.add(1)) == directAddress) {
				return current;
			}
			current = current.add(1);
		}
		return null;
	}

	private int readUnsignedByte(MemoryBlock block, Address address) {
		try {
			if (!block.contains(address)) {
				return -1;
			}
			return block.getByte(address) & 0xFF;
		}
		catch (Exception e) {
			return -1;
		}
	}

	private boolean isCodeSpace(MemoryBlock block) {
		return block.getStart().getAddressSpace().getName().equalsIgnoreCase("CODE");
	}
}
