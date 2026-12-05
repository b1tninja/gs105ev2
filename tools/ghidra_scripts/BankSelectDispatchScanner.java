// 8051-family-specific, NOT generic: scans for the "select a bank, do real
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
// Defaults to SFR 0x96 (this GS105Ev2 switch family's bank-select
// register), but takes any SFR address, since other NETGEAR switch
// firmware on a related 8051 variant would plausibly use a different one.
//
// Deliberately scans the WHOLE instruction stream linearly rather than
// trusting Ghidra's own Function bodies: verified directly against this
// project's own program (GS105Ev2_loader_V1.4.0.5.bin) that doing it by
// function produces a false negative on the exact pattern this script
// exists to find -- Round 64's bank_crosses_checksum_pass has a Ghidra-
// recognized body only 6 bytes long (the same chronic function-boundary
// truncation this whole project kept hitting), nowhere near the real
// PUSH/MOV/POP 100+ bytes later that are still part of the same routine
// by straight-line execution. A RET/RETI is used as the "end of routine"
// boundary instead, since that's a real property of the bytes rather
// than a Ghidra analysis artifact that can be wrong independent of them.
//
//@category GS105Ev2.Firmware
//@menupath Analysis.GS105Ev2.Scan For Bank-Select Dispatch Pattern

import java.util.ArrayList;
import java.util.List;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;

public class BankSelectDispatchScanner extends GhidraScript {

	private static final int DEFAULT_BANK_SELECT_SFR = 0x96;

	@Override
	protected void run() throws Exception {
		int bankSelectSfr = DEFAULT_BANK_SELECT_SFR;
		String input = askString("Bank-select SFR address",
			"Direct address of the bank-select SFR to look for (hex, no prefix)",
			Integer.toHexString(DEFAULT_BANK_SELECT_SFR));
		try {
			bankSelectSfr = Integer.parseInt(input.trim(), 16);
		}
		catch (NumberFormatException e) {
			println("Could not parse '" + input + "' as hex -- using default 0x"
				+ Integer.toHexString(DEFAULT_BANK_SELECT_SFR));
		}
		String sfrHex = "0x" + Integer.toHexString(bankSelectSfr);

		Listing listing = currentProgram.getListing();
		Instruction instruction = listing.getInstructions(true).hasNext()
				? listing.getInstructions(true).next()
				: null;

		boolean sawPush = false;
		boolean sawSelect = false;
		List<String> evidence = new ArrayList<>();
		int hits = 0;
		int scanned = 0;

		while (instruction != null) {
			if (monitor.isCancelled()) {
				break;
			}
			scanned++;

			String text = instruction.toString();
			String mnemonic = instruction.getMnemonicString();

			if (text.toLowerCase().contains(sfrHex)) {
				if (mnemonic.equalsIgnoreCase("PUSH")) {
					sawPush = true;
					sawSelect = false;
					evidence.clear();
					evidence.add(instruction.getMinAddress() + ": " + text + "  (save)");
				}
				else if (mnemonic.equalsIgnoreCase("MOV") && sawPush) {
					sawSelect = true;
					evidence.add(instruction.getMinAddress() + ": " + text + "  (select)");
				}
				else if (mnemonic.equalsIgnoreCase("POP") && sawPush && sawSelect) {
					evidence.add(instruction.getMinAddress() + ": " + text + "  (restore)");
					println("Candidate (bank-select dispatch pattern):");
					for (String line : evidence) {
						println("  " + line);
					}
					hits++;
					sawPush = false;
					sawSelect = false;
					evidence.clear();
				}
			}

			if (mnemonic.equalsIgnoreCase("RET") || mnemonic.equalsIgnoreCase("RETI")) {
				sawPush = false;
				sawSelect = false;
				evidence.clear();
			}

			instruction = instruction.getNext();
		}

		println("Scanned " + scanned + " instructions. Bank-select dispatch candidates: " + hits);
	}
}
