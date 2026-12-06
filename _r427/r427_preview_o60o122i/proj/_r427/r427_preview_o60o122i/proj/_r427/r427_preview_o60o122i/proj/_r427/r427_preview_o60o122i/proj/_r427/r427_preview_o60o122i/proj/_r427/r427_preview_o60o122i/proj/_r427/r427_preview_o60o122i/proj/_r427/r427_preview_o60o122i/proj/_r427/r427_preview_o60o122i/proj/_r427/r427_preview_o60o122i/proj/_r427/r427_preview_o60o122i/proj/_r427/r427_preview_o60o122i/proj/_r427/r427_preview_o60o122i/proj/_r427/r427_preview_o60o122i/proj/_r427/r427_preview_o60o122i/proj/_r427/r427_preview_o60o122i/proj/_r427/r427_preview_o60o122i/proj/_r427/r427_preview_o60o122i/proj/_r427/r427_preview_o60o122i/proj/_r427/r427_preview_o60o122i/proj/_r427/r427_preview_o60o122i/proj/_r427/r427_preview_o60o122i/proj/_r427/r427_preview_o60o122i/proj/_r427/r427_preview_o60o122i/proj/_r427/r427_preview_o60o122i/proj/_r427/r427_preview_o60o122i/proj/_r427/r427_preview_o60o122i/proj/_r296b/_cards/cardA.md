# Card A · R296b · 0x87c584 compared-register provenance

You are a static reverse-engineering executor on a Linux host. Do NOT launch gamemd.exe, do NOT run any GUI or dynamic tools, do NOT disassemble the whole .text with detail=True. Use only the streaming TSV and bounded PE seeks described below.

## Data sources (read-only)
- TSV: /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv
  - Each line: address hex TAB rawbytes hex TAB mnemonic TAB operands
  - sha256 must equal 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, row count 1392706.
- PE: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
  - sha256 must equal 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, ImageBase 0x400000.

## Question
The three compare sites against global dword [0x87c584] are at 0x7c9473, 0x7d0f9a and 0x7d339b. Prior work (R296) established that the first two compare esi and the third compares ebx, that the first conditional jumps are ja 0x7c949d, ja 0x7d0fe4 and ja 0x7d33c0, and that the immediate upstream shapes differ. That result used a 16-row-before window. The unresolved question is the provenance of the compared register VALUE: is esi or ebx at each site derived from the SAME upstream expression (H2, shared source), or from DISTINCT arithmetic/data sources (H1, distinct sources)?

## Hypothesis and discriminating observation
- H1: the nearest register-defining instruction for the compared register differs by site (different source operand or different arithmetic), so the three guards compare unrelated values.
- H2: all three compared registers trace back to the same defining expression (same source register or same memory operand with the same offset).
Discriminator: for each site, find the nearest preceding instruction that writes the compared register (esi for 0x7c9473 and 0x7d0f9a, ebx for 0x7d339b), within a bounded 64-row window before the site. Report that instruction address, its mnemonic and operands, the number of rows between it and the compare, and any intervening write to the same register. Also report whether the defining instruction's source is a register, a stack slot, a global, or an arithmetic result.

## Method constraints (mandatory)
1. Write one Python script at /home/t628/projects/ra2-campaign-forge/_r296b/cardA/evidence.py.
2. The script must do ONE streaming pass over insn.tsv (open in text mode, iterate line by line, hash bytes while reading). Keep only a rolling deque of the last 64 decoded rows plus, for each target site, the exact compare row and the first conditional jump after it. Do not load the whole TSV into memory.
3. For each target, within the 64-row window, scan backward from the compare for the nearest instruction whose destination operand is the compared register. Treat these as writes: destination equals the bare register; destination starts with the register followed by comma (two-operand form); or any instruction that explicitly lists the register as destination per common x86 mnemonics (mov, lea, add, sub, and, or, xor, inc, dec, imul, shl, shr, sar, pop, xchg). Count ALL such writes in the window and report each with its row distance from the compare.
4. For the compare row itself, emit its address, raw bytes, mnemonic and operands. For the first conditional jump after it, emit address, raw bytes, mnemonic, operands.
5. Read PE bytes only via bounded seeks: parse the PE section table, map each target virtual address to a file offset, read exactly 16 bytes at 0x7c9473, 0x7d0f9a, 0x7d339b and at the three nearest register-defining instruction addresses. Emit the hex bytes. Negative control: read 16 bytes at 0x7c9474 and 0x7d0f9b and emit them; these must not equal the aligned compare encodings.
6. Emit a sha256-chained transcript: every emitted line is hashed in order and the final line is the chain digest. Include at the start: TSV sha256, TSV row count, PE sha256, ImageBase, and boolean match flags against the expected values above. Include a POSITIVE CONTROL: assert the three compare lines contain the exact operands expected from R296 (esi for the first two, ebx for the third) and emit PASS/FAIL. Include a NEGATIVE CONTROL: assert a fabricated address 0x7c9474 is not a compare to [0x87c584] in the TSV (zero hits) and emit PASS/FAIL.
7. Save the transcript to /home/t628/projects/ra2-campaign-forge/_r296b/cardA/result.txt via shell redirection when you run the script. Also write a short plain-text SUMMARY_A.md in the same directory stating the three nearest-definer results, the write counts, and your H1/H2 verdict. No backticks anywhere in any file you write. All files LF-only with zero CR bytes.

## Deliverables
- _r296b/cardA/evidence.py
- _r296b/cardA/result.txt
- _r296b/cardA/SUMMARY_A.md

Run your script once, verify the controls pass, and finish. Keep the total work tight and do not iteratively probe individual addresses. Requested budget: 80 turns; deliver as soon as the recomputable result is in hand.
