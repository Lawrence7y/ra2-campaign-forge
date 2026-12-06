# Card B · R296b · 0x7cfb03 global write data source

You are a static reverse-engineering executor on a Linux host. Do NOT launch gamemd.exe, do NOT run any GUI or dynamic tools, do NOT disassemble the whole .text with detail=True. Use only the streaming TSV and bounded PE seeks described below.

## Data sources (read-only)
- TSV: /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv
  - Each line: address hex TAB rawbytes hex TAB mnemonic TAB operands
  - sha256 must equal 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, row count 1392706.
- PE: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
  - sha256 must equal 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, ImageBase 0x400000.

## Question
R296 established that global 0xb78b90 is written at 0x7cf79c and 0x7cfb03, compared at 0x7cfae7 and 0x7cfdf5, and cleared at 0x7cfe08. The write at 0x7cfb03 inside the free/destructor body is the one that stores a value into 0xb78b90. The unresolved question is the data source of that stored value: does it come from a single explicit instruction sequence (H1), or are there multiple distinct source expressions feeding that same write (H2)?

## Hypothesis and discriminating observation
- H1: exactly one instruction writes the source register immediately before 0x7cfb03, and that source is a single stack-slot load or a single computed value.
- H2: multiple instructions in the window write the same source register, or the source is a memory operand that can vary.
Discriminator: emit the 24 rows immediately before 0x7cfb03, identify the exact mnemonic and operands of the 0x7cfb03 write, identify the source register (or memory operand), and enumerate every preceding instruction in that window that writes the same source register. Also find the nearest preceding call instruction and report its target, to determine whether the value comes from a called function's return.

## Method constraints (mandatory)
1. Write one Python script at /home/t628/projects/ra2-campaign-forge/_r296b/cardB/evidence.py.
2. The script must do ONE streaming pass over insn.tsv, keeping a rolling deque of the last 32 decoded rows and capturing the exact 0x7cfb03 row plus the 24 rows before it. Hash bytes while reading. Do not load the whole TSV into memory.
3. Parse operands simply: split on comma, strip whitespace. A register is a bare token like eax, ebx, ecx, edx, esi, edi, ebp, esp or a 16-bit/8-bit variant. For the write at 0x7cfb03, determine its source operand from the operand string according to the mnemonic. Emit the raw line verbatim so the lead can verify the parse.
4. Emit all 24 preceding rows with address, raw bytes, mnemonic and operands. For each row whose destination equals the source register of 0x7cfb03, mark it as a source-register write and emit its distance from 0x7cfb03.
5. Emit the nearest preceding call instruction within the window with its address, raw bytes and target operand. If none, emit NONE.
6. Read PE bytes only via bounded seeks: parse the PE section table, map 0x7cfb03 and each marked source-register write address to a file offset, read exactly 16 bytes each, and emit hex. Negative control: read 16 bytes at 0x7cfb04 and emit them.
7. Emit a sha256-chained transcript. At the start include TSV sha256, row count, PE sha256, ImageBase, and boolean match flags. Include a POSITIVE CONTROL: assert the TSV row at 0x7cfb03 contains the exact operand substring [0xb78b90] and emit PASS/FAIL. Include a NEGATIVE CONTROL: assert a fabricated address 0x7cfb04 has zero rows in the TSV and emit PASS/FAIL.
8. Save the transcript to /home/t628/projects/ra2-campaign-forge/_r296b/cardB/result.txt via shell redirection. Also write a short plain-text SUMMARY_B.md in the same directory stating the 0x7cfb03 write operands, the source register, all source-register writes in the window, the nearest call, and your H1/H2 verdict. No backticks anywhere in any file you write. All files LF-only with zero CR bytes.

## Deliverables
- _r296b/cardB/evidence.py
- _r296b/cardB/result.txt
- _r296b/cardB/SUMMARY_B.md

Run your script once, verify the controls pass, and finish. Keep the total work tight and do not iteratively probe individual addresses. Requested budget: 80 turns; deliver as soon as the recomputable result is in hand.
