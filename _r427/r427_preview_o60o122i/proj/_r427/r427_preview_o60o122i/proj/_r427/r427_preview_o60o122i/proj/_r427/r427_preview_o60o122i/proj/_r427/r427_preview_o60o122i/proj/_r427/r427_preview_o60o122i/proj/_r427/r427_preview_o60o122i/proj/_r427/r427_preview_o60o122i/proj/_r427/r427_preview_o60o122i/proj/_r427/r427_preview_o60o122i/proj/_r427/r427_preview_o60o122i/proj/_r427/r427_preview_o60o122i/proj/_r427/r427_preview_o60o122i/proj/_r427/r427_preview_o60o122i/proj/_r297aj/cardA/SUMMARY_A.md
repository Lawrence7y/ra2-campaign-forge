# R297AJ Card A Summary - virtual method 0x6d0a20 and the 0x2d flag contract

## Verdict

H2 CONFIRMED. The ret-bounded body of the shared virtual method at 0x6d0a20 does NOT read and does NOT write byte [this+0x2d]. It uses a different field convention: this is loaded from ecx into esi at 0x6d0a2b, and all this-relative data accesses use large displacements 0x551c, 0x5544, 0x5545 and 0x5546. The branch flag actually tested by the method is the caller stack argument byte at [esp+0x50] (4 reads at 0x6d0a60, 0x6d0b8f, 0x6d0c4a and 0x6d0e2f, with test al,al at 0x6d0a64 leading to jne 0x6d0b02), plus the process-global byte at [0xb0cb58] tested at 0x6d0a2e. No claim is made about runtime values, live object identity, or which concrete vtable selects this method.

## Body identification (section 1)

- previous ret: 0x6d0a12 (c3), followed by 13 nop padding bytes 0x6d0a13..0x6d0a1f
- entry: 0x6d0a20, first bytes 83ec3ca058cbb0005355568bf157a801
- first ret at or after entry: 0x6d0e44, bytes c20400 (ret 4)
- TSV rows in body: 354
- address span: 0x6d0a20..0x6d0e44
- byte span: 1063 bytes
- PE raw verification: rva 0x2d0a20 first byte 0x83 matches; rva 0x2d0e44 ret byte 0xc2 matches
- decoded from PE raw bytes with capstone detail on this small window only: 354 instructions, matching the 354 TSV rows exactly

## Field read/write census (section 2)

- total memory operands decoded: 137
- displacement 0x2d: total 0, reads 0, writes 0
- displacement 0x0: total 18, reads 17, writes 1
- displacement 0x8: total 4, reads 4, writes 0
- displacement 0xc: total 2, reads 2, writes 0
- displacement 0x5518: total 0, reads 0, writes 0
- this-relative (base esi) memory operands: 11, with displacements 0x551c (lea), 0x5544 (3 reads), 0x5545 (1 read and 1 write), 0x5546 (2 writes)
- this-relative accesses at displacement 0x2d: 0
- raw 8-bit-disp 0x2d idioms (mov al,[esi+2d], cmp byte [esi+2d],imm, mov [esi+2d],al, mov byte [esi+2d],imm): 0
- caller stack argument byte [esp+0x50]: 4 reads, tested by test al,al at 0x6d0a64 with jne 0x6d0b02

## Control flow (section 3)

- direct E8/E9 calls: 9, targets 0x7c978a, 0x4aed70, 0x4a2370, 0x69deb0, 0x6a6c30 (and repeats)
- indirect FF calls: 4, at 0x6d0aba [eax+0x34], 0x6d0b95 [edx+0x78], 0x6d0bde [edx+0x78], 0x6d0d7a [eax+0x6c]
- jumps: 40, all conditional jump targets lie inside the body (conditional_jumps_outside_body 0)
- the flag branch chain reachable entry-to-ret: 0x6d0a2e test al,1 on global byte -> 0x6d0a34 jne 0x6d0a5e; 0x6d0a60 mov al,[esp+0x50] -> 0x6d0a64 test al,al -> 0x6d0a66 jne 0x6d0b02; 0x6d0a6c mov al,[esi+0x5545] -> 0x6d0a74 jne 0x6d0b02; 0x6d0c68/0x6d0cc9/0x6d0dcd mov al,[esi+0x5544] feed later branches; writes at 0x6d0de8 and 0x6d0e28 to [esi+0x5546] and 0x6d0def to [esi+0x5545]. No 0x2d access marker appears anywhere in the control-flow listing.

## In-edges and cross-checks (section 4)

- exact decoded E8/E9 in-edges to 0x6d0a20 across the whole TSV: 0
- exact decoded E8/E9 in-edges to fake entry 0x6d0a21: 0
- TSV operand rows mentioning 0x6d0a20: 0
- PE raw little-endian dword 0x6d0a20 occurrences in executable sections: 0
- this is consistent with pure vtable dispatch (no direct static call or embedded address), and the fake-entry control was satisfied.

## Controls (section 5)

- positive decode control: bytes e8f1600000 at 0x40100a decode to call 0x407100, PASS
- negative PE control: byte at 0x6d024e is 0x8b, not 0xc3, PASS
- fake entry 0x6d0a21 exact in-edge count: 0, PASS

## Hashes, files and hygiene

- sha256 insn.tsv: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- sha256 gamemd.exe: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- sha256 result.txt: 751ce6c0b9c6fbc6159bbde1539d7439c0d90dffbcb132e0f095d8318a0936eb
- result.txt: 72419 bytes, 1346 lines, CR count 0, backtick count 0
- evidence.py, result.txt and this summary use LF only, zero CR and zero backticks
- TSV total rows scanned in the single streaming pass: 1392706

## Turn budget

- requested: 80
- actual assistant turns including this summary: 25
- delivered as soon as a reproducible result existed; no gamemd.exe launch, no whole-.text detail disassembly, no gate file, FACT_INDEX or CR invariant edits.
