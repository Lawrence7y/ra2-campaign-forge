# R297AD Card B - 0x7d3374 producer chain independent evidence

## Provenance

Binary: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe, sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, PE image base 0x400000.
Corpus: /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv, sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1,392,706 rows.
Method: static PE byte reads plus pefile and capstone small-window decoding. No gamemd.exe launch, no whole-.text detail disassembly, no CR invariant, FACT_INDEX, gate config or four-piece file modification.

## Question and discriminator

Question: does the body containing 0x7d3374 act as a producer feeding allocator or vtable-constructor inputs into the vtable installer body at 0x6cfe20-0x6d024d, or is it unrelated to that installer?
H1: ret-bounded body has at least one direct E8/E9 edge into 0x6cfe20-0x6d024d, or directly calls a function writing one of vtables 0x7e1fbc, 0x7edfac, 0x7edfb4, or writes a global later read as an argument by the installer.
H2: zero such edges and zero such shared global or vtable writes.

## Body containing 0x7d3374

Target 0x7d3374 is present in the corpus. Ret-bounded body: 0x7d3374 through 0x7d33fd inclusive, 137 bytes, 54 corpus instructions, with the sole ret at 0x7d33fc (c3). First instruction anchor: 0x7d3374 push ebx, bytes 53.
Instruction inventory: push 14, mov 5, imul 1, cmp 4, ja 3, test 4, jne 3, pop 5, add 3, and 1, xor 1, call 6, je 2, jmp 1, ret 1.
Call inventory (5 direct E8 plus 1 indirect FF15):
0x7d33a5 call 0x7cd9f5, bytes e84ba6ffff
0x7d33ab call 0x7cfb13, bytes e863c7ffff
0x7d33b4 call 0x7cda56, bytes e89da6ffff
0x7d33c9 call dword ptr [0x7e1278], bytes ff1578127e00 (indirect, not an E8/E9 edge)
0x7d33df call 0x7d06e8, bytes e804d3ffff
0x7d33ef call 0x7d75e0, bytes e8ec410000
Interior jump: 0x7d33e9 jmp 0x7d3394, bytes eba9 (short EB, same body).

## Check results

CHECK 1 - direct E8/E9 edges from body into installer 0x6cfe20-0x6d024d.
Decoded E8/E9 targets from the body: 0x7cd9f5, 0x7cfb13, 0x7cda56, 0x7d06e8, 0x7d75e0. Number falling inside installer range: 0. PASS for H2 (no edge).

CHECK 2 - immediate operands 0x7e1fbc, 0x7edfac, 0x7edfb4 in the body.
Byte-pattern and operand-text scan across all 54 body instructions: 0 hits for all three vtables. FAIL for H1 (no vtable write or construction input in body).

CHECK 3 - writes to globals 0xB78B94, 0xB78B98, 0xB78B9C in the body.
Only one body reference to any of the three: 0x7d33c3 push dword ptr [0xb78b9c], bytes ff359c8bb700. This is a push of the global's value (a read used as a call argument), not a write. Writes to 0xB78B94, 0xB78B98, 0xB78B9C: 0. FAIL for H1.

CHECK 4 - direct callee scan for vtable or three-global writes.
0x7cd9f5: bounds 0x7cd9f5-0x7cda56, 37 instructions, no vtable or three-global writes.
0x7cfb13: bounds 0x7cfb13-0x7cfe1c, 275 instructions. It READS 0xb78b94 at 0x7cfb19 (mov eax, dword ptr [0xb78b94]) and 0xb78b98 at 0x7cfb1e (mov edx, dword ptr [0xb78b98]); no writes to those globals and no vtable writes.
0x7cda56: bounds 0x7cda56-0x7cda6b, 7 instructions, no vtable or three-global writes.
0x7d06e8: bounds 0x7d06e8-0x7d0700, 11 instructions, no vtable or three-global writes.
0x7d75e0: bounds 0x7d75d1-0x7d7633, 53 instructions, no vtable or three-global writes.
No directly called function writes any of the three vtables or the three globals. FAIL for H1.

CHECK 5 - global addresses read by the installer body.
Installer decoded: 389 instructions over 0x6cfe20-0x6d024d. Absolute memory operands in installer: reads 0xa8ed84 at 0x6cfe47 and 0x6cfe5a, reads 0x8427cc at eleven sites (0x6cfed3, 0x6cff28, 0x6cff7d, 0x6cffd2, 0x6d0027, 0x6d007c, 0x6d00d1, 0x6d0126, 0x6d017b, 0x6d01d0, 0x6d0225), and writes 0xb0cd24, 0xb0cb3c, 0xb0c1b8, 0xb0cb20, 0xb0cb68, 0x6d0081 target 0xb0cc1c, plus 0xb0cb6c, 0xb0cc20, 0xb0cc28, 0xb0cd28, 0xb0cb38. Literal LE32 hit counts inside installer for 0xB78B94, 0xB78B98, 0xB78B9C are 0, 0, 0. Installer reads none of the three globals; the set read by installer (0xa8ed84, 0x8427cc) does not intersect any global written by the 0x7d3374 body or its five direct callees. FAIL for H1 shared-global-as-installer-argument path.
Installer vtable writes confirmed as context: 0x6cfe3c mov dword ptr [edi], 0x7e1fbc; 0x6cfe6e mov dword ptr [edi], 0x7edfac; 0x6cfe86 mov dword ptr [esi], 0x7edfb4. These are installer-owned stores, not stores performed by the 0x7d3374 body or its direct callees.

CHECK 6 - positive controls.
Raw LE32 literal counts over the binary: 0xB78B94 = 16 (expected 16) PASS; 0xB78B98 = 13 (expected 13) PASS; 0xB78B9C = 17 (expected 17) PASS.
CHECK 7 - negative control.
0xB78B9D = 0 (expected 0) PASS.

## Verdict

H2. The ret-bounded body at 0x7d3374-0x7d33fd has zero direct E8/E9 edges into the installer 0x6cfe20-0x6d024d, writes none of the three vtables or the three globals, and none of its five direct callees writes those vtables or globals. Its only interaction with the tracked set is a read of 0xB78B9C pushed as an argument at 0x7d33c3, and a callee 0x7cfb13 that reads 0xB78B94 and 0xB78B98. The installer reads 0xa8ed84 and 0x8427cc, not the three globals, so no shared global later read as an installer argument exists. The body is not a producer feeding allocator or vtable-constructor inputs into the installer by the stated discriminator.

## Safety

Static PE byte and TSV analysis only. No dynamic sampling, no gamemd.exe launch, no re-tool source or COMPACT_STATE meta topics, no CR/FACT_INDEX/gate/four-piece modification, no background or orphan forensic process, no kill/pkill command used.
