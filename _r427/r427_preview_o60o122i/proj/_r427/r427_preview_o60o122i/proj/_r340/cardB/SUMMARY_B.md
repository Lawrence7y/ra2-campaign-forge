# R340 Card B: indirect-entry closure of 0x7cf79c and 0x7d02be

Static-only evidence collected on t628. No gamemd process was started. Whole-corpus disassembly was consumed from the precomputed lite TSV; capstone detail decoding was restricted to two short windows and the anchors.

## 1. Corpus and PE identity

insn.tsv sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
gamemd.exe sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
insn.tsv physical lines: 1392706
insn.tsv parse failures: 0
.text VA start: 0x401000, virtual size: 0x3df38d, raw pointer: 0x1000, raw size: 0x3e0000
ImageBase: 0x400000

## 2. All literal references to the two targets, by category

Ret-before-entry note: 0x7cf79b is the single byte c3 (ret), one byte before 0x7cf79c; 0x7d02bd is the single byte c3 (ret), one byte before 0x7d02be. Neither ret byte is an entry point.

Target 0x7cf79c
Category C_7x_jcc: 1 hit(s)
  line 1368079  0x7cf799  7501  jne 0x7cf79c [detected by operand]

Target 0x7d02be
Category totals: 0 hits in all categories.

## 3. Whole-corpus rel32 call/jmp/jcc resolution

Total rel32-classified hits (e8/e9/0f8x plus rel8 short branches recorded for completeness) whose computed target is either 0x7cf79c or 0x7d02be: 1
Strict e8/e9/eb/0f8x rel32 or short-jmp hits: 0; rel8 short-jcc hits: 1
Hit line 1368079, address 0x7cf799, kind jcc8, target 0x7cf79c
Ret-bounded caller interval: 0x7cf77f .. 0x7cf79b
Preceding 16 decoded lines:
  line 1368063  0x7cf767  c3  ret 
  line 1368064  0x7cf768  8b442404  mov eax, dword ptr [esp + 4]
  line 1368065  0x7cf76c  3df8030000  cmp eax, 0x3f8
  line 1368066  0x7cf771  7603  jbe 0x7cf776
  line 1368067  0x7cf773  33c0  xor eax, eax
  line 1368068  0x7cf775  c3  ret 
  line 1368069  0x7cf776  6a01  push 1
  line 1368070  0x7cf778  a384c58700  mov dword ptr [0x87c584], eax
  line 1368071  0x7cf77d  58  pop eax
  line 1368072  0x7cf77e  c3  ret 
  line 1368073  0x7cf77f  6840010000  push 0x140
  line 1368074  0x7cf784  6a00  push 0
  line 1368075  0x7cf786  ff359c8bb700  push dword ptr [0xb78b9c]
  line 1368076  0x7cf78c  ff1578127e00  call dword ptr [0x7e1278]
  line 1368077  0x7cf792  85c0  test eax, eax
  line 1368078  0x7cf794  a3988bb700  mov dword ptr [0xb78b98], eax
Following 16 decoded lines:
  line 1368080  0x7cf79b  c3  ret 
  line 1368081  0x7cf79c  8325908bb70000  and dword ptr [0xb78b90], 0
  line 1368082  0x7cf7a3  8325948bb70000  and dword ptr [0xb78b94], 0
  line 1368083  0x7cf7aa  6a01  push 1
  line 1368084  0x7cf7ac  a38c8bb700  mov dword ptr [0xb78b8c], eax
  line 1368085  0x7cf7b1  c705848bb70010000000  mov dword ptr [0xb78b84], 0x10
  line 1368086  0x7cf7bb  58  pop eax
  line 1368087  0x7cf7bc  c3  ret 
  line 1368088  0x7cf7bd  a1948bb700  mov eax, dword ptr [0xb78b94]
  line 1368089  0x7cf7c2  8d0c80  lea ecx, [eax + eax*4]
  line 1368090  0x7cf7c5  a1988bb700  mov eax, dword ptr [0xb78b98]
  line 1368091  0x7cf7ca  8d0c88  lea ecx, [eax + ecx*4]
  line 1368092  0x7cf7cd  3bc1  cmp eax, ecx
  line 1368093  0x7cf7cf  7314  jae 0x7cf7e5
  line 1368094  0x7cf7d1  8b542404  mov edx, dword ptr [esp + 4]
  line 1368095  0x7cf7d5  2b500c  sub edx, dword ptr [eax + 0xc]

## 4. Target windows, raw bytes and single-point capstone decode

Window 0x7cf780..0x7cf7f0, capstone decode from boundary 0x7cf792
  raw 0x7cf780: 400100006a00ff359c8bb700ff157812
  raw 0x7cf790: 7e0085c0a3988bb7007501c38325908b
  raw 0x7cf7a0: b700008325948bb700006a01a38c8bb7
  raw 0x7cf7b0: 00c705848bb7001000000058c3a1948b
  raw 0x7cf7c0: b7008d0c80a1988bb7008d0c883bc173
  raw 0x7cf7d0: 148b5424042b500c81fa000010007207
  raw 0x7cf7e0: 83c014ebe833c0c3558bec83ec148b55
  insn 0x7cf792  85c0  test eax, eax
  insn 0x7cf794  a3988bb700  mov dword ptr [0xb78b98], eax
  insn 0x7cf799  7501  jne 0x7cf79c  [JCC/JMP]
  insn 0x7cf79b  c3  ret   [RET]
  insn 0x7cf79c  8325908bb70000  and dword ptr [0xb78b90], 0
  insn 0x7cf7a3  8325948bb70000  and dword ptr [0xb78b94], 0  [WRITE_B78B94/COUNT]
  insn 0x7cf7aa  6a01  push 1
  insn 0x7cf7ac  a38c8bb700  mov dword ptr [0xb78b8c], eax
  insn 0x7cf7b1  c705848bb70010000000  mov dword ptr [0xb78b84], 0x10
  insn 0x7cf7bb  58  pop eax
  insn 0x7cf7bc  c3  ret   [RET]
  insn 0x7cf7bd  a1948bb700  mov eax, dword ptr [0xb78b94]  [WRITE_B78B94/COUNT]
  insn 0x7cf7c2  8d0c80  lea ecx, [eax + eax*4]
  insn 0x7cf7c5  a1988bb700  mov eax, dword ptr [0xb78b98]
  insn 0x7cf7ca  8d0c88  lea ecx, [eax + ecx*4]
  insn 0x7cf7cd  3bc1  cmp eax, ecx
  insn 0x7cf7cf  7314  jae 0x7cf7e5  [JCC/JMP]
  insn 0x7cf7d1  8b542404  mov edx, dword ptr [esp + 4]
  insn 0x7cf7d5  2b500c  sub edx, dword ptr [eax + 0xc]
  insn 0x7cf7d8  81fa00001000  cmp edx, 0x100000
  insn 0x7cf7de  7207  jb 0x7cf7e7  [JCC/JMP]
  insn 0x7cf7e0  83c014  add eax, 0x14
  insn 0x7cf7e3  ebe8  jmp 0x7cf7cd  [JCC/JMP]
  insn 0x7cf7e5  33c0  xor eax, eax
  insn 0x7cf7e7  c3  ret   [RET]
  insn 0x7cf7e8  55  push ebp
  insn 0x7cf7e9  8bec  mov ebp, esp
  insn 0x7cf7eb  83ec14  sub esp, 0x14

Window 0x7d02a0..0x7d02e0, capstone decode from boundary 0x7d02b0
  raw 0x7d02a0: 008d4ee0ba00000080d3ea09108b4510
  raw 0x7d02b0: 8903894418fc6a01585f5e5bc9c3a190
  raw 0x7d02c0: 8bb70085c00f84c30000008b0d888bb7
  raw 0x7d02d0: 006800400000c1e10f03480c68008000
  insn 0x7d02b0  8903  mov dword ptr [ebx], eax
  insn 0x7d02b2  894418fc  mov dword ptr [eax + ebx - 4], eax
  insn 0x7d02b6  6a01  push 1
  insn 0x7d02b8  58  pop eax
  insn 0x7d02b9  5f  pop edi
  insn 0x7d02ba  5e  pop esi
  insn 0x7d02bb  5b  pop ebx
  insn 0x7d02bc  c9  leave 
  insn 0x7d02bd  c3  ret   [RET]
  insn 0x7d02be  a1908bb700  mov eax, dword ptr [0xb78b90]
  insn 0x7d02c3  85c0  test eax, eax
  insn 0x7d02c5  0f84c3000000  je 0x7d038e  [JCC/JMP]
  insn 0x7d02cb  8b0d888bb700  mov ecx, dword ptr [0xb78b88]
  insn 0x7d02d1  6800400000  push 0x4000
  insn 0x7d02d6  c1e10f  shl ecx, 0xf
  insn 0x7d02d9  03480c  add ecx, dword ptr [eax + 0xc]

Static-predecessor determination:
  0x7cf79c: explicit control-flow references found = 1. The only one is 0x7cf799 jne 0x7cf79c (bytes 75 01), a short conditional branch inside the same linear region. Linear fall-through from 0x7cf794 mov and 0x7cf79b ret is not a branch; the ret at 0x7cf79b stops fall-through. So 0x7cf799 is the unique explicit jcc predecessor in the static corpus.
  0x7d02be: its immediately preceding line is 0x7d02bd c3 (ret), so there is no executable fall-through predecessor. No e8/e9/eb/7x/0f8x instruction in the corpus targets 0x7d02be. Its visible predecessor sequence is the epilogue 0x7d02b8 pop eax, 0x7d02b9 pop edi, 0x7d02ba pop esi, 0x7d02bb pop ebx, 0x7d02bc leave, 0x7d02bd ret, then the entry at 0x7d02be. Reachability must therefore be indirect or via a path absent from this corpus.

## 5. PE whole-file little-endian 32-bit pointer scan

Absolute VA 0x7cf79c (bytes 9cf77c00): 0 hit(s)
  absolute-VA pointer hits: 0
RVA variant 0x3cf79c: 0 hit(s)
  RVA pointer hits: 0
Corpus lea/mov/push take-address rows: call/jmp/jcc rows are in section 2; take-address categories D_lea, E_mov_immediate_write, F_other_push_address and F_other_mov_memory_reference above are the complete corpus search result.

Absolute VA 0x7d02be (bytes be027d00): 0 hit(s)
  absolute-VA pointer hits: 0
RVA variant 0x3d02be: 0 hit(s)
  RVA pointer hits: 0
Corpus lea/mov/push take-address rows: call/jmp/jcc rows are in section 2; take-address categories D_lea, E_mov_immediate_write, F_other_push_address and F_other_mov_memory_reference above are the complete corpus search result.

Table-entry discrimination: a genuine vt/function-pointer entry would need an absolute 4-byte VA hit inside .rdata or .data, aligned to 4, with neighbouring dwords also in the .text VA range. Report above gives alignment and neighbour classification for every hit so the distinction is mechanical rather than assumed.

## 6. Anchors and controls

Anchor 0x7cf79c: 32 raw bytes at file offset 0x3cf79c in .text: 8325908bb700008325948bb700006a01a38c8bb700c705848bb7001000000058
  byte immediately before entry: c3 (c3 = ret, not part of entry)
Anchor 0x7d02be: 32 raw bytes at file offset 0x3d02be in .text: a1908bb70085c00f84c30000008b0d888bb7006800400000c1e10f03480c6800
  byte immediately before entry: c3 (c3 = ret, not part of entry)
Both entries have a ret byte immediately before them: True
Positive control, continuous decode from 0x7cf792 through 0x7cf79c:
  0x7cf792  85c0  test eax, eax
  0x7cf794  a3988bb700  mov dword ptr [0xb78b98], eax
  0x7cf799  7501  jne 0x7cf79c <== jne predecessor
  0x7cf79b  c3  ret 
  0x7cf79c  8325908bb70000  and dword ptr [0xb78b90], 0 <== reset entry
  0x7cf7a3  8325948bb70000  and dword ptr [0xb78b94], 0
  0x7cf7aa  6a01  push 1
Negative control, 0x401000 first 16 bytes: 5356578bf1ba00400000e8f16000008d
  Neither absolute VA pattern present: True

## 7. Conclusion

H1 table-driven entry support: NO (data-section aligned VA pointer with code-pointer neighbour: no; corpus take-address rows: 0)
H2 internal state branch support: YES
H3 static indistinguishability: does not apply

Adjudication: H2. The only static control-flow edge into 0x7cf79c is the same-region short conditional branch 0x7cf799 jne; 0x7d02be has no explicit control-flow predecessor at all in this corpus. No data-section pointer table entry was demonstrated, so the table-driven explanation is not supported by the available static evidence. This does not prove absence of an indirect call: the lite corpus covers decoded instructions only and cannot enumerate pointers consumed by register-indirect calls.

Fields still requiring dynamic evidence:
  - the value of the indirect call target register at each register-indirect call site that can reach 0x7d02be (for example the call dword ptr [0x7e1278] immediately before the 0x7cf799 branch)
  - whether any runtime-initialised vtable or callback slot receives 0x7cf79c or 0x7d02be after relocation or computed writes
  - whether 0x7cf799 jne is actually taken and whether 0x7cf79b ret executes instead, for the reset path
  - the caller stack and call convention for 0x7d02be, given its ret-boundary placement
  - any self-modifying or loaded-pointer table outside the static PE image

## Recomputation summary

Single collector: python3 /home/t628/projects/ra2-campaign-forge/tools/r340_cardB_collect.py (this script). It reads insn.tsv and ra2bench/gamemd.exe once, streams all 4-field records, resolves every e8/e9/eb/7x/0f8x branch arithmetically, scans the PE file bytes for little-endian 0x7cf79c and 0x7d02be, and uses capstone detail only on 0x7cf792..0x7cf7b0, 0x7d02b0..0x7d02e0 and the 32-byte anchors.
Corpus sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
Corpus lines: 1392706; parse failures: 0; classified reference rows: 1; branch hits to either target: 1; absolute-VA pointer hits: 0/0; RVA-pattern hits: 0/0
Conclusion: H1=NO H2=YES H3=does not apply
