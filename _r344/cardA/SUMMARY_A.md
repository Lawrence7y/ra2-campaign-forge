S344 R344 Card A - static entry evidence summary

Verdict: H2

Question: the body at 0x7d02be through 0x7d038e has zero E8 callers in the corpus. Static evidence shows no table-driven entry pointer, but the body contains indirect memory call sites, which is a plausible runtime-only entry mechanism. The global 0xb78b90 is written in game-code bodies, not in a CRT initialization body.

Corpus and PE integrity
- TSV: /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv
- TSV SHA-256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- TSV expected SHA-256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- TSV hash match: True
- Physical line count: 1392706
- Expected line count: 1392706
- Row count match: True
- Parse failures: 0
- Lines containing CR: 0
- PE: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
- PE SHA-256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- PE expected SHA-256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- PE hash match: True
- Image base: 0x400000

PE section table, one pass
- .text VA 0x401000 RVA 0x1000 virtual_size 0x3df38d raw_offset 0x1000 raw_size 0x3e0000
- .rdata VA 0x7e1000 RVA 0x3e1000 virtual_size 0x30074 raw_offset 0x3e1000 raw_size 0x31000
- .data VA 0x812000 RVA 0x412000 virtual_size 0x367be4 raw_offset 0x412000 raw_size 0x6c000
- .rsrc VA 0xb7a000 RVA 0x77a000 virtual_size 0x18128 raw_offset 0x47e000 raw_size 0x19000
- .detour VA 0xb93000 RVA 0x793000 virtual_size 0x2718 raw_offset 0x497000 raw_size 0x3000

Global operand references, full corpus
- 0xb78b90: 21 total; 17 read, 3 read/write, 1 write; all classifications nonempty.
  - read/write: 0x7cf79c, 0x7cfe08, 0x7d0387
  - write: 0x7cfb03
  - read: 0x7cfa14, 0x7cfa47, 0x7cfa56, 0x7cfa6c, 0x7cfa77, 0x7cfa89, 0x7cfa9c, 0x7cfac5, 0x7cfae7, 0x7cfdf5, 0x7d02be, 0x7d02ee, 0x7d02fd, 0x7d0313, 0x7d031e, 0x7d0330, 0x7d0368
- 0xb78b88: 8 total; 7 read, 1 write; all classifications nonempty.
- 0xb78b98: 13 total; 11 read, 2 write; all classifications nonempty.
- Every referenced global has a nonempty classification: True.
- The complete address, byte, mnemonic, operand and class rows are in result.txt section 2.

Target reference and direct-branch evidence
- Target address: 0x7d02be.
- TSV rows with 0x7d02be in operands: 0.
- E8 or E9 rows whose signed little-endian rel32 target computes to 0x7d02be: 0.
- Explicit zero: operand_reference_rows_to_0x7d02be = 0.
- Explicit zero: e8_e9_rows_computing_target_0x7d02be = 0.

Static pointer evidence
- Raw little-endian dword occurrences of 0x7d02be in all PE sections: 0.
- TSV instruction encodings matching common lea r32,[disp32 0x7d02be] patterns: 0.
- Explicit zero: raw_le_dword_0x7d02be = 0.
- Explicit zero: tsv_lea_r32_disp32_0x7d02be = 0.
- STATIC_POINTER_EXISTS: False.
- Therefore H1 is excluded.

Ret-bounded target body
- Preceding ret: 0x7d02bd.
- Following ret: 0x7d038e.
- Body range: 0x7d02be through 0x7d038e.
- Instruction count: 53.
- Indirect call or jmp rows in body: 2.
  - 0x7d02e2: ff1590127e00 call dword ptr [0x7e1290]
  - 0x7d034f: ff157c127e00 call dword ptr [0x7e127c]
- Other body calls: 0x7d0379 e8129dffff call 0x7ca090 is direct.
- Complete 53-row listing is in result.txt section 5.
- Indirect-entry candidate addresses: 0x7d02e2 and 0x7d034f.
- No runtime execution-order claim is made; this is static evidence only.

Writes to 0xb78b90 and containing bodies
- Write rows classified as write or read/write: 4.
  - 0x7cf79c: 8325908bb70000 and dword ptr [0xb78b90], 0; body 0x7cf79c..0x7cf7bc; prev ret 0x7cf79b; next ret 0x7cf7bc; CRT import calls in body: 0.
  - 0x7cfb03: a3908bb700 mov dword ptr [0xb78b90], eax; body 0x7cf7e8..0x7cfb12; prev ret 0x7cf7e7; next ret 0x7cfb12; CRT import calls in body: 0.
  - 0x7cfe08: 8325908bb70000 and dword ptr [0xb78b90], 0; body 0x7cfb13..0x7cfe1b; prev ret 0x7cfb12; next ret 0x7cfe1b; CRT import calls in body: 0.
  - 0x7d0387: 8325908bb70000 and dword ptr [0xb78b90], 0; body 0x7d02be..0x7d038e; prev ret 0x7d02bd; next ret 0x7d038e; CRT import calls in body: 0.
- writes_in_crt_body_count: 0.
- Guard classification: GAME_STATE.
- No runtime order is inferred from these body ranges.

PE byte anchors and TSV verification
- A1 VA 0x7d02be, RVA 0x3d02be, file offset 0x3d02be, section .text.
  - PE 16 bytes: a1908bb70085c00f84c30000008b0d88
  - TSV 16 bytes: a1908bb70085c00f84c30000008b0d88
  - TSV row: a1908bb700 mov eax, dword ptr [0xb78b90]
  - PE matches TSV: True
- A2 VA 0x7d02c5, RVA 0x3d02c5, file offset 0x3d02c5, section .text.
  - PE 16 bytes: 0f84c30000008b0d888bb70068004000
  - TSV 16 bytes: 0f84c30000008b0d888bb70068004000
  - TSV row: 0f84c3000000 je 0x7d038e
  - PE matches TSV: True

Controls
- Positive control hashes_and_rowcount_all_match: True.
- Positive control every_referenced_global_has_nonempty_classification: True.
- Positive control anchors_have_tsv_rows: True.
- Negative control 0x7d02bf: exact TSV rows 0, operand rows 0, raw dword pointers 0.
- Negative control 0x7d02c6: exact TSV rows 0, operand rows 0, raw dword pointers 0.
- NEGATIVE_CONTROL fake_addresses_all_zero: True.
- ALL_CONTROLS_PASS: True.

Verdict basis
- H1 requires a static dword or lea pointer: both counts are 0, so H1 is false.
- H2 requires no static pointer plus plausible indirect register or memory control flow: 0x7d02e2 and 0x7d034f are indirect memory call sites in the target body, so H2 is true.
- H3 requires neither static pointer nor indirect candidates, or unlocatable guard writes: indirect candidates exist and all four guard writes are located, so H3 is false.
- The 0xb78b90 guard writes are all in game-code bodies and none contains a known CRT import call; classification is GAME_STATE, not CRT initialization.

Artifacts
- Script: /home/t628/projects/ra2-campaign-forge/_r344/cardA/evidence.py
- Result: /home/t628/projects/ra2-campaign-forge/_r344/cardA/result.txt
- Summary: /home/t628/projects/ra2-campaign-forge/_r344/cardA/SUMMARY_A.md
- Result file SHA-256: b0fca5f0338cf9ef9638057244213d2577d57cab82a65c1f014dbf744c2246ab
- Result file line count: 181
- LF only; CR count 0; backtick count 0 for all three files.
- Requested-versus-actual turn count: requested 80; actual 8 assistant tool turns. The first evidence run hit a boolean-to-string TypeError and was fixed before the successful single-pass run.
