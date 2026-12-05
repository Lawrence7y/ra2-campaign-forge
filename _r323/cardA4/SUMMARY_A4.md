S323 R4 Card A - called-body resolution for 0x477be0 strict-body correction
verdict=H2

1. VERDICT AND REASON
The strict ret-bounded body of 0x477be0 (0x477be0..0x477c0e, 18 rows, ret at 0x477c0e) contains ZERO direct call instructions. Therefore there is no direct callee whose own ret-bounded body could contain the missing 0x7e4e78 store. The strict body writes only 0x7e4db8 at 0x477bf8 and is genuinely unpaired: H2.

Controls 0x4779d9 and 0x477dab BOTH write 0x7e4e78 directly inside their strict bodies (0x477a5a and 0x477df3 respectively). Each control has one direct call to 0x7c8e17, whose ret-bounded body is 0x7c8e17..0x7c8e24 (6 rows) and contains zero 0x7e4db8 stores and zero 0x7e4e78 stores. Thus no control has a direct callee carrying the 0x7e4e78 store either; the distinguishing store is inline in the controls, not in a callee.

No runtime execution-order claim, no dynamic inference, and no object identity beyond symbols mapping are made.

2. STRICT BODIES AND DIRECT CALLS
0x477be0: present=yes; rows=18; bounds=0x477be0..0x477c0e; ret_before=0x477bd9; ret_after=0x477c0e; direct_call_count=0.
0x4779d9: present=yes; rows=58; bounds=0x4779d9..0x477a65; ret_before=0x4779d6; ret_after=0x477a65; direct_call_count=1; call_site=0x477a16 -> target=0x7c8e17 (present=yes).
0x477dab: present=yes; rows=32; bounds=0x477dab..0x477e0a; ret_before=0x477da8; ret_after=0x477e0a; direct_call_count=1; call_site=0x477de4 -> target=0x7c8e17 (present=yes).

0x477be0 has an internal conditional branch at 0x477bfe (je 0x477c24) that reaches a second ret at 0x477c27, beyond the first ret that defines the strict body. This branch-tail contains a direct call at 0x477c15 -> 0x7c8e17, which is also a zero-vtable-store thunk. It is supplementary only and is NOT a direct call from the strict body.

3. DIRECT CALLEE BODIES AND STORES
Distinct direct call targets from all three strict bodies: 1 (0x7c8e17).
0x7c8e17: present_in_tsv=yes; ret_bounded_body=yes; bounds=0x7c8e17..0x7c8e24; rows=6; 0x7e4db8 stores=0; 0x7e4e78 stores=0.
No direct callee in any strict body contains a 0x7e4e78 store.

4. PE ANCHORS (64 bytes, file offsets, little-endian dwords)
Image base 0x400000; file offset equals RVA for .text in this image.
0x477be0 (file offset 0x77be0):
  hex=8b442404568bf133d23bc2895604894608c6460c0188560dc706b84d7e0074248b4c240c3bca7409894e048bc65ec20800c1e00250e8fd11350083c404894604
  key dword=0x4db806c7 at bytes 16..19 encoding c7 06 b8 4d 7e 00 (mov dword ptr [esi], 0x7e4db8); ret dword=0x8c25ec6 at 0x477c0c..0x477c0f encoding c2 08 00.
0x4779d9 (file offset 0x779d9):
  hex=909090909090905356578b7c24108bf133db3bf7895e04895e08c6460c01885e0dc706b84d7e00744cff15c44d7e008b47083bc38946087436c1e00250e8fc13
  key dword=0x74007e4d (branch after [esi]=0x7e4db8); 0x7e4e78 store at 0x477a5a outside first 64 bytes (c7 06 78 4e 7e 00).
0x477dab (file offset 0x77dab):
  hex=90909090908b442404568bf185c0c7460400000000894608c6460c01c6460d00c706b84d7e0074208b4c240c85c97405894e04eb13c1e00250e82e10350083c4
  key dword=0x4db806c7; 0x7e4e78 store at 0x477df3 outside first 64 bytes (c7 06 78 4e 7e 00).
0x477c15 call site (file offset 0x77c15): hex=e8fd11350083c404894604c6460d018bc65ec20800... first dword 0x3511fde8 encodes call rel32 to 0x7c8e17.
0x477a16 call site (file offset 0x77a16): first dword 0x3513fce8 encodes call rel32 to 0x7c8e17.
0x477de4 call site (file offset 0x77de4): first dword 0x35102ee8 encodes call rel32 to 0x7c8e17.
Full 64-byte hexdumps and all 16 dwords per anchor are in result.txt SECTION 4.

5. SYMBOLS.JSON MAPPING (no runtime identity claim)
classes_total=988.
vtable=0x7e4db8: 1 hit, class name '?$VectorClass@H', vfunc_count=7.
vtable=0x7e4e78: 1 hit, class name '?$DynamicVectorClass@H', vfunc_count=7.
Exact names and counts only; no runtime identity claim.

6. CONTROLS AND HASHES
tsv sha256=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e (matches expected).
pe sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 (matches expected).
symbols sha256=4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688 (matches expected).
tsv data rows=1392705; bad lines=0; window rows=3359 (0x477002..0x478ffe); vtag rows=127.
positive_control_targets_present=0x477be0:yes,0x4779d9:yes,0x477dab:yes.
positive_control_all_direct_targets_present=yes.
positive_control_4779d9_7e4e78_in_strict_body=yes.
positive_control_477dab_7e4e78_in_strict_body=yes.
negative_control_fake_0x477be1_present=no.
negative_control_477be0_7e4e78_in_strict_body=no.
zero CR and zero backticks in evidence.py, result.txt, and this summary.
All files LF only.

7. METHOD
One streaming pass over insn.tsv collected window rows, vtable-tag rows, and address presence. Strict bodies were bounded by the first ret at or after each target. Direct calls were decoded from the operands column. A second bounded pass resolved the single outside-window callee 0x7c8e17. No gamemd.exe execution, no whole-text detail disassembly, no detail-heavy Capstone objects.

8. TURN COUNT
requested_turns=80; actual_turns_used=26 (including inspection and correction turns).
