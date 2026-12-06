R297AI CARD A SUMMARY

VERDICT: H2 CONFIRMED

0x723ea0 and 0x723eb0 are two thin wrappers, not independent handlers. Each is a three-instruction tail stub: load [ecx] into eax, store one boolean byte at [ecx+0x2d] (1 for 0x723ea0, 0 for 0x723eb0), then jump through dword ptr [eax+0x48]. No other memory writes and no direct E8/E9 calls exist in either body. Both therefore share one virtual call through vtable slot +0x48, differing only by the boolean written.

BODIES (tail-terminated, 3 rows each)

0x723ea0:
723ea0 8b01     mov eax, dword ptr [ecx]
723ea2 c6412d01 mov byte ptr [ecx + 0x2d], 1
723ea6 ff6048   jmp dword ptr [eax + 0x48]

0x723eb0:
723eb0 8b01     mov eax, dword ptr [ecx]
723eb2 c6412d00 mov byte ptr [ecx + 0x2d], 0
723eb6 ff6048   jmp dword ptr [eax + 0x48]

Previous ret before both entries is 723e9b bytes c21400 (ret 0x14); start after it is 0x723e9e. The first ret at or after either entry is 723f6a bytes c20c00 (ret 0xc), which lies beyond the tail jump; the literal ret-bounded span contains 89 rows and includes the adjacent 0x723ec0 handler, so the verdict is based on the tail-terminated bodies as emitted. Inside each body: memory writes=1 (the [ecx+0x2d] boolean), direct E8/E9=0.

BYTE ANCHORS (decoded from PE bytes, 6 raw bytes each)
723ea0 raw=8b01c6412d01 decode=mov eax, dword ptr [ecx]
723ea2 raw=c6412d01ff60 decode=mov byte ptr [ecx + 0x2d], 1
723ea6 raw=ff6048909090 decode=jmp dword ptr [eax + 0x48]
723eb0 raw=8b01c6412d00 decode=mov eax, dword ptr [ecx]
723eb2 raw=c6412d00ff60 decode=mov byte ptr [ecx + 0x2d], 0
723eb6 raw=ff6048909090 decode=jmp dword ptr [eax + 0x48]

VTABLE ANCHORS (8 raw bytes at slot +0 and slot +0x48)
7e195c: slot0_raw=70176d0038ab7f00 slot0_va=0x6d1770; slot48_raw=200a6d00b0454f00 slot48_va=0x6d0a20; ok=True
7edfac: slot0_raw=70176d00a05e8000 slot0_va=0x6d1770; slot48_raw=200a6d00b0454f00 slot48_va=0x6d0a20; ok=True
7f108c: slot0_raw=70176d0060908000 slot0_va=0x6d1770; slot48_raw=200a6d00b0454f00 slot48_va=0x6d0a20; ok=True
All three cached vtable objects agree: slot +0 is 0x6d1770 and slot +0x48 is 0x6d0a20. No claim is made about runtime values, object identity or which concrete vtable is in use.

EXACT DECODED E8/E9 IN-EDGES
0x723ea0: 10 edges, callers 48823d, 4b74a7, 6a6543, 6a692b, 6a74bc, 6a7614, 6a799b, 6a7ee9, 6aab91, 6d17a7
0x723eb0: 9 edges, callers 488224, 6a64e3, 6a68cb, 6a75b4, 6a793a, 6a7adc, 6a7af9, 6aab58, 6d17e5
0x6d1770: 0 edges
0x6d0a20: 0 edges
Every row whose operands contain either target token is one of the 19 E8 call rows above (10 + 9). The zero counts for the vtable slot values are expected: those addresses are reached through indirect vtable dispatch, not direct E8/E9.

CONTROLS
fake_target 0x723ea1 count=0 (pass)
fake_target 0x723eb1 count=0 (pass)
positive decode control: bytes e8f1600000 at 0x40100a decode to call 0x407100 (pass)
negative PE control: byte at 0x6d024e is 0x8b, not 0xc3 (pass)
All seven H2 condition checks passed.

HASHES AND FILE STATS
tsv sha256=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
pe sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
TSV rows streamed=1392706, malformed=0, window rows=67228, operand-token rows=19
result.txt row count=301, CR count=0, backtick count=0

METHOD / TURN ACCOUNTING
One Python script performed a single streaming TSV pass plus bounded PE seeks, emitting all evidence into result.txt in one run. Script corrections consumed several setup turns before the final clean run; the requested budget was 80 turns and actual turns used were approximately 17 (well within budget). No gamemd.exe launch and no whole-.text detail disassembly were performed. All three output files are LF only with zero CR and zero backticks.
