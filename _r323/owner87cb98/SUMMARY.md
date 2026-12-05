# R323-B Summary - owners of the 0x7d4975 / 0x7d58f0 caller bodies

Scope: static only. No gamemd.exe launch, no CR invariant, _cards, LEAD_LOCK, LEDGER, STATUS_BOARD, BOARD_ARCHIVE or R14_COMMON modification. All evidence in 'result.txt' .. 'result4.txt' in this directory.

## Verdict (proved)

1. **0x7d4975 is not a function entry and is not a caller body.** It has 0 exact E8 in-edges and exactly 1 operand-token hit, the 'je 0x7d4975' at 0x7d4939 inside the routine that starts at 0x7d482c. It is an out-of-line branch block of the routine 0x7d482c..0x7d4974: the block at 0x7d4975 jumps to 0x7d49a2, and 0x7d49ac jumps back to the shared epilogue at 0x7d4970 ('pop edi/esi/ebx/ebp', 'c3' at 0x7d4974). It contains no call to either table-walk helper. The prior R322/R323 label "body 0x7d4975, 195 rows, first ret 0x7d4b91" crossed a function boundary: 'ret 4' (c20400) at 0x7d4a0d ends that block, and 0x7d4a10 starts a new function with its own prologue ending at 'c3' 0x7d4b91.
2. **The helper call at 0x7d4a7b belongs to the routine at 0x7d4a10, not to 0x7d4975.** 0x7d4a10 has exactly 1 direct caller, 0x7dc703 ('push 0x16; call 0x7d4a10' at 0x7dc701/0x7dc703). Its body reads 0x87cb98 and 0x87cb9c but neither 0x87cba0 nor 0x87cba4.
3. **0x7d58f0 is a genuine standalone routine** (prologue 0x7d58f0, 'c3' at 0x7d5a2d), with exactly 1 direct caller, 0x7cd904 ('push eax; push ecx; call 0x7d58f0' at 0x7cd902-0x7cd904). It also reads 0x87cb98/0x87cb9c only.
4. **No named class can be assigned.** symbols.json has 0 exact vtable/COL/type-descriptor/vfunc hits for 0x7d482c, 0x7d4975, 0x7d4a10, 0x7d58f0, 0x7d4b92, 0x7d5a2e, 0x87cb98, 0x87cb9c, 0x87cba0, 0x87cba4, 0x87c7a8, 0x87c2a8, 0x87cb20. No vtable or RTTI address lies within +-0x400 of 0x7d4975 or 0x7d58f0. Nearest named vfunc addresses are 0x7d2f57 (exception family, delta -0x1a1e / -0x2999) and 0x7dcdf2 (_com_error vfunc[0], delta +0x847d / +0x7502). The only exact class hits in the probe set, 0x7ed94c / 0x7ed92c (WIN32_FIND_DATAA vector classes), come from an unrelated R323 card B address included as a control and have no operand reference in any of these bodies.
5. **Owner object / table pointer chain (proved).** All three real routines call 0x7d140b, which calls 'TlsGetValue' on IAT 0x7e12b8 with the TLS index stored in global 0x87c7a8, and returns a 0x74-byte per-thread object (allocated via 0x7d3374(1,0x74), then 0x7d13f8). 0x7d13f8 sets '[obj+0x50] = 0x87cb20' (0xc0000005) and '[obj+0x14] = 1'. The value '[obj+0x50]' is the table pointer pushed as the first helper argument at 0x7d48b9, 0x7d4a75 and 0x7d58fd. 0x7d482c lazily allocates it: 'push [0x87cba0]' (=120), 'call 0x7c9430' (operator new on heap 0xb782c4), store to '[esi+0x50]', then 'push [0x87cba0]; push 0x87cb20; push eax; call 0x7d0a20' (fill 120 bytes with the sentinel). 120 = 10 records x 12 bytes, with 0x87cba4 = 10 consumed by the helpers themselves.
6. **0x87cba4 does not belong to 0x7d4a10 or 0x7d58f0 (proved).** Its 3 exact operand hits are 0x7d48de (routine 0x7d482c), 0x7d4b96 (helper 0x7d4b92) and 0x7d5a32 (helper 0x7d5a2e). 0x87cba0 has 2 hits, both in 0x7d482c (0x7d4892, 0x7d48a9). This confirms the card's warning.
7. **0x87cb98=3 and 0x87cb9c=7 are a different bound from 0x87cba4=10 (proved).** Each of 0x7d4a10 (0x7d4b0f-0x7d4b42) and 0x7d58f0 (0x7d5952-0x7d5987) computes 'start + count = 3 + 7 = 10' and loops indices 3..9 with the same 12-byte stride ('lea reg,[reg+reg*2]; shl reg,2'), clearing '[base + index*12 - 4]', i.e. the +8 field of records 3 through 9. That is a subrange [3,10) of the 10-record table, not the full-table count used by the helpers.

## Read versus write census (all operands are reads)

- 0x87cb98: 4 hits, all 'mov reg, [0x87cb98]' reads (0x7d4b0f, 0x7d4b31 in 0x7d4a10; 0x7d5952, 0x7d5976 in 0x7d58f0).
- 0x87cb9c: 4 hits, all 'mov reg, [0x87cb9c]' reads (0x7d4b15, 0x7d4b37; 0x7d5958, 0x7d597c).
- 0x87cba0: 2 hits, both 'push dword ptr [0x87cba0]' reads (0x7d4892, 0x7d48a9).
- 0x87cba4: 3 hits, all 'mov ecx, [0x87cba4]' reads (0x7d48de, 0x7d4b96, 0x7d5a32).
- Zero writes to any of the four globals in the corpus. Fake neighbors 0x87cb99, 0x87cb9d, 0x87cba1, 0x87cba5: 0 hits each. The in-memory dwords are 3, 7, 0x78, 0xa at file offsets 0x47cb98, 0x47cb9c, 0x47cba0, 0x47cba4 in .data.

## Key constants 2 and 1 (item d)

- The helpers do **not** compare against hardcoded 2 or 1. 0x7d4b92 (0x7d4b92..0x7d4bce) loads its search key from '[esp+8]' into esi and compares '[edx+4]' (0x7d4ba1, 0x7d4bb6, 0x7d4bc5); 0x7d5a2e (0x7d5a2e..0x7d5a67) loads the same argument and compares '[edx]' (0x7d5a3d, 0x7d5a51, 0x7d5a5f). Both use 'ecx = [0x87cba4]', stride 'lea reg,[ecx+ecx*2]' then 'lea reg,[base+reg*4]' = 12 bytes.
- The two keys are in **separate helpers**: 0x7d482c and 0x7d4a10 both call 0x7d4b92 (offset +4 field); 0x7d58f0 calls 0x7d5a2e (offset +0 field). Routing in 0x7d482c sends ebx in {8,4,0xb} to the 0x7d4881/0x7d48bd path and sends 2, 0x15, 0x16, 0xf to 0x7d48fa (no helper call). Routing in 0x7d4a10 sends [ebp+8] in {8,0xb,4} to 0x7d4a6e/0x7d4a7b. 0x7d58f0 calls 0x7d5a2e unconditionally at entry with key [ebp+8], then branches on 5, 1 and 8.
- The immediate '1' and '2' that do occur as pushes are arguments to a **different** facility: 'push 1' at 0x7d48fa, 0x7d4a96, 0x7d4b4e, 0x7d5929 and 'push 2' at 0x7d49cd feed 0x7cd9f5 / 0x7cda56, which index the 0x87c2a8 array (18 dword slots, 0x18-byte records, guarded by 'InitializeCriticalSection' / 'EnterCriticalSection' / 'LeaveCriticalSection' at IAT 0x7e11f4 / 0x7e11e8 / 0x7e11ec). They are not table-walk helper keys. Treat the prior "2 and 1" wording as a runtime-key example, not a hardcoded comparison.

## Positive controls

- PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, symbols sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688. TSV rows 1392706.
- E8 census: 0x7d4b92 from 0x7d48bd and 0x7d4a7b (2); 0x7d5a2e from 0x7d5903 (1); known edge 0x595cef to 0x5ad9f0 (1).
- All bounded PE reads returned the requested bytes; every VA maps to file offset VA-0x400000 in .text, .data or .rdata. Key anchors: 0x7d4975 off 0x3d4975 '8b3de082b7008935e082b700eb1f8b3d'; 0x7d4a0d off 0x3d4a0d 'c20400558bec83ec0c8b45088365fc00'; 0x7d58f0 off 0x3d58f0 '558bec515356e810bbffff8bf0ff7650ff7508e8260100005985c0590f840f01'.
- Targeted capstone detail on exactly 2 helper bodies (25 instructions each) confirms the operand analysis without whole-text detail disassembly.
- All 10 IAT slots referenced in these bodies resolve: 0x7e1200 GetLastError, 0x7e12b8 TlsGetValue, 0x7e12ac TlsSetValue, 0x7e11d0 GetCurrentThreadId, 0x7e12b4 SetLastError, 0x7e12e0 SetConsoleCtrlHandler, 0x7e12ec UnhandledExceptionFilter, 0x7e11f4 InitializeCriticalSection, 0x7e11e8 EnterCriticalSection, 0x7e11ec LeaveCriticalSection.

## Negative controls

- Fake targets 0x7d4b93 and 0x7d5a2f: 0 E8 in-edges, 0 operand-token hits each.
- 0x7d4975: 0 E8/E9 in-edges. 0x7d482c: 0 E8/E9 in-edges. 0x7dc703 and 0x7cd904: 0 E8/E9 in-edges (outer chain terminates at unnamed callers).
- symbols exact matches for every probed owner/global address: 0.
- All four result files: 0 CR bytes, 0 backticks.

## Hypothesized, not proved

- The 12-byte records appear to map a runtime key (offset +0 or +4) to a translated value at +8; 0x7d58f0 compares that +8 value against the NTSTATUS floating-point range 0xc000008d through 0xc0000093 and writes a small code (0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x8a) into '[obj+0x58]'. This suggests a per-thread NTSTATUS-to-code translation context, but no name or type confirms it.
- 0x7d482c has no direct E8 caller; it may be reached indirectly or through a jump table. That chain was not resolved.

## Turn count

Requested 80. Actual 16 tool rounds after card receipt (context probes, four batched evidence passes, fixes, hygiene check, and this summary). Each pass performed one complete streaming TSV scan with bounded PE/symbol reads emit-all in one file.
