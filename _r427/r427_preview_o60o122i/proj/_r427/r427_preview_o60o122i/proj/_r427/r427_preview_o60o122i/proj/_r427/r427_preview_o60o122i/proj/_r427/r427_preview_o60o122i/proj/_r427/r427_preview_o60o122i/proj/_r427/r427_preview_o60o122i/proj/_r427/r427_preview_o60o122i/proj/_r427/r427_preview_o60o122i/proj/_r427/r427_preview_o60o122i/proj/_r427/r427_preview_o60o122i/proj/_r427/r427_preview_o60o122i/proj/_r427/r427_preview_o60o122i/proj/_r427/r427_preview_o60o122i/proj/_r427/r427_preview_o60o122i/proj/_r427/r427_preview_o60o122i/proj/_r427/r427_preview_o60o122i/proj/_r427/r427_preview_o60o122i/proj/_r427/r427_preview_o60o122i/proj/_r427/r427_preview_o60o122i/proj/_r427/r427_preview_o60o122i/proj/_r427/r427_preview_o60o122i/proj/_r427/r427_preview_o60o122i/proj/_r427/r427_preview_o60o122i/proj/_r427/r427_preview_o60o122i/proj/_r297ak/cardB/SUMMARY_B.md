R297AK Card B Summary

Verdict: H2

The two thin 0x2d flag wrappers do not belong to a shared dispatch family traceable to vptr installer bodies. Their decoded callers are disjoint from every body that stores one of the three shared vtable literals, and no caller body uses any of those table literals.

Evidence

Item 1 - exact decoded E8 E9 in-edges (71538 decoded edges, 0 bad decodes):
- target 0x723ea0: 10 direct callers
  0x48823d, 0x4b74a7, 0x6a6543, 0x6a692b, 0x6a74bc, 0x6a7614, 0x6a799b, 0x6a7ee9, 0x6aab91, 0x6d17a7
- target 0x723eb0: 9 direct callers
  0x488224, 0x6a64e3, 0x6a68cb, 0x6a75b4, 0x6a793a, 0x6a7adc, 0x6a7af9, 0x6aab58, 0x6d17e5
- fake controls 0x723ea1 and 0x723eb1: 0 edges each (PASS)

Item 2 - ret-bounded caller bodies and vptr stores:
- 19 direct caller sites collapse to 11 distinct ret-bounded body starts
- VPTR_STORE count inside all 19 caller bodies: 0
- No body contains an immediate dword store of 0x7e195c, 0x7edfac or 0x7f108c
- Therefore no byte anchors at store sites exist for any caller chain

Item 3 - second-level exact decoded reverse edges:
- All 11 distinct caller body starts have second_level_count = 0
- No second-level caller body exists, so no second-level body contains any vtable or vptr-like literal in 0x7e0000..0x810000
- The direct callers are entered by indirect dispatch, not by direct E8 E9 from another decoded body

Item 4 - raw PE dword hits and TSV operand tokens:
- 0x7e195c: 4 raw dword hits, all in .text (executable), 4 TSV operand rows, counts match
  0x40d1bc c705004d88005c197e00 mov dword ptr [0x884d00], 0x7e195c
  0x40d29b c783185500005c197e00 mov dword ptr [ebx + 0x5518], 0x7e195c
  0x5bda68 c786185500005c197e00 mov dword ptr [esi + 0x5518], 0x7e195c
  0x5be0b4 c785185500005c197e00 mov dword ptr [ebp + 0x5518], 0x7e195c
- 0x7edfac: 2 raw dword hits, all in .text, 2 TSV operand rows, counts match
  0x5be9cd c78618550000acdf7e00 mov dword ptr [esi + 0x5518], 0x7edfac
  0x6cfe6e c707acdf7e00 mov dword ptr [edi], 0x7edfac
- 0x7f108c: 1 raw dword hit, in .text, 1 TSV operand row, counts match
  0x6922cb c786185500008c107f00 mov dword ptr [esi + 0x5518], 0x7f108c
- All seven store sites lie in 0x40dxxx, 0x5bexxx, 0x6cfexx and 0x692xxx, disjoint from every wrapper caller body (0x488xxx, 0x4b6xxx, 0x6a6xxx, 0x6d1xxx). No runtime table selection is inferred.

Controls:
- positive decode: bytes e8f1600000 at 0x40100a decode to call 0x407100 (PASS)
- negative PE: byte at 0x6d024e is 0x8b (PASS)
- fake store offset 0x2e rows 198 versus real 0x2d rows 110, differ (PASS)
- TSV rows 1392706, ret rows 31057
- source TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- source PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- result sha256 24c07749a6531ec61c2273b62f9a0a3dc37a02dea7621e00a7e5f535bd142eea
- result rows 128, CR count 0, backtick count 0

Files:
- _r297ak/cardB/evidence.py
- _r297ak/cardB/result.txt
- _r297ak/cardB/SUMMARY_B.md

Turns: requested 80, used 21.
