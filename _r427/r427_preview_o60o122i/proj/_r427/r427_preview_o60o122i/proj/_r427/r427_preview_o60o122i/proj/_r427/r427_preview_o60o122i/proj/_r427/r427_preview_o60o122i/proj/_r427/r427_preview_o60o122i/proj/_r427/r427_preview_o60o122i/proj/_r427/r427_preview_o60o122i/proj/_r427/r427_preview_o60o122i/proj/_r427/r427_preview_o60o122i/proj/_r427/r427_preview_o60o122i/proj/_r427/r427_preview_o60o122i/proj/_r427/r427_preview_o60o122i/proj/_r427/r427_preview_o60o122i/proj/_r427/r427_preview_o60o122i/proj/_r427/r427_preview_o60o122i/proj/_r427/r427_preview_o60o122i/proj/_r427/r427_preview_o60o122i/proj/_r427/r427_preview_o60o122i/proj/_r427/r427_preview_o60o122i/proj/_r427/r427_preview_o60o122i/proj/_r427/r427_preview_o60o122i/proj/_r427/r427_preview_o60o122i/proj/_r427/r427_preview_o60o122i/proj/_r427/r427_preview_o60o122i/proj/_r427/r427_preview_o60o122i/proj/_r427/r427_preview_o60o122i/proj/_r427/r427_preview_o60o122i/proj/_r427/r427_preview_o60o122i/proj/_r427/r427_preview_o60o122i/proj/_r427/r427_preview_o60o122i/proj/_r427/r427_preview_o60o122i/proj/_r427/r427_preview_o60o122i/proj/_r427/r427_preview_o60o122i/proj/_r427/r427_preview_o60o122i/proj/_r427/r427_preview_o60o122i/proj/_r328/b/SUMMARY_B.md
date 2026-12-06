# R328 Card B: first decoded use of the count loaded into ecx

Task id: r328_b_count_consumers
Role: executor, family hy4, provider magpie-anthropic, model work/cn:hy4flash-free
Framework turns used: 11
Evidence: evidence.py (one TSV pass, bounded PE reads), result.txt (146 lines), both LF only, zero backticks.
No gamemd.exe launch, no Capstone detail mode, no writes outside _r328/b.

## Verdict: H1

All three decoded readers first consume the freshly loaded count value from ecx in a 12-byte stride computation, with no intervening ecx redefinition, ret, call, memory store or compare involving ecx in the same strict ret-bounded owner window.

| Reader | First use | Intervening rows | Classification |
|---|---|---|---|
| 0x7D48DE | 0x7D48EA lea ecx, [ecx + ecx*2]; 0x7D48ED lea ecx, [edx + ecx*4] | 0x7D48E4 mov edx,[esi+0x50]; 0x7D48E7 add eax,0xc | address (complete stride = 3*4 = 12) |
| 0x7D4B96 | 0x7D4BA9 lea edi, [ecx + ecx*2]; 0x7D4BAC lea edi, [edx + edi*4] | push esi; mov esi,[esp+8]; cmp [edx+4],esi; push edi; mov eax,edx; je 0x7d4bbb | address (stride = 12 in edi) |
| 0x7D5A32 | 0x7D5A44 lea edi, [ecx + ecx*2]; 0x7D5A47 lea edi, [edx + edi*4] | push esi; mov esi,[esp+8]; cmp [edx],esi; push edi; mov eax,edx; je 0x7d5a55 | address (stride = 12 in edi) |

The conditional jumps at 0x7D4BA7 and 0x7D5A42 occur before the candidate lea but neither reads nor writes ecx; the decoded row immediately after each je is the same first-use lea, so the forward slice from the defining mov remains unique. The jcc does not change the decoded interpretation of the count. This is a static decoded-dataflow statement only: it says nothing about dynamic branch outcomes or runtime count values.

Owner windows from result.txt section 3:
- 0x7D48DE: prev ret 0x7D482B, next ret 0x7D4974, 104 rows, zero rets inside. Both candidate leas are inside and before the next ret.
- 0x7D4B96: prev ret 0x7D4B91, next ret 0x7D4BCE, 24 rows, zero rets inside. Candidate lea is inside and before the next ret.
- 0x7D5A32: prev ret 0x7D5A2D, next ret 0x7D5A67, 24 rows, zero rets inside. Candidate lea is inside and before the next ret.

Post-use chains (result.txt section 6) confirm the stride:
- 0x7D48DE: lea ecx,[ecx+ecx*2]; lea ecx,[edx+ecx*4]; then cmp eax,ecx.
- 0x7D4B96: lea edi,[ecx+ecx*2]; lea edi,[edx+edi*4]; add eax,0xc; cmp eax,edi; later loop repeats lea ecx,[ecx+ecx*2]; lea ecx,[edx+ecx*4].
- 0x7D5A32: same pattern as 0x7D4B96 with the loop at 0x7D5A55 onward.

## Controls (all True from result.txt section 8)

- TSV SHA256 = 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e (expected).
- PE SHA256 = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 (expected).
- Row count 1392706, parse failures 0.
- Positive rows 0x7D48DE, 0x7D4B96, 0x7D5A32 each unique with exact bytes 8b0da4cb8700.
- Fake rows 0x7D48DF, 0x7D4B97, 0x7D5A33 absent.
- Negative tokens 0x87cb99, 0x87cb9d, 0x87cba5 have zero operand-token hits.
- PE anchors: 32 raw bytes captured at each reader, all prefixes match; image base 0x400000; .text at 0x401000 raw 0x1000; .data at 0x812000 raw 0x412000. 0x87CBA4 maps to file offset 0x47CBA4, dword 10.

## Scope

Decoded static dataflow only. No runtime execution-order claim. No gate or FACT_INDEX edit. Output files contain no backticks and no CR bytes.
