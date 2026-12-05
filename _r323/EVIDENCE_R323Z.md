# R323Z evidence: scalar store source ordering and constructor to parent field offsets

## Lead questions

- Q1: are 0x665663 xor ebx,ebx and 0x6664e3 mov ebp,0x3ff00000 the last linear writes before stores 0x66714a and 0x667157? Distinguishing observation: full parent-body write list and nearest-prior-write index.
- Q2: do constructor offsets [esi+0x10]/[esi+0x14] link to parent tail stores [esi+0x13e8]/[esi+0x13ec]? Distinguishing observation: exact base-esi displacement read/write counts in both constructor bodies and the parent body.

## Verdicts

- Card A task 2032: H1 in static linear order. Both stores keep the early constant as nearest prior write, with no later ebx or ebp write before them. This is not a dominance proof and makes no runtime execution-order claim.
- Card B task 2033: H2 by exact operand matches. The parent body writes [esi+0x10] at 0x66567c and [esi+0x14] at 0x66567f, alongside tail stores [esi+0x13e8] at 0x66714a and [esi+0x13ec] at 0x667157. The earlier no-hit hypothesis is refuted.
- Lead independent recomputation: _r323/lead/ruleD_recompute_z.py 25/25 PASS; _r323/lead/ruleD_audit_z.json 31/31 PASS.

## Exact evidence

- Parent body 0x665647..0x667a26 has 1628 decoded rows and 44 writes to ebx or ebp. Index in parent body: 0x665663 at 16, 0x6664e3 at 730, 0x66714a at 1299, 0x667157 at 1302.
- Nearest prior ebx write before 0x66714a is 0x665663 bytes 33db xor ebx,ebx at byte distance 6887; nearest prior ebp write before 0x667157 is 0x6664e3 bytes bd0000f03f mov ebp,0x3ff00000 at byte distance 3188.
- Between the ebx writer and its store there are 105 jump, call or ret rows; between the ebp writer and its store there are 56. Linear order alone does not establish dominance.
- Strict constructor body 0x477db0 writes [esi+0x14],0xa at 0x477df9 bytes c746140a000000 and [esi+0x10],0 at 0x477e00 bytes c7461000000000; 0x477be0 contains neither.
- Parent body writes [esi+0x10],ebx at 0x66567c bytes 895e10 and [esi+0x14],ebx at 0x66567f bytes 895e14, plus [esi+0x13e8],ebx at 0x66714a bytes 899ee8130000 and [esi+0x13ec],ebp at 0x667157 bytes 89aeec130000. Each of these four displacements has exactly one write and zero reads in the parent body; no 0x7e-range immediate is involved.

## PE anchors and controls

- PE anchors: 0x665663 file offset 0x265663 dword0 0x06c7db33; 0x6664e3 offset 0x2664e3 dword0 0xf00000bd; 0x66714a offset 0x26714a dword0 0x13e89e89; 0x667157 offset 0x267157 dword0 0x13ecae89; 0x477df9 offset 0x77df9 dword0 0x0a1446c7; 0x477e00 offset 0x77e00 dword0 0x001046c7.
- Corpus sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e with 1392706 physical rows; PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.
- Positive controls all hit; fake addresses 0x665664, 0x6664e4, 0x66714b, 0x667158, 0x477dfa, 0x477e01 and fake displacements 0x11, 0x15, 0x13e9, 0x13ed all yield zero exact hits.
- Card B result.txt row count is 1392706; its summary once reported 1392705 because the first parsing draft skipped the first data row. The final emitted evidence and lead byte-level count use 1392706.
- All six subagent output files are LF only with zero CR and zero backtick bytes. No gamemd.exe launch, no whole-text detail disassembly, no dynamic inference, no gate or FACT_INDEX edit, no orphan forensic process.
