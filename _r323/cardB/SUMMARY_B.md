# R323 Card B Summary - this-convention at four indirect calls

## Verdict

H1. At all four surviving indirect call sites the 20-instruction TSV window shows a this-in-ecx setup immediately before the call, while edx is loaded from a stack local or object pointer and used only as the vtable base of the indirect call target. No site shows edx pushed or stored as an argument. No runtime object identity claim is made.

Requested budget: 80 turns. Actual turns used: 11 (card/format read, artifact identity check, script writes, evidence reruns, summary).

## Per-call evidence

| Call | Call bytes and target | edx load in window | Nearest prior ecx write | Pushes/direct calls/ret-jmp after load | this_setup | dispatch_target | Verdict |
|---|---|---|---|---|---|---|---|
| 0x59aaaf | ff5208, call dword ptr [edx+8] | 0x59aaa2 mov edx, dword ptr [esp+0x54] | 0x59aaab lea ecx, [esp+0x5c] | 2 / 0 / 0 | YES | YES | THIS_DISPATCH |
| 0x59ac02 | ff5208, call dword ptr [edx+8] | 0x59abf9 mov edx, dword ptr [esi] | 0x59ac00 mov ecx, esi | 2 / 0 / 0 | YES | YES | THIS_DISPATCH |
| 0x7096e4 | ff5208, call dword ptr [edx+8] | 0x7096d7 mov edx, dword ptr [esp+0x18] | 0x7096e0 lea ecx, [esp+0x20] | 2 / 0 / 0 | YES | YES | THIS_DISPATCH |
| 0x70975d | ff92c8030000, call dword ptr [edx+0x3c8] | 0x709758 mov edx, dword ptr [edi] | 0x70975b mov ecx, edi | 1 / 0 / 0 | YES | YES | THIS_DISPATCH |

Note on the card's stated loads: at 0x59ac02 the 0x59aaa2 load is outside the 20-row window; the visible edx source is 0x59abf9 mov edx, dword ptr [esi]. At 0x70975d the 0x7096d7 load is outside the window; the visible edx source is 0x709758 mov edx, dword ptr [edi]. Both are recorded in result.txt with visible_in_window YES for the actual source.

## Direct call targets

No direct call appears between the edx load and any of the four call sites. No direct call appears in the 20-instruction windows, so there is no direct-call target to name or check for a TSV row at these sites. The indirect targets are vtable slots [edx+8] and [edx+0x3c8]; no name inference is made.

## Counts

- THIS_DISPATCH: 4
- ARG_ONLY: 0
- MIXED: 0
- INCONCLUSIVE: 0
- edx pushed or stored as an argument: 0 sites
- fake vtable 0x7eafd exact-token hits: 0 in each window, 0 total

## Controls

- TSV rows 1392706 match expectation 1392706: pass
- TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e: pass
- PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476: pass
- PE image base 0x400000: asserted
- All four call anchor byte sequences match PE bytes at VA minus 0x400000: pass
- All four windows contain exactly 20 decoded TSV rows: pass
- result.txt CR bytes 0, backtick bytes 0: pass
- evidence.py CR bytes 0, backtick bytes 0: pass
- SUMMARY_B.md CR bytes 0, backtick bytes 0: pass

## Output files

- _r323/cardB/evidence.py
- _r323/cardB/result.txt
- _r323/cardB/SUMMARY_B.md

## Boundary

Static evidence only. No gamemd.exe launch, no runtime sampling, no object identity claim, no helper name inference.
