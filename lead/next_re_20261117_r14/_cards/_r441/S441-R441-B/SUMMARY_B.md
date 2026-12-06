# R441 Card B summary

Verdict: H2 on argument count (multi-argument cdecl helper), not a thiscall and not a pointer writer.

Static evidence (ra2bench/gamemd.exe, sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476):

- 0x7C9430 pushes [0xB782C4] (ff35c482b700), giving callee [esp+4].
- 0x7C943A call rel32=3 targets 0x7C9442 (next_va 0x7C943F + 3).
- Body 0x7C9442..0x7C946D (0x2C bytes, 16 insns) reads [esp+4] at 0x7C9442 and [esp+8] at 0x7C9457.
- pop ecx at 0x7C9454 and 0x7C9468 are stack cleanup, not thiscall receiver use.
- No memory write through the pointer before first ret 0x7C946D (c3, no imm).
- First byte after ret is 56; 0x55 would indicate adjacent function.
- E8 call sites to 0x7C9442: 2 total (0x7c8e1d, 0x7c943a); fake 0x7C9443: 0.
- Slot 0xB782C4 literal refs: 3, all reads (push + two cmp [mem],imm); no writes.
- Controls: 4 total, 4 PASS.

H1 rejected because [esp+8] is read at 0x7C9457 and no C3-only single-arg leaf boundary holds.

