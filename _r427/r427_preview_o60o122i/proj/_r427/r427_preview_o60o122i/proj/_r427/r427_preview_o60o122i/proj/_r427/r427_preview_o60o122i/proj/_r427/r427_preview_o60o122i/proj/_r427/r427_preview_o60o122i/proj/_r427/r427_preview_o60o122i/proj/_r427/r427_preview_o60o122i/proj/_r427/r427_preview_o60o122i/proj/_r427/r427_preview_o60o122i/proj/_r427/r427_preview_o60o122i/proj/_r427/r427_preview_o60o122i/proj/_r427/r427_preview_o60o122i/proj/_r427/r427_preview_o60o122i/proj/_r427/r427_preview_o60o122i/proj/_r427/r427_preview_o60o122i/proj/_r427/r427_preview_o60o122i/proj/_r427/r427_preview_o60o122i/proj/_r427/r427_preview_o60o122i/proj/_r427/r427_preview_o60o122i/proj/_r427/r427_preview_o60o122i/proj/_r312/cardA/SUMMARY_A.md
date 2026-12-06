# R312 Card A Summary

VERDICT: H2

Direct xref count: 0; beyond-thunk direct xrefs: NONE
Slot dwords equal to 0x7d1472: NONE
Note: alleged thunks 0x7dcec2/0x7dceda are indirect jmps through slot pointers, not direct jmps to 0x7d1472.

Hashes (sha256):
- _r281_lead/insn.tsv = 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e (OK)
- ra2bench/gamemd.exe = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 (OK)
- out/reverse/symbols.json = 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688 (OK)

TSV rows: 1392706; malformed: 0; blank: 0

## Direct xrefs to 0x7d1472
- NONE

## Thunk decode window 0x7dceb0..0x7dcef0
- 0x7dceb0 jmp dword ptr [0x7e12a0] bytes=ff25a0127e00
- 0x7dceb6 jmp dword ptr [0x7e12b0] bytes=ff25b0127e00
- 0x7dcebc jmp dword ptr [0x7e12a8] bytes=ff25a8127e00
- 0x7dcec2 jmp dword ptr [0x7e12ac] bytes=ff25ac127e00 THUNK
- 0x7dcec8 jmp dword ptr [0x7e1330] bytes=ff2530137e00
- 0x7dcece jmp dword ptr [0x7e1348] bytes=ff2548137e00
- 0x7dced4 jmp dword ptr [0x7e12b4] bytes=ff25b4127e00
- 0x7dceda jmp dword ptr [0x7e12b8] bytes=ff25b8127e00 THUNK
- 0x7dcee0 jmp dword ptr [0x7e12bc] bytes=ff25bc127e00
- 0x7dcee6 jmp dword ptr [0x7e12c0] bytes=ff25c0127e00
- 0x7dceec jmp dword ptr [0x7e12c4] bytes=ff25c4127e00

## Slot operand census
- 0x7e12ac: 4 hit(s)
  - 0x7d13b4 call dword ptr [0x7e12ac] bytes=ff15ac127e00 start=0x7d1386
  - 0x7d143f call dword ptr [0x7e12ac] bytes=ff15ac127e00 start=0x7d140b
  - 0x7d150a call dword ptr [0x7e12ac] bytes=ff15ac127e00 start=0x7d1472
  - 0x7dcec2 jmp dword ptr [0x7e12ac] bytes=ff25ac127e00 start=0x7dce61
- 0x7e12b8: 3 hit(s)
  - 0x7d141b call dword ptr [0x7e12b8] bytes=ff15b8127e00 start=0x7d140b
  - 0x7d148a call dword ptr [0x7e12b8] bytes=ff15b8127e00 start=0x7d1472
  - 0x7dceda jmp dword ptr [0x7e12b8] bytes=ff25b8127e00 start=0x7dce61

## Pointer dword windows
- 0x7e12ac raw=580d4100380d41007c0d41008c0d4100
  - +00 0x410d58 file_backed=YES 
  - +04 0x410d38 file_backed=YES 
  - +08 0x410d7c file_backed=YES 
  - +12 0x410d8c file_backed=YES 
- 0x7e12b8 raw=8c0d41009a0d4100ae0d4100c00d4100
  - +00 0x410d8c file_backed=YES 
  - +04 0x410d9a file_backed=YES 
  - +08 0x410dae file_backed=YES 
  - +12 0x410dc0 file_backed=YES 

## Controls
- HASHES: PASS
- POSITIVE_THUNK_0x7dcec2: PASS
- POSITIVE_THUNK_0x7dceda: PASS
- POSITIVE_INDIRECT_0x7d1504_7e12ac: PASS
- POSITIVE_INDIRECT_0x7d148a_7e12b8: PASS
- NEGATIVE_FAKE_0x7d1473: PASS
- NEGATIVE_FAKE_0x7e12ad: PASS
- NEGATIVE_FAKE_0x7e12b9: PASS

Negative fakes 0x7d1473 / 0x7e12ad / 0x7e12b9: zero exact operand hits verified above.

