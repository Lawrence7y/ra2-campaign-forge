# R295 round8 card A summary

- Verdict: **H2**
- H1: 0x889f64 holds a section VA whose bytes are a plausible NUL-terminated ASCII string.
- H2: 0x889f64 does not hold such a VA; it is a literal or out-of-section value.
- PE sha256: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` (expected `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`).
- PE size: 4825360 bytes (expected 4825360).
- Corpus sha256: `3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e` (expected `3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e`).
- Corpus line count: 1392706 (expected 1392706).
- 0x889f64 maps to section .data, file offset NONE.
- Target status: VIRTUAL_ONLY_BSS_TAIL, 48996 bytes beyond SizeOfRawData; no file-backed dword (naive offset 0x489f64 falls in .rsrc raw data).
- Effective load-time dword: 0x00000000 from loader zero-fill; source=LOADER_ZERO_FILL.
- V section/range: NONE.
- V in section: False; NUL-terminated printable ASCII: False; first NUL index: None; printable flag: False; reason: V_NOT_IN_SECTION.
- Corpus references to 0x889f64: 695; classes: {'IMMEDIATE_PUSH': 631, 'IMMEDIATE_TO_REG': 46, 'MEMORY_OPERAND_BRACKETED': 18}.
- Aligned raw dword occurrences of 0x889f64: 205.
- Positive controls: POS1=True, POS2=True; negative control NEG=True.
- Hard failures: [].

DONE-A H2
