# R408 Card A facts (static, reproducible)

- exe sha256: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- .text sha256: `c0368a179f6e1a0f85bf94ebeb3a3e62efc8b1a2000abe164e5e1c61714eb738`, VA `0x00401000`, file `0x1000`, size `0x3e0000`
- positive control: bytes at `0x7207f0`: `a0 74 ec a8 00 81 ec 94 02 00 00 84 c0 53 57 8b f9 0f 84 29 01 00 00 e8`; `0x7207ff = 8b f9` (mov edi,ecx): True
- E8 direct calls to `0x7207f0` (linear disasm): **0**; addresses: none
- raw byte-level E8/E9 rel32 xrefs to `0x7207f0` (all sections): **3**
- byte-sweep E8 at every offset in .text to `0x7207f0`: **3** (0x004795cd, 0x0052c934, 0x00530d00)
  - `.text from=0x004795cd op=E8 bytes=e8 1e 72 2a 00`
  - `.text from=0x0052c934 op=E8 bytes=e8 b7 3e 1f 00`
  - `.text from=0x00530d00 op=E8 bytes=e8 eb fa 1e 00`
- negative control E8 target `0x7207f1`: **0** (differs from positive: False)
- 4-byte LE data references to `0x7207f0` across all sections: **0**
- symbol table `vfuncs` containing `0x7207f0`: **0**
- symbol classes with any field mentioning `7207f0`: **0**
- global `0xa83d10` raw 4-byte references (all sections): **114**; symbol classes mentioning it: **0**

## Per-call ecx-window (40 bytes before call)

- call `0x004795cd` in 0x407b61..0x408610: **False**
  - `0x004795ab sub byte ptr [ecx - 0x78], 0` bytes `80 69 88 00`
  - `0x004795b4 mov ecx, eax` bytes `8b c8`
  - `0x004795c8 mov ecx, 0xa83d10` bytes `b9 10 3d a8 00`
  - first ecx write after call: `0x004795d9 lea ecx, [esp + 0x10]`
- call `0x0052c934` in 0x407b61..0x408610: **False**
  - `0x0052c913 mov ecx, 0xa83d10` bytes `b9 10 3d a8 00`
  - `0x0052c91d lea ecx, [esp + 0x1dc]` bytes `8d 8c 24 dc 01 00 00`
  - `0x0052c924 push ecx` bytes `51`
  - `0x0052c925 mov ecx, 0xa83d10` bytes `b9 10 3d a8 00`
  - `0x0052c92f mov ecx, 0xa83d10` bytes `b9 10 3d a8 00`
  - first ecx write after call: `none in 48 bytes`
- call `0x00530d00` in 0x407b61..0x408610: **False**
  - `0x00530cf4 mov ecx, 0xa83d10` bytes `b9 10 3d a8 00`
  - first ecx write after call: `0x00530d17 or ecx, 0xffffffff`
