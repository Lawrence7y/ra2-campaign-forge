# S345 R345 Card A - Summary

Verdict: H1

Both target addresses resolve to exactly one import thunk slot each, in the same descriptor, with recoverable DLL name, API name, hint, raw first-thunk dword and raw IAT dword. No runtime execution-order claim, no inference that either API is invoked at runtime, and no object identity beyond static evidence is made.

## Resolution table

IAT VA 0x7e1290, RVA 0x3e1290, file offset 0x3e1290, section .rdata:
- DLL: KERNEL32.dll
- API: VirtualFree
- Hint: 703 (0x02bf)
- Hint/name RVA: 0x79457e, raw hint bytes bf02, name bytes hex 5669727475616c46726565, decoded VirtualFree
- Thunk RVA: 0x793310, raw first-thunk dword 7e457900, value 0x79457e as a VA, mapping to hint/name RVA 0x39457e
- Raw IAT dword at file offset 0x3e1290: f00c4100, value 0x410cf0 as a VA; this is the bound/resolved IAT image value and differs from the original thunk value

IAT VA 0x7e127c, RVA 0x3e127c, file offset 0x3e127c, section .rdata:
- DLL: KERNEL32.dll
- API: HeapFree
- Hint: 415 (0x019f)
- Hint/name RVA: 0x79452e, raw hint bytes 9f01, name bytes hex 4865617046726565, decoded HeapFree
- Thunk RVA: 0x7932fc, raw first-thunk dword 2e457900, value 0x79452e as a VA, mapping to hint/name RVA 0x39452e
- Raw IAT dword at file offset 0x3e127c: 640c4100, value 0x410c64 as a VA; this is the bound/resolved IAT image value and differs from the original thunk value

Descriptor index 1 is KERNEL32.dll, OriginalFirstThunk 0x793150, FirstThunk 0x3e10d0, 162 import entries. Neighbor slots are coherent: around VirtualFree are GetVersion, ReadConsoleInputA, VirtualAlloc, HeapCreate; around HeapFree are GetTimeZoneInformation, HeapAlloc, GetCommandLineA, GetLocalTime. Each target IAT RVA matches exactly one descriptor slot.

## Body tie-in

PE windows and TSV rows agree byte-for-byte at both call sites:
- 0x7d02e2: ff1590127e00, call dword ptr [0x7e1290], PE forward16 ff1590127e008b0d888bb700a1908bb7
- 0x7d034f: ff157c127e00, call dword ptr [0x7e127c], PE forward16 ff157c127e00a1948bb7008b15988bb7

The bounded body 0x7d02be through 0x7d038e contains exactly two TSV rows whose operands reference either target address, and they are the two calls above. Across the full TSV there are 10 rows referencing either target: 0x7c9428, 0x7cf6f7, 0x7cf706, 0x7cfa27, 0x7cfaac, 0x7cfea9, 0x7d02e2, 0x7d034f, 0x7dce62 and 0x7dce98. All are listed with bytes, mnemonic and operands in result.txt.

## Controls

Positive controls all PASS: TSV and PE SHA256 match expected values, image base 0x400000 matches, TSV physical line count 1392706 matches, zero parse failures, each target maps to exactly one .rdata section with raw bytes, each target IAT RVA matches exactly one descriptor slot, each hint/name string decodes nonempty, and both anchor TSV byte strings equal the PE forward windows.

Negative controls all PASS: fake RVAs 0x3e1291 and 0x3e127d match zero import slots, and no claim is made beyond the import-slot check for fake RVAs.

## Hashes and files

- TSV SHA256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, expected match, 1392706 lines, 0 parse failures
- PE SHA256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, expected match
- evidence.py SHA256: cef6b9d59f4f177bfaefdbde61a27a2615cee9c0aa9bcdfc110d44f208ed3159
- result.txt SHA256: 9d9327bb340b2a1294fd1edaefdb27e97a87acef555b84829e7f7b03c3d9895c
- result.txt: 575 lines, zero CR, zero backticks; evidence.py: zero CR, zero backticks

All three output files are LF only with zero CR and zero backticks.

Turn accounting: requested 80 turns. Actual main-session assistant turns to delivery: 12, including card verification, script authoring, three bounded fixes, one diagnostic, final run and summary writing. Bash invocations: 6. The final evidence command performs one PE parse and one TSV streaming pass and writes all output once.
