# R317C1 Audit Report

Task: R317 Card C1, cold pool helpers 0x7cfe1c and 0x7cfecd.
Role: static-executor, family hy4. Recomputation and cross-family audit recorded below.
No backticks appear in this document.

## Deliverables

- evidence.py: single-invocation evidence generator, disasm_lite sweeps, no whole-section detail.
- evidence.json: complete machine-readable evidence.
- result.txt: stdout of the single evidence.py invocation.
- AUDIT_RECOMPUTE.py / AUDIT_RECOMPUTE.out: lead-side independent recomputation.
- AUDIT.md: this report.

## Exact invocation

python3 /home/t628/projects/ra2-campaign-forge/_r317/cardC1/evidence.py

The command writes evidence.json and prints the complete R317C1 EVIDENCE BEGIN / END block to stdout. The recorded run redirected stdout and stderr to result.txt with 2>&1. Complete output is preserved in result.txt (198 lines).

## Measured findings

Target: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
Size: 4825360 bytes. SHA-256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.
ImageBase: 0x400000. .text VA range: 0x401000 to 0x7e038d.

Import resolution via pefile:
- 0x7e1278 KERNEL32.dll HeapAlloc
- 0x7e127c KERNEL32.dll HeapFree
- 0x7e1294 KERNEL32.dll VirtualAlloc
- 0x7e1298 KERNEL32.dll HeapCreate
- 0x7e12a4 KERNEL32.dll HeapReAlloc

Body 0x7cfe1c: strict extent 0x7cfe1c to 0x7cfecd exclusive; 53 instructions; 177 bytes; first bytes a1948bb700; last bytes c3 at 0x7cfecc.
Token census: 0xb78b9c count 3 at 0x7cfe40, 0x7cfe71, 0x7cfea5; 0x7e1278 count 1 at 0x7cfe7a; 0x7e127c count 1 at 0x7cfeab; 0x7e12a4 count 1 at 0x7cfe46; 0x7e1294 count 1 at 0x7cfe94; 0x7e1298 count 0; 0x87c584 count 0; 0x7cfb13 count 0; 0x7c946e count 0; fakes 0x87c585, 0x7e1279, 0xb78b9d all count 0.
Outbound IAT calls: HeapReAlloc at 0x7e12a4 bytes ff15a4127e00; HeapAlloc at 0x7e1278 bytes ff1578127e00; VirtualAlloc at 0x7e1294 bytes ff1594127e00; HeapFree at 0x7e127c bytes ff157c127e00.
Direct call xrefs: 1 at 0x7cfbdf bytes e838020000. Raw E8 scan and anchored disasm_lite scan agree.

Body 0x7cfecd: strict extent 0x7cfecd to 0x7cffc8 exclusive (first ret at 0x7cffc7); 251 bytes; 85 instructions; first bytes 55; last bytes c3.
Token census: all real tokens including 0x7e12a4 and 0x7e1298 and all three fake tokens count 0 inside this body, except 0x7e1294 count 1 at 0x7cff20 backing the VirtualAlloc call.
Outbound IAT calls: VirtualAlloc at 0x7e1294 bytes ff1594127e00 only; no HeapAlloc, no HeapReAlloc, no HeapFree.
Direct call xrefs: 1 at 0x7cfbee bytes e8da020000. Raw E8 scan and anchored disasm_lite scan agree.

Positive controls:
- HeapAlloc import at 0x7e1278 resolves to KERNEL32.dll HeapAlloc: pass.
- HeapReAlloc import at 0x7e12a4 resolves to KERNEL32.dll HeapReAlloc: pass.
- HeapFree import at 0x7e127c resolves to KERNEL32.dll HeapFree: pass.
- Known HeapAlloc call edge from 0x7c946e at IAT 0x7e1278: pass.
- Both helpers called from 0x7cfb13: call at 0x7cfbdf to 0x7cfe1c and call at 0x7cfbee to 0x7cfecd: pass.
Negative controls:
- Fake tokens 0x87c585, 0x7e1279, 0xb78b9d: zero occurrences in both bodies: pass.
- Deliberately wrong address 0x7cfe1b: first bytes c3, one instruction, no HeapReAlloc edge: pass.
- IAT misattribution claim 0x7e127c is HeapReAlloc: refuted, it is HeapFree: pass.

## Conclusion

0x7cfe1c is an arena growth helper. It uses HeapReAlloc at the real IAT 0x7e12a4 to expand the chunk directory when full, then HeapAlloc at 0x7e1278 to allocate a fresh 0x41c4 arena block, VirtualAlloc at 0x7e1294 to back it, and HeapFree at 0x7e127c on failure. It does not reference the global size at 0x87c584.

0x7cfecd is a self-contained sub-arena initializer. It takes a block pointer, formats its free list, and reserves backing pages with VirtualAlloc at 0x7e1294. It references neither the global size 0x87c584 nor the heap handle 0xb78b9c, and performs no heap allocation or reallocation.

The card premise that 0x7e127c is HeapReAlloc is incorrect: pefile resolves it to KERNEL32.dll HeapFree, while HeapReAlloc is at 0x7e12a4.

## Lead recomputation

AUDIT_RECOMPUTE.py independently re-derived 34 checks from the raw PE using a separate implementation: SHA-256, both body extents, instruction counts, byte lengths, first and last bytes, all nine token counts per body, all IAT call edges with pefile resolution, both direct E8 xref address lists, and the three key import resolutions. Result: 34 OK, 0 FAIL, AUDIT ERRORS empty. See AUDIT_RECOMPUTE.out.

## Cross-family audit

Cross-family auditor (deepseek family, provider work/cn:deepseek-v4.1-flash) was dispatched with a read-only brief covering completeness, conclusion support, and discrepancy detection. Its verdict is appended below after receipt. All audit conclusions were independently recomputed by the hy4 lead as recorded above (34 OK, 0 FAIL).



### Cross-family auditor verdict (deepseek family, work/cn:deepseek-v4.1-flash)

Scope reviewed: card, evidence.json, result.txt, AUDIT_RECOMPUTE.out. The auditor was not given AUDIT.md in its read scope, so it flagged AUDIT.md presence as unverified; this file exists in the deliverables directory.

Part 1, card field coverage: all required anchors, strict extents, instruction counts, byte lengths, first and last bytes, token census rows, call edges with pefile DLL/symbol resolution, direct call xrefs, and eight control results are present and measured.

Part 2, conclusion support: import resolution confirms 0x7e1278 HeapAlloc, 0x7e127c HeapFree, 0x7e12a4 HeapReAlloc; the card premise that 0x7e127c might be HeapReAlloc is refuted. The 0x7cfe1c growth claim is supported by its four IAT calls. The 0x7cfecd self-contained initializer claim is supported by its sole VirtualAlloc call and zero global-arena tokens. Arena linkage is transitive via 0x7c946e to 0x7cfb13 to both helpers, and is recorded correctly.

Part 3, discrepancies: AUDIT_RECOMPUTE.out passes 34 of 34 checks with zero errors. Non-blocking caveat A: xref discovery is hybrid — pass 1 counts disasm_lite calls across .text, pass 2 finds raw E8 candidates and confirms each with an anchored disasm_lite window. Every reported xref is disasm_lite-confirmed, so the substantive requirement holds, but disasm_lite is not the sole discovery mechanism. Non-blocking caveat B: an earlier pre-fix run had zero disasm_lite xrefs and two failing controls; result.txt and evidence.json now reflect only the corrected run, and consumers must use the current artifacts.

Overall auditor verdict: evidence supports the stated conclusion; no blocking defect.
