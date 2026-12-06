# R321 Card A Audit - Threshold accessor indirect dispatch census

Task: R321A
Role: static-executor
Family: hy4
Target: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
Target sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
Target size: 4825360 bytes
ImageBase: 0x400000

## Invocation

python3 _r321/cardA/evidence.py | tee _r321/cardA/run_output.txt

Run from /home/t628/projects/ra2-campaign-forge. The single command emits every anchor, hash, token row, xref row, instruction row and control result. Full raw output is in run_output.txt (3084 lines, 383.8 KB). Machine-readable rows are in evidence.json.

Artifact hashes:
- evidence.py sha256: b67c14b19554c6b7810385abe187b306ccb15dc20b041037476b67bec3357014
- evidence.json sha256: 6bc84cb8b3cdcda7152d8c62dc039ad031df3448dbcaa4a540c84bcf94489ab7
- run_output.txt sha256: 748ab91e28efc1fe5e88c24404f1852876d5cfbb2a30d28e00671950880602a0

## Section anchors (measured with pefile)

- .text VA 0x401000 VSize 0x3df38d RawPtr 0x1000 RawSize 0x3e0000
- .rdata VA 0x7e1000 VSize 0x30074 RawPtr 0x3e1000 RawSize 0x31000
- .data VA 0x812000 VSize 0x367be4 RawPtr 0x412000 RawSize 0x6c000
- .rsrc VA 0xb7a000 VSize 0x18128 RawPtr 0x47e000 RawSize 0x19000
- .detour VA 0xb93000 VSize 0x2718 RawPtr 0x497000 RawSize 0x3000

## Accessor bodies (complete through ret, capstone CS_MODE_32)

getter at 0x7cf762:
  0x7cf762 a184c58700 mov eax, dword ptr [0x87c584]
  0x7cf767 c3          ret

setter at 0x7cf768:
  0x7cf768 8b442404   mov eax, dword ptr [esp + 4]
  0x7cf76c 3df8030000 cmp eax, 0x3f8
  0x7cf771 7603       jbe 0x7cf776
  0x7cf773 33c0       xor eax, eax
  0x7cf775 c3          ret
  0x7cf776 6a01       push 1
  0x7cf778 a384c58700 mov dword ptr [0x87c584], eax
  0x7cf77d 58          pop eax
  0x7cf77e c3          ret

The getter token bytes a184c58700c3 at 0x7cf762 match the positive control. The setter validates a bound of 0x3f8 (1016) and stores it to 0x87c584, or returns zero when the input exceeds the bound.

## Dword census [0x401000, 0x7e0000) over .text, .rdata, .data

Every aligned and unaligned little-endian dword slot in the three sections was scanned. Counts of slots whose value lies in the range:

- .text slots_total 26435, flagged_total 0
- .rdata slots_total 16137, flagged_total 0
- .data slots_total 19013, flagged_total 0
- Total in-range slots: 61585
- Flagged slots whose value equals any accessor absolute VA, VA minus ImageBase, or VA minus any of 0x400000, 0x10000000, 0x7c0000: 0

Therefore there is no materialized absolute address and no module-relative offset slot for either accessor anywhere in .text, .rdata or .data.

## Indirect call/jump census in .text

Method: capstone disasm_lite over the whole .text section, selecting call/jmp instructions whose operand is a memory dereference (dword ptr reg, dword ptr reg+disp, or dword ptr static). Counts:

- indirect sites (lite): 2935
- sites with at least one preceding instruction within 0x200 bytes that loads a dword from a static address whose loaded value falls into the census range: 78

For each of the 2935 sites the run_output.txt row records the site VA, the detail=True disassembly of the single hit window, and any preceding static load rows with their static address and loaded value. Every one of the 78 preceding loads resolves to an ordinary code address inside the census range, never to 0x7cf762 or 0x7cf768 and never to an offset that reconstructs either accessor under any of the tested bases. Full rows are in run_output.txt and evidence.json.

## Raw E8/E9/FF /2/FF /4 xref scan

A byte-level scan of .text for E8 and E9 relative branches (resolved target = site + 5 + signed disp) and FF /2 (call) and FF /4 (jmp) memory operands checked against:

- resolved target equals 0x7cf768 or 0x7cf762
- 4-byte operand equals 0x3cf768 or 0x3cf762 (accessor VA minus ImageBase)
- memory slot value equals either accessor absolute or offset form

Result: raw_xref_hits = 0. No direct or indirect reference to either accessor exists in the static bytes of .text.

## Controls

Positive:
- known E8 at 0x7c9484, bytes e88a660000, resolved target 0x7cfb13: pass
- known token bytes a184c58700c3 at 0x7cf762: pass
- accessor VA 0x7cf762 disassembles as getter start: pass

Negative:
- fake target 0x7cf769: not found in raw_xref
- fake offset 0x3cf769: not found in flagged census
- fake global 0x87c585: not present as a distinct accessor; the dword at 0x87c584 is 0x3f8, and 0x87c585 lies inside the same value: pass

All positive controls pass and all negative controls remain absent, so the scan methodology is sensitive and the null result is meaningful.

## Conclusion

Candidate H1 is rejected: there is no table of module-relative offsets pointing to either accessor, and no indirect call or jump site whose preceding static load supplies such a slot. Candidate H2 is supported: under static analysis of the PE bytes and section tables, no code path reaches 0x7cf762 or 0x7cf768. The accessors are either dead code or invoked exclusively through runtime patching or external injection, which is outside the observable static byte stream.

Scope limits: this audit covers .text, .rdata and .data dword slots and .text call/jmp instruction semantics. It does not inspect self-modifying code, runtime decryption, or injected patch sites, which by definition cannot appear in the static image.
