# R293U Card A - hy4flash-free - exec - 80 turns

Static-only task on t628. Never start gamemd.exe. Never inspect harness source, server.py, re_guardian.py, re-tool source, COMPACT_STATE slot bytes, st_mtime_ns, or control-character censuses. Write no backticks anywhere in scripts or evidence files. Write only under /home/t628/projects/ra2-campaign-forge/_r293/r293u/cardA. Use ONE Python command that emits all evidence, statistics, positive and negative controls, and self-checks in one single pass. Request 80 turns and deliver as soon as the result is reproducible.

Question: Inside gamemd.exe, function 0x490490 (ConvertClass member cleanup helper) contains a compiler-unrolled cleanup sequence 0x4904a6..0x4908c8 with 56 register-indirect calls (ff10 call [eax] or ff12 call [edx]) through displacement 0. For EACH of these 56 call sites, determine the object family and, where statically possible, the concrete class identity of the pointee whose vtable first dword is called. Specifically: which instruction last loaded the register that is dereferenced by the indirect call, from which field displacement of esi (this) or another base register, and can that field be tied via vtable immediates, constructor calls, or symbols.json vtable_va reverse lookup to a named class or a small set of candidate classes?

Discriminating observations: for every one of the 56 indirect call addresses, emit a line with address, call bytes, dereferenced register, the last-write instruction address/bytes/mnemonic/operands that set that register (especially any mov reg,[base+disp] form), the base register and displacement, and the register source chain back to function entry if it crosses another register. Group all 56 by (base register, displacement) and report counts and the distinct displacement values. Cross-reference each distinct displacement against the raw bytes and instruction listing of function 0x48e740 (ConvertClass constructor: vptr install at 0x48e93b = 0x7e5358, push 0x100 allocation, field +0x178) and against any other constructor in symbols.json that installs a vtable_va found in this function or its callers. Report which groups can be named as ConvertClass member object family and which remain statically undecidable. Check whether any of the 56 call sites loads its vptr from [esi+0x178] or from the push 0x100 buffer field, and quote the exact instruction if so.

Inputs: _r281_lead/insn.tsv, out/reverse/symbols.json, ra2bench/gamemd.exe. Verify expected EXE sha256 is 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476. Compute raw PE bytes independently for each quoted address. Never trust prior-round conclusions without measuring them. Use md.disasm_lite for any wide scan; open capstone detail only on individual hit addresses, never across the whole .text segment. Never materialize a 4MB md.detail=True disassembly. If a broad scan is needed, stream in chunks no larger than 64KB and release objects.

Output: cardA.py and cardA.txt under the cardA directory. cardA.txt must contain:

E1 EXE SHA256, image base, insn.tsv row count, ascending address assertion, symbols.json class count and vtable_va count, expected-hash confirmation.

E2 Containing function 0x490490 boundary re-measured: nearest preceding ret plus alignment nops to entry, first ret after 0x490556, total instruction count; confirm 56 ff10/ff12 call sites in 0x4904a6..0x4908c8 by fresh scan.

E3 Full per-call table: 56 rows with address, bytes, dereferenced register, last-write instruction (address, bytes, mnemonic, operands), base register plus displacement, source-chain classification (this-field load / local / call return / undecidable). Quote raw PE bytes for the first 5 and last 5 rows independently.

E4 Grouping: counts by dereferenced register and by (base register, displacement); distinct displacement set with counts. Highlight whether +0x38 appears in this group. State the exact instruction if +0x178 appears.

E5 Constructor cross-reference: for 0x48e740 and any other constructor that installs a vtable_va appearing in the callers of 0x490490, emit the vtable_va, class name from symbols.json, field displacements written, and allocation push immediates. Report whether any of the 56 pointee loads can be tied to such a class by static evidence only.

E6 Positive controls: raw bytes at 0x490556 = 8b4e38, at 0x490563 = 897e38, at 0x48e93b = c70658537e00, at 0x48e740 entry matches prior; symbols.json 0x7e5358 resolves to ConvertClass; the 56 call count matches by both TSV and a disjoint raw-byte scan of the window (ff10/ff12 byte proto). Negative controls: zero direct calls inside the window; zero vtable_va immediate stores inside 0x490490; zero claims about heap addresses or runtime dynamic types.

E7 Conclusion: list which of the 56 groups are named as ConvertClass member object family with exact evidence, and which remain undecidable because no vtable immediate or constructor link exists in the static record. Do not assert runtime addresses, runtime dynamic types, or indirect call landing addresses.

Add a SELF-CHECK section with at least 25 PASS or FAIL lines computed from measured data. All files LF only, zero CR, zero backticks. After writing the two files, run cardA.py once, report its PASS and FAIL counts in the final response.
