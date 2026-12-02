# R295 Audit - deepseek - audit - 50 turns

Read-only cross-family audit on t628. Never start gamemd.exe. Never inspect harness source, server.py, re_guardian.py, re-tool source, COMPACT_STATE slot bytes, st_mtime_ns, or control-character censuses. No backticks anywhere. Write only under /home/t628/projects/ra2-campaign-forge/_r295/audit. Use ONE Python command emitting all evidence, statistics, positive controls, negative controls and PASS/FAIL in one pass. Request 50 turns and finish in one pass.

Audit these candidate claims from Card A and Card B. Verify each independently against insn.tsv, raw PE bytes and symbols.json.

Claim A1: In function 0x556520, 0x556523 raw bytes c706a4d07e00 install vptr 0x7ed0a4 at [esi], then 0x556529 e8d29ef3ff calls 0x490400, which at 0x490404 installs 0x7e5358 into the SAME [esi] before calling 0x490490. Therefore final vptr is 0x7e5358 and the earlier 0x7ed0a4 store is overwritten, meaning 0x556520 object is a LightConvertClass whose ConvertClass subobject starts at offset 0 and shares the vptr slot.

Claim A2: 0x5f1960 calls virtual slot 0 through [esi+0x38] and then nulls [esi+0x38]. The only direct writers of [esi+0x38] found in the corpus are of form mov [reg+0x38], reg, and at least one caller of 0x5f1960 initializes [esi+0x38] with a vtable immediate from symbols.json.

Claim B1: 0x59e2ea 8b4c1138 and 0x59e2f2 8b4838 read pointers from distinct base/index sources: the first uses scaled ecx from input words plus global [0xabed10], the second uses eax returned by call 0x578290. No intermediate instruction makes ecx equal eax or edx equal eax.

Claim B2: Both reads target displacement 0x38, so they must point into the same class layout family that includes ConvertClass cleanup at [esi+0x38]; the scaled-index form implies an array stride of 16 bytes (shl 4) whose elements contain such pointers.

For each claim, emit the decisive address, raw bytes, TSV line, symbol entry and PASS/FAIL. Distinguish a genuine contradiction from a counting difference. Check positive controls (c706a4d07e00, 8b4c1138) and negative control (a displacement other than 0x38). Write audit.py and audit.txt. State clearly if any claim is unsupported or overstated.
