# R296 Audit - cross-family read-only verification

You are a cross-family read-only auditor on t628. Requested budget: 50 turns. Do NOT modify any file except your final audit_out.txt. Do NOT launch gamemd.exe. Do NOT use whole-.text detail disassembly. Check claims by reading produced evidence files and small bounded PE or TSV reads only.

Read these files:
_r296/cardA/result.txt
_r296/cardA/SUMMARY_A.md
_r296/cardB/result.txt
_r296/cardB/SUMMARY_B.md

Corpus: /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706.
PE: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 ImageBase 0x400000.
Symbols: /home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json.

Answer these ten checks with PASS or FAIL and one line of concrete evidence each:
P1: do both cards report the expected corpus and PE hashes and row count, and are their reported result hashes internally consistent with the written result files.
P2: does Card A emit exactly 13 TSV rows containing operand substring 0x7e5bc4 at the addresses 49df1d, 49e134, 5a65ba, 5a8376, 626423, 6267f8, 6269e4, 626b06, 626caa, 626de6, 62706d, 62719f, 697355, with fake operands 0x7e5bc5 and 0x7e5bc3 zero hits.
P3: does Card A group those 13 stores into a specific number of ret-bounded bodies, and does that number match an independent recomputation you perform from the TSV using nearest preceding ret plus one and next ret as boundaries.
P4: does Card A correctly classify each store destination operand as dword ptr [esi], dword ptr [eax], dword ptr [esp + offset] or dword ptr [ebp + offset], with c706 or c700 or c744 or c785 opcode counts consistent with the emitted bytes.
P5: does Card A emit whole-TSV direct call censuses for every distinct body entry with counts and addresses you can spot-check against the TSV, and fake entry plus-one controls zero.
P6: does Card A bounded PE bytes at all 13 store addresses begin with the expected c706, c700, c744 or c785 prefix and decode the immediate 0x7e5bc4, with plus-one controls differing.
P7: does Card B report the ?$DynamicVectorClass@PAD JSON record exactly: type_descriptor_va 0081F260, col_va 007FF560, vtable_va 007E5BC4, vfunc_count 7, vfuncs 0049EE10, 0049EA30, 0049EA70, 0049E950, 0049EB20, 0049E980, 0049E9A0.
P8: does Card B bounded PE read at 0x7ff560 and 0x81f260 produce COL and type descriptor bytes consistent with the JSON record, and does the vtable read at 0x7e5bc4 reproduce the seven JSON vfuncs as LE32 dwords.
P9: does Card B resolve the 0x7e5c24 question with an explicit H1 or H2 verdict backed by emitted symbols and PE evidence, and is that verdict logically consistent with Card A store classification.
P10: do both cards avoid runtime object identity, heap state, allocation success and dynamic dispatch target claims, do both result files and summaries contain zero CR bytes and zero backticks, and do the summaries state requested-versus-actual turn count.

Write the final answer to _r296/audit/audit_out.txt as LF-only text with zero CR and zero backticks, one P1..P10 line each starting PASS or FAIL, then a short verdict on whether the two cards conclusions are sound. Also report your actual turn count in that file. Return the same content in your final message.
