# R301 Card A - allocator call chain (lead-ready summary)

Role executor, family hy4, static evidence only. No gamemd.exe launch, no meta-audit topics. Outputs are under lead/next_re_20261117_r14/_r301a/.

## Verdict

Card-address correction: the instructions at 0x7cb365 and 0x7cb37e are NOT calls. They are a3c48bb700 mov dword ptr [0xb78bc4], eax, the stores of the two call return values. The actual E8 calls are at 0x7cb35f (e810800000) and 0x7cb378 (e8f77f0000), and both resolve to 0x7d3374.

With that correction: YES, both calls are on the path that creates the 20-entry object-address table published by the loop at 0x7cb390, and they are the direct allocator of that table. Each call returns EAX which is stored immediately to the table-base global 0xb78bc4. On non-null return, 0x7cb36d (7521) and 0x7cb386 (7508) jump straight to the loop head 0x7cb390. The loop loads edx = [0xb78bc4] at 0x7cb397 and writes mov [ecx+edx], eax at 0x7cb39d with ecx stride 4 and eax stepping from 0x87bf50 by 0x20 until 0x87c1d0, i.e. exactly 20 pointer slots = 80 bytes. The second call is a retry after the first returns null: it forces [0xb79be0] = esi and re-allocates before testing again. Both call arguments are (count, 4): the element size is 4, matching 4-byte pointers, and 20*4 = 80 bytes. No write to 0xb78a80 occurs in this function; 0xb78a80 is read at 0x7cb3be as a different structure consumed by the second loop.

0x7d3374 is a generic byte-buffer allocator, not an object allocator. Its body computes esi = arg1 * arg2 with imul at 0x7d337b, handles zero/overflow, aligns to 16 bytes, and either takes a bounded suballocator path through the 0x7cfb13 dispatcher (cmp ebx, [0x87c584] at 0x7d339b) or calls the HeapAlloc import at 0x7e1278 at 0x7d33c9. It returns the raw pointer in EDI/EAX with no vtable store, no constructor call and no field initialization. In this call chain it functions as the table allocator; four other callers (0x7d13a0 with 0x74 bytes, 0x7d142b with 0x74, 0x7d60c6 with 0xac, 0x7d683e with 0x30) use it for unrelated-size buffers, confirming it is generically a byte allocator rather than an object allocator dedicated to this table.

## Hypotheses distinguished

- H_table (calls allocate the 20-entry table): SUPPORTED. Observations: return-to-store displacement c48bb700 identical at 0x7cb365/0x7cb37e and load at 0x7cb397; two direct jne edges into 0x7cb390; 20*4 byte arithmetic; loop writes 20 entries from [0xb78bc4].
- H_object (0x7d3374 constructs objects): REFUTED. Observation: 0x7d3374 body contains only imul, align, import call and return; no vtable store or ctor call. This distinguishes object allocator from raw allocator.
- H_unrelated (0x7d3374 generic and off-path here): REFUTED for this call chain by the direct jne-to-loop edges and the [0xb78bc4] store/load identity; genericity itself is CONFIRMED by the four other differently-sized callers.

## Controls

- Positive control 1 (H_table): displacement bytes a3c48bb700 stores and 8b15c48bb700 load all match; ALL_MATCH=True.
- Positive control 2 (H_table): jne bytes 7521 at 0x7cb36d and 7508 at 0x7cb386 both resolve to 0x7cb390; ALL_MATCH=True.
- Positive control 3 (H_table): 0x87c1d0-0x87bf50 = 0x280, stride 0x20, 20 slots, 20*4 = 80 bytes, matches arg2=4.
- Positive control 4 (generic allocator): other callers use sizes 0x74, 0x74, 0xac, 0x30, all distinct from 80.
- Negative control 1 (rejects fallthrough-with-call model): zero E8 call edges to 0x7cb390; the loop is reached only by two jne branches.
- Negative control 2 (rejects 0xb78a80-as-table): in window 0x7cb300-0x7cb460, 0xb78a80 has exactly one reference, a read at 0x7cb3be, and zero writes.
- Negative controls 3 (rejects off-by-one address readings): fake tokens 0x7cb366, 0x7cb37f, 0x7cb391, 0xb78bc5, 0xb78a81 each have zero references and zero call edges. The card addresses 0x7cb365/0x7cb37e decode as stores, not calls.

## Method, reproducibility and files

PE section mapping via pefile; ImageBase 0x400000, .text VA 0x401000 RVA 0x1000 fileoff 0x1000 raw 0x3e0000, .data VA 0x812000 fileoff 0x412000. Global 0xb78bc4 maps to .data file offset 0x778bc4; 0xb78a80 to 0x778a80; 0xb79be0 to 0x779be0. All hit addresses are in .text.

Windows 0x7cb300-0x7cb460 (352 bytes, SHA256 4e276d40f7f9c3cd8b439ddcfc0f83c675cc4520586d5a7fb3a3b9f59b4a1233) and 0x7d3374-0x7d3500 (396 bytes, SHA256 97efae86b505a59df15c095c8f227386bd7d0b050ba0995f9fa0c158687be16b) were decoded with capstone disasm_lite and emitted with exact bytes and file offsets; detail=True was used only on the listed specific hit addresses. PE-versus-TSV byte agreement is 279/279 with zero mismatches. The wide scan over the 1,392,706-row TSV was streamed line by line; no whole-text detail disassembly object was resident in memory.

Corpus hashes: PE /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe SHA256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476; TSV /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv SHA256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e.

Outputs:
- /home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_r301a/evidence.py - single batched generator (pefile mapping, lite/detail capstone, streaming TSV xrefs, controls).
- /home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_r301a/result.txt - 463 lines, full instruction windows, detail hits, xref census, controls, verdict inputs. SHA256 3afe85a3cd749265c5a6436f5ca5550e9dadb7139738a5695c7d95b97bbf3cd8.
- /home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_r301a/xrefs.tsv - 72 lines, xref and call-edge rows for all six targets plus five fakes. SHA256 8693a5b4407a4f61fdcddea924535b670eae8acb66f5713197963a3627cbb667.
- /home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_r301a/SUMMARY.md - this file.

Run command: python3 lead/next_re_20261117_r14/_r301a/evidence.py from the project root. All emitted files are plain UTF-8, LF only, zero CR bytes, zero backticks. No changes were made to R14_COMMON, LEAD_LOCK, LEDGER, STATUS_BOARD or BOARD_ARCHIVE.
