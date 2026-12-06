# S361 R361 Card B - SUMMARY_B

Role: executor, family hy4, provider magpie-anthropic, model work/cn:hy4flash-free.

VERDICT: H1 (array of dword-sized elements)

Requested turns: 80. Actual turns used: 12 (1 card read, 8 evidence commands, 1 script write, 1 edit, 1 summary write). No gamemd.exe launch. No whole-text detail disassembly. One Python pass parses the PE once and streams the TSV once.

## Question and answer

In the R360 producer and consumer chain around 0x77c940 and 0x77c960:

- 0x7c978a is a small helper that pushes its stack argument, calls 0x7c970c, then normalizes the returned EAX to a boolean-like 0 or -1 via neg/sbb/neg/dec and returns. Its body has no operand reference to 0x00b76980, 0x00b76984 or 0x00b76988. It does not touch the chain globals.
- 0x7b46f0 takes ECX as a pointer, copies it to ESI, reads the dword at [ESI], optionally calls 0x7c8b3d with that dword as argument, then writes zero back to [ESI] and returns via ret. It reads and writes the pointed-to dword through pointer/displacement operands. It does not infer an object type; the operand evidence only shows a dword-sized pointed-to slot. The slice ends with ret at 0x7b4709; the wider window continues into the next function at 0x7b4710 with a separate ret 4 at 0x7b4722.
- 0x00b76988 is used as the base pointer of a dword array, not as an opaque scalar handle. The consumer reads the signed count from 0x00b76980, zeroes ESI as the index, loads the base from 0x00b76988, forms ECX = base + index*4 with lea ecx,[eax+esi*4], and passes ECX directly as the argument to 0x7b46f0. The loop increments ESI and compares it against the count with a back-edge to 0x77c96c. After the loop, 0x00b76980 is zeroed and the base value in ECX is passed to 0x7c8b3d.

This is exactly the H1 observation: 4-byte stride, zero-based index bounded by the signed count, element address delivered in ECX to the callee that dereferences [ESI]. H2 would require the scale-4 lea to be unrelated to 0x00b76988, which the instruction slice contradicts. H3 is excluded because all hashes, PE parse, section membership, byte agreement and fake controls pass.

## Hashes and inputs

insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e expected 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e match True size 41996367
gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 expected 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 match True size 4825360
EVIDENCE_R360.md sha256 840916800f57bc94a5fceb9a2bbeb832ec095302d973d056913a832db33c7693 expected 840916800f57bc94a5fceb9a2bbeb832ec095302d973d056913a832db33c7693 match True size 3019
tsv_physical_rows 1392706 expected 1392706 match True
tsv_parse_failures 0
pe_image_base 00400000 expected 00400000 match True
pe_section_count 5

section .text va 00001000 vsize 003df38d praw 00001000 rawsz 003e0000 chars 60000020
section .rdata va 003e1000 vsize 00030074 praw 003e1000 rawsz 00031000 chars 40000040
section .data va 00412000 vsize 00367be4 praw 00412000 rawsz 0006c000 chars c0000040
section .rsrc va 0077a000 vsize 00018128 praw 0047e000 rawsz 00019000 chars 40000040
section .detour va 00793000 vsize 00002718 praw 00497000 rawsz 00003000 chars c0000040

## Full instruction slices

Each row: address | bytes | mnemonic | operands | section | PE byte agreement.
No slice is short and no slice crosses a section boundary. All rows are in .text and all rows have PE byte agreement True(ok).

### S_callee_7c978a [007c9780,007c97d0) rows=28 sections=.text

007c9781 | e844270000 | call | 0x7cbeca | .text | agree=True(ok)
007c9786 | 8bc6 | mov | eax, esi | .text | agree=True(ok)
007c9788 | 5e | pop | esi | .text | agree=True(ok)
007c9789 | c3 | ret |  | .text | agree=True(ok)
007c978a | ff742404 | push | dword ptr [esp + 4] | .text | agree=True(ok)
007c978e | e879ffffff | call | 0x7c970c | .text | agree=True(ok)
007c9793 | f7d8 | neg | eax | .text | agree=True(ok)
007c9795 | 1bc0 | sbb | eax, eax | .text | agree=True(ok)
007c9797 | 59 | pop | ecx | .text | agree=True(ok)
007c9798 | f7d8 | neg | eax | .text | agree=True(ok)
007c979a | 48 | dec | eax | .text | agree=True(ok)
007c979b | c3 | ret |  | .text | agree=True(ok)
007c979c | 6880000000 | push | 0x80 | .text | agree=True(ok)
007c97a1 | e88afcffff | call | 0x7c9430 | .text | agree=True(ok)
007c97a6 | 85c0 | test | eax, eax | .text | agree=True(ok)
007c97a8 | 59 | pop | ecx | .text | agree=True(ok)
007c97a9 | a3c08bb700 | mov | dword ptr [0xb78bc0], eax | .text | agree=True(ok)
007c97ae | 750d | jne | 0x7c97bd | .text | agree=True(ok)
007c97b0 | 6a18 | push | 0x18 | .text | agree=True(ok)
007c97b2 | e860410000 | call | 0x7cd917 | .text | agree=True(ok)
007c97b7 | a1c08bb700 | mov | eax, dword ptr [0xb78bc0] | .text | agree=True(ok)
007c97bc | 59 | pop | ecx | .text | agree=True(ok)
007c97bd | 832000 | and | dword ptr [eax], 0 | .text | agree=True(ok)
007c97c0 | a1c08bb700 | mov | eax, dword ptr [0xb78bc0] | .text | agree=True(ok)
007c97c5 | a3bc8bb700 | mov | dword ptr [0xb78bbc], eax | .text | agree=True(ok)
007c97ca | c3 | ret |  | .text | agree=True(ok)
007c97cb | 8b442404 | mov | eax, dword ptr [esp + 4] | .text | agree=True(ok)
007c97cf | 83c0e0 | add | eax, -0x20 | .text | agree=True(ok)

### S_callee_7b46f0 [007b46e0,007b4730) rows=47 sections=.text

007b46e2 | 90 | nop |  | .text | agree=True(ok)
007b46e3 | 90 | nop |  | .text | agree=True(ok)
007b46e4 | 90 | nop |  | .text | agree=True(ok)
007b46e5 | 90 | nop |  | .text | agree=True(ok)
007b46e6 | 90 | nop |  | .text | agree=True(ok)
007b46e7 | 90 | nop |  | .text | agree=True(ok)
007b46e8 | 90 | nop |  | .text | agree=True(ok)
007b46e9 | 90 | nop |  | .text | agree=True(ok)
007b46ea | 90 | nop |  | .text | agree=True(ok)
007b46eb | 90 | nop |  | .text | agree=True(ok)
007b46ec | 90 | nop |  | .text | agree=True(ok)
007b46ed | 90 | nop |  | .text | agree=True(ok)
007b46ee | 90 | nop |  | .text | agree=True(ok)
007b46ef | 90 | nop |  | .text | agree=True(ok)
007b46f0 | 56 | push | esi | .text | agree=True(ok)
007b46f1 | 8bf1 | mov | esi, ecx | .text | agree=True(ok)
007b46f3 | 8b06 | mov | eax, dword ptr [esi] | .text | agree=True(ok)
007b46f5 | 85c0 | test | eax, eax | .text | agree=True(ok)
007b46f7 | 7409 | je | 0x7b4702 | .text | agree=True(ok)
007b46f9 | 50 | push | eax | .text | agree=True(ok)
007b46fa | e83e440100 | call | 0x7c8b3d | .text | agree=True(ok)
007b46ff | 83c404 | add | esp, 4 | .text | agree=True(ok)
007b4702 | c70600000000 | mov | dword ptr [esi], 0 | .text | agree=True(ok)
007b4708 | 5e | pop | esi | .text | agree=True(ok)
007b4709 | c3 | ret |  | .text | agree=True(ok)
007b470a | 90 | nop |  | .text | agree=True(ok)
007b470b | 90 | nop |  | .text | agree=True(ok)
007b470c | 90 | nop |  | .text | agree=True(ok)
007b470d | 90 | nop |  | .text | agree=True(ok)
007b470e | 90 | nop |  | .text | agree=True(ok)
007b470f | 90 | nop |  | .text | agree=True(ok)
007b4710 | 8b01 | mov | eax, dword ptr [ecx] | .text | agree=True(ok)
007b4712 | 56 | push | esi | .text | agree=True(ok)
007b4713 | 8b742408 | mov | esi, dword ptr [esp + 8] | .text | agree=True(ok)
007b4717 | 85c0 | test | eax, eax | .text | agree=True(ok)
007b4719 | 750a | jne | 0x7b4725 | .text | agree=True(ok)
007b471b | 85f6 | test | esi, esi | .text | agree=True(ok)
007b471d | 7506 | jne | 0x7b4725 | .text | agree=True(ok)
007b471f | b001 | mov | al, 1 | .text | agree=True(ok)
007b4721 | 5e | pop | esi | .text | agree=True(ok)
007b4722 | c20400 | ret | 4 | .text | agree=True(ok)
007b4725 | 85c0 | test | eax, eax | .text | agree=True(ok)
007b4727 | 7444 | je | 0x7b476d | .text | agree=True(ok)
007b4729 | 85f6 | test | esi, esi | .text | agree=True(ok)
007b472b | 7440 | je | 0x7b476d | .text | agree=True(ok)
007b472d | 53 | push | ebx | .text | agree=True(ok)
007b472e | 8a10 | mov | dl, byte ptr [eax] | .text | agree=True(ok)

### S_consumer_77c960 [0077c960,0077c99d) rows=18 sections=.text

0077c960 | a18069b700 | mov | eax, dword ptr [0xb76980] | .text | agree=True(ok)
0077c965 | 56 | push | esi | .text | agree=True(ok)
0077c966 | 33f6 | xor | esi, esi | .text | agree=True(ok)
0077c968 | 85c0 | test | eax, eax | .text | agree=True(ok)
0077c96a | 7e17 | jle | 0x77c983 | .text | agree=True(ok)
0077c96c | a18869b700 | mov | eax, dword ptr [0xb76988] | .text | agree=True(ok)
0077c971 | 8d0cb0 | lea | ecx, [eax + esi*4] | .text | agree=True(ok)
0077c974 | e8777d0300 | call | 0x7b46f0 | .text | agree=True(ok)
0077c979 | a18069b700 | mov | eax, dword ptr [0xb76980] | .text | agree=True(ok)
0077c97e | 46 | inc | esi | .text | agree=True(ok)
0077c97f | 3bf0 | cmp | esi, eax | .text | agree=True(ok)
0077c981 | 7ce9 | jl | 0x77c96c | .text | agree=True(ok)
0077c983 | 8b0d8869b700 | mov | ecx, dword ptr [0xb76988] | .text | agree=True(ok)
0077c989 | c7058069b70000000000 | mov | dword ptr [0xb76980], 0 | .text | agree=True(ok)
0077c993 | 51 | push | ecx | .text | agree=True(ok)
0077c994 | e8a4c10400 | call | 0x7c8b3d | .text | agree=True(ok)
0077c999 | 83c404 | add | esp, 4 | .text | agree=True(ok)
0077c99c | 5e | pop | esi | .text | agree=True(ok)

## Consumer key rows

read_glob_00b76980 0077c960 a18069b700 mov eax, dword ptr [0xb76980] agree=True
read_glob_00b76988 0077c96c a18869b700 mov eax, dword ptr [0xb76988] agree=True
scale4_lea 0077c971 8d0cb0 lea ecx, [eax + esi*4] agree=True
read_glob_00b76980 0077c979 a18069b700 mov eax, dword ptr [0xb76980] agree=True
loop_back_edge 0077c981 7ce9 jl 0x77c96c agree=True
read_glob_00b76988 0077c983 8b0d8869b700 mov ecx, dword ptr [0xb76988] agree=True
zero_write_glob_00b76980 0077c989 c7058069b70000000000 mov dword ptr [0xb76980], 0 agree=True

## Callee 0x7b46f0 ECX and pointer rows

007b46f1 8bf1 mov esi, ecx in_7b46f0_body=True agree=True
007b46f3 8b06 mov eax, dword ptr [esi] in_7b46f0_body=True agree=True
007b4702 c70600000000 mov dword ptr [esi], 0 in_7b46f0_body=True agree=True
007b4710 8b01 mov eax, dword ptr [ecx] in_7b46f0_body=False agree=True

callee_7b46f0_last_body_row 007b4709 ret
callee_7b46f0_ends_with_ret True
slice_last_row 007b472e mov
slice_ends_with_ret_or_jump False

## Callee 0x7c978a global access, call and ret rows

007c978a ff742404 push dword ptr [esp + 4] globals_hit=none agree=True
007c978e e879ffffff call 0x7c970c globals_hit=none agree=True
007c9793 f7d8 neg eax globals_hit=none agree=True
007c9795 1bc0 sbb eax, eax globals_hit=none agree=True
007c9797 59 pop ecx globals_hit=none agree=True
007c9798 f7d8 neg eax globals_hit=none agree=True
007c979a 48 dec eax globals_hit=none agree=True
007c979b c3 ret globals_hit=none agree=True
CALL_ROW 007c978e e879ffffff 0x7c970c
RET_ROW 007c979b c3
reads_or_writes_00b76980_84_88 False

## Operand xref counts

Exact operand token text equality only; no runtime inference. Full row lists are in result.txt; counts at most 30 have all rows emitted there, larger counts have the first 30 plus a truncation note.

target glob_00b76980 token 0xb76980 count 114 (truncated first 30 of 114)
target glob_00b76984 token 0xb76984 count 16 (all rows emitted)
target glob_00b76988 token 0xb76988 count 38 (truncated first 30 of 38)
target call_7c978a token 0x7c978a count 336 (truncated first 30 of 336)
target call_7b46f0 token 0x7b46f0 count 910 (truncated first 30 of 910)
target fake_glob_00b7697c token 0xb7697c count 0 (all rows emitted, none)
target fake_call_7c978b token 0x7c978b count 0 (all rows emitted, none)

Representative rows for the real globals:
77c947 a38069b700 mov dword ptr [0xb76980], eax
77c960 a18069b700 mov eax, dword ptr [0xb76980]
77c979 a18069b700 mov eax, dword ptr [0xb76980]
77c989 c7058069b70000000000 mov dword ptr [0xb76980], 0
77c94c a38469b700 mov dword ptr [0xb76984], eax
77c951 a38869b700 mov dword ptr [0xb76988], eax
77c96c a18869b700 mov eax, dword ptr [0xb76988]
77c983 8b0d8869b700 mov ecx, dword ptr [0xb76988]
77c971 8d0cb0 lea ecx, [eax + esi*4] (scale-4 lea, no global token)
77c974 e8777d0300 call 0x7b46f0 (caller row, ECX holds element address)

## Controls

hashes_match True
row_count_match True
image_base_match True
tsv_parse_clean True
all_sections_text True sections .text
all_slice_rows_byte_agree True rows 93
fake_global_count 0 real_global_counts [114, 16, 38] lower_or_equal True
fake_call_count 0 real_call_counts [336, 910] lower True
fake_controls_ok True
consumer_count_read True base_read True scale4_lea True call_7b46f0 True
callee_7b46f0_uses_esi_pointer True

VERDICT: H1

Artifacts: evidence.py and result.txt and SUMMARY_B.md under /home/t628/projects/ra2-campaign-forge/_r361/cardB/. No R14_COMMON, LEAD_LOCK, LEDGER, STATUS_BOARD or BOARD_ARCHIVE files were modified.
