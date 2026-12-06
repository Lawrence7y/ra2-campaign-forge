# R328 Independent Audit

Task id: r328_audit. Role: auditor. Family: hy4. Provider: magpie-anthropic. Model: work/cn:hy4flash-free.
Scope: decoded static dataflow only; no runtime execution claim, no gamemd.exe launch, no Capstone detail mode.
Executor A deliverables are absent: _r328/a/SUMMARY_A.md and _r328/a/result.txt do not exist.

## PE section table

| idx | name | va | vsize | raw_ptr | raw_size |
|---|---|---|---|---|---|
| 0 | .text | 0x00401000 | 0x3DF38D | 0x1000 | 0x3E0000 |
| 1 | .rdata | 0x007E1000 | 0x30074 | 0x3E1000 | 0x31000 |
| 2 | .data | 0x00812000 | 0x367BE4 | 0x412000 | 0x6C000 |
| 3 | .rsrc | 0x00B7A000 | 0x18128 | 0x47E000 | 0x19000 |
| 4 | .detour | 0x00B93000 | 0x2718 | 0x497000 | 0x3000 |

PE_HEADER e_lfanew=0x50 machine=0x014C sections=5 opt_magic=0x010B image_base=0x00400000 image_base_match=True
PE_SHA256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 expect 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 match=True
TSV_SHA256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e expect 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e match=True

## Whole-corpus controls

ROW_COUNT 1392706 expect 1392706 match=True
PARSE_FAILURES 0 match=True
RET_ROWS_TOTAL 31082
POS_TOKEN 0x87cba4 operand_hits=3
NEG_TOKEN 0x87cb99 operand_hits=0 zero=True
NEG_TOKEN 0x87cb9d operand_hits=0 zero=True
NEG_TOKEN 0x87cba5 operand_hits=0 zero=True

## A1 global-load pairs and owner windows

| addr | bytes | mnemonic | operands | idx | prev_ret | next_ret | rows | rets_inside |
|---|---|---|---|---|---|---|---|---|
| 0x007D4B0F | 8b0d98cb8700 | mov | ecx, dword ptr [0x87cb98] | 1375558 | 0x007D4A0D | 0x007D4B91 | 137 | 0 |
| 0x007D4B15 | a19ccb8700 | mov | eax, dword ptr [0x87cb9c] | 1375559 | 0x007D4A0D | 0x007D4B91 | 137 | 0 |
| 0x007D4B31 | 8b1598cb8700 | mov | edx, dword ptr [0x87cb98] | 1375568 | 0x007D4A0D | 0x007D4B91 | 137 | 0 |
| 0x007D4B37 | 8b3d9ccb8700 | mov | edi, dword ptr [0x87cb9c] | 1375569 | 0x007D4A0D | 0x007D4B91 | 137 | 0 |
| 0x007D5952 | 8b1598cb8700 | mov | edx, dword ptr [0x87cb98] | 1376861 | 0x007D58EF | 0x007D5A2D | 101 | 0 |
| 0x007D5958 | 8b0d9ccb8700 | mov | ecx, dword ptr [0x87cb9c] | 1376862 | 0x007D58EF | 0x007D5A2D | 101 | 0 |
| 0x007D5976 | 8b3d98cb8700 | mov | edi, dword ptr [0x87cb98] | 1376872 | 0x007D58EF | 0x007D5A2D | 101 | 0 |
| 0x007D597C | 8b1d9ccb8700 | mov | ebx, dword ptr [0x87cb9c] | 1376873 | 0x007D58EF | 0x007D5A2D | 101 | 0 |

A1_load_pairs_present_expected_bytes True
A1_load_pairs_unique True
A1_fake_a_rows_absent True
A1_owner_counts 0x007D4B0F=137, 0x007D4B15=137, 0x007D4B31=137, 0x007D4B37=137, 0x007D5952=101, 0x007D5958=101, 0x007D5976=101, 0x007D597C=101

## A2 reaching definitions and decoded sequences

### Family 1 decoded rows 0x7D4B0F to 0x7D4B48

0x007D4B0F idx=1375558 bytes=8b0d98cb8700 mov ecx, dword ptr [0x87cb98]
0x007D4B15 idx=1375559 bytes=a19ccb8700 mov eax, dword ptr [0x87cb9c]
0x007D4B1A idx=1375560 bytes=03c1 add eax, ecx
0x007D4B1C idx=1375561 bytes=3bc8 cmp ecx, eax
0x007D4B1E idx=1375562 bytes=7d28 jge 0x7d4b48
0x007D4B20 idx=1375563 bytes=8d0449 lea eax, [ecx + ecx*2]
0x007D4B23 idx=1375564 bytes=c1e002 shl eax, 2
0x007D4B26 idx=1375565 bytes=8b5650 mov edx, dword ptr [esi + 0x50]
0x007D4B29 idx=1375566 bytes=83c00c add eax, 0xc
0x007D4B2C idx=1375567 bytes=836402fc00 and dword ptr [edx + eax - 4], 0
0x007D4B31 idx=1375568 bytes=8b1598cb8700 mov edx, dword ptr [0x87cb98]
0x007D4B37 idx=1375569 bytes=8b3d9ccb8700 mov edi, dword ptr [0x87cb9c]
0x007D4B3D idx=1375570 bytes=41 inc ecx
0x007D4B3E idx=1375571 bytes=03fa add edi, edx
0x007D4B40 idx=1375572 bytes=3bcf cmp ecx, edi
0x007D4B42 idx=1375573 bytes=7ce2 jl 0x7d4b26
0x007D4B44 idx=1375574 bytes=eb02 jmp 0x7d4b48
0x007D4B46 idx=1375575 bytes=890f mov dword ptr [edi], ecx
0x007D4B48 idx=1375576 bytes=837dfc00 cmp dword ptr [ebp - 4], 0

### Family 2 decoded rows 0x7D5952 to 0x7D598C

0x007D5952 idx=1376861 bytes=8b1598cb8700 mov edx, dword ptr [0x87cb98]
0x007D5958 idx=1376862 bytes=8b0d9ccb8700 mov ecx, dword ptr [0x87cb9c]
0x007D595E idx=1376863 bytes=03ca add ecx, edx
0x007D5960 idx=1376864 bytes=57 push edi
0x007D5961 idx=1376865 bytes=3bd1 cmp edx, ecx
0x007D5963 idx=1376866 bytes=7d27 jge 0x7d598c
0x007D5965 idx=1376867 bytes=8d0c52 lea ecx, [edx + edx*2]
0x007D5968 idx=1376868 bytes=c1e102 shl ecx, 2
0x007D596B idx=1376869 bytes=8b7e50 mov edi, dword ptr [esi + 0x50]
0x007D596E idx=1376870 bytes=83c10c add ecx, 0xc
0x007D5971 idx=1376871 bytes=836439fc00 and dword ptr [ecx + edi - 4], 0
0x007D5976 idx=1376872 bytes=8b3d98cb8700 mov edi, dword ptr [0x87cb98]
0x007D597C idx=1376873 bytes=8b1d9ccb8700 mov ebx, dword ptr [0x87cb9c]
0x007D5982 idx=1376874 bytes=42 inc edx
0x007D5983 idx=1376875 bytes=03df add ebx, edi
0x007D5985 idx=1376876 bytes=3bd3 cmp edx, ebx
0x007D5987 idx=1376877 bytes=7ce2 jl 0x7d596b
0x007D5989 idx=1376878 bytes=8b5d08 mov ebx, dword ptr [ebp + 8]
0x007D598C idx=1376879 bytes=8b00 mov eax, dword ptr [eax]

### Intervening events on decoded linear sequence from first load pair to each write

EVENTS to 0x007D4B2C from 0x007D4B0F count=8
  write_eax 0x007D4B15 idx=1375559 bytes=a19ccb8700 mov eax, dword ptr [0x87cb9c]
  write_eax 0x007D4B1A idx=1375560 bytes=03c1 add eax, ecx
  write_ecx 0x007D4B1C idx=1375561 bytes=3bc8 cmp ecx, eax
  jcc 0x007D4B1E idx=1375562 bytes=7d28 jge 0x7d4b48
  write_eax 0x007D4B20 idx=1375563 bytes=8d0449 lea eax, [ecx + ecx*2]
  write_eax 0x007D4B23 idx=1375564 bytes=c1e002 shl eax, 2
  write_edx 0x007D4B26 idx=1375565 bytes=8b5650 mov edx, dword ptr [esi + 0x50]
  write_eax 0x007D4B29 idx=1375566 bytes=83c00c add eax, 0xc
  call_count=0 ret_count=0 jcc_count=1 jmp_count=0
EVENTS to 0x007D4B46 from 0x007D4B0F count=15
  write_eax 0x007D4B15 idx=1375559 bytes=a19ccb8700 mov eax, dword ptr [0x87cb9c]
  write_eax 0x007D4B1A idx=1375560 bytes=03c1 add eax, ecx
  write_ecx 0x007D4B1C idx=1375561 bytes=3bc8 cmp ecx, eax
  jcc 0x007D4B1E idx=1375562 bytes=7d28 jge 0x7d4b48
  write_eax 0x007D4B20 idx=1375563 bytes=8d0449 lea eax, [ecx + ecx*2]
  write_eax 0x007D4B23 idx=1375564 bytes=c1e002 shl eax, 2
  write_edx 0x007D4B26 idx=1375565 bytes=8b5650 mov edx, dword ptr [esi + 0x50]
  write_eax 0x007D4B29 idx=1375566 bytes=83c00c add eax, 0xc
  write_edx 0x007D4B31 idx=1375568 bytes=8b1598cb8700 mov edx, dword ptr [0x87cb98]
  write_edi 0x007D4B37 idx=1375569 bytes=8b3d9ccb8700 mov edi, dword ptr [0x87cb9c]
  write_ecx 0x007D4B3D idx=1375570 bytes=41 inc ecx
  write_edi 0x007D4B3E idx=1375571 bytes=03fa add edi, edx
  write_ecx 0x007D4B40 idx=1375572 bytes=3bcf cmp ecx, edi
  jcc 0x007D4B42 idx=1375573 bytes=7ce2 jl 0x7d4b26
  jmp 0x007D4B44 idx=1375574 bytes=eb02 jmp 0x7d4b48
  call_count=0 ret_count=0 jcc_count=2 jmp_count=1
EVENTS to 0x007D5971 from 0x007D5952 count=8
  write_ecx 0x007D5958 idx=1376862 bytes=8b0d9ccb8700 mov ecx, dword ptr [0x87cb9c]
  write_ecx 0x007D595E idx=1376863 bytes=03ca add ecx, edx
  write_edx 0x007D5961 idx=1376865 bytes=3bd1 cmp edx, ecx
  jcc 0x007D5963 idx=1376866 bytes=7d27 jge 0x7d598c
  write_ecx 0x007D5965 idx=1376867 bytes=8d0c52 lea ecx, [edx + edx*2]
  write_ecx 0x007D5968 idx=1376868 bytes=c1e102 shl ecx, 2
  write_edi 0x007D596B idx=1376869 bytes=8b7e50 mov edi, dword ptr [esi + 0x50]
  write_ecx 0x007D596E idx=1376870 bytes=83c10c add ecx, 0xc
  call_count=0 ret_count=0 jcc_count=1 jmp_count=0

WRITE 0x007D4B2C idx=1375567 bytes=836402fc00 and dword ptr [edx + eax - 4], 0 prev_ret=0x007D4A0D next_ret=0x007D4B91 owner_rows=137 rets_inside=0
WRITE 0x007D4B46 idx=1375575 bytes=890f mov dword ptr [edi], ecx prev_ret=0x007D4A0D next_ret=0x007D4B91 owner_rows=137 rets_inside=0
WRITE 0x007D5971 idx=1376871 bytes=836439fc00 and dword ptr [ecx + edi - 4], 0 prev_ret=0x007D58EF next_ret=0x007D5A2D owner_rows=101 rets_inside=0

A2_write_rows_present_expected_bytes True
A2_owner_rets_inside_all_zero True
A2_common_origin_loads 0x007D4B0F, 0x007D4B15, 0x007D4B31, 0x007D4B37, 0x007D5952, 0x007D5958, 0x007D5976, 0x007D597C

## B1 count readers and first-use slices

| reader | reader row | first use | second use |
|---|---|---|---|
| 0x007D48DE | 0x007D48DE idx=1375361 bytes=8b0da4cb8700 mov ecx, dword ptr [0x87cba4] | 0x007D48EA idx=1375364 bytes=8d0c49 lea ecx, [ecx + ecx*2] | 0x007D48ED idx=1375365 bytes=8d0c8a lea ecx, [edx + ecx*4] |
| 0x007D4B96 | 0x007D4B96 idx=1375609 bytes=8b0da4cb8700 mov ecx, dword ptr [0x87cba4] | 0x007D4BA9 idx=1375616 bytes=8d3c49 lea edi, [ecx + ecx*2] | 0x007D4BAC idx=1375617 bytes=8d3cba lea edi, [edx + edi*4] |
| 0x007D5A32 | 0x007D5A32 idx=1376931 bytes=8b0da4cb8700 mov ecx, dword ptr [0x87cba4] | 0x007D5A44 idx=1376938 bytes=8d3c49 lea edi, [ecx + ecx*2] | 0x007D5A47 idx=1376939 bytes=8d3cba lea edi, [edx + edi*4] |

BLOCK 0x007D48DE from_idx=1375361 to_idx=1375364 rows=4
  0x007D48DE idx=1375361 bytes=8b0da4cb8700 mov ecx, dword ptr [0x87cba4]
  0x007D48E4 idx=1375362 bytes=8b5650 mov edx, dword ptr [esi + 0x50]
  0x007D48E7 idx=1375363 bytes=83c00c add eax, 0xc
  0x007D48EA idx=1375364 bytes=8d0c49 lea ecx, [ecx + ecx*2]
EVENTS 0x007D48DE to 0x007D48EA count=2
  write_edx 0x007D48E4 idx=1375362 bytes=8b5650 mov edx, dword ptr [esi + 0x50]
  write_eax 0x007D48E7 idx=1375363 bytes=83c00c add eax, 0xc
  ecx_redefinition_count=0 ret_count=0 jcc_count=0 jmp_count=0 call_count=0

BLOCK 0x007D4B96 from_idx=1375609 to_idx=1375616 rows=8
  0x007D4B96 idx=1375609 bytes=8b0da4cb8700 mov ecx, dword ptr [0x87cba4]
  0x007D4B9C idx=1375610 bytes=56 push esi
  0x007D4B9D idx=1375611 bytes=8b742408 mov esi, dword ptr [esp + 8]
  0x007D4BA1 idx=1375612 bytes=397204 cmp dword ptr [edx + 4], esi
  0x007D4BA4 idx=1375613 bytes=57 push edi
  0x007D4BA5 idx=1375614 bytes=8bc2 mov eax, edx
  0x007D4BA7 idx=1375615 bytes=7412 je 0x7d4bbb
  0x007D4BA9 idx=1375616 bytes=8d3c49 lea edi, [ecx + ecx*2]
EVENTS 0x007D4B96 to 0x007D4BA9 count=3
  write_esi 0x007D4B9D idx=1375611 bytes=8b742408 mov esi, dword ptr [esp + 8]
  write_eax 0x007D4BA5 idx=1375614 bytes=8bc2 mov eax, edx
  jcc 0x007D4BA7 idx=1375615 bytes=7412 je 0x7d4bbb
  ecx_redefinition_count=0 ret_count=0 jcc_count=1 jmp_count=0 call_count=0

BLOCK 0x007D5A32 from_idx=1376931 to_idx=1376938 rows=8
  0x007D5A32 idx=1376931 bytes=8b0da4cb8700 mov ecx, dword ptr [0x87cba4]
  0x007D5A38 idx=1376932 bytes=56 push esi
  0x007D5A39 idx=1376933 bytes=8b742408 mov esi, dword ptr [esp + 8]
  0x007D5A3D idx=1376934 bytes=3932 cmp dword ptr [edx], esi
  0x007D5A3F idx=1376935 bytes=57 push edi
  0x007D5A40 idx=1376936 bytes=8bc2 mov eax, edx
  0x007D5A42 idx=1376937 bytes=7411 je 0x7d5a55
  0x007D5A44 idx=1376938 bytes=8d3c49 lea edi, [ecx + ecx*2]
EVENTS 0x007D5A32 to 0x007D5A44 count=3
  write_esi 0x007D5A39 idx=1376933 bytes=8b742408 mov esi, dword ptr [esp + 8]
  write_eax 0x007D5A40 idx=1376936 bytes=8bc2 mov eax, edx
  jcc 0x007D5A42 idx=1376937 bytes=7411 je 0x7d5a55
  ecx_redefinition_count=0 ret_count=0 jcc_count=1 jmp_count=0 call_count=0

B1_claim_rows_present True
B1_reader_bytes_exact True
B1_fake_b_rows_absent True

## B2 PE mapping and controls

MAP 0x0087CB98 section=.data fileoff=0x0047CB98 rva=0x6AB98 bytes32=0300000007000000780000000a00000002000000ec9b7f0008000000c09b7f00
  DWORD 3
MAP 0x0087CB9C section=.data fileoff=0x0047CB9C rva=0x6AB9C bytes32=07000000780000000a00000002000000ec9b7f0008000000c09b7f0009000000
  DWORD 7
MAP 0x0087CBA4 section=.data fileoff=0x0047CBA4 rva=0x6ABA4 bytes32=0a00000002000000ec9b7f0008000000c09b7f0009000000949b7f000a000000
  DWORD 10
MAP 0x007D48DE section=.text fileoff=0x003D48DE rva=0x3D38DE bytes32=8b0da4cb87008b565083c00c8d0c498d0c8a3bc10f83b2000000ebd56a015f57
MAP 0x007D4B96 section=.text fileoff=0x003D4B96 rva=0x3D3B96 bytes32=8b0da4cb8700568b742408397204578bc274128d3c498d3cba83c00c3bc77305
MAP 0x007D5A32 section=.text fileoff=0x003D5A32 rva=0x3D4A32 bytes32=8b0da4cb8700568b7424083932578bc274118d3c498d3cba83c00c3bc7730439

## Verdict lines

A1 executor_A UNSUPPORTED executor_B NOT_APPLICABLE
A2 executor_A UNSUPPORTED executor_B NOT_APPLICABLE Q1_H1
B1 executor_A NOT_APPLICABLE executor_B AGREE Q2_H1
B2 executor_A UNSUPPORTED executor_B AGREE

A1 own finding: all eight global-load rows present, unique, with expected bytes, in two ret-bounded owner families; family 1 owner 137 rows, family 2 owner 101 rows.
A2 own finding: both families load 0x87cb98 and 0x87cb9c before the writes; no call and no ret intervenes; loop-control jcc and jmp rows exist at 0x7d4b1e, 0x7d4b42, 0x7d4b44, 0x7d5963 and 0x7d5987 but do not clobber the defining loads; Q1 H1.
B1 own finding: three count readers and claimed first/second use rows present; no ecx redefinition, ret, jmp or call before first use; jcc at 0x7d4ba7 and 0x7d5a42 exists, neither touches ecx and each falls through directly into the first-use lea, matching executor B disclosure; Q2 H1.
B2 own finding: PE mapping, raw bytes, PE dwords 3 and 7 at 0x87cb98 and 0x87cb9c, hashes, row count and controls agree with executor B output.

TALLY AGREE 2 DISAGREE 0 UNSUPPORTED 2
