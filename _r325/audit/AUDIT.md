# R325 INDEPENDENT AUDIT
task_id: r325_audit
role: auditor family=hy4 provider=magpie-anthropic model=work/cn:hy4flash-free
start_utc_epoch: 1796455473

## INPUT INTEGRITY
card_sha256: d07f7bc011d8487924279524a037b4a4e85bfb21de3fd6ec4bf57c401a142d29
corpus_sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e expected=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e match=YES
pe_sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 expected=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 match=YES
corpus_row_count: 1392706 expected=1392706 match=YES
corpus_malformed_rows: 0
corpus_CR_bytes: 0
corpus_address_sequence_nonmonotonic_rows: 0

## A1 DIRECT CALLERS OF STRICT READER OWNER STARTS
rule: mnemonic=call, operand is immediate 0xADDR, target equals one of 0x7d482c / 0x7d4b92 / 0x7d5a2e
all_matching_call_rows: 3
CALL 0x7d48bd bytes=e8d0020000 call 0x7d4b92 target=0x7d4b92
CALL 0x7d4a7b bytes=e812010000 call 0x7d4b92 target=0x7d4b92
CALL 0x7d5903 bytes=e826010000 call 0x7d5a2e target=0x7d5a2e
executor_A_reported_callers: 0x7d48bd 0x7d4a7b 0x7d5903
auditor_caller_set_complete: YES
A1_VERDICT_RELATIVE_TO_EXECUTOR_A: AGREE

## A2 CALLER-BODY REGISTER-INDIRECT WRITE PROVENANCE
lead_question: does any caller body write the COUNT global 0x87cba4 through a non-exact or register-indirect operand
exact destination writes to 0x87cba4 in any caller window: 0
lead_question_verdict: H1-no

defining rows and write rows re-derived from corpus:
  0x7d4b0f 8b0d98cb8700 mov ecx, dword ptr [0x87cb98]
  0x7d4b15 a19ccb8700 mov eax, dword ptr [0x87cb9c]
  0x7d4b31 8b1598cb8700 mov edx, dword ptr [0x87cb98]
  0x7d4b37 8b3d9ccb8700 mov edi, dword ptr [0x87cb9c]
  0x7d4b2c 836402fc00 and dword ptr [edx + eax - 4], 0
  0x7d4b46 890f mov dword ptr [edi], ecx
  0x7d5952 8b1598cb8700 mov edx, dword ptr [0x87cb98]
  0x7d5958 8b0d9ccb8700 mov ecx, dword ptr [0x87cb9c]
  0x7d5976 8b3d98cb8700 mov edi, dword ptr [0x87cb98]
  0x7d597c 8b1d9ccb8700 mov ebx, dword ptr [0x87cb9c]
  0x7d5971 836439fc00 and dword ptr [ecx + edi - 4], 0

arithmetic chain in caller 0x7d4a7b window (edx+eax-4):
  0x7d4b1a 03c1 add eax, ecx
  0x7d4b1c 3bc8 cmp ecx, eax
  0x7d4b20 8d0449 lea eax, [ecx + ecx*2]
  0x7d4b23 c1e002 shl eax, 2
  0x7d4b29 83c00c add eax, 0xc
  0x7d4b2c 836402fc00 and dword ptr [edx + eax - 4], 0
arithmetic chain in caller 0x7d5903 window (ecx+edi-4):
  0x7d595e 03ca add ecx, edx
  0x7d5961 3bd1 cmp edx, ecx
  0x7d5965 8d0c52 lea ecx, [edx + edx*2]
  0x7d5968 c1e102 shl ecx, 2
  0x7d596e 83c10c add ecx, 0xc
  0x7d5971 836439fc00 and dword ptr [ecx + edi - 4], 0

analysis: all three destination registers (edx, eax, edi, ecx at the write sites) are loaded from
0x87cb98 / 0x87cb9c, which the PE dwords 3 and 7 identify as lower/upper bounds. The write addresses
are base + index*12 - 4 or base-relative, i.e. slots inside the pointed-to 12-byte-object array.
They do not address the global count slot 0x87cba4, whose only exact rows are reads.
executor_A_verdict_H2 is scoped to record-base bounded writes, a different question from the lead question.
A2_VERDICT_RELATIVE_TO_EXECUTOR_A: DISAGREE

## A3 POSITIVE CONTROLS AND EXECUTOR ROW CHECKS
owner_windows_derived_from_ret_neighbors:
  owner_start=0x7d482c prev_ret=NA next_ret=0x7d4974
  owner_start=0x7d4b92 prev_ret=0x7d4b91 next_ret=0x7d4bce
  owner_start=0x7d5a2e prev_ret=0x7d5a2d next_ret=0x7d5a67
positive_controls:
  0x7d48de expected_bytes=8b0da4cb8700 present_with_expected_bytes=True
  0x7d4b96 expected_bytes=8b0da4cb8700 present_with_expected_bytes=True
  0x7d5a32 expected_bytes=8b0da4cb8700 present_with_expected_bytes=True
probing executor_A key rows:
  0x7d48bd e8d0020000 call 0x7d4b92
  0x7d4a7b e812010000 call 0x7d4b92
  0x7d5903 e826010000 call 0x7d5a2e
executor_output_hygiene:
  _r325/a/SUMMARY_A.md CR=0 backtick=0
  _r325/a/result.txt CR=0 backtick=0
  _r325/b/SUMMARY_B.md CR=0 backtick=0
  _r325/b/result.txt CR=0 backtick=0
A3_VERDICT_RELATIVE_TO_EXECUTOR_A: AGREE

## B1 PE SECTION TABLE AND ANCHOR
e_lfanew=0x50 machine=0x14c sections=5 optional_magic=0x10b image_base=0x400000
section_table: name vaddr vsize raw_ptr raw_size
  .text 0x1000 0x3df38d 0x1000 0x3e0000
  .rdata 0x3e1000 0x30074 0x3e1000 0x31000
  .data 0x412000 0x367be4 0x412000 0x6c000
  .rsrc 0x77a000 0x18128 0x47e000 0x19000
  .detour 0x793000 0x2718 0x497000 0x3000
VA 0x87cb90 section=.data computed_file_offset=0x47cb90 claimed=0x47cb90 match=YES
64_byte_anchor_hex: 08000000000000000300000007000000780000000a00000002000000ec9b7f0008000000c09b7f0009000000949b7f000a000000709b7f0010000000449b7f00
first_six_dwords_decimal: 8 0 3 7 120 10
target_dwords:
  VA=0x87cb98 file=0x47cb98 bytes=03000000 value=3
  VA=0x87cb9c file=0x47cb9c bytes=07000000 value=7
  VA=0x87cba0 file=0x47cba0 bytes=78000000 value=120
  VA=0x87cba4 file=0x47cba4 bytes=0a000000 value=10
minus_0x100_negative_controls:
  VA=0x87ca98 file=0x47ca98 value=0
  VA=0x87ca9c file=0x47ca9c value=0
  VA=0x87caa0 file=0x47caa0 value=0
  VA=0x87caa4 file=0x47caa4 value=0
B1_VERDICT_RELATIVE_TO_EXECUTOR_B: AGREE

## B2 EXACT REFERENCE CENSUS AND LAYOUT INTERPRETATION
exact_reference_census_by_target:
  0x87cb98 count=4
  0x87cb9c count=4
  0x87cba0 count=2
  0x87cba4 count=3
total_reference_rows: 13
all_exact_reference_rows:
  0x7d4892 ff35a0cb8700 push dword ptr [0x87cba0] token=0x87cba0
  0x7d48a9 ff35a0cb8700 push dword ptr [0x87cba0] token=0x87cba0
  0x7d48de 8b0da4cb8700 mov ecx, dword ptr [0x87cba4] token=0x87cba4
  0x7d4b0f 8b0d98cb8700 mov ecx, dword ptr [0x87cb98] token=0x87cb98
  0x7d4b15 a19ccb8700 mov eax, dword ptr [0x87cb9c] token=0x87cb9c
  0x7d4b31 8b1598cb8700 mov edx, dword ptr [0x87cb98] token=0x87cb98
  0x7d4b37 8b3d9ccb8700 mov edi, dword ptr [0x87cb9c] token=0x87cb9c
  0x7d4b96 8b0da4cb8700 mov ecx, dword ptr [0x87cba4] token=0x87cba4
  0x7d5952 8b1598cb8700 mov edx, dword ptr [0x87cb98] token=0x87cb98
  0x7d5958 8b0d9ccb8700 mov ecx, dword ptr [0x87cb9c] token=0x87cb9c
  0x7d5976 8b3d98cb8700 mov edi, dword ptr [0x87cb98] token=0x87cb98
  0x7d597c 8b1d9ccb8700 mov ebx, dword ptr [0x87cb9c] token=0x87cb9c
  0x7d5a32 8b0da4cb8700 mov ecx, dword ptr [0x87cba4] token=0x87cba4
fake_tokens:
  0x87cb99 exact_refs=0
  0x87cb9d exact_refs=0
  0x87cba1 exact_refs=0
  0x87cba3 exact_refs=0
  0x87cba5 exact_refs=0
census_matches_executor_B_13_rows: YES
stride_decoded_rows:
  0x7d4b20 8d0449 lea eax, [ecx + ecx*2]
  0x7d4b23 c1e002 shl eax, 2
  0x7d4b29 83c00c add eax, 0xc
  0x7d4b2c 836402fc00 and dword ptr [edx + eax - 4], 0
  0x7d5965 8d0c52 lea ecx, [edx + edx*2]
  0x7d5968 c1e102 shl ecx, 2
  0x7d596e 83c10c add ecx, 0xc
  0x7d5971 836439fc00 and dword ptr [ecx + edi - 4], 0
interpretation: lea reg,[reg+reg*2] then shl reg,2 implements multiply-by-12 on the
bound-derived index; the -4 displacement clears the terminal dword of each pointed-to 12-byte
record. The four PE globals are four consecutive dwords in a 16-byte span:
0x87cb98=3 lower bound, 0x87cb9c=7 upper bound, 0x87cba0=120 (10 records x 12 bytes),
0x87cba4=10 count. This coherent set supports the shared-12-byte-record-plus-count layout.
lead_question_pe_layout_shared_12_byte_record_plus_count_verdict: H1
B2_VERDICT_RELATIVE_TO_EXECUTOR_B: AGREE

## PER-POINT VERDICT SUMMARY
A1: AGREE
A2: DISAGREE
A3: AGREE
B1: AGREE
B2: AGREE
FINAL_TALLY AGREE=4 DISAGREE=1 UNSUPPORTED=0

## REPRODUCE
python3 /home/t628/projects/ra2-campaign-forge/_r325/audit/audit_impl.py
elapsed_seconds: 31.37
requested_framework_turns: 80
framework_turns_used: 9
elapsed_minutes: 0.52
