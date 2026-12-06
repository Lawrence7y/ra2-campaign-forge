# R296r Card B Summary

Role: R17 executor, family hy4, provider magpie-anthropic, model work/cn:hy4flash-free
Requested turn budget: 80
Actual self-counted tool turns through final validation: 20. The harness authoritative turn counter was not exposed.
Scope: static evidence only. No gamemd.exe launch, no whole-.text detail disassembly, no runtime object identity inference, no dynamic call target inference.

## Verdict

H1: shared-tail family.

Distinguishing observation: slots 1 through 11 of 0x7e2104 and 0x7e2070 are equal; slot0 is 0x4115a0 versus 0x411650; both slot0 bodies write 0x7e2198 into dword ptr [esi]; the two writer rows have 0 intervening ret rows.

All H1 conditions emitted by the final script are true:
slots_1_through_7_equal = True
slot0_values_differ = True
slot0_values_match_requested_entries = True
both_slot0_bodies_end_in_ret_and_write_successor_to_esi = True
no_ret_between_the_two_writes = True
both_writer_rows_have_expected_bytes = True

## Method

Final script: /home/t628/projects/ra2-campaign-forge/_r296r/cardB/evidence.py
Output: /home/t628/projects/ra2-campaign-forge/_r296r/cardB/result.txt

The final script makes one streaming pass over insn.tsv and uses bounded PE seeks for vtable and anchor bytes. It emits the full evidence text plus a separate hash manifest. gamemd.exe was not launched.

## Writer function evidence

TSV range 0x45eb40 through 0x45ebc0 contains 43 rows. The two relevant writer rows are:

row=133620 addr=0x45eb78 bytes=c70604217e00 mnemonic=mov operands=dword ptr [esi], 0x7e2104
row=133630 addr=0x45eb9a bytes=c70670207e00 mnemonic=mov operands=dword ptr [esi], 0x7e2070

Ret boundaries:
last_ret_before_range = row=133459 addr=0x45e961 bytes=c3 mnemonic=ret operands=
ret_rows_in_range_count = 1
ret_in_range row=133637 addr=0x45ebb0 bytes=c3 mnemonic=ret operands=
first_ret_after_range = row=133644 addr=0x45ebc1 bytes=c3 mnemonic=ret operands=
writer_0x45eb78_nearest_ret_before = row=133459 addr=0x45e961 bytes=c3 mnemonic=ret operands=
writer_0x45eb78_nearest_ret_after = row=133637 addr=0x45ebb0 bytes=c3 mnemonic=ret operands=
writer_0x45eb9a_nearest_ret_before = row=133459 addr=0x45e961 bytes=c3 mnemonic=ret operands=
writer_0x45eb9a_nearest_ret_after = row=133637 addr=0x45ebb0 bytes=c3 mnemonic=ret operands=
ret_rows_between_writers_count = 0
function_start_boundary = row=133459 addr=0x45e961 bytes=c3 mnemonic=ret operands=
function_end_boundary = row=133637 addr=0x45ebb0 bytes=c3 mnemonic=ret operands=

The complete 43-row range with exact bytes is in result.txt.

## PE vtable slot maps

PE ImageBase from header: 0x400000. Section map and PE offsets are in result.txt.

0x7e2104 PE offset 0x3e2104 bytes48:
a0154100f0ba7b0090bb7b00f0bc7b0050b07b0020b07b00b0ba7b0040b37b0050b37b00b0ae7b0060ae7b0010a67b00

0x7e2070 PE offset 0x3e2070 bytes48:
50164100f0ba7b0090bb7b00f0bc7b0050b07b0020b07b00b0ba7b0040b37b0050b37b00b0ae7b0060ae7b0010a67b00

0x7e2198 PE offset 0x3e2198 bytes48:
d015410050914c0050914c0050914c0050914c0050914c0050914c0050914c0050914c0050914c0050914c00

Explicit equality map for slots 0 through 11:

slot | 0x7e2104 | relation | 0x7e2070 | equal
00 | 0x4115a0 | != | 0x411650 | False
01 | 0x7bbaf0 | == | 0x7bbaf0 | True
02 | 0x7bbb90 | == | 0x7bbb90 | True
03 | 0x7bbcf0 | == | 0x7bbcf0 | True
04 | 0x7bb050 | == | 0x7bb050 | True
05 | 0x7bb020 | == | 0x7bb020 | True
06 | 0x7bbab0 | == | 0x7bbab0 | True
07 | 0x7bb340 | == | 0x7bb340 | True
08 | 0x7bb350 | == | 0x7bb350 | True
09 | 0x7baeb0 | == | 0x7baeb0 | True
10 | 0x7bae60 | == | 0x7bae60 | True
11 | 0x7ba610 | == | 0x7ba610 | True

equal_slots_1_through_11 = 1-11
slots_1_through_7_all_equal = True

First 12 dwords at 0x7e2198:
slot_00 = 0x4115d0
slot_01 = 0x4c9150
slot_02 = 0x4c9150
slot_03 = 0x4c9150
slot_04 = 0x4c9150
slot_05 = 0x4c9150
slot_06 = 0x4c9150
slot_07 = 0x4c9150
slot_08 = 0x4c9150
slot_09 = 0x4c9150
slot_10 = 0x4c9150
slot_11 = 0x4c9150

## Slot0 function bodies

Complete TSV body of slot0 value 0x4115a0, entry through ret:

row=26583 addr=0x4115a0 bytes=8a442404 mnemonic=mov operands=al, byte ptr [esp + 4]
row=26584 addr=0x4115a4 bytes=56 mnemonic=push operands=esi
row=26585 addr=0x4115a5 bytes=8bf1 mnemonic=mov operands=esi, ecx
row=26586 addr=0x4115a7 bytes=a801 mnemonic=test operands=al, 1
row=26587 addr=0x4115a9 bytes=c70698217e00 mnemonic=mov operands=dword ptr [esi], 0x7e2198
row=26588 addr=0x4115af bytes=7409 mnemonic=je operands=0x4115ba
row=26589 addr=0x4115b1 bytes=56 mnemonic=push operands=esi
row=26590 addr=0x4115b2 bytes=e886753b00 mnemonic=call operands=0x7c8b3d
row=26591 addr=0x4115b7 bytes=83c404 mnemonic=add operands=esp, 4
row=26592 addr=0x4115ba bytes=8bc6 mnemonic=mov operands=eax, esi
row=26593 addr=0x4115bc bytes=5e mnemonic=pop operands=esi
row=26594 addr=0x4115bd bytes=c20400 mnemonic=ret operands=4

Complete TSV body of slot0 value 0x411650, entry through ret:

row=26682 addr=0x411650 bytes=56 mnemonic=push operands=esi
row=26683 addr=0x411651 bytes=8bf1 mnemonic=mov operands=esi, ecx
row=26684 addr=0x411653 bytes=8d4e14 mnemonic=lea operands=ecx, [esi + 0x14]
row=26685 addr=0x411656 bytes=e8f5970200 mnemonic=call operands=0x43ae50
row=26686 addr=0x41165b bytes=8a442408 mnemonic=mov operands=al, byte ptr [esp + 8]
row=26687 addr=0x41165f bytes=c70698217e00 mnemonic=mov operands=dword ptr [esi], 0x7e2198
row=26688 addr=0x411665 bytes=a801 mnemonic=test operands=al, 1
row=26689 addr=0x411667 bytes=7409 mnemonic=je operands=0x411672
row=26690 addr=0x411669 bytes=56 mnemonic=push operands=esi
row=26691 addr=0x41166a bytes=e8ce743b00 mnemonic=call operands=0x7c8b3d
row=26692 addr=0x41166f bytes=83c404 mnemonic=add operands=esp, 4
row=26693 addr=0x411672 bytes=8bc6 mnemonic=mov operands=eax, esi
row=26694 addr=0x411674 bytes=5e mnemonic=pop operands=esi
row=26695 addr=0x411675 bytes=c20400 mnemonic=ret operands=4

All 0x7e2198 writes inside slot0 bodies:
entry=0x4115a0 mov_reference_count=1 dword_ptr_esi_write_count=1
dword_ptr_esi_write=true row=26587 addr=0x4115a9 bytes=c70698217e00 mnemonic=mov operands=dword ptr [esi], 0x7e2198
entry=0x411650 mov_reference_count=1 dword_ptr_esi_write_count=1
dword_ptr_esi_write=true row=26687 addr=0x41165f bytes=c70698217e00 mnemonic=mov operands=dword ptr [esi], 0x7e2198

## Operand-reference counts over the whole TSV

target=0x7e2104 total_operand_references=52, by mnemonic mov=52, reference_rows=52
target=0x7e2070 total_operand_references=52, by mnemonic mov=52, reference_rows=52
target=0x7e2198 total_operand_references=10, by mnemonic mov=10, reference_rows=10

Full reference row listings are in result.txt.

## PE anchors

anchor=writer_0x45eb78 addr=0x45eb78 pe_offset=0x5eb78 aligned12=c70604217e008bc88946040f plus1_12=0604217e008bc88946040faf aligned_equals_plus1=False
anchor=writer_0x45eb9a addr=0x45eb9a pe_offset=0x5eb9a aligned12=c70670207e008935c0dd8900 plus1_12=0670207e008935c0dd89005f aligned_equals_plus1=False
anchor=slot0_0x4115a0 addr=0x4115a0 pe_offset=0x115a0 aligned12=8a442404568bf1a801c70698 plus1_12=442404568bf1a801c7069821 aligned_equals_plus1=False
anchor=slot0_0x411650 addr=0x411650 pe_offset=0x11650 aligned12=568bf18d4e14e8f59702008a plus1_12=8bf18d4e14e8f59702008a44 aligned_equals_plus1=False

## Controls

Positive controls:
writer=0x45eb78 row_exists=True expected_bytes_match=True
writer=0x45eb9a row_exists=True expected_bytes_match=True
slot0=0x4115a0 ends_in_ret=True dword_ptr_esi_successor_writes=1
slot0=0x411650 ends_in_ret=True dword_ptr_esi_successor_writes=1

Negative controls:
slot0_values_differ=True values=0x4115a0,0x411650
writer_0x45eb78 plus1_differs_from_aligned=True
writer_0x45eb9a plus1_differs_from_aligned=True
slot0_0x4115a0 plus1_differs_from_aligned=True
slot0_0x411650 plus1_differs_from_aligned=True

Corpus integrity controls:
tsv_sha_matches_expected=True
tsv_row_count_matches_expected=True
pe_sha_matches_expected=True
tsv_malformed_rows=0
tsv_out_of_order_rows=0

## Hashes and file facts

card_sha256 = 5b34f3fcbb8ee2cf23cc24a56f9dc0fc1d0147aa7d266e0a12054fd39dbe08d3
TSV path = /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv
TSV sha256 = 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
TSV row count = 1392706
PE path = /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
PE sha256 = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
evidence.py sha256 = 3633adb916927affef7b542d99a8437b78c5d8d86800315d655b15cabe3d53ff
result.txt sha256 = 08b48f08e98ceb4285b1566ef720307b60ca488aa98899319a6346c93de58ce5
result.txt bytes = 24257
result evidence text bytes = 23577
result evidence text sha256 = 8e539e72374fed9d863e3bd106bbd8285845804aedc93c279f771a71aa73eabd

The result evidence text hash covers all bytes before the hash manifest in result.txt. The embedded result file hash is intentionally omitted because it would be self-referential.
