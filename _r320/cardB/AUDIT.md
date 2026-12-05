# R320B AUDIT

## 结论

H1 被否证。allocator 0x7c946e 的 small path 与 large path 都没有调用 0x7c9442；body 0x7c946e 至 0x7c94bc 内仅有三处 E8 调用，目标分别为 0x7cd9f5、0x7cfb13、0x7cda56，对 0x7c9442 的调用计数为 0。方向相反：0x7c9442 在 0x7c944d 调用 0x7c946e 一次，并在 0x7c9461 调用 0x7d06e8 形成重试回边。

.text 全域原始 E8/E9 扫描显示对 0x7c9442 的调用只有两处：0x7c8e1d 与 0x7c943a。两处最后一次 push 均为 dword ptr [esp + 8]，即原始 size 参数位置一致；但两处 pre24 字节不同，前序 push 序列也不同。因而 H1 的“两个路径收敛到 0x7c9442”不成立；H2 中“argument positions differ”在这两个外部调用点也不成立。准确表述是：0x7c9442 是 0x7c946e 的上层重试包装，而不是 0x7c946e 的共享尾调用目标。

## 关键测量

exe_sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
text_sha256 bf9d56aea20a9e52432bbc152e8ff08d334712955e2689455770b8333779908e
allocator_body 0x7c946e-0x7c94bc len 0x4e sha256 b515702d57a27d2492a3f92ceae0cd0d6825c46ca765d5201b1ea1a73bdb97cb
retry_first40 0x7c9442 sha256 576d1312e60c0930b68d3a0d8b188020aba812a779284b0d4170e57196e14a88
raw_xrefs_to_real 2
raw_xrefs_to_fake 0
positive_token match at file off 0x3cf762 va 0x7cf762
negative_token count 0
ALL_CONTROLS PASS

## 调用方式

python3 /home/t628/projects/ra2-campaign-forge/_r320/cardB/evidence.py

## 完整输出

=== R320B EVIDENCE ===
invocation: python3 /home/t628/projects/ra2-campaign-forge/_r320/cardB/evidence.py
exe: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
exe_size: 4825360
exe_sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
image_base: 0x400000 (expected 0x400000)
.text_va: 0x401000 (expected 0x401000)
.text_rva: 0x1000
.text_raw_ptr: 0x1000 (expected 0x1000)
.text_virtual_size: 0x3df38d (expected 0x3df38d)
.text_raw_size: 0x3e0000 (expected 0x3e0000)
.text_scan_len: 0x3df38d
.text_sha256: bf9d56aea20a9e52432bbc152e8ff08d334712955e2689455770b8333779908e
ANCHORS_CONTROL: PASS

=== ALLOCATOR BODY 0x7c946e ===
allocator_va: 0x7c946e
allocator_body_index: 0x3c846e
allocator_file_off: 0x3c946e
body_start_va: 0x7c946e
body_end_va: 0x7c94bc
body_len: 0x4e (78)
body_sha256: b515702d57a27d2492a3f92ceae0cd0d6825c46ca765d5201b1ea1a73bdb97cb
body_bytes: 568b7424083b3584c587005777216a09e87245000056e88a6600006a098bf8e8c445000083c40c85ff74048bc7eb1c85f675036a015e83c60f83e6f0566a00ff359c8bb700ff1578127e005f5ec3
symbol_hits_0x7c946e: []
--- INSTRUCTION ROWS (detail=True on bounded window only) ---
va | size | bytes | mnemonic | operands
0x7c946e | 1 | 56 | push | esi
0x7c946f | 4 | 8b742408 | mov | esi, dword ptr [esp + 8]
0x7c9473 | 6 | 3b3584c58700 | cmp | esi, dword ptr [0x87c584]
0x7c9479 | 1 | 57 | push | edi
0x7c947a | 2 | 7721 | ja | 0x7c949d
0x7c947c | 2 | 6a09 | push | 9
0x7c947e | 5 | e872450000 | call | 0x7cd9f5
0x7c9483 | 1 | 56 | push | esi
0x7c9484 | 5 | e88a660000 | call | 0x7cfb13
0x7c9489 | 2 | 6a09 | push | 9
0x7c948b | 2 | 8bf8 | mov | edi, eax
0x7c948d | 5 | e8c4450000 | call | 0x7cda56
0x7c9492 | 3 | 83c40c | add | esp, 0xc
0x7c9495 | 2 | 85ff | test | edi, edi
0x7c9497 | 2 | 7404 | je | 0x7c949d
0x7c9499 | 2 | 8bc7 | mov | eax, edi
0x7c949b | 2 | eb1c | jmp | 0x7c94b9
0x7c949d | 2 | 85f6 | test | esi, esi
0x7c949f | 2 | 7503 | jne | 0x7c94a4
0x7c94a1 | 2 | 6a01 | push | 1
0x7c94a3 | 1 | 5e | pop | esi
0x7c94a4 | 3 | 83c60f | add | esi, 0xf
0x7c94a7 | 3 | 83e6f0 | and | esi, 0xfffffff0
0x7c94aa | 1 | 56 | push | esi
0x7c94ab | 2 | 6a00 | push | 0
0x7c94ad | 6 | ff359c8bb700 | push | dword ptr [0xb78b9c]
0x7c94b3 | 6 | ff1578127e00 | call | dword ptr [0x7e1278]
0x7c94b9 | 1 | 5f | pop | edi
0x7c94ba | 1 | 5e | pop | esi
0x7c94bb | 1 | c3 | ret | 
--- E8 CALL SITES INSIDE BODY ---
site_va | call_bytes | rel32_bytes | rel32 | target_va
0x7c947e | e872450000 | 72450000 | 17778 | 0x7cd9f5
0x7c9484 | e88a660000 | 8a660000 | 26250 | 0x7cfb13
0x7c948d | e8c4450000 | c4450000 | 17860 | 0x7cda56
allocator_body_calls_to_0x7c9442: 0

=== RETRY ALLOCATOR 0x7c9442 FIRST 40 BYTES ===
retry_va: 0x7c9442
retry_body_index: 0x3c8442
retry_file_off: 0x3c9442
retry_first40_bytes: 837c2404e07722ff742404e81c00000085c0597516394424087410ff742404e88272000085c05975
retry_first40_sha256: 576d1312e60c0930b68d3a0d8b188020aba812a779284b0d4170e57196e14a88
symbol_hits_0x7c9442: []
--- FIRST 40 BYTES INSTRUCTION ROWS ---
va | size | bytes | mnemonic | operands
0x7c9442 | 5 | 837c2404e0 | cmp | dword ptr [esp + 4], -0x20
0x7c9447 | 2 | 7722 | ja | 0x7c946b
0x7c9449 | 4 | ff742404 | push | dword ptr [esp + 4]
0x7c944d | 5 | e81c000000 | call | 0x7c946e
0x7c9452 | 2 | 85c0 | test | eax, eax
0x7c9454 | 1 | 59 | pop | ecx
0x7c9455 | 2 | 7516 | jne | 0x7c946d
0x7c9457 | 4 | 39442408 | cmp | dword ptr [esp + 8], eax
0x7c945b | 2 | 7410 | je | 0x7c946d
0x7c945d | 4 | ff742404 | push | dword ptr [esp + 4]
0x7c9461 | 5 | e882720000 | call | 0x7d06e8
0x7c9466 | 2 | 85c0 | test | eax, eax
0x7c9468 | 1 | 59 | pop | ecx
0x7c9469 | 2 | 75de | jne | 0x7c9449
stack_slot_usage_rows: 4
STACKSLOT 0x7c9442 cmp dword ptr [esp + 4], -0x20
STACKSLOT 0x7c9449 push dword ptr [esp + 4]
STACKSLOT 0x7c9457 cmp dword ptr [esp + 8], eax
STACKSLOT 0x7c945d push dword ptr [esp + 4]
--- FULL RETRY BODY INSTRUCTION ROWS (bounded context) ---
va | size | bytes | mnemonic | operands
0x7c9442 | 5 | 837c2404e0 | cmp | dword ptr [esp + 4], -0x20
0x7c9447 | 2 | 7722 | ja | 0x7c946b
0x7c9449 | 4 | ff742404 | push | dword ptr [esp + 4]
0x7c944d | 5 | e81c000000 | call | 0x7c946e
0x7c9452 | 2 | 85c0 | test | eax, eax
0x7c9454 | 1 | 59 | pop | ecx
0x7c9455 | 2 | 7516 | jne | 0x7c946d
0x7c9457 | 4 | 39442408 | cmp | dword ptr [esp + 8], eax
0x7c945b | 2 | 7410 | je | 0x7c946d
0x7c945d | 4 | ff742404 | push | dword ptr [esp + 4]
0x7c9461 | 5 | e882720000 | call | 0x7d06e8
0x7c9466 | 2 | 85c0 | test | eax, eax
0x7c9468 | 1 | 59 | pop | ecx
0x7c9469 | 2 | 75de | jne | 0x7c9449
0x7c946b | 2 | 33c0 | xor | eax, eax
0x7c946d | 1 | c3 | ret | 
RETRY_E8 0x7c944d e81c000000 -> 0x7c946e
RETRY_E8 0x7c9461 e882720000 -> 0x7d06e8
retry_body_calls_to_0x7c946e: 1

=== RAW E8/E9 REL32 XREFS ACROSS .text ===
scan_range_va: 0x401000-0x7e038d
target_real: 0x7c9442
target_fake: 0x7c9443
raw_xrefs_to_real_count: 2
kind | src_va | src_index | src_file_off | bytes | rel32 | target_va
E8 | 0x7c8e1d | 0x3c7e1d | 0x3c8e1d | e820060000 | 1568 | 0x7c9442
E8 | 0x7c943a | 0x3c843a | 0x3c943a | e803000000 | 3 | 0x7c9442
raw_xrefs_to_fake_count: 0

=== PRE-CALL WINDOWS AND ARGUMENT SETUP AT EACH 0x7c9442 CALL ===
CALLSITE 0x7c8e1d
pre24_va: 0x7c8e05
pre24_body_index: 0x3c7e05
pre24_file_off: 0x3c8e05
pre24_bytes: fdf2ae473807740433c0eb028bc7fc5fc9c36a01ff742408
pre24_sha256: d471453bf509961470a32ac73769d601b55e33cf5dde7b36ebb985ff8eb7e0e9
call_bytes: e820060000
pre24_disasm:
  PRE 0x7c8e05 | fd | std | 
  PRE 0x7c8e06 | f2ae | repne scasb | al, byte ptr es:[edi]
  PRE 0x7c8e08 | 47 | inc | edi
  PRE 0x7c8e09 | 3807 | cmp | byte ptr [edi], al
  PRE 0x7c8e0b | 7404 | je | 0x7c8e11
  PRE 0x7c8e0d | 33c0 | xor | eax, eax
  PRE 0x7c8e0f | eb02 | jmp | 0x7c8e13
  PRE 0x7c8e11 | 8bc7 | mov | eax, edi
  PRE 0x7c8e13 | fc | cld | 
  PRE 0x7c8e14 | 5f | pop | edi
  PRE 0x7c8e15 | c9 | leave | 
  PRE 0x7c8e16 | c3 | ret | 
  PRE 0x7c8e17 | 6a01 | push | 1
  PRE 0x7c8e19 | ff742408 | push | dword ptr [esp + 8]
pre24_push_ops: 1 ; dword ptr [esp + 8]
pre24_reg_touch_rows: al, byte ptr es:[edi] ; edi ; byte ptr [edi], al ; eax, eax ; eax, eax ; eax, edi ; eax, edi ; edi
CALLSITE 0x7c943a
pre24_va: 0x7c9422
pre24_body_index: 0x3c8422
pre24_file_off: 0x3c9422
pre24_bytes: ff359c8bb700ff157c127e005ec3ff35c482b700ff742408
pre24_sha256: 2b6e1179fb5341ce65703cf60a321e978f3b7317f11ace03e45ad80c3869bc45
call_bytes: e803000000
pre24_disasm:
  PRE 0x7c9422 | ff359c8bb700 | push | dword ptr [0xb78b9c]
  PRE 0x7c9428 | ff157c127e00 | call | dword ptr [0x7e127c]
  PRE 0x7c942e | 5e | pop | esi
  PRE 0x7c942f | c3 | ret | 
  PRE 0x7c9430 | ff35c482b700 | push | dword ptr [0xb782c4]
  PRE 0x7c9436 | ff742408 | push | dword ptr [esp + 8]
pre24_push_ops: dword ptr [0xb78b9c] ; dword ptr [0xb782c4] ; dword ptr [esp + 8]
pre24_reg_touch_rows: esi

=== ARGUMENT SETUP COMPARISON ===
site_va | pre24_bytes | push_ops | reg_touch_rows
0x7c8e1d | fdf2ae473807740433c0eb028bc7fc5fc9c36a01ff742408 | 1 ; dword ptr [esp + 8] | al, byte ptr es:[edi] ; edi ; byte ptr [edi], al ; eax, eax ; eax, eax ; eax, edi ; eax, edi ; edi
0x7c943a | ff359c8bb700ff157c127e005ec3ff35c482b700ff742408 | dword ptr [0xb78b9c] ; dword ptr [0xb782c4] ; dword ptr [esp + 8] | esi
arg_setup_pre24_hex_identical: NO
arg_setup_push_ops_identical: NO
arg_setup_last_push_identical: YES
arg_position_compare: 0x7c8e1d:last_push=dword ptr [esp + 8] | 0x7c943a:last_push=dword ptr [esp + 8]

=== TOKEN ROWS ===
positive_token_hex: a184c58700c3
positive_token_va: 0x7cf762
positive_token_expected_body_index: 0x3ce762
positive_token_expected_file_off: 0x3cf762
positive_token_match_count: 1
POS_TOKEN body_index=0x3ce762 file_off=0x3cf762 va=0x7cf762 bytes=a184c58700c3 sha256=e6ab2c2e8f8bf42db107c72d1c73e06bb95b5dfaa4460f4431b14ce123252328
negative_token_hex: 87c585
negative_token_match_count: 0

=== CONTROLS ===
POS_CALL control: site=0x7c9484 expected_target=0x7cfb13 observed=0x7cfb13 result=PASS
POS_TOKEN control: va=0x7cf762 expected_index=0x3ce762 expected=a184c58700c3 observed_count=1 result=PASS
NEG_CALL control: fake_target=0x7c9443 raw_xref_count=0 result=PASS
NEG_TOKEN control: fake=87c585 real=a184c58700c3 fake_count=0 result=PASS
ALL_CONTROLS: PASS

=== HYPOTHESIS DISPOSITION ===
allocator_body_calls_to_0x7c9442: 0
retry_body_calls_to_0x7c946e: 1
raw_text_callers_of_0x7c9442: 2
H1_both_paths_tail_call_0x7c9442: NO
H2_last_push_identical_across_0x7c9442_callers: YES
H2_pre24_bytes_identical_across_0x7c9442_callers: NO

evidence_json: /home/t628/projects/ra2-campaign-forge/_r320/cardB/evidence.json
run_output_txt: /home/t628/projects/ra2-campaign-forge/_r320/cardB/run_output.txt
