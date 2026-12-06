S296T CARD B SUMMARY

Role: exec, family hy4, provider magpie-anthropic, model work/cn:hy4flash-free.
Scope: static only. gamemd.exe was NOT launched. No whole-.text detail disassembly.
Method: one Python script, one streaming pass over insn.tsv plus bounded PE seeks; all evidence emitted in one result file.

VERDICT: H1

Distinguishing observation (from emitted output only): the full operand hit set is exactly ten rows, all classified store-immediate, with zero load / register-transfer / call-or-jmp / other; PE slot0 at 0x7e2198 is 0x004115d0, and that address lies inside the ret-delimited body containing the 0x4115d9 write (prev_ret 0x4115c2, next_ret 0x4115ed). This is consistent with installation (vtable slot0 pointing into an installer body), not with an intermediate-load pattern. No runtime landing point, object identity or allocation claim is made.

OPERAND-REFERENCE HITS (10 rows, all mov, all store-immediate)
addr      bytes                  operands                                   prev_ret  next_ret
0x4115a9  c70698217e00           dword ptr [esi], 0x7e2198                 0x411592  0x4115bd
0x4115d9  c70698217e00           dword ptr [esi], 0x7e2198                 0x4115c2  0x4115ed
0x41165f  c70698217e00           dword ptr [esi], 0x7e2198                 0x41164d  0x411675
0x4aec70  c70098217e00           dword ptr [eax], 0x7e2198                 0x4aec55  0x4aec76
0x4ba709  c70698217e00           dword ptr [esi], 0x7e2198                 0x4ba69e  0x4ba711
0x4c1b2b  c70698217e00           dword ptr [esi], 0x7e2198                 0x4c1ab2  0x4c1b3f
0x5ff593  c744244498217e00       dword ptr [esp + 0x44], 0x7e2198          0x5ff413  0x5ff7f6
0x5ff715  c744244498217e00       dword ptr [esp + 0x44], 0x7e2198          0x5ff413  0x5ff7f6
0x753a3a  c70528d9b20098217e00   dword ptr [0xb2d928], 0x7e2198           0x753a26  0x753a44
0x753aba  c705f0d7b20098217e00   dword ptr [0xb2d7f0], 0x7e2198           0x753aa6  0x753ac4

CLASS COUNTS
store-immediate=10
load=0
register-transfer=0
call-or-jmp=0
other=0

REFERENCES TO HIT ADDRESSES (whole-TSV operand scan)
Each of the ten hit addresses 0x4115a9, 0x4115d9, 0x41165f, 0x4aec70, 0x4ba709, 0x4c1b2b, 0x5ff593, 0x5ff715, 0x753a3a, 0x753aba: direct_call=0, direct_jmp=0, other=0, total=0.
seed_set_matches_hit_set=True

PE ANCHORS
ImageBase=0x400000.
0x7e2198: rva=0x3e2198, section .rdata, raw_offset=0x3e2198, 32 bytes d015410050914c0050914c0050914c0050914c0050914c0050914c0050914c00.
dwords: [0]=0x004115d0, [1..7]=0x004c9150.
0x4115d0: raw_offset=0x115d0, 16 bytes 8a442404568bf1a801c70698217e0074.
0x4115a0: raw_offset=0x115a0, 16 bytes 8a442404568bf1a801c70698217e0074.
0x411650: raw_offset=0x11650, 16 bytes 568bf18d4e14e8f59702008a442408c7.

SECTION LOOKUP
0x7e2198  rva=0x3e2198  .rdata  virt_addr=0x3e1000  virt_size=0x30074  raw_ptr=0x3e1000  raw_size=0x31000  raw_offset=0x3e2198
0x4115d0  rva=0x115d0   .text   virt_addr=0x1000    virt_size=0x3df38d raw_ptr=0x1000    raw_size=0x3e0000 raw_offset=0x115d0
0xb2d928   rva=0x72d928  .data   virt_addr=0x412000  virt_size=0x367be4 raw_ptr=0x412000  raw_size=0x6c000  raw_offset=0x72d928
0xb2d7f0   rva=0x72d7f0  .data   virt_addr=0x412000  virt_size=0x367be4 raw_ptr=0x412000  raw_size=0x6c000  raw_offset=0x72d7f0

CONTROLS (all pass)
control_hit_count expected=10 actual=10 pass=True
control_near_4115_writes expected=3 actual=3 pass=True
control_pe_slot0_first_dword expected=0x4115d0 actual=0x004115d0 pass=True
control_addr_plus1_differs aligned32=True near16=True pass=True
control_globals_distinct addr_a=0xb2d928 addr_b=0xb2d7f0 off_a=0x72d928 off_b=0x72d7f0 pass=True
control_image_base expected=0x400000 actual=0x400000 pass=True
slot0_in_installer_body=True body_hits=4115d9

HASHES
tsv_sha256=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e (matches expected, pass=True)
tsv_rows=1392706 (matches expected, pass=True)
pe_sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 (matches expected, pass=True)
result_body_sha256=33ec576789dcd34ac2d32f948ce6c4db6e777e8437766fea19428d4676ba4dea (scope: all bytes before SECTION 7 marker)

FILES
_r296t/cardB/evidence.py
_r296t/cardB/result.txt
_r296t/cardB/SUMMARY_B.md
All LF only, zero CR, zero backticks.

TURN ACCOUNTING
requested_turn_budget=80
actual_tool_call_rounds=4 (1 corpus/PE hash+format probe, 1 evidence.py write, 1 evidence run plus full result dump, 1 summary write)
well_within_budget=True
