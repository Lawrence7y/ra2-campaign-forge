=== S437-R437-B 0x7C93E8 参数消费与释放路径静态取证 (t628 only) ===

[1] EXE
path   = /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
size   = 4825360
sha256 = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
expect = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
sha_match = True

[2] VA -> raw / section
ImageBase = 0x400000
section = .text; VA=0x1000 VSize=0x3df38d rawPtr=0x1000 rawSize=0x3e0000
RVA(0x7C93E8)=0x3c93e8; pefile_raw=0x3c93e8; naive_VA-0x400000=0x3c93e8; RVA-rawPtr=0x3c83e8
raw16@0x7C93E8 = 568b74240885f6743d6a09e8fd450000

[3] 边界
entry_VA     = 0x7c93e8
first_ret_VA = 0x7c9416; bytes=c3; mnemonic=ret 
body_len     = 0x2f (47 bytes); insn_count=20
ret_insn_idx = 19
branch_targets_in_body:
  0x7c93ef: je 0x7c942e out_of_first_ret=True
  0x7c9402: je 0x7c9417 out_of_first_ret=True

[4] 完整反汇编 入口..ret
0x7c93e8: 56                   push     esi
0x7c93e9: 8b742408             mov      esi, dword ptr [esp + 8]
0x7c93ed: 85f6                 test     esi, esi
0x7c93ef: 743d                 je       0x7c942e
0x7c93f1: 6a09                 push     9
0x7c93f3: e8fd450000           call     0x7cd9f5
0x7c93f8: 56                   push     esi
0x7c93f9: e8bf630000           call     0x7cf7bd
0x7c93fe: 59                   pop      ecx
0x7c93ff: 85c0                 test     eax, eax
0x7c9401: 59                   pop      ecx
0x7c9402: 7413                 je       0x7c9417
0x7c9404: 56                   push     esi
0x7c9405: 50                   push     eax
0x7c9406: e8dd630000           call     0x7cf7e8
0x7c940b: 6a09                 push     9
0x7c940d: e844460000           call     0x7cda56
0x7c9412: 83c40c               add      esp, 0xc
0x7c9415: 5e                   pop      esi
0x7c9416: c3                   ret      

[5] 后续 0x40 字节（仅确认下一函数起点，不并入边界）
0x7c9417: 6a09                 push     9
0x7c9419: e838460000           call     0x7cda56
0x7c941e: 59                   pop      ecx
0x7c941f: 56                   push     esi
0x7c9420: 6a00                 push     0
0x7c9422: ff359c8bb700         push     dword ptr [0xb78b9c]
0x7c9428: ff157c127e00         call     dword ptr [0x7e127c]
0x7c942e: 5e                   pop      esi
0x7c942f: c3                   ret      
0x7c9430: ff35c482b700         push     dword ptr [0xb782c4]
0x7c9436: ff742408             push     dword ptr [esp + 8]
0x7c943a: e803000000           call     0x7c9442
0x7c943f: 59                   pop      ecx
0x7c9440: 59                   pop      ecx
0x7c9441: c3                   ret      
0x7c9442: 837c2404e0           cmp      dword ptr [esp + 4], -0x20
0x7c9447: 7722                 ja       0x7c946b
0x7c9449: ff742404             push     dword ptr [esp + 4]
0x7c944d: e81c000000           call     0x7c946e
0x7c9452: 85c0                 test     eax, eax
0x7c9454: 59                   pop      ecx
0x7c9455: 7516                 jne      0x7c946d
tail_raw = 6a09e83846000059566a00ff359c8bb700ff157c127e005ec3ff35c482b700ff742408e8030000005959c3837c2404e07722ff742404e81c00000085c0597516

[6] 所有 [esp+X] 显式内存操作数
0x7c93e9: disp=0x8 base=esp index=None :: mov esi, dword ptr [esp + 8]
esp_disp_set = ['0x8']

[7] 写 esi 的指令与来源 / 读 esi 的指令
WRITE 0x7c93e9: mov esi, dword ptr [esp + 8]
WRITE 0x7c9415: pop esi
esi_write_count = 2
READ  0x7c93e8: push esi
READ  0x7c93ed: test esi, esi
READ  0x7c93ed: test esi, esi
READ  0x7c93f8: push esi
READ  0x7c9404: push esi
esi_read_count  = 5

[8] 调用（E8 直接 / 间接）
E8 @0x7c93f3: rel32=0x000045fd (+17917) target=0x007cd9f5 :: 0x7cd9f5
E8 @0x7c93f9: rel32=0x000063bf (+25535) target=0x007cf7bd :: 0x7cf7bd
E8 @0x7c9406: rel32=0x000063dd (+25565) target=0x007cf7e8 :: 0x7cf7e8
E8 @0x7c940d: rel32=0x00004644 (+17988) target=0x007cda56 :: 0x7cda56
direct_call_count=4 indirect_call_count=0

[9] 出口 ret 类型
primary_ret@0x7c9416 bytes=c3 type=ret near (C3, no imm, caller stack untouched by callee)
branch_exit@0x7c942e (from 0x7c93ef je): 0x7c942e pop esi | 0x7c942f ret  | 0x7c9430 push dword ptr [0xb782c4]
branch_exit@0x7c9417 (from 0x7c9402 je): 0x7c9417 push 9 | 0x7c9419 call 0x7cda56

[10] 正控 / 反控
POS1 0x7C93E8 first5 = 568b742408 (expect 568b742408) -> True
POS2 thunk@0x7C8B3D 11B = ff742404e8a208000059c3 (expect ff742404e8a208000059c3) -> True
   thunk 0x7c8b3d: ff742404 push dword ptr [esp + 4]
   thunk 0x7c8b41: e8a2080000 call 0x7c93e8
   thunk 0x7c8b46: 59 pop ecx
   thunk 0x7c8b47: c3 ret 
NEG 0x7C93E9 raw8 = 8b74240885f6743d
   fake 0x7c93e9: 8b742408 mov esi, dword ptr [esp + 8]
   fake 0x7c93ed: 85f6 test esi, esi
   fake 0x7c93ef: 743d je 0x7c942e
NEG ok (NOT push esi then mov esi,[esp+8]) -> True

[11] 判定依据（机械化布尔量）
entry_push_esi_then_mov_esi_esp8 = True
ret_C3_no_imm                    = True
esp_disp_over_8                  = []
esi_null_test_or_cmp_present     = True
next_insn_after_ret              = 0x7c9417 push 9
branch_targets_outside_first_ret = ['0x7c942e', '0x7c9417']
VERDICT = H1 单参数 cdecl 释放函数：入口 push esi + mov esi,[esp+8]，出口 ret C3 不额外清栈，esi 非空分支后释放，thunk pop ecx 平衡自身 push。
仍缺证据：无运行期证明（本卡禁启动 gamemd.exe）；函数体(entry..first ret)内间接调用数=0，call dword ptr [0x7E127C] 出现在首条 ret 之后的 tail(0x7C9428 附近)，按卡边界不并入本函数体，其槽内容未核验；je 目标 0x7C942E 超出首条 ret 但在 tail 内可见(NULL 出口同为 ret C3，详见 [9])；下一函数起点仅由出口后 0x40 字节线性反汇编推断。

轮次: 8（harness num_turns）
OVERTIME: 0
