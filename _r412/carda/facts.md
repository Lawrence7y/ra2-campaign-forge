R412 Card A 静态取证事实

镜像与段
exe_sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
text_sha256=c0368a179f6e1a0f85bf94ebeb3a3e62efc8b1a2000abe164e5e1c61714eb738
image_base=0x400000 text_va=0x401000 text_end=0x7e1000

正反控
0x4e7e77 期望字节=891d283da800 实测=891d283da800
0x4e7e77 指令=mov dword ptr [0xa83d28], ebx
注意：891d 的 ModRM.reg=3，capstone 解码为 ebx，不是调度卡括注中的 edx。
0x4e7e78 错位指令=sbb eax, 0xa83d28 与主写点明显不同=True
0xa83d29 原始 disp32 出现=0
0xa83d34 绝对写=0
0xa83d4c 绝对写交叉核验=49

条件链（0x4e7e20..0x4e7ea0）
0x4e7e20  b960eba800  mov ecx, 0xa8eb60
0x4e7e25  e926251100  jmp 0x5fa350
0x4e7e2a  90  nop
0x4e7e2b  90  nop
0x4e7e2c  90  nop
0x4e7e2d  90  nop
0x4e7e2e  90  nop
0x4e7e2f  90  nop
0x4e7e30  b9103da800  mov ecx, 0xa83d10
0x4e7e35  e8268b2300  call 0x720960
0x4e7e3a  68507e4e00  push 0x4e7e50
0x4e7e3f  e846192e00  call 0x7c978a
0x4e7e44  59  pop ecx
0x4e7e45  c3  ret
0x4e7e46  90  nop
0x4e7e47  90  nop
0x4e7e48  90  nop
0x4e7e49  90  nop
0x4e7e4a  90  nop
0x4e7e4b  90  nop
0x4e7e4c  90  nop
0x4e7e4d  90  nop
0x4e7e4e  90  nop
0x4e7e4f  90  nop
0x4e7e50  a1283da800  mov eax, dword ptr [0xa83d28]
0x4e7e55  53  push ebx
0x4e7e56  33db  xor ebx, ebx
0x4e7e58  c705243da80084a57e00  mov dword ptr [0xa83d24], 0x7ea584
0x4e7e62  3bc3  cmp eax, ebx
0x4e7e64  7417  je 0x4e7e7d
0x4e7e66  381d313da800  cmp byte ptr [0xa83d31], bl
0x4e7e6c  740f  je 0x4e7e7d
0x4e7e6e  50  push eax
0x4e7e6f  e8c90c2e00  call 0x7c8b3d
0x4e7e74  83c404  add esp, 4
0x4e7e77  891d283da800  mov dword ptr [0xa83d28], ebx
0x4e7e7d  881d313da800  mov byte ptr [0xa83d31], bl
0x4e7e83  891d2c3da800  mov dword ptr [0xa83d2c], ebx
0x4e7e89  5b  pop ebx
0x4e7e8a  c3  ret
0x4e7e8b  90  nop
0x4e7e8c  90  nop
0x4e7e8d  90  nop
0x4e7e8e  90  nop
0x4e7e8f  90  nop
0x4e7e90  b9183ea800  mov ecx, 0xa83e18
0x4e7e95  e9b6a4fbff  jmp 0x4a2350
0x4e7e9a  90  nop
0x4e7e9b  90  nop
0x4e7e9c  90  nop
0x4e7e9d  90  nop
0x4e7e9e  90  nop
0x4e7e9f  90  nop

清零前跳过写点的分支
0x4e7e25  jmp 0x5fa350  target=0x5fa350  lands_after_zero=False
0x4e7e64  je 0x4e7e7d  target=0x4e7e7d  lands_after_zero=True
0x4e7e6c  je 0x4e7e7d  target=0x4e7e7d  lands_after_zero=True
EBX 归零来源=0x4e7e56 xor ebx, ebx
清零前调用=0x4e7e35 call 0x720960, 0x4e7e3f call 0x7c978a, 0x4e7e6f call 0x7c8b3d

绝对 disp32 全 .text 扫描
0xa83d28 plus18 raw=2 capstone=2 write=1 read=1
  W 0x4e7e77  891d283da800  mov dword ptr [0xa83d28], ebx
0xa83d29 plus18_misalign_control raw=0 capstone=0 write=0 read=0
0xa83d34 plus24 raw=2 capstone=2 write=0 read=2
0xa83d4c plus3c_crosscheck raw=534 capstone=517 write=49 read=458
  W 0x430ce9  008b0d4c3da8  add byte ptr [ebx - 0x57c2b3f3], cl
  W 0x431675  4c  dec esp
  W 0x446817  4c  dec esp
  W 0x4ab193  4c  dec esp
  W 0x4ac593  2d8b0d4c3d  sub eax, 0x3d4c0d8b
  W 0x4ac5af  0d4c3da800  or eax, 0xa83d4c
  W 0x4ac6c3  218b0d4c3da8  and dword ptr [ebx - 0x57c2b3f3], ecx
  W 0x4ac883  218b0d4c3da8  and dword ptr [ebx - 0x57c2b3f3], ecx
  W 0x4d842d  4c  dec esp
  W 0x4d8e0d  008b0d4c3da8  add byte ptr [ebx - 0x57c2b3f3], cl
  W 0x4dca51  00a14c3da800  add byte ptr [ecx + 0xa83d4c], ah
  W 0x4f8686  354c3da800  xor eax, 0xa83d4c
  W 0x4f9e5b  4c  dec esp
  W 0x4fc682  4c  dec esp
  W 0x50901d  00a14c3da800  add byte ptr [ecx + 0xa83d4c], ah
  W 0x50906f  01a14c3da800  add dword ptr [ecx + 0xa83d4c], esp
  W 0x52d9de  891d4c3da800  mov dword ptr [0xa83d4c], ebx
  W 0x54b121  4c  dec esp
  W 0x5597a8  00a14c3da800  add byte ptr [ecx + 0xa83d4c], ah
  W 0x5fdb47  4c  dec esp
  W 0x63585c  ff84c0740ca14c  inc dword ptr [eax + eax*8 + 0x4ca10c74]
  W 0x63590b  ff84c0740ca14c  inc dword ptr [eax + eax*8 + 0x4ca10c74]
  W 0x635994  ff84c0740ca14c  inc dword ptr [eax + eax*8 + 0x4ca10c74]
  W 0x635b6e  ff84c0740ca14c  inc dword ptr [eax + eax*8 + 0x4ca10c74]
  W 0x635d04  ff84c0740ca14c  inc dword ptr [eax + eax*8 + 0x4ca10c74]
  W 0x636084  ff84c0740ca14c  inc dword ptr [eax + eax*8 + 0x4ca10c74]
  W 0x63625d  ff84c0740ca14c  inc dword ptr [eax + eax*8 + 0x4ca10c74]
  W 0x6363c2  ff84c0740ca14c  inc dword ptr [eax + eax*8 + 0x4ca10c74]
  W 0x636733  ff84c0740ca14c  inc dword ptr [eax + eax*8 + 0x4ca10c74]
  W 0x637aec  ff84c0740ca14c  inc dword ptr [eax + eax*8 + 0x4ca10c74]
  W 0x637e44  ff84c0740ca14c  inc dword ptr [eax + eax*8 + 0x4ca10c74]
  W 0x6387cf  ff84c0740ca14c  inc dword ptr [eax + eax*8 + 0x4ca10c74]
  W 0x638f3c  088b118b0d4c  or byte ptr [ebx + 0x4c0d8b11], cl
  W 0x63928c  ff84c0740ca14c  inc dword ptr [eax + eax*8 + 0x4ca10c74]
  W 0x646ee4  4c  dec esp
  W 0x646fc1  4c  dec esp
  W 0x657f09  0d4c3da800  or eax, 0xa83d4c
  W 0x67f803  4c  dec esp
  W 0x67fa05  4c  dec esp
  W 0x688109  892d4c3da800  mov dword ptr [0xa83d4c], ebp
  W 0x68ace9  a34c3da800  mov dword ptr [0xa83d4c], eax
  W 0x68ad03  ff8b154c3da8  dec dword ptr [ebx - 0x57c2b3eb]
  W 0x6925ab  0d4c3da800  or eax, 0xa83d4c
  W 0x692924  4c  dec esp
  W 0x6ab6d7  008b0d4c3da8  add byte ptr [ebx - 0x57c2b3f3], cl
  W 0x6dae7a  008b0d4c3da8  add byte ptr [ebx - 0x57c2b3f3], cl
  W 0x6dc0bf  00a14c3da800  add byte ptr [ecx + 0xa83d4c], ah
  W 0x70173a  00a14c3da800  add byte ptr [ecx + 0xa83d4c], ah
  W 0x731921  054c3da800  add eax, 0xa83d4c

mov ecx,0xa83d10 与紧邻调用
pattern=b9103da800 count=114
unique_call_targets=104
targets_in_0x720590_0x721290=0x720590,0x720770,0x7207f0,0x720940,0x720960,0x7209b0,0x7209d0,0x720b20,0x720bb0,0x720e50,0x720ea0,0x720fd0,0x721010,0x721040,0x721140,0x721210,0x721270,0x721290
call_target_frequency_top=-0x39ad2617:2,-0x17978054:1,-0x1793970e:1,0x405d40:2,0x4068e0:17,0x406d40:2,0x406e80:1,0x407000:1,0x407070:1,0x4070b0:1,0x431b80:1,0x43ae50:2

成员体 +0x18 写扫描
all_targets_backtrackable_writes=1
all_targets_backtrackable_rep_stos=0
0x720590 insns=343 field18_writes=1 backtrackable=0
0x720770 insns=373 field18_writes=1 backtrackable=0
0x7207f0 insns=365 field18_writes=1 backtrackable=0
0x720940 insns=362 field18_writes=1 backtrackable=0
0x720960 insns=359 field18_writes=1 backtrackable=1
0x7209b0 insns=348 field18_writes=0 backtrackable=0
0x7209d0 insns=345 field18_writes=0 backtrackable=0
0x720b20 insns=338 field18_writes=0 backtrackable=0
0x720bb0 insns=335 field18_writes=0 backtrackable=0
0x720e50 insns=406 field18_writes=0 backtrackable=0
0x720ea0 insns=403 field18_writes=0 backtrackable=0
0x720fd0 insns=432 field18_writes=0 backtrackable=0
0x721010 insns=427 field18_writes=0 backtrackable=0
0x721040 insns=419 field18_writes=0 backtrackable=0
0x721140 insns=462 field18_writes=0 backtrackable=0
0x721210 insns=467 field18_writes=0 backtrackable=0
0x721270 insns=443 field18_writes=0 backtrackable=0
0x721290 insns=442 field18_writes=0 backtrackable=0

H2 关键初始化器证据
  0x4e7e30 -> 0x4e7e35 -> 0x720960
  0x720960  8bc1  mov eax, ecx
  0x720962  83c9ff  or ecx, 0xffffffff
  0x720965  8908  mov dword ptr [eax], ecx
  0x720967  894804  mov dword ptr [eax + 4], ecx
  0x72096a  894808  mov dword ptr [eax + 8], ecx
  0x72096d  33c9  xor ecx, ecx
  0x72096f  c7400cff000000  mov dword ptr [eax + 0xc], 0xff
  0x720976  884810  mov byte ptr [eax + 0x10], cl
  0x720979  884811  mov byte ptr [eax + 0x11], cl
  0x72097c  884812  mov byte ptr [eax + 0x12], cl
  0x72097f  894818  mov dword ptr [eax + 0x18], ecx
  0x720982  89481c  mov dword ptr [eax + 0x1c], ecx
  0x720985  c6402001  mov byte ptr [eax + 0x20], 1
  0x720989  884821  mov byte ptr [eax + 0x21], cl
  0x72098c  c740148c567f00  mov dword ptr [eax + 0x14], 0x7f568c
  0x720993  c740280a000000  mov dword ptr [eax + 0x28], 0xa
  0x72099a  894824  mov dword ptr [eax + 0x24], ecx
  0x72099d  89482c  mov dword ptr [eax + 0x2c], ecx
  0x7209a0  c3  ret
  0x4e7e30 mov ecx,0xa83d10; 0x4e7e35 call 0x720960; 0x720960 mov eax,ecx; 0x72097f mov [eax+0x18],ecx(清零值来自 0x72096d xor ecx,ecx)

0x4e7e60 调用交叉引用
count=0

结论
hypothesis=H2
rationale=存在静态可回溯的 +0x18 初始化写点：0x4e7e30 mov ecx,0xa83d10 -> 0x4e7e35 call 0x720960 -> 0x720960 mov eax,ecx -> 0x72097f mov [eax+0x18],ecx，写入值来自 0x72096d xor ecx,ecx。
已排除={"H2": "未被排除", "H3": "清零函数 0x4e7e60 的精确调用交叉引用计数为 0；未发现析构/重置命名或独立构造证据，不能成立", "H4": "关键计数与反控均已实测闭合"}
仍缺证据=静态反汇编不能证明运行期外部构造者的身份与调用时序；成员扫描上限为每个目标 0x400 字节，超长函数体未覆盖；调用目标表中 E8 为字节级扫描，可能包含非指令字节误报，已以全表保留供复算
