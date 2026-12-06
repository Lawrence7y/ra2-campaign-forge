## S413-R413-A　初始化器 0x720960 全量直接调用点与配对清理证据

exe_sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
exe_sha256_expected: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
exe_sha256_match: True
ImageBase: 0x400000
SECTION .text VA=0x401000 raw=0x1000 raw_size=0x3e0000 virt_size=0x3df38d
SECTION .rdata VA=0x7e1000 raw=0x3e1000 raw_size=0x31000 virt_size=0x30074
SECTION .data VA=0x812000 raw=0x412000 raw_size=0x6c000 virt_size=0x367be4
SECTION .rsrc VA=0xb7a000 raw=0x47e000 raw_size=0x19000 virt_size=0x18128
SECTION .detour VA=0xb93000 raw=0x497000 raw_size=0x3000 virt_size=0x2718
.text VA: 0x401000
.text raw_offset: 0x1000
.text size: 0x3e0000 (virtual 0x3df38d)
.text sha256: c0368a179f6e1a0f85bf94ebeb3a3e62efc8b1a2000abe164e5e1c61714eb738

### 对齐策略
首轮全节线性 disasm_lite 起点落在非指令边界会整体错位（0 命中，但 0x4e7e30 实有 b9 10 3d a8 00）。
本轮两层取证：(1) 对 .text 全字节做与指令边界无关的 E8 rel32 穷举，目标重算为 0x720960 者列为候选；
(2) 以已知真实指令边界 0x4e7e30 为锚点开启 detail=True 正向解码获取前序指令，并独立重开 5 字节 E8 窗口逐字核验调用与 rel32；
只有两条证据同时成立（候选为 5 字节 E8 起点、rel32 重算目标 0x720960）才列为权威调用点。

exhaustive_raw_E8_count: 77935
raw_E8_target_0x720960_candidates: 1
  CAND 0x4e7e35 off=0xe6e35 raw=e8268b2300 rel=0x238b26 target=0x720960
linear_sweep_insns: 138594
candidate_alignment: [('0x4e7e35', False)]
mov_ecx_0xa83d10_lite_count: 13

### 候选边界复核与调用点上下文（仅候选窗口 detail）

CANDIDATE 0x4e7e35 raw=e8268b2300 rel32_target=0x720960
  verified_insn=0x4e7e35 e8268b2300 call 0x720960
  preceding_1_from_anchor_0x4e7e30:
    0x4e7e30 b9103da800       mov ecx, 0xa83d10
  mov_ecx_0xa83d10_immediately_previous: True
  mov_ecx_0xa83d10_in_preceding_12: True
  adjacent_call_0x720960: True (verified)

byte_confirm_0x4e7e30_35: b9103da800
byte_confirm_mov_ecx_a83d10_immediately_before_call: True

direct_call_0x720960_total_authoritative: 1
unique_call_addrs_authoritative: ['0x4e7e35']
mov_ecx_0xa83d10_immediately_before_call_count: 1
non_a83d10_call_count: 0

### WINDOW 0x4e7e30 (constructor thunk)
range=0x4e7e30-0x4e7e47 raw=b9103da800e8268b230068507e4e00e846192e0059c39090
  0x4e7e30 b9103da800         mov ecx, 0xa83d10
  0x4e7e35 e8268b2300         call 0x720960
  0x4e7e3a 68507e4e00         push 0x4e7e50
  0x4e7e3f e846192e00         call 0x7c978a
  0x4e7e44 59                 pop ecx
  0x4e7e45 c3                 ret 
  0x4e7e46 90                 nop 
  0x4e7e47 90                 nop 

### WINDOW 0x4e7e50 (destructor thunk)
range=0x4e7e50-0x4e7e6f raw=a1283da8005333dbc705243da80084a57e003bc37417381d313da800740f50e8
  0x4e7e50 a1283da800         mov eax, dword ptr [0xa83d28]
  0x4e7e55 53                 push ebx
  0x4e7e56 33db               xor ebx, ebx
  0x4e7e58 c705243da80084a57e00 mov dword ptr [0xa83d24], 0x7ea584
  0x4e7e62 3bc3               cmp eax, ebx
  0x4e7e64 7417               je 0x4e7e7d
  0x4e7e66 381d313da800       cmp byte ptr [0xa83d31], bl
  0x4e7e6c 740f               je 0x4e7e7d
  0x4e7e6e 50                 push eax

### WINDOW 0x72097f (init write A)
range=0x72097f-0x720992 raw=89481889481cc6402001884821c740148c567f00
  0x72097f 894818             mov dword ptr [eax + 0x18], ecx
  0x720982 89481c             mov dword ptr [eax + 0x1c], ecx
  0x720985 c6402001           mov byte ptr [eax + 0x20], 1
  0x720989 884821             mov byte ptr [eax + 0x21], cl
  0x72098c c740148c567f00     mov dword ptr [eax + 0x14], 0x7f568c

### WINDOW 0x72099a (init write B)
range=0x72099a-0x7209ad raw=89482489482cc390909090909090909090909090
  0x72099a 894824             mov dword ptr [eax + 0x24], ecx
  0x72099d 89482c             mov dword ptr [eax + 0x2c], ecx
  0x7209a0 c3                 ret 
  0x7209a1 90                 nop 
  0x7209a2 90                 nop 
  0x7209a3 90                 nop 
  0x7209a4 90                 nop 
  0x7209a5 90                 nop 
  0x7209a6 90                 nop 
  0x7209a7 90                 nop 
  0x7209a8 90                 nop 
  0x7209a9 90                 nop 
  0x7209aa 90                 nop 
  0x7209ab 90                 nop 
  0x7209ac 90                 nop 
  0x7209ad 90                 nop 

### vptr 写点穷举
c7 05 [0xa83d24] 0x7ea584 exact-pattern occurrences: 1 -> ['0x4e7e5a']
raw_imm32_0x7ea584_occurrences: 3
raw_disp32_0xa83d24_occurrences: 1
  VPTR_WRITE_IN_WINDOW 0x4e7e58 mov dword ptr [0xa83d24], 0x7ea584
vptr_writes_in_thunk_windows: 1

### 正控
POS_CTRL_1 mov ecx,0xa83d10 @0x4e7e30: True
POS_CTRL_2 call 0x720960 @0x4e7e35 (authoritative): True
POS_CTRL_3a instruction @0x72097f locatable: True, mov [eax+0x18],ecx: True
POS_CTRL_3b instruction @0x72099a locatable: True, mov [eax+0x24],ecx: True
POS_CTRL_3 note: 卡面称 0x72097f/0x72099a 为写 0x7ea584 到 +0x14；实际为 89 48 18 / 89 48 24，邻近 0x72098c 为 mov [eax+0x14],0x7f568c。按字面定位，不猜测。
POS_CTRL_4 vptr write @0x4e7e58 (mov [0xa83d24],0x7ea584): True

### 反控
NEG_CTRL_1 raw E8 target 0x720961 count: 0
NEG_CTRL_2 wrong anchor 0xa83d29: raw b9+imm32=0, lite mov ecx=0 (expected 0)
NEG_CTRL_3 randomized imm 0x6ed8a7: raw b9+imm32=0, lite mov ecx=0

### 裁定
verdict: H1
reason: 唯一权威 E8 直接调用点 0x4e7e35，紧邻 mov ecx,0xa83d10（字节级复核）；构造 thunk 0x4e7e30、析构 thunk 0x4e7e50 及 0x4e7e58 写 [0xa83d24]=0x7ea584 逐字可定位，且该 c7 05 模式在 .text 唯一；正控全过、反控为零。
H2_excluded_because: authoritative_call_count=1, non_a83d10_calls=0
H3_excluded_because: 正控 pc1=True pc2=True pc4=True
H1_vptr_uniqueness_scope: c7 05 [0xa83d24] 0x7ea584 模式出现 1 次（仅 0x4e7e58 一处）；0x7ea584 作为通用 imm32 出现 3 次，另 2 处目的地不同，不在本卡配对范围。
仍缺证据: 1) 运行期仅构造/析构一次的证明（禁止启动 gamemd.exe）；2) 间接调用/函数指针/jmp 到 0x720960 的路径；3) 0xa83d10 生命周期跨模块引用需 Ghidra 确认；4) 0x4e7e50 上层调用者未枚举；5) 0x72097f/0x72099a 与卡面描述语义不一致，需 lead 复核卡面来源。
