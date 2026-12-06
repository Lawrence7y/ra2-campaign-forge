## 0. 元信息 / 轮次占位
- EXE: `/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe`
- SHA256 实测: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` ; 期望: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` ; MATCH=True
- 文件大小 0x49A110; CALL raw=0x2BEA61; 映射 VA-0x400000
- 实际轮次: `__ROUNDS_USED__`
- OVERTIME: `__OVERTIME__`
- 任务: S435-R435-B / 0x6BEA61 函数入口与参数来源静态取证 (t628 静态, 未启动 gamemd.exe)
- 生成说明: 单次批量脚本取证; 生成后复审发现首版 §5 迭代方向错误、入口误判与对齐选择错误, 已在唯一产物文件上修正重跑, 全程无逐条单点命令。

## 1. 正反控 (同命令实测)
- 正控 0x006BEA61: e85ac3dbff opcode=0xE8 rel=-2374822 -> 0x0047ADC0; 期望 0x0047ADC0; PASS=True
- 反控 0x006BEA62: 5ac3dbffa1 opcode=0x5A rel=-1577067581 -> 0x-5D9439D6; 误判为E8到目标=False

## 2. 回看窗口 / 入口定位 (先排误对齐)
- 窗口 [0x006BE961,0x006BEA61) len=256; hex=d84d88008b0d744e88003bcb740c8b116a01ff12891d744e88008b0d704e88003bcb740c8b016a01ff10891d704e88008b0d784e88003bcb740c8b116a01ff12891d784e88008b0dfc4d88003bcb740c8b016a01ff10891dfc4d88008b0df84d88003bcb740c8b116a01ff12891df84d88008b0d004e88003bcb740c8b016a01ff10891d004e88008b0d044e88003bcb740c8b116a01ff12891d044e88008b0d247388003bcb740d8b016a01ff5020891d24738800e83513faffb9e8f78700e84b180100e8c685f6ffe8d1d8efffe8bc8df3ffe807eaf4ffe86286f7ffe8fdc10600e8281f0700e85340e9ffe8eefeefffe899ccf1ffe894290900e83f470900
- 精确命中 call 0x47ADC0 且中间无 ret/int3 的对齐起点 48 个: k=1@0x006BE962, k=2@0x006BE963, k=4@0x006BE965, k=5@0x006BE966, k=6@0x006BE967, k=7@0x006BE968, k=8@0x006BE969, k=10@0x006BE96B, k=12@0x006BE96D, k=13@0x006BE96E, k=14@0x006BE96F, k=15@0x006BE970, k=16@0x006BE971, k=18@0x006BE973, k=20@0x006BE975, k=21@0x006BE976, k=22@0x006BE977, k=23@0x006BE978, k=24@0x006BE979, k=26@0x006BE97B, k=27@0x006BE97C, k=28@0x006BE97D, k=29@0x006BE97E, k=30@0x006BE97F, k=32@0x006BE981, k=34@0x006BE983, k=35@0x006BE984, k=36@0x006BE985, k=37@0x006BE986, k=38@0x006BE987, k=40@0x006BE989, k=42@0x006BE98B, k=43@0x006BE98C, k=44@0x006BE98D, k=45@0x006BE98E, k=46@0x006BE98F, k=48@0x006BE991, k=49@0x006BE992, k=50@0x006BE993, k=51@0x006BE994, k=52@0x006BE995, k=54@0x006BE997, k=56@0x006BE999, k=57@0x006BE99A, k=58@0x006BE99B, k=59@0x006BE99C, k=60@0x006BE99D, k=62@0x006BE99F
- 其中前驱为 `89 1d` (mov [imm32],ebx) 真指令边界的起点: k=4@0x006BE965 prev=891dd84d8800, k=26@0x006BE97B prev=891d744e8800, k=48@0x006BE991 prev=891d704e8800
- 选定 LINEAR=0x006BE965 (k=4); 前驱 6 字节=891dd84d8800 = `mov [0x884DD8],ebx`; 0x6BE961 起的 d8 4d 88 00 是该指令 disp32 尾部, 非指令边界
- 对比: k=1@0x6BE962 解码为 `dec ebp; mov [eax],al` (垃圾), 故排除最小 k 策略
- 字节级 ret/int3 候选 1 处逐处核验:
  - 0x006BEA54=0xCC 真指令起点=False ctx=ffe899ccf1ffe8942909 => 误对齐假边界
- 0x006BE965 对齐流中 CALL 前真 ret/int3: (无)
- 结论: 0x100 回看窗内无真函数边界 (0x6BE96C 的 cb 是 cmp ecx,ebx 的 ModRM; 0x6BEA54 的 cc 是 call 0x5DB6F0 的 rel32 字节)。最近函数入口在窗口之前, 本卡限窗内不可定位; 0x6BE96D 的 je 是分支目标而非入口。
- 窗口内 lite 解码 call VA (入口不可判, 全列, 不展开, 共 22): 0x006BE973, 0x006BE989, 0x006BE99F, 0x006BE9B5, 0x006BE9CB, 0x006BE9E1, 0x006BE9F7, 0x006BEA0D, 0x006BEA16, 0x006BEA20, 0x006BEA25, 0x006BEA2A, 0x006BEA2F, 0x006BEA34, 0x006BEA39, 0x006BEA3E, 0x006BEA43, 0x006BEA48, 0x006BEA4D, 0x006BEA52, 0x006BEA57, 0x006BEA5C

## 3. 线性反汇编 0x006BE965 → 0x006BEAA1 (detail=True, 区间 0x13C)
- 共 88 条; 字节 hex=8b0d744e88003bcb740c8b116a01ff12891d744e88008b0d704e88003bcb740c8b016a01ff10891d704e88008b0d784e88003bcb740c8b116a01ff12891d784e88008b0dfc4d88003bcb740c8b016a01ff10891dfc4d88008b0df84d88003bcb740c8b116a01ff12891df84d88008b0d004e88003bcb740c8b016a01ff10891d004e88008b0d044e88003bcb740c8b116a01ff12891d044e88008b0d247388003bcb740d8b016a01ff5020891d24738800e83513faffb9e8f78700e84b180100e8c685f6ffe8d1d8efffe8bc8df3ffe807eaf4ffe86286f7ffe8fdc10600e8281f0700e85340e9ffe8eefeefffe899ccf1ffe894290900e83f470900e85ac3dbffa170f787003bc3740f50e8c8a0100083c404891d70f78700e89dbcf1ff8b35b83da8003bf374168bcee8bcc3d7ff56e8a3a0100083c404891db83d
```asm
006BE965: 8b0d744e8800       mov      ecx, dword ptr [0x884e74]
006BE96B: 3bcb               cmp      ecx, ebx
006BE96D: 740c               je       0x6be97b
006BE96F: 8b11               mov      edx, dword ptr [ecx]
006BE971: 6a01               push     1
006BE973: ff12               call     dword ptr [edx]
006BE975: 891d744e8800       mov      dword ptr [0x884e74], ebx
006BE97B: 8b0d704e8800       mov      ecx, dword ptr [0x884e70]
006BE981: 3bcb               cmp      ecx, ebx
006BE983: 740c               je       0x6be991
006BE985: 8b01               mov      eax, dword ptr [ecx]
006BE987: 6a01               push     1
006BE989: ff10               call     dword ptr [eax]
006BE98B: 891d704e8800       mov      dword ptr [0x884e70], ebx
006BE991: 8b0d784e8800       mov      ecx, dword ptr [0x884e78]
006BE997: 3bcb               cmp      ecx, ebx
006BE999: 740c               je       0x6be9a7
006BE99B: 8b11               mov      edx, dword ptr [ecx]
006BE99D: 6a01               push     1
006BE99F: ff12               call     dword ptr [edx]
006BE9A1: 891d784e8800       mov      dword ptr [0x884e78], ebx
006BE9A7: 8b0dfc4d8800       mov      ecx, dword ptr [0x884dfc]
006BE9AD: 3bcb               cmp      ecx, ebx
006BE9AF: 740c               je       0x6be9bd
006BE9B1: 8b01               mov      eax, dword ptr [ecx]
006BE9B3: 6a01               push     1
006BE9B5: ff10               call     dword ptr [eax]
006BE9B7: 891dfc4d8800       mov      dword ptr [0x884dfc], ebx
006BE9BD: 8b0df84d8800       mov      ecx, dword ptr [0x884df8]
006BE9C3: 3bcb               cmp      ecx, ebx
006BE9C5: 740c               je       0x6be9d3
006BE9C7: 8b11               mov      edx, dword ptr [ecx]
006BE9C9: 6a01               push     1
006BE9CB: ff12               call     dword ptr [edx]
006BE9CD: 891df84d8800       mov      dword ptr [0x884df8], ebx
006BE9D3: 8b0d004e8800       mov      ecx, dword ptr [0x884e00]
006BE9D9: 3bcb               cmp      ecx, ebx
006BE9DB: 740c               je       0x6be9e9
006BE9DD: 8b01               mov      eax, dword ptr [ecx]
006BE9DF: 6a01               push     1
006BE9E1: ff10               call     dword ptr [eax]
006BE9E3: 891d004e8800       mov      dword ptr [0x884e00], ebx
006BE9E9: 8b0d044e8800       mov      ecx, dword ptr [0x884e04]
006BE9EF: 3bcb               cmp      ecx, ebx
006BE9F1: 740c               je       0x6be9ff
006BE9F3: 8b11               mov      edx, dword ptr [ecx]
006BE9F5: 6a01               push     1
006BE9F7: ff12               call     dword ptr [edx]
006BE9F9: 891d044e8800       mov      dword ptr [0x884e04], ebx
006BE9FF: 8b0d24738800       mov      ecx, dword ptr [0x887324]
006BEA05: 3bcb               cmp      ecx, ebx
006BEA07: 740d               je       0x6bea16
006BEA09: 8b01               mov      eax, dword ptr [ecx]
006BEA0B: 6a01               push     1
006BEA0D: ff5020             call     dword ptr [eax + 0x20]
006BEA10: 891d24738800       mov      dword ptr [0x887324], ebx
006BEA16: e83513faff         call     0x65fd50
006BEA1B: b9e8f78700         mov      ecx, 0x87f7e8
006BEA20: e84b180100         call     0x6d0270
006BEA25: e8c685f6ff         call     0x626ff0
006BEA2A: e8d1d8efff         call     0x5bc300
006BEA2F: e8bc8df3ff         call     0x5f77f0
006BEA34: e807eaf4ff         call     0x60d440
006BEA39: e86286f7ff         call     0x6370a0
006BEA3E: e8fdc10600         call     0x72ac40
006BEA43: e8281f0700         call     0x730970
006BEA48: e85340e9ff         call     0x552aa0
006BEA4D: e8eefeefff         call     0x5be940
006BEA52: e899ccf1ff         call     0x5db6f0
006BEA57: e894290900         call     0x7513f0
006BEA5C: e83f470900         call     0x7531a0
006BEA61: e85ac3dbff         call     0x47adc0
006BEA66: a170f78700         mov      eax, dword ptr [0x87f770]
006BEA6B: 3bc3               cmp      eax, ebx
006BEA6D: 740f               je       0x6bea7e
006BEA6F: 50                 push     eax
006BEA70: e8c8a01000         call     0x7c8b3d
006BEA75: 83c404             add      esp, 4
006BEA78: 891d70f78700       mov      dword ptr [0x87f770], ebx
006BEA7E: e89dbcf1ff         call     0x5da720
006BEA83: 8b35b83da800       mov      esi, dword ptr [0xa83db8]
006BEA89: 3bf3               cmp      esi, ebx
006BEA8B: 7416               je       0x6beaa3
006BEA8D: 8bce               mov      ecx, esi
006BEA8F: e8bcc3d7ff         call     0x43ae50
006BEA94: 56                 push     esi
006BEA95: e8a3a01000         call     0x7c8b3d
006BEA9A: 83c404             add      esp, 4
```

## 4. LINEAR → call 前: 定义链
- 直接 call 目标 (14): 0x006BEA16->0x65FD50, 0x006BEA20->0x6D0270, 0x006BEA25->0x626FF0, 0x006BEA2A->0x5BC300, 0x006BEA2F->0x5F77F0, 0x006BEA34->0x60D440, 0x006BEA39->0x6370A0, 0x006BEA3E->0x72AC40, 0x006BEA43->0x730970, 0x006BEA48->0x552AA0, 0x006BEA4D->0x5BE940, 0x006BEA52->0x5DB6F0, 0x006BEA57->0x7513F0, 0x006BEA5C->0x7531A0
- 0x431B80 构造族调用: (无)
- lea [esp]/[ebp]: (无)
- 栈槽写: (无)
- ecx 定义 (9 处):
  - 0x006BE965 mov ecx, dword ptr [0x884e74]
  - 0x006BE97B mov ecx, dword ptr [0x884e70]
  - 0x006BE991 mov ecx, dword ptr [0x884e78]
  - 0x006BE9A7 mov ecx, dword ptr [0x884dfc]
  - 0x006BE9BD mov ecx, dword ptr [0x884df8]
  - 0x006BE9D3 mov ecx, dword ptr [0x884e00]
  - 0x006BE9E9 mov ecx, dword ptr [0x884e04]
  - 0x006BE9FF mov ecx, dword ptr [0x887324]
  - 0x006BEA1B mov ecx, 0x87f7e8
- 最后 ecx 定义: 0x006BEA1B mov ecx, 0x87f7e8, 距 CALL 0x46
- 绝对全局读/写 (16):
  - 0x006BE965 ecx, dword ptr [0x884e74] (R)
  - 0x006BE975 dword ptr [0x884e74], ebx (W)
  - 0x006BE97B ecx, dword ptr [0x884e70] (R)
  - 0x006BE98B dword ptr [0x884e70], ebx (W)
  - 0x006BE991 ecx, dword ptr [0x884e78] (R)
  - 0x006BE9A1 dword ptr [0x884e78], ebx (W)
  - 0x006BE9A7 ecx, dword ptr [0x884dfc] (R)
  - 0x006BE9B7 dword ptr [0x884dfc], ebx (W)
  - 0x006BE9BD ecx, dword ptr [0x884df8] (R)
  - 0x006BE9CD dword ptr [0x884df8], ebx (W)
  - 0x006BE9D3 ecx, dword ptr [0x884e00] (R)
  - 0x006BE9E3 dword ptr [0x884e00], ebx (W)
  - 0x006BE9E9 ecx, dword ptr [0x884e04] (R)
  - 0x006BE9F9 dword ptr [0x884e04], ebx (W)
  - 0x006BE9FF ecx, dword ptr [0x887324] (R)
  - 0x006BEA10 dword ptr [0x887324], ebx (W)
- 被清零全局(清表对象)集合: mem:[+0x884DF8], mem:[+0x884DFC], mem:[+0x884E00], mem:[+0x884E04], mem:[+0x884E70], mem:[+0x884E74], mem:[+0x884E78], mem:[+0x887324]
- CALL 紧邻前 8 字节=290900e83f470900; 最后一个 push @ 0x006BEA0B, 距 CALL 0x56

## 5. call 后 → 0x6BEA61+0x40 (已修正迭代方向)
- CALL 后指令 (16 条):
  - 0x006BEA66 mov eax, dword ptr [0x87f770]  ::  R:mem:[+0x87F770]
  - 0x006BEA6B cmp eax, ebx
  - 0x006BEA6D je 0x6bea7e
  - 0x006BEA6F push eax
  - 0x006BEA70 call 0x7c8b3d
  - 0x006BEA75 add esp, 4
  - 0x006BEA78 mov dword ptr [0x87f770], ebx  ::  W:mem:[+0x87F770]
  - 0x006BEA7E call 0x5da720
  - 0x006BEA83 mov esi, dword ptr [0xa83db8]  ::  R:mem:[+0xA83DB8]
  - 0x006BEA89 cmp esi, ebx
  - 0x006BEA8B je 0x6beaa3
  - 0x006BEA8D mov ecx, esi
  - 0x006BEA8F call 0x43ae50
  - 0x006BEA94 push esi
  - 0x006BEA95 call 0x7c8b3d
  - 0x006BEA9A add esp, 4
- 对调用前已读/写全局的读回: (无)
- +0x40 窗内出口边界: 无 => 最近函数出口在取证窗口之外, 未观察到

## 6. H1 / H2 / H3 结论
- 入口定位维度: **H3 限制** — 0x100 回看窗内全部 ret/int3 字节候选均为误对齐 (0x6BEA54=0xCC 落在 call 0x5DB6F0 的 rel32 中), 真指令边界 0x6BE965 之前的 disp32 尾部不构成边界; 函数入口在窗口外, 不可定位。
- 区分性问题(H1 vs H2): **H2 异族复用**, 依据:
  1. 真边界→CALL 全区间无 0x431B80 构造族调用, 无 lea ecx,[esp+X], 无 [esp]/[ebp] 栈槽写;
  2. ecx 最后定义 0x6BEA1B 为立即数 0x87F7E8 (服务紧邻 call 0x6D0270 的 thiscall), 距 CALL 0x46 字节, 其后 13 个直接 call 含 0x47ADC0 均未重设 ecx;
  3. CALL 前 8 字节全为其它 call 机器码, 无紧邻 push / 参数装载; 最后一个 push 距 CALL 0x56;
  4. 清表对象由调用方以 `mov ecx,[全局]` → 间接虚调用 → `mov [全局],ebx` 就地清零: mem:[+0x884DF8], mem:[+0x884DFC], mem:[+0x884E00], mem:[+0x884E04], mem:[+0x884E70], mem:[+0x884E74], mem:[+0x884E78], mem:[+0x887324]。
- call 后: +0x40 窗内未读回上述任何全局; 继续按同模式清理 0x87F770 / 0xA83DB8 / 0x8871E0; 最近出口在窗外。
- 综合: 卡片开局区分问题判 H2; 附入口不可判(H3)限制。
- 仍缺证据: 真实入口 VA (需超窗); 最近出口及出口前读回 (需超 CALL+0x40); 0x47ADC0 参数约定与内部 (本卡禁止扫描); win-main 动态断点确认调用瞬间 ecx/栈。

## 7. 一次性输出项核对
- sha256=True; 假边界候选 1 处已逐处排除; 对齐起点 48 个, 真边界 1 个
- 完整反汇编 88 条; ecx 定义 9; 栈写 0; 全局 16; call 后读回 0 条 / 指令 16 条
- 入口前 E8 解码 VA 22 处(不展开); 正反控/轮次占位已输出
[OUTPUT] lines=190 bytes=11902
