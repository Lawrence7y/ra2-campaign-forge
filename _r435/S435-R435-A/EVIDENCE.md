# S435-R435-A 0x4A837F 完整函数入口与参数来源静态取证

## 元信息
- 任务编号: S435-R435-A；角色 executor；家族 hy4；provider magpie-anthropic；model work/cn:hy4flash-free
- EXE: `/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe`
- EXE sha256: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`（期望 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`）→ PASS
- VA→raw: `VA-0x400000`；取证窗口 `0x4A827F`..`0x4A83BF`（call 前 `0x100` + call 后 `0x40`，共 `0x140` 字节）
- 轮次: 实际 `TBD_MAIN_FILL` / 预算 80；OVERTIME: `TBD_MAIN_FILL`

## 正反控制（同一次运行输出）
- 正控: `0x4A837F` = `e83c27fdff`，`E8 rel32=-186564` → 目标 `0x47AAC0`（期望 `0x47AAC0`）→ **PASS**
- 反控: `0x4A8380` = `3c27fdff8b`，首字节 `3C` ≠ `E8`，不解析为到 `0x47AAC0` 的调用 → **PASS**

## 1. 函数入口定位
- 回看窗口 `0x4A827F`..`0x4A837F` 内 `ret/int3`（`C3/C2/CB/CA/CC`）逐字节候选: **无**。
- 因此在本卡允许的 0x100 回看范围内不存在 ret/int3 边界，**无法用边界法确定真实函数入口**（H3 边界限定）。
- 回退策略: 在窗口内试偏移 0..31，capstone lite 解码要求命中 `0x4A837F`，并用指令合理性评分（惩罚 `add byte ptr [eax],al` / `inc esp` / 巨大位移，奖励 `mov [esp+X],...`）选最佳对齐。评分前 6: 偏移 1@`0x4A8280` p=-6 first=mov, 偏移 2@`0x4A8281` p=-4 first=pop, 偏移 3@`0x4A8282` p=-4 first=and, 偏移 5@`0x4A8284` p=-4 first=mov, 偏移 13@`0x4A828C` p=-2 first=je, 偏移 19@`0x4A8292` p=-2 first=test。
- 选定**对齐分析起点 `0x4A8280`**（偏移 `0x1`，评分 -6；不是已证实的函数入口，真实入口在本卡允许窗口之前）。从该点线性反汇编到 `0x4A83BF` 连续无坏指令并命中调用点。
- 起点对齐对比: 从 `0x4A827F` 起解码首条为 `dec byte ptr [ecx-0x38ebdba4]` + `inc esp` + 两次 `add byte ptr [eax],al`（典型错位伪指令）；从 `0x{entry:X}` 起首两条为 `dword ptr [esp + 0x14], ebx`, `dword ptr [esp + 0x10], 0`，与本函数后续栈槽用法一致。

## 2. 对齐起点到 `0x4A837F+0x40` 完整反汇编（detail=True）

```asm
0x004A8280  895c2414             mov      dword ptr [esp + 0x14], ebx
0x004A8284  c744241000000000     mov      dword ptr [esp + 0x10], 0
0x004A828C  0f8427010000         je       0x4a83b9
0x004A8292  85ff                 test     edi, edi
0x004A8294  7c05                 jl       0x4a829b
0x004A8296  bf02000000           mov      edi, 2
0x004A829B  8b3514e48900         mov      esi, dword ptr [0x89e414]
0x004A82A1  ba3c000000           mov      edx, 0x3c
0x004A82A6  8bce                 mov      ecx, esi
0x004A82A8  e823feffff           call     0x4a80d0
0x004A82AD  83f8ff               cmp      eax, -1
0x004A82B0  7e15                 jle      0x4a82c7
0x004A82B2  3bf8                 cmp      edi, eax
0x004A82B4  7405                 je       0x4a82bb
0x004A82B6  83ffff               cmp      edi, -1
0x004A82B9  750c                 jne      0x4a82c7
0x004A82BB  85f6                 test     esi, esi
0x004A82BD  89742410             mov      dword ptr [esp + 0x10], esi
0x004A82C1  0f85c1000000         jne      0x4a8388
0x004A82C7  8b0d18e48900         mov      ecx, dword ptr [0x89e418]
0x004A82CD  85c9                 test     ecx, ecx
0x004A82CF  7428                 je       0x4a82f9
0x004A82D1  3b0d14e48900         cmp      ecx, dword ptr [0x89e414]
0x004A82D7  7420                 je       0x4a82f9
0x004A82D9  ba58020000           mov      edx, 0x258
0x004A82DE  e8edfdffff           call     0x4a80d0
0x004A82E3  83f8ff               cmp      eax, -1
0x004A82E6  7e11                 jle      0x4a82f9
0x004A82E8  3bf8                 cmp      edi, eax
0x004A82EA  0f8498000000         je       0x4a8388
0x004A82F0  83ffff               cmp      edi, -1
0x004A82F3  0f84c0000000         je       0x4a83b9
0x004A82F9  bd78000000           mov      ebp, 0x78
0x004A82FE  8b0d50e9a800         mov      ecx, dword ptr [0xa8e950]
0x004A8304  33db                 xor      ebx, ebx
0x004A8306  85c9                 test     ecx, ecx
0x004A8308  7e53                 jle      0x4a835d
0x004A830A  85c9                 test     ecx, ecx
0x004A830C  741f                 je       0x4a832d
0x004A830E  a154e9a800           mov      eax, dword ptr [0xa8e954]
0x004A8313  3bc1                 cmp      eax, ecx
0x004A8315  7507                 jne      0x4a831e
0x004A8317  33c0                 xor      eax, eax
0x004A8319  a354e9a800           mov      dword ptr [0xa8e954], eax
0x004A831E  8b3485e8e8a800       mov      esi, dword ptr [eax*4 + 0xa8e8e8]
0x004A8325  40                   inc      eax
0x004A8326  a354e9a800           mov      dword ptr [0xa8e954], eax
0x004A832B  eb03                 jmp      0x4a8330
0x004A832D  83ceff               or       esi, 0xffffffff
0x004A8330  8bd5                 mov      edx, ebp
0x004A8332  8bce                 mov      ecx, esi
0x004A8334  e897fdffff           call     0x4a80d0
0x004A8339  83f8ff               cmp      eax, -1
0x004A833C  7e0e                 jle      0x4a834c
0x004A833E  3bf8                 cmp      edi, eax
0x004A8340  7417                 je       0x4a8359
0x004A8342  83ffff               cmp      edi, -1
0x004A8345  7412                 je       0x4a8359
0x004A8347  83fffe               cmp      edi, -2
0x004A834A  740d                 je       0x4a8359
0x004A834C  8b0d50e9a800         mov      ecx, dword ptr [0xa8e950]
0x004A8352  43                   inc      ebx
0x004A8353  3bd9                 cmp      ebx, ecx
0x004A8355  7cb3                 jl       0x4a830a
0x004A8357  eb04                 jmp      0x4a835d
0x004A8359  89742410             mov      dword ptr [esp + 0x10], esi
0x004A835D  8b4c2410             mov      ecx, dword ptr [esp + 0x10]
0x004A8361  85c9                 test     ecx, ecx
0x004A8363  7f15                 jg       0x4a837a
0x004A8365  8b4c2414             mov      ecx, dword ptr [esp + 0x14]
0x004A8369  57                   push     edi
0x004A836A  8b01                 mov      eax, dword ptr [ecx]
0x004A836C  ff5004               call     dword ptr [eax + 4]
0x004A836F  84c0                 test     al, al
0x004A8371  743a                 je       0x4a83ad
0x004A8373  bd2c010000           mov      ebp, 0x12c
0x004A8378  eb84                 jmp      0x4a82fe
0x004A837A  e8212afdff           call     0x47ada0
0x004A837F  e83c27fdff           call     0x47aac0
0x004A8384  8b5c2414             mov      ebx, dword ptr [esp + 0x14]
0x004A8388  83ffff               cmp      edi, -1
0x004A838B  7e2c                 jle      0x4a83b9
0x004A838D  393db0ff8100         cmp      dword ptr [0x81ffb0], edi
0x004A8393  7424                 je       0x4a83b9
0x004A8395  893db0ff8100         mov      dword ptr [0x81ffb0], edi
0x004A839B  8b13                 mov      edx, dword ptr [ebx]
0x004A839D  57                   push     edi
0x004A839E  8bcb                 mov      ecx, ebx
0x004A83A0  ff5208               call     dword ptr [edx + 8]
0x004A83A3  5f                   pop      edi
0x004A83A4  5e                   pop      esi
0x004A83A5  5d                   pop      ebp
0x004A83A6  5b                   pop      ebx
0x004A83A7  83c408               add      esp, 8
0x004A83AA  c20400               ret      4
0x004A83AD  5f                   pop      edi
0x004A83AE  5e                   pop      esi
0x004A83AF  5d                   pop      ebp
0x004A83B0  32c0                 xor      al, al
0x004A83B2  5b                   pop      ebx
0x004A83B3  83c408               add      esp, 8
0x004A83B6  c20400               ret      4
0x004A83B9  5f                   pop      edi
0x004A83BA  5e                   pop      esi
0x004A83BB  5d                   pop      ebp
0x004A83BC  b001                 mov      al, 1
0x004A83BE  5b                   pop      ebx
```

## 3. 从对齐起点到调用点：ecx / [esp+X] / 全局读 定义链
- 写 `[esp+0x10]`: `0x4A8284` 0x004A8284  c744241000000000     mov      dword ptr [esp + 0x10], 0, `0x4A82BD` 0x004A82BD  89742410             mov      dword ptr [esp + 0x10], esi, `0x4A8359` 0x004A8359  89742410             mov      dword ptr [esp + 0x10], esi
- 写 `[esp+0x14]`: `0x4A8280` 0x004A8280  895c2414             mov      dword ptr [esp + 0x14], ebx
- `esi` 定义点: `0x4A829B` 0x004A829B  8b3514e48900         mov      esi, dword ptr [0x89e414], `0x4A831E` 0x004A831E  8b3485e8e8a800       mov      esi, dword ptr [eax*4 + 0xa8e8e8]
- `ecx` 定义点: `0x4A82A6` 0x004A82A6  8bce                 mov      ecx, esi, `0x4A82C7` 0x004A82C7  8b0d18e48900         mov      ecx, dword ptr [0x89e418], `0x4A82FE` 0x004A82FE  8b0d50e9a800         mov      ecx, dword ptr [0xa8e950], `0x4A8332` 0x004A8332  8bce                 mov      ecx, esi, `0x4A834C` 0x004A834C  8b0d50e9a800         mov      ecx, dword ptr [0xa8e950], `0x4A835D` 0x004A835D  8b4c2410             mov      ecx, dword ptr [esp + 0x10], `0x4A8365` 0x004A8365  8b4c2414             mov      ecx, dword ptr [esp + 0x14]
- 全局读/写（无 base/index 的内存操作数）: `0x4A829B` 0x004A829B  8b3514e48900         mov      esi, dword ptr [0x89e414], `0x4A82C7` 0x004A82C7  8b0d18e48900         mov      ecx, dword ptr [0x89e418], `0x4A82D1` 0x004A82D1  3b0d14e48900         cmp      ecx, dword ptr [0x89e414], `0x4A82FE` 0x004A82FE  8b0d50e9a800         mov      ecx, dword ptr [0xa8e950], `0x4A830E` 0x004A830E  a154e9a800           mov      eax, dword ptr [0xa8e954], `0x4A8319` 0x004A8319  a354e9a800           mov      dword ptr [0xa8e954], eax, `0x4A8326` 0x004A8326  a354e9a800           mov      dword ptr [0xa8e954], eax, `0x4A834C` 0x004A834C  8b0d50e9a800         mov      ecx, dword ptr [0xa8e950]
- `0x431b80` 构造族调用: **无**
- 关键链路（调用点 `0x4A837F` 的 `this` 来源）:
  - `0x4A8280` `mov [esp+0x14],ebx`（保存 callee-saved 寄存器）、`0x4A8284` `mov dword [esp+0x10],0`（栈槽清零）；
  - `0x4A829B` `mov esi,[0x89e414]` → 全局读得到对象指针；
  - `0x4A82BD` / `0x4A8359` `mov [esp+0x10],esi` → 对象写入栈槽 `[esp+0x10]`；
  - `0x4A831E` 另有 `mov esi,[eax*4+0xa8e8e8]`（索引来自全局 `[0xa8e954]`）→ 亦为全局数组来源；
  - `0x4A835D` `mov ecx,[esp+0x10]`；`0x4A8361` `test ecx,ecx`；`0x4A8363` `jg 0x4A837A`；
  - `0x4A837A` `call 0x47ada0` 紧接 `0x4A837F` `call 0x47aac0`，两者之间无 `mov ecx/寄存器` 改写 this，故 `0x4A837F` 的 `ecx` 是栈槽 `[esp+0x10]` 载入值（若 `0x47ada0` 内部不改 ecx）；
  - 未见 `lea ecx,[esp+X]` 紧接 `call 0x431b80`，也未见 `mov [esp+X],eax` 形式的构造返回值传播。

## 4. 调用后到最近出口：同一对象读写
- `0x4A837F` 之后重新读取 `[esp+0x10]` 的指令: **无**
- `0x4A8384` `mov ebx,[esp+0x14]` 读取的是**另一栈槽 `[esp+0x14]`**（`0x4A8280` 保存的原 ebx），随后 `0x4A839B` `mov edx,[ebx]` / `0x4A839E` `mov ecx,ebx` / `0x4A83A0` `call [edx+8]` 使用该对象。该栈槽不是传入 `0x47AAC0` 的 `[esp+0x10]`。
- 最近出口: `0x4A83AA` `ret 4`；另两个出口 `0x4A83B6` / `0x4A83BE` 后的 `ret 4` 在 +0x40 边界外。
- 结论: 在 call 后 `0x40` 窗口内**未见对传入 `0x47AAC0` 的同一对象 `[esp+0x10]` 的再次读写**。

## 5. 调用点清单与入口前调用者
- 对齐起点到调用点区间内、按指令边界识别的 `call`: `0x4A82A8`→`0x4A80D0`, `0x4A82DE`→`0x4A80D0`, `0x4A8334`→`0x4A80D0`, `0x4A836C`→间接, `0x4A837A`→`0x47ADA0`, `0x4A837F`→`0x47AAC0`, `0x4A83A0`→间接
- 对齐起点之前的 E8 调用者（仅列 VA，不展开）: **无**
- 说明: 原始字节扫描曾把 `0x4A8321`（`E8` 出现在 `mov esi,[eax*4+...]` 操作数中）等误报为调用点，本版按 capstone 指令边界纠正。

## 6. H1/H2/H3 判定
- **H1 同族回收: 不支持**。入口到调用点 `call 0x431b80` 次数 = **0**；无 `lea ecx,[esp+X]` 紧接构造族，也无 `mov [esp+X],eax` 构造返回值传播。
- **H2 异族复用: 支持**。`ecx` 来自栈槽 `[esp+0x10]`，该栈槽由全局读 `[0x89e414]` / 全局数组 `[eax*4+0xa8e8e8]` 的 `esi` 写入；调用后 `0x40` 内未再读写同一 `[esp+0x10]` 对象。
- **H3 静态不可判: 部分保留**。真实函数入口在允许回看窗口之前，未能用 ret/int3 边界证实；`0x4A837A` 的 `call 0x47ada0` 可能改写 `ecx`（本卡不进入该函数内部），因此 `ecx` 传递链在这一点上有静态不确定性。
- 仍缺证据: 真实函数入口（需放宽回看窗口，超出本卡范围）、`0x47ada0` 对 `ecx` 的影响、运行期对象身份与生命周期、`0x431b80` 内部行为。

_FINAL_VERDICT: H2（主）/ H3（入口与 ecx 跨调用保留的边界限定）_
_轮次/OVERTIME 由主会话回填_
