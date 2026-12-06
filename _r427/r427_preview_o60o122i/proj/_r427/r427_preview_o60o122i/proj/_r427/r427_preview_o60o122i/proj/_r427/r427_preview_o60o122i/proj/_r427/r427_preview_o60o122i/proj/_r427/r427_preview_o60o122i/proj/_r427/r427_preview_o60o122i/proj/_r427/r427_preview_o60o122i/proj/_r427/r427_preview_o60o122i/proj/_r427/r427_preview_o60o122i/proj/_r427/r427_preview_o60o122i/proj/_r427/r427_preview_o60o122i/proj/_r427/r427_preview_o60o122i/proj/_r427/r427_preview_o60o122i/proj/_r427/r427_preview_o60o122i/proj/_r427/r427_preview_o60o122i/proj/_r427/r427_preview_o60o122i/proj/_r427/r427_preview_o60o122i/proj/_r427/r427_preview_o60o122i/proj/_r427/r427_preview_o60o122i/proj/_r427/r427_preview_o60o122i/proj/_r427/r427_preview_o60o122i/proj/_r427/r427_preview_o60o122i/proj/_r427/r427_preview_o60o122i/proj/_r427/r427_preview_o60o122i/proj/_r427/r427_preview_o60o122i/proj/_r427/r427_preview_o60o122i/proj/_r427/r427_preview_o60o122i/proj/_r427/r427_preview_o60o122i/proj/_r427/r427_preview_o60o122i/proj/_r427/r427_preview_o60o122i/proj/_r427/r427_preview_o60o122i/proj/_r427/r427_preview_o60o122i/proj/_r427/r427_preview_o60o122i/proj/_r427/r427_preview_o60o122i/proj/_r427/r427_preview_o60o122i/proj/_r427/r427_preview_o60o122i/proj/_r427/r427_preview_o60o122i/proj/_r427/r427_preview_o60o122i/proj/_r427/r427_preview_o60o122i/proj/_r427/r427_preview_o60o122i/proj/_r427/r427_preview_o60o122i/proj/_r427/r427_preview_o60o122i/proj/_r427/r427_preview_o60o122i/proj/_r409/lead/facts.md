# R409 主会话独立复算与裁定

## 基线
- exe: `/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe`
- sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- imagebase `0x400000`；`.text` RVA `0x1000` / rawsize `0x3e0000`；`.data` RVA `0x412000` / rawsize `0x6c000` / virtualsize `0x367be4`
- 方法：`recompute.py`（disasm_lite 全段 + 小窗口 detail）、`recompute2.py`（字节签名 + detail 校验），输出本目录 `lead_recompute.json` / `lead_verify2.json`

## 任务 2348 / Card A 复算
- 目标 VA `0xa83d10` → RVA `0x683d10`，落在 `.data` virtualsize 内但超出 rawsize（`delta=0x271d10 > 0x6c000`）→ 加载期 BSS 零填充，初值 `0x00000000`。
- 字节签名 `b9 10 3d a8 00`（`mov ecx,0xa83d10`）在 `.text` 命中 **114**；注意 `disasm_lite` 按指令边界仅命中 1（0x406fc6），属口径差异，裁定采用字节锚点 114。
- 反控 `b9 11 3d a8 00`（0xa83d11）命中 **0**。
- 三处 `E8` 直接调用 `0x7207f0`：`0x4795cd`/`0x52c934`/`0x530d00`，逐字节复算一致；每处前最后 ecx 写分别是 `0x4795c8`/`0x52c92f`/`0x530cf4`，均为 `mov ecx,0xa83d10`。
- 字段侧：`0xa83d14`（+4）与 `0xa83d18`（+8）各有 7 处 `mov eax,ds:[addr]` 读；`0xa83d20`（+0x10）3 处、`0xa83d22`（+0x12）4 处 `mov byte ptr,al` 写；`0xa83d4c`（+0x3c）1 处 `mov dword,eax` 写。**未见**直接写 `[0xa83d10+0x18]` / `[0xa83d10+0x24]`。
- 裁定：采纳 H1（`.data` BSS 中全局容器对象本体，`mov ecx,0xa83d10` 传对象地址作 this）；H2（指针槽）由 BSS 初值为 0、无 `mov ecx,ds:[0xa83d10]` 排除；H3（只读表/代码常量）由可写 `.data` 节排除；H4 由节归属+字节锚点+调用点证据排除。仍需证据：`[edi+0x18]`/`[edi+0x24]` 的初始化写入点，静态字节扫描未覆盖，不在本轮猜测。

## 任务 2349 / Card B 复算
- 窗口 `0x408610..0x4087df` 共 464 字节 / 148 条指令，sha256 `320c5f19fe0e48da0dbfc5666b8519f9bf175f12e6676f1f363c8fff7a3a8577`。
- 更正卡片背景：`imul` 不在 `0x4087b6`，而在 `0x40879e  0f af c2  imul eax,edx`（32 位）与 `0x4087aa  0f af c1  imul eax,ecx`（32 位）。`0x4087b6  89 43 14` 是 `mov [ebx+0x14],eax`。`0x4087b6` 处正控 `imul_opcode=False` 成立。
- 因子链（复算逐条）：`0x40878e mov dx,[esi+2]`（16 位）→ `0x408792 mov [ebx+0xc],edx`；`0x408795 mov eax,[esi+8]`（32 位）→ `0x408798 mov [ebx+0x14],eax`；`0x40879b mov eax,[ebx+0x10]`；`0x40879e imul eax,edx`；`0x4087a1 mov ecx,[esi+4]`（32 位）→ `0x4087ad mov [ebx+8],ecx`；`0x4087aa imul eax,ecx`。
- `[ebx+4]` 写点只有 `0x408760` 写 1（tag=0x11）与 `0x40877b` 写 0（tag=1）；`0x4087b0 mov ecx,[ebx+4]`；`0x4087b3 cmp ecx,1` → `0x4087b9 je 0x4087c0`；`0x4087bb cmp ecx,2` → `0x4087be jne 0x4087c6`。窗口内 `[ebx+4]` 从未写 2。结论：tag=0x11（值 1）执行 `0x4087c0 sar eax,2`；tag=1（值 0）跳过。`0x4087c3 mov [ebx+0x14],eax` 是 sar 后的最终写。
- 窗口内 `mov [ebx+0x14],eax` 共 3 处：`0x408798`（先写 [esi+8]）、`0x4087b6`（乘积直写）、`0x4087c3`（sar 后写）。
- 裁定：采纳 H2 的字段关联部分（计算与 WAVEFORMATEX 字段直接相关），但更正其表达式：`[ebx+0x10] * word[esi+2] * dword[esi+4]`（`[esi+4]` 为 32 位读取），tag=0x11 路径再 `sar eax,2` → `(2*nChannels*nSamplesPerSec) >> 2`；tag=1 路径为 `(wBitsPerSample/8)*nChannels*nSamplesPerSec`，不 sar。H1 原始 `/4` 表述与 32 位宽度不符；H3（[ebx+4] 非条件源）由 cmp/je/jne 链排除；H4 排除。仍缺：窗口外 `[ebx+0x14]` 的上层消费点，不足以定名“帧数”或“字节数”。

## 自测
- 正控：`0x7207ff` 字节 `8bf9`（mov edi,ecx）；`0x40876a` 字节 `c7431002000000`；`0x408789` 字节 `894b10`。
- 反控：`0x7207f1` 字节 `74eca800` 与入口不同；`0xa83d11` 签名命中 0；`0x4087b7` 错位反汇编与 `0x4087b6` 明显不同。
- 未启动 gamemd.exe；未对整段 .text 开 detail=True；无孤儿进程。
