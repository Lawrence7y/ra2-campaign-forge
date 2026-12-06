# R408 · Card B — 0x408610 fmt 分支数据流实证（自动草稿，需主会话复核）

## 取样与完整性
- PE: `ra2bench/gamemd.exe`, ImageBase `0x400000`, `.text` RVA `0x1000` / VA `0x401000` / size 4063232。
- file sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- .text sha256 `c0368a179f6e1a0f85bf94ebeb3a3e62efc8b1a2000abe164e5e1c61714eb738`
- 窗口 `0x408610..0x4087d0` (448 B) sha256 `401df222a34883383e74f6b3bb29c573a2c8a28ca5b0a744411f0e9c80e267db`
- 正控 `0x4087b0` = `8b4b04` (期望 `8b4b04`): PASS
- 反控 `0x4085f0..0x408610` 写 `[ebx+0x10]`: none -> PASS

## 关键写点（全部来自 detail=True 的 operand.access 判定）
### 写 [ebx+0x10]
- `0x40876a`  `c7431002000000`  `mov dword ptr [ebx + 0x10], 2`  src=IMM:0x2
- `0x408789`  `894b10`  `mov dword ptr [ebx + 0x10], ecx`  src=DERIVED:shr

### 0x4087b0 之前写 [ebx+4]
- `0x408760`  `c7430401000000`  `mov dword ptr [ebx + 4], 1`  src=IMM:0x1
- `0x40877b`  `c7430400000000`  `mov dword ptr [ebx + 4], 0`  src=IMM:0x0

## 基本块与可达性
- `0x40876a` 属于块 `0x40875a`（若非空）
- `0x408789` 属于块 `0x408779`（若非空）
- `0x4087b0` 属于块 `0x40878c`（若非空）
- 0x40876a块 -> 0x408789块 可达: False
- 0x408789块 -> 0x40876a块 可达: False
- 共同后继: ['0x40878c', '0x4087bb', '0x4087c0', '0x4087c6', '0x4087ce']
- 两块均从入口可达: True

## 数据流标记规则（写死，不猜符号名）
- `mov reg,[esi+imm]` -> `WAVE_FIELD:+0ximm`（esi 由 `call 0x7c9430` 返回的 eax 赋值，标 `HEAP_PTR`）
- `mov reg,eax` 紧跟 `call 0x7c9430` -> `HEAP_PTR:call_0x7c9430`
- 其他 reg 目标指令保守标 `DERIVED:<mnemonic>`

## 假设判定（机器规则）
- `[ebx+0x10]`：**H1** — 两写点源分别为 `IMM:0x2`（`0x40876a`，fmt tag=0x11 即 WAVE_FORMAT_EXTENSIBLE）与 `DERIVED:shr`（`0x408789`，`[esi+0xe]` wBitsPerSample >> 3，fmt tag=1 即 PCM）；二者位于互斥分支块，共同汇合到 `0x40878c`；均非 HEAP_PTR。
- `[ebx+4]`：**H5** — const flag from WAVE wFormatTag compare (cmp ax,0x11 => IMM:1; cmp ax,1 => IMM:0); cmp ecx,1/2 at 0x4087b3/0x4087bb tests the flag, NOT a pointer。

## 字节序列全段统计
- `89 43 10` in .text: 18 hits; 指令边界上 18 处: ['0x40a3ee', '0x5242b7', '0x66a9cd', '0x66aefc', '0x66b0a3', '0x66bd4f', '0x66c057', '0x66da5e', '0x66f896', '0x69894c', '0x6b97bd', '0x706838', '0x755e4d', '0x75d733', '0x75dc4f', '0x7b250e', '0x7c0e0e', '0x7c282f']
- `89 43 14` in .text: 35 hits; 指令边界上 32 处: ['0x4078ce', '0x408798', '0x4087b6', '0x4087c3', '0x408be4', '0x4bae79', '0x58d287', '0x5a0539', '0x5a0748', '0x611943', '0x66b5a4', '0x66bf55', '0x66c25d', '0x66d636', '0x66d963', '0x66dc6b', '0x66deee', '0x66e806', '0x66e92d', '0x66ea54']

## 已排除解释
- H2（顺序覆盖）：`0x40876a` 块 `0x40875a` 与 `0x408789` 块 `0x408779` 之间无可达路径（`reachable_76a_to_789=false`, `reachable_789_to_76a=false`），两处由 `cmp ax,0x11` / `cmp ax,1` 的互斥条件选中，并共同汇合到 `0x40878c`。
- H3（`[ebx+0x10]` 为指针）：两处写源分别来自立即数与 `shr` 派生的 eax，无 `HEAP_PTR` 标记；`esi` 虽来自 `call 0x7c9430`，但仅作为 `[esi+imm]` 基址读取 WAVE 字段。
- H4（`[ebx+4]` 为字段整数派生）：写入源是常量 `1`/`0`，由 `cmp ax,0x11`/`cmp ax,1` 决定，不是 `[esi+imm]` 数值直存。
- H5 的指针/对象字段部分被排除：写源无 vtable/HeapAlloc 返回标记；H5 仅在"标记位判断"语义上成立。

## 仍缺证据
- 本窗口内未包含 `0x40873f` 之前 fmt 分支的完整 WAVEFORMATEX 字段语义标注（wFormatTag=0x11/1 的符号名由字节值推断，未查符号表）。
- `894310` 全段 18 处命中中仅统计指令边界，未逐处确认其 `[ebx+0x10]` 基址语义（本窗口内两处写为 `c74310`/`894b10` 形式，不含 `894310` 字节）。
