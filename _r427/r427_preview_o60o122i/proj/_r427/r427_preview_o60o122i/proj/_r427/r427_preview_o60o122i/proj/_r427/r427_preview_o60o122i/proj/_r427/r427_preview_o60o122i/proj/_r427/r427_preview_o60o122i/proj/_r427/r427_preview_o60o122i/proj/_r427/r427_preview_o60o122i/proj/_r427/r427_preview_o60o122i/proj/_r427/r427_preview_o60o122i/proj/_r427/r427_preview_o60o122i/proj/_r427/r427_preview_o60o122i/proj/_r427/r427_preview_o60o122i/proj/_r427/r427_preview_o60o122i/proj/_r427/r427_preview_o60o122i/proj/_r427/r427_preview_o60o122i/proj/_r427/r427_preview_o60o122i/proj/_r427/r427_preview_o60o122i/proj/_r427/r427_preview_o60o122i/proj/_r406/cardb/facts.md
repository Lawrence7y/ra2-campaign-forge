# R406 Card B · 0x7208e1 [ebp] 对象类型 / 0x7208cc esi 索引语义 · 静态字节实证

## 裁决（可复算）
- **五选一主裁决：H2** —— 窗口内无虚调用/this 使用，ebp 仅作二级指针容器使用
- esi 索引语义独立结论：**H3** —— esi 最后写入为 imul/shl/lea 缩放（元素索引×大小）
- 说明：卡片 H1/H2 与 H3/H4 是两个正交问题；主裁决按标题首问（对象类型）给出，H4 为并行子结论，与 H2 不互斥。

## 最关键地址+hex证据
- `0x7208c1` ebp 装载 → hex `8b6f18`（`mov ebp, dword ptr [edi + 0x18]`）
- `0x7208cc` ebp 加 esi → hex `03ee`（`add ebp, esi`）
- `0x7208e1` edx 装载 → hex `8b5500`（`mov edx, dword ptr [ebp]`）
- `0x7208ec` float 写入 → hex `d99a84020000`（`fstp dword ptr [edx + 0x284]`）
- esi 最后写入 `0x720833` hex `8d349d00000000`（`lea esi, [ebx*4]`）→ 直接决定 H3/H4
- edi 最后写入 `0x7207ff` hex `8bf9`（`mov edi, ecx`）→ [edi+0x18] 基址来源
- edx 使用点 `0x7208c4` hex `8b542410`（`mov edx, dword ptr [esp + 0x10]`）
- 同函数前段 `0x72086e` hex `8b6f18`（`mov ebp, dword ptr [edi + 0x18]`）与 `0x72087e` hex `8b4d00`（`mov ecx, dword ptr [ebp]`）：`[edi+0x18]+esi` 得到的 ebp 被解引用到 ecx 用作字节写入基址，非虚调用

## 窗口反汇编（0x7208c1..0x7208ec，边界起点 0x7207f0）
- `0x7208c1` `8b6f18`  mov ebp, dword ptr [edi + 0x18]
- `0x7208c4` `8b542410`  mov edx, dword ptr [esp + 0x10]
- `0x7208c8` `8d4c2418`  lea ecx, [esp + 0x18]
- `0x7208cc` `03ee`  add ebp, esi
- `0x7208ce` `e88d7cceff`  call 0x408560
- `0x7208d3` `6a00`  push 0
- `0x7208d5` `68e8030000`  push 0x3e8
- `0x7208da` `52`  push edx
- `0x7208db` `50`  push eax
- `0x7208dc` `e89f8a0a00`  call 0x7c9380
- `0x7208e1` `8b5500`  mov edx, dword ptr [ebp]
- `0x7208e4` `89442414`  mov dword ptr [esp + 0x14], eax
- `0x7208e8` `db442414`  fild dword ptr [esp + 0x14]
- `0x7208ec` `d99a84020000`  fstp dword ptr [edx + 0x284]

## 判别证据
- 虚调用判据（mov eax,[ebp] + call [eax+imm]）：False；ebp 作 this 传入（push ebp + call）：False
- 窗口内 [ebp] 引用：[{"addr": "0x7208c1", "bytes": "8b6f18", "ins": "mov ebp, dword ptr [edi + 0x18]"}, {"addr": "0x7208e1", "bytes": "8b5500", "ins": "mov edx, dword ptr [ebp]"}]
- 窗口内 edx 引用：[{"addr": "0x7208c4", "bytes": "8b542410", "ins": "mov edx, dword ptr [esp + 0x10]", "regs_w": [], "regs_r": []}, {"addr": "0x7208e1", "bytes": "8b5500", "ins": "mov edx, dword ptr [ebp]", "regs_w": [], "regs_r": []}]
- esi 在 0x7208cc 之前最后 8 次写入（倒序末条即最后一次）：[{"addr": "0x720833", "bytes": "8d349d00000000", "ins": "lea esi, [ebx*4]", "regs_w": ["esi"]}]
- edi 在 0x7208c1 之前最后 8 次写入（倒序末条即最后一次）：[{"addr": "0x7207ff", "bytes": "8bf9", "ins": "mov edi, ecx", "regs_w": ["edi"]}]
- esi 缩放指令（imul/shl/lea）：[{"addr": "0x720833", "bytes": "8d349d00000000", "ins": "lea esi, [ebx*4]", "regs_w": ["esi"]}]
- `.text` 中 `8b 55 00` 原始字节命中：710 处；逐条 detail 复核确认为 `mov edx,[ebp]`：710 处

## 正控 / 反控
- 正控：{"0x7208c1": {"expect_prefix": "8b6f18", "actual": "8b6f18", "ok": true}, "0x7208cc": {"expect_prefix": "03ee", "actual": "03ee", "ok": true}, "0x7208e1": {"expect_prefix": "8b5500", "actual": "8b5500", "ok": true}, "0x7208ec": {"expect_prefix": "d99a84", "actual": "d99a84", "ok": true}}
- 反控 0x7208e2：raw `550089442414db44` → 解码 [{"addr": "0x7208e2", "bytes": "55", "mnemonic": "push", "op_str": "ebp"}, {"addr": "0x7208e3", "bytes": "0089442414db", "mnemonic": "add", "op_str": "byte ptr [ecx - 0x24ebdbbc], cl"}, {"addr": "0x7208e9", "bytes": "44", "mnemonic": "inc", "op_str": "esp"}]；是否为 mov edx,[ebp]：**False**

## 锚点与对齐
- 0x72089b 锚点：{"addr": "0x72089b", "bytes": "e8007dceff", "mnemonic": "call", "op_str": "0x4085a0"}（raw `e8007dceff`）
- 使 0x7208c1/0x7208cc/0x7208e1/0x7208ec 全部落在指令边界的起始：window `0x7207f0` / esi-search `0x7207f0`

## 已排除解释
H1（虚调用/this 传递）；H4（esi 为字节偏移）

## 仍缺证据
- 静态取证无法证明运行期对象具体类型名；symbols.json 对相关地址命中：{"0x4085a0": "NO_SYMBOL_ENTRY", "0x7208c1": "NO_SYMBOL_ENTRY", "0x7208cc": "NO_SYMBOL_ENTRY", "0x7208e1": "NO_SYMBOL_ENTRY", "0x7208ec": "NO_SYMBOL_ENTRY", "0x7207f0": "NO_SYMBOL_ENTRY"}。故仅写"静态槽目标函数地址"，不猜测类型名。
- [edi+0x18] 所指数组的基址（0x720830 `8b4718` 从 `this` 装载）与步长（0x720833 `8d349d00000000` → `lea esi,[ebx*4]`，4 字节/元素）已实证；元素数量上限 (`0x720821` `[edi+0x24]` 的循环计数语义) 属推断，本卡片不将其作为裁决依据。
- 候选函数起点 `0x7207f0` 为 `ret + padding` 启发式结果，未获符号确认。

## 复算
```bash
python3 /home/t628/projects/ra2-campaign-forge/_r406/cardb/forensic_b.py
```
PE sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`；.text raw sha256 `c0368a179f6e1a0f85bf94ebeb3a3e62efc8b1a2000abe164e5e1c61714eb738`。
