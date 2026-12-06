# R454 Card A 摘要 — 三调用点入参与结构字段初始化链

## 结论速览
- 三处直接调用 0x7CF7E8 的 E8 命中数=3，无遗漏；错锚 0x7CF7FB/0x7CF7E9/0x7CF800 的 E8 命中数均为 0。
- `0x7CF7FB: 2b710c sub esi,[ecx+0xC]` 中 `ecx=[ebp+8]`，由 callee 入口 `0x7CF7F1 8b4d08` 建立；
  即读取的是**调用者压栈的第 1 个实参对象**的 +0xC 字段，不是 push 前某条 `push ecx` 的固定寄存器值。
- 三调用点统一 cdecl 传参：`push A; push B; call`，callee ebp+8=B（对象），ebp+0xC=A（终点）。
- 三个所在函数对该对象的 +0xC 字段写者均为 0 条；调用前不存在支配写者。

| 调用点 | 所在函数 | 第1实参(→ecx)建立链 | +0xC写者 | 判定 |
|---|---|---|---|---|
| 0x7C9406 | 0x7C93E8..0x7C942F (cdecl, ret) | `call 0x7CF7BD` 返回 eax → `push eax` (0x7C9405) | 0 | **H2** 外部对象传入（派生对象） |
| 0x7D0FD8 | 0x7D0F45..0x7D1078 | `[ebp+8]` → `mov ebx,[ebp+8]` (0x7D0F49) → `push ebx` (0x7D0FD4) | 0 | **H2** 外部对象传入（本函数入参） |
| 0x7D101C | 0x7D0F45..0x7D1078 | 同上 → `push ebx` (0x7D1018) | 0 | **H2** 外部对象传入（本函数入参） |

## 区分依据
- **排除 H1**：A1 的 ecx 对象是 `call 0x7CF7BD` 的返回值（动态派生），A2/A3 的 ecx 对象是函数入参 `[ebp+8]`；
  两者都不是“本函数 push 前固定初始化的局部对象”。本函数内也没有任何 `mov [obj+0xC],...` 写指令。
- **排除 H3**：寄存器/栈参建立链完整——callee 入口取 `[ebp+8]`，调用者 push 序列字节级可核；+0xC 写者计数为 0 是穷举扫描结果，静态可判定。
- **成立 H2**：对象的 +0xC 值来自调用方（A1 的 0x7CF7BD 返回对象；A2/A3 的直接入参对象），本函数只读不写。

## 校验
- 样本 SHA256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476；
  .text SHA256=bf9d56aea20a9e52432bbc152e8ff08d334712955e2689455770b8333779908e
- 复算命令见 `cardA_evidence.txt` 第 6 节。
- 本轮只写 `_r454/cardA_evidence.txt` 与 `_r454/cardA_summary.md`，未改任何基线文件/FACT_INDEX。
