# R291 新增证据（第 291 轮二次收口 · 2026-12-02）

## 0 开局问题与判据

问题：R294 已证 0xa8b238 单例对象（LoadOptionsClass）+0x00 是 GameType；那么 INI 键 `[MultiPlayer] GameMode=` 的整数落在对象哪个偏移、由哪个类消费？

候选：
- E1：GameMode 整数经 0x5d5f30 解析为 MultiplayerGameMode*，存入单例 +0x04；+0x28 是元素字段。
- E2：GameMode 只作为 INI 参数使用，不落入单例对象。

判据：若 `push 0x83efd0("GameMode")`、`push 0x82642c("MultiPlayer")` 后紧接的 INI 整数读结果通过 `mov [ebp+4],eax` 写入单例 `this+0x04`（要求 `ebp=ecx=this` 且宿主属于 this 方法集），且 `0x5d5f30` 的 RTTI 为 `DynamicVectorClass<MultiplayerGameMode>`，则 E1 成立。

## 1 实测结论

1. **GameMode 字面量闭包 6 处**：0x697f31 / 0x698413 / 0x698fa6 / 0x6991b1 / 0x699822 / 0x69a62b；全部 `push 0x83efd0`，字节 `68 d0 ef 83 00`；反控 0x83efd1 / 0x83efcf 引用数 0。由 A 卡 #1092 独立取证，主会话复算一致。
2. **GameMode → +0x04 闭环成立**：宿主 0x6980c0 开头 `8b e9 mov ebp,ecx`（0x6980cc），0x698413/0x698418 压 `GameMode`/`MultiPlayer`，0x698422 `call 0x5276d0`（INI 整数读：0x69840b `push 1` 缺省值），0x698427 `mov ecx,eax`，0x698429 `call 0x5d5f30`（GameMode 整数 → MultiplayerGameMode*，失败回退 0x5d5e10 取 Items[0]），0x698430/0x69843a `89 45 04 mov [ebp+4],eax`。因 `ebp=this=0xa8b238`，`[ebp+4]` 就是单例对象 +0x04。复算确认 0x6980c0 属于 R294 的 27 个 this 方法集（由 `mov ecx,0xa8b238` 219 站点的邻域 call 推出）。
3. **A 卡订正**：A_REPORT 第 4 节把 `mov [ebp+4],eax` 说成「写入栈上临时变量」是**表述错误**，实际 `[ebp+4]` 即单例 `this+0x04`；其结论「+0x04 是 R294 字段并集之外的新偏移」成立。主会话用 objdump 真字节复核窗口 0x698405..0x698442（62 字节），insn.tsv 与 PE 字节一致。
4. **RTTI 链订正（重要）**：vtable 0x7eed20 的 -1 槽 0x7eed1c = **0x806f28**，这是 **CHD 指针**而不是 COL。CHD 实际位于 0x806f18，字段 `[0,0,2,0x806f08]`；BCA 0x806f08 有 2 项，指向 0x806ef0（pType=0x8307f0，name = `DynamicVectorClass<MultiplayerGameMode>`）与 0x806ed8（pType=0x8307b8，name = `VectorClass<MultiplayerGameMode>`）。真 COL 是 0x806f28：`[0,0,0,0x8307f0,0x806f18]`。此前 R293/R294/R295 文档中「vtable[-1] = COL」的通用写法不适用于本表（本 PE 编译器把 CHD 直接放在 vtable[-1]，COL 需经 CHD 或搜索附近 `-4=0` 的 dword 区定位）。这是 B 卡 #1093 的独立发现，主会话用 PE 字节 + RTTI 链复算确认。
5. **虚表槽数 7**：0x7eed20 起 = [0x5d8900, 0x5d8550, 0x5d8730, 0x5d8110, 0x5d87e0, 0x5d8140, 0x5d8160]；第 7 项之后 0x806f58 是下一张表的 COL（非代码），故槽数恰 7；反控 0x7ee390 为 `VectorClass<PAUNodeNameType>` 基类视图，与 MGM 不同族。B 卡自测 14/0；主会话复算一致。
6. **静态证据边界**：0x5d5f30 主机内 `cmp [eax+0x28],ecx` 证明 +0x28 是 game-mode 数值字段，从 0x697f10 的 `call 0x5d5e10 / mov eax,[eax+0x28] / push eax / push 0x83efd0` 可证它作为参数写入 GameMode 键。但**不存在**从 INI 读值直接写到元素 +0x28 的静态链；MultiplayerGameMode 元素的 +0x28 初始化/写站点在本静态语料中不可见。A/B 两卡一致把这条记为「静态不足」，需 win-main 动态或新证据形态，本静态轮不强行定名。
7. **调用者闭合**：0x5d5f30 直接调用者 16、0x5d5e10 15（主会话复算），去重后宿主覆盖 5e2xxx/5e4xxx/5e6xxx/5edxxx/679xxx/698xxx/6adxxx/789xxx/791xxx/792xxx/7a6xxx；A 卡自测 13/0 一致。

## 2 复算清单

| 检查 | 结果 |
|---|---|
| A 卡 #1092 报告 | 13 PASS / 0 FAIL；主会话复算 literal_ref=6、所有引用均 push、ASCII 精确 GameMode、0x6980c0 在 this 方法集 |
| B 卡 #1093 报告 | 14 PASS / 0 FAIL；主会话复算 RTTI 链、7 槽、反控 name |
| objdump 真字节窗口 | 0x698405..0x698443（62 B）、0x5d5f30..0x5d5f60（48 B）、0x7eed18..0x7eed68（80 B），合计 190 B |
| insn.tsv sha256 | 3677ef4c1fca87923c6cc41a |
| gamemd.exe sha256 | 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 |
| 三闸门 | check_disc / facts_floors / gate_runner 均 exit 0（收口前复测） |
| OOM/孤儿 | 未对 .text 开 detail、未全段线性反汇编，无孤儿进程 |

## 3 未取得

1. MultiplayerGameMode 元素 +0x28 的初始化/写入站点（现只看到读取侧；需动态或新静态锚）。
2. 0x697f10 的 6 处 GameMode 字面量宿主中，另 5 处是否都走同一对象指针（已见 `0x697f24 call 0x5d5e10` 的相似链，未逐一定名）。
3. 0x5d5f30 的 16 个调用者各自属于哪个 UI/游戏子系统（地址带已知，名字未定）。

## 4 子代理记录

- #1092 hy4flash-free/exec R291-A-GAMEMODE-LIT：80 轮上限，交付 A_REPORT.md（13/0）、a_analyze.py、a_e*.txt；主会话订正其「栈上临时」表述。
- #1093 hy4flash-free/exec R291-B-MGM-VTABLE：80 轮上限，交付 B_REPORT.md（14/0）、b_r291.py/txt；发现 vtable[-1]=CHD 指针这一 RTTI 结构订正。
- #1094 deepseek-v4.1-flash/audit R291-C-AUDIT：50 轮上限，结论见 AUDIT_REPORT.md（若未交付，以主会话复算为准）。

## 5 审计 #1094 回收后的同轮订正（覆盖第 1 节第 4 条与第 6 条）

审计 #1094（deepseek，35 轮 / 21.88 分 / [OVERTIME]，正文截断于命题 3）由主会话按规则 D 复算：

- 撤回第 1 节第 4 条的 vtable[-1]=CHD 指针说法。真字节复算 0x806f28 = [0,0,0,0x8307f0(TD),0x806f18(CHD)] 是标准 COL 布局；0x806f18 = [0,0,2,0x806f08] 才是 CHD。0x7eed1c 指向 COL 0x806f28，B 卡自测虽 14/0 但该解释错。审计命题 3 CONFIRMED 正确。7 槽边界与下一表 COL 0x806f58 不变。
- 订正第 1 节第 2/6 条的值类型：0x698430/0x69843a 存的是 0x5d5f30 / 0x5d5e10 查得的 MultiplayerGameMode 元素指针，不是 INI 整数；整数只作 ecx 查找键。独立硬证：0xa8b23c 全语料 174 引用，其中 140 处 mov ecx,[0xa8b23c]，紧接 34 处 mov edx,[ecx] / 33 处 mov eax,[ecx]（读对象 vptr/字段）；四个 0x6980c0 调用点均先 mov ecx,0xa8b238。审计命题 2 PARTIAL 中的指针结论正确。
- 净结论：开局 E1 修正为 GameMode 整数经 0x5d5f30 查表得 MultiplayerGameMode 指针存单例 +0x04，元素 +0x28 是 game-mode 数值字段读侧；E2 排除。审计命题 1 PARTIAL 采纳：0x83efd0 共 6 处，0x698413 是唯一绑定 +0x04 的读站点，0x6991b1 是对称写站点，其余读/构造，不可称唯一用途。
- 审计 4-7 条因截断未交付，以主会话上述复算为准。四件套已追加同轮订正段。
