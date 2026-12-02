# EVIDENCE R291F — 六 Initializer 虚表 RTTI 归属与 slot+4 工厂链闭合

轮次：R291（main session 第 291 轮，R291F 子批）
日期：2026-12-02
取证范围：仅 t628 本机静态（PE 字节 + insn.tsv 文本扫描 + symbols.json 对照）；无动态取证、无整段 detail 反汇编。

## 开局问题与判据

Q：R291E 已确证的 0x5d79d0 call [edx+4] 六元 slot+4 目标各属哪个游戏对象、slot+4 的函数语义是什么？
候选 H1：六个虚表各属 MultiplayerGameMode 的一种 Initializer 派生类，slot+4 是同签名的 Create 工厂，差异在构造的对象类型/大小。
候选 H2：六目标分属无关类，slot+4 语义不一致。
判据：虚表 [-1]→COL→COL+0xc→pTD→pTD+8 名链闭合且与 symbols.json 三重一致，六个 slot+4 目标同构，且构造函数安装对应的 MultiplayerGameMode 派生类虚表，则 H1。

## 语料与正反面控制

- exe sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- insn.tsv sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，1392706 行
- ImageBase 0x400000；PE 小端 dword 读取；type descriptor 名取 pTD+8 起始 NUL 结尾字节串。
- 正控：0x7eed20 的 [-1]=0x806f28；type_info 虚表 0x7f9594 首槽 =0x7c8ab7；六个虚表常量各操作数级引用 1 次，且紧邻对 0x5d7590 的六个调用点。
- 反控：0x5d8110（已知 reset）不在六目标；0x5d8713 写 0x7eed20 不在六调用者；pTD 操作数级 0 次不等于运行时不用，RTTI 经 vtable[-4] 隐式寻址不可见。

## RTTI 归属与 slot+4 工厂表

| 虚表 | COL | pTD | 类名（pTD+8 实测） | slot0（析构） | slot+4（工厂） | 构造函数 | 分配大小 |
|---|---|---|---|---|---|---|---|
| 0x7eeebc | 0x8071f8 | 0x830b40 | Initializer<MultiplayerBattle> | 0x5d7ff0 | 0x5d8170 | 0x5c0dd0 | 0x40 |
| 0x7eeeb0 | 0x8071a8 | 0x830af8 | Initializer<MultiplayerManBattle> | 0x5d8010 | 0x5d81b0 | 0x5c6150 | 0x40 |
| 0x7eeea4 | 0x807158 | 0x830ab0 | Initializer<MultiplayerSiege> | 0x5d8030 | 0x5d81f0 | 0x5ca630 | 0x40 |
| 0x7eee98 | 0x807108 | 0x830a68 | Initializer<UnholyAlliance> | 0x5d8050 | 0x5d8230 | 0x5cb3a0 | 0x40 |
| 0x7eee8c | 0x8070b8 | 0x830a28 | Initializer<FreeForAll> | 0x5d8070 | 0x5d8270 | 0x5c5ce0 | 0x40 |
| 0x7eee80 | 0x807248 | 0x830b88 | Initializer<MPCooperative> | 0x5d8090 | 0x5d82b0 | 0x5c1470 | 0x344 |

pTD+8 的原始名字均为点开头、含 Initializer 与 MultiplayerGameMode，如 0x830b40+8 = .?AV?$Initializer@VMultiplayerBattle@@@MultiplayerGameMode@@。symbols.json 的 vtable_va / col_va / type_descriptor_va 与 PE 读值三条完全命中，bases 均含 InitializerBase@MultiplayerGameMode。

## slot+4 工厂链同构性

六个 slot+4 函数体结构一致：push size；call 0x7c8e17（operator new）；add esp,4；test eax,eax；失败则 xor eax,eax / ret 0x18；成功则六个栈参数压栈；mov ecx,eax；call 各自构造函数；ret 0x18。前五个 push 0x40，0x5d82b0 push 0x344。六个构造函数体均在初始化过程中写入对应游戏模式对象虚表：0x5c0dd0→0x7ee184 MultiplayerBattle；0x5c6150→0x7ee50c MultiplayerManBattle；0x5ca630→0x7ee6fc MultiplayerSiege；0x5cb3a0→0x7ee814 UnholyAlliance；0x5c5ce0→0x7ee424 FreeForAll；0x5c1470→0x7ee27c MPCooperative（后者写入点在 0x5c1540，位于同一构造函数体内）。6/6 匹配。

## 调用者簇订正

R291E 表中把六个调用者写成 0x5d7d5a / 0x5d7d86 / 0x5d7db2 / 0x5d7dde / 0x5d7e0a / 0x5d7e36，这些是 call 0x5d7590 的指令地址。六个虚表常量作为立即数的实际出现地址是 0x5d7d45 / 0x5d7d6c / 0x5d7d98 / 0x5d7dc4 / 0x5d7df0 / 0x5d7e1c，均在各自 call 前 0x15 字节，写入栈参数槽，构成连续簇。两卡均按实测地址记录，卡面原范围描述为定位用，不是引用地址。

## 裁决与边界

H1 CONFIRMED（静态层面）：六个虚表归属确为 MultiplayerGameMode 的六种 Initializer 派生类；slot+4 是接收 6 个栈参数、返回 0x18 清理的同构 Create 工厂，差异在元素类型/大小与构造函数。R291E 的 6 元目标集正确。
未取得：六个参数的精确 C++ 类型；六个工厂的运行时调用频次与选择逻辑；运行期 typeid/dynamic_cast 比较点。静态不可判定不等于运行时不存在，单一运行目标仍需 win-main 动态采样。

## 复算与子代理

卡 1128（hy4flash-free/exec，12/80 轮，无 OVERTIME）交付 cardA.py/cardA.txt，自检 58/58，H1；卡 1129（hy4flash-free/exec，15/80 轮，无 OVERTIME）交付 cardB.py/cardB.txt，E1 SUPPORTED / E2 REJECTED。主会话独立脚本复算 37/37：exe/tsv 哈希、1392706 行、187 处 ff5204、6 条 RTTI 链、6 个同构工厂、6 个虚表引用、正反控全 PASS；另补 6/6 构造函数安装对应游戏模式虚表复算。审计卡 1130（deepseek/audit，51/50 轮，error_max_turns，OVERTIME 15.17 分，无报告落盘，结论一律主会话复算）。全程未开整段 detail，未启动 gamemd.exe，无孤儿进程。
