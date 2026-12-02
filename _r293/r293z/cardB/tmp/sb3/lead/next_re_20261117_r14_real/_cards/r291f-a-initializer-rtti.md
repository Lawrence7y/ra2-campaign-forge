# R291F-A — 六个 MultiplayerGameMode Initializer 虚表的 RTTI 归属与 slot+4 函数签名定名

身份：exec，家族 hy4，provider magpie-anthropic，model work/cn:hy4flash-free。申请 80 轮，取得可复算结果即交付。

工作目录：/home/t628/projects/ra2-campaign-forge
只读语料：_r281_lead/insn.tsv（4 列制表符 p0=hex 地址 p1=字节 p2=助记符 p3=操作数）；out/reverse/symbols.json
二进制：ra2bench/gamemd.exe（ImageBase 0x400000，.text RVA/原始偏移 0x1000）
工具：python3 + pefile + capstone 5.0.7

防 OOM 硬红线：全段统计只用 insn.tsv 文本扫描；detail=True 只对少数命中地址的 64 字节窗口开启；禁止整段 .text 一次性 disasm；命令带 timeout。

## 开局问题与判据

承接 R291E 已确证的 0x5d79d0 call [edx+4] 六元目标集（0x5d8170/0x5d81b0/0x5d81f0/0x5d8230/0x5d8270/0x5d82b0）。本卡问：这 6 个目标分别属于哪个游戏对象类、slot+4 的函数语义是什么。
候选 H1：六个虚表各属 MultiplayerGameMode 的一种 Initializer 派生类，slot+4 是同类同签名的 Create 工厂函数，差异在构造的元素类型/大小。
候选 H2：六目标分属无关类，slot+4 语义不一致。
区分观察：从 PE 字节读六个虚表 [-1] 的 COL→CHD→type descriptor 名，比对 symbols.json 的类名；再反汇编六个 slot+4 函数体，若 5 个 push 0x40、1 个 push 0x344 且结构同构，则 H1 成立。

## 需要一次脚本算完并输出的事项

T1. 读取 PE，复核 sha256 与 ImageBase，读 0x7eeebc/0x7eeeb0/0x7eeea4/0x7eee98/0x7eee8c/0x7eee80 六个虚表的 [-1] 与 slot0/slot1（各 4 字节小端）。输出 COL、CHD、pTD 地址与 pTD+8 的以点开头类型名。正控：0x7eed20 的 [-1] 必须等于 0x806f28。反控：非虚表地址 0x7eeebc+3 的 [-1] 读不得产生合法 COL→CHD→pTD 链。
T2. 用 symbols.json 按 col_va/vtable_va 反查六个类的完整 C++ 名与 bases。对 symbols.json 未列的 COL，直接从 PE 读 pTD 名补齐，不臆造。正控：至少 3 个类的名字与 PE 读名一致；反控：type_info 类 0x7f9594 与六个 Initializer 虚表不得混淆。
T3. 对六个 slot+4 函数（0x5d8170/0x5d81b0/0x5d81f0/0x5d8230/0x5d8270/0x5d82b0）各取 0x80 字节窗口用 capstone detail 反汇编，输出：首条 push 立即数、operator new 调用目标、参数搬运指令、call 构造函数的目标地址与参数个数、返回路径。用 insn.tsv 文本定位每个函数体内的 call 0x7c8e17 与紧随的构造函数 call，不在整段开 detail。正控：六个函数均以 push imm + call 0x7c8e17 开头；反控：0x5d8110（已知 reset 函数）不得出现在六目标集合里。
T4. 用 insn.tsv 统计六个虚表常量各作为 4 字节立即数出现的次数与全部地址，并检查这些地址是否位于 0x5d7d5a..0x5d7e36 的六个调用者附近。正控：每个常量恰好 1 次；反控：0x7eed20 的引用次数另行统计，不得混入。
T5. 给 H1/H2 裁决，列出六个类的最终归属表与 slot+4 函数统一签名推断，并指出哪些语义仍不可静态确定。禁止把静态推断写成运行时已验证。

## 纪律

- 一次脚本完成全部取证，脚本写 _r291/r291f/cardA.py，输出写 _r291/r291f/cardA.txt；报告必须含正反控、脚本自测，每个 T 项独立小节。
- 卡面与报告禁止反引号字符；数字先实测再填。
- 不碰门禁脚本，不读 harness/server.py/re_guardian.py/re-tool 源码，不做动态取证。
