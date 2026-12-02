# R291I-C — 第7构造 RTTI 与工厂链跨家族只读复核

身份：audit。provider magpie-anthropic，model work/cn:deepseek-v4.1-flash。上限 50 轮，只读复核，一次到位。

工作目录：/home/t628/projects/ra2-campaign-forge
复核对象（主会话实测结论）：
1. 0x7ee5f4 的 vftable-4 为 0x8063f8（COL），COL+0xc 为 pTD 0x82fce8，pTD+0xc 类名为 Megawealth@@，symbols.json 类 Megawealth 的 bases 含 MultiplayerGameMode，vfunc_count=52。
2. 0x7ee5f4 不是六 Initializer 之一；六 Initializer 的 vtable 为 007EEEBC/007EEEB0/007EEEA4/007EEE98/007EEE8C/007EEE80，其 pTD 名串含 Initializer 且 bases 含 InitializerBase@MultiplayerGameMode。
3. 构造 0x5c93e0 在 0x5c9403 调 0x5d5b60，并安装虚表 0x7ee5f4；其工厂形态待 cardB 取证后由主会话给出追加结论。
4. EVIDENCE_R291H 中第7构造安装虚表 0x7ee5f4 的字节证据若与 PE 不符，必须指出。

证据路径：out/reverse/symbols.json；ra2bench/gamemd.exe；_r281_lead/insn.tsv；_r291/r291i/cardA.txt、cardB.txt（若已落盘）；_r291/r291h/EVIDENCE_R291H.md。
工具限制：只读；可在 /tmp 写临时脚本，用完删除。不得修改仓库文件。不得读 harness/server.py/re_guardian.py/re-tool 源码。不做动态取证。

## 一次到位输出

P1. 独立从 PE 字节层验证 0x7ee5f0 首 dword、COL 0x8063f8 的 +0xc、pTD 0x82fce8 的 +0xc 名串；输出三处原始字节与解析值。
P2. 独立从 symbols.json 验证 Megawealth 与六 Initializer 的 vtable/col/pTD/bases/vfunc_count；输出差异表。
P3. 独立从 insn.tsv 验证 0x5c9403 call 0x5d5b60 与 0x7ee5f4 写站点存在；若 cardA/cardB 已落盘，复核其正反控是否如实。
P4. 检查主会话结论有无把符号表单一来源当充分证据、有无把静态推断写成运行时事实、有无把 vftable-4 隐式寻址误写为操作数级引用。
P5. 输出采纳/驳回/待证的逐条裁决，任何反驳必须给出可复算命令或字节值。

输出写 /home/t628/projects/ra2-campaign-forge/_r291/r291i/audit.txt（若目录不存在可创建）。卡面与输出禁止反引号。数字先实测再填。
