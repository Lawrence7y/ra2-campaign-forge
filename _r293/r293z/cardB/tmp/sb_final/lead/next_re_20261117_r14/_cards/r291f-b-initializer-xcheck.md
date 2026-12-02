# R291F-B — 六元 slot+4 目标集合的独立复算与候选解释交叉检验

身份：exec，家族 hy4，provider magpie-anthropic，model work/cn:hy4flash-free。申请 80 轮，取得可复算结果即交付。

工作目录：/home/t628/projects/ra2-campaign-forge
只读语料：_r281_lead/insn.tsv；out/reverse/symbols.json；ra2bench/gamemd.exe
工具：python3 + pefile + i686-w64-mingw32-objdump

防 OOM 硬红线：全段统计只用 insn.tsv 文本扫描；禁止整段 .text 一次性 disasm；objdump 只反汇编小窗口。

## 开局问题与判据

与 A 卡并行独立完成：六个 slot+4 目标是否真的构成同构工厂函数族，且类归属是否确由 RTTI 链给出。
候选 E1：R291E 六元集合正确，六个虚表各属不同 Initializer 派生类，slot+4 都分配并返回 MultiplayerGameMode 派生对象（或相近尺寸对象）。
候选 E2：R291E 集合有遗漏或虚表归属错配，slot+4 语义不同。
区分观察：独立用 objdump / PE 字节重新算一遍，不引用 A 卡结论；若六目标函数体均同构（new + 构造 + 返回），且六个虚表 [-1] 均落到合法的 COL→CHD→pTD→mangled name，则 E1。

## 需要一次脚本算完并输出的事项

T1. 独立复算 R291E 六元集合：在 insn.tsv 中定位 0x5d79d0，确认 ff5204 / call [edx+4]；回溯 0x5d759a/0x5d79b5/0x5d79be 的栈槽一致性；从 0x5d7d5a..0x5d7e36 六个调用者提取写入的虚表常量，再由 PE 读 slot+4，列出目标集。正控：目标集大小 6，且 0x5d79d0 表单唯一；反控：0x5d8713 的 0x7eed20 初始化必须排除在调用者集合外。
T2. 独立验证六个虚表的 RTTI 归属：对每个虚表读 [-1] 得 COL，COL+0xc 得 pTD，读 pTD+8 名字。输出名字与 symbols.json classes 中 vtable_va/col_va 完全匹配的类。正控：名称以点开头、含 Initializer 与 MultiplayerGameMode；反控：若某链断在任意一步，必须报 FAIL 而不是拼接推测。
T3. 对六个 slot+4 目标用 i686-w64-mingw32-objdump -d --start-address/--stop-address 分别取 0x40 或更少字节窗口，打印每个函数的前 8 条指令，确认 push imm、call 0x7c8e17（operator new）、后续构造 call 与返回结构。正控：至少 5 个函数首条 push 0x40；反控：0x5d82b0 首条 push 0x344 应单独说明尺寸不同。
T4. 全语料统计 call dword ptr [edx+4]（ff5204）总数；另统计 0x830b40/0x830af8/0x830ab0/0x830a68/0x830a28/0x830b88 六个 pTD 的地址在 insn.tsv 操作数级出现次数，说明这意味着什么。正控：ff5204 总数应为 187；反控：pTD 操作数级 0 次不能推断运行时不用。
T5. 交叉检验结论：与 R291E 一致/不一致逐项列出，给出 E1/E2 裁决与仍缺证据。禁止动态取证。

## 纪律

- 一次脚本完成全部取证，脚本写 _r291/r291f/cardB.py，输出写 _r291/r291f/cardB.txt；报告必须含正反控、脚本自测。
- 卡面与报告禁止反引号字符；数字先实测再填。
- 不碰门禁脚本，不做动态取证。
