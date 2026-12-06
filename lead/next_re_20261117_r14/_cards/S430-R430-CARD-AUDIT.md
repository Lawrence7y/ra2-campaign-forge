# S430-R430-CARD-AUDIT 审计 Card A 的 H3 结论与 Card B 的全局槽解释

任务编号：S430-R430-CARD-AUDIT。申请 65 轮。只读审计，不写任何业务/门禁/台账/四件套文件；仅允许写入 /home/t628/projects/ra2-campaign-forge/_r430/S430-R430-AUDIT/EVIDENCE.md。

审计对象：/home/t628/projects/ra2-campaign-forge/_r430/S430-R430-A/EVIDENCE.md 与 /home/t628/projects/ra2-campaign-forge/_r430/S430-R430-B/EVIDENCE.md。EXE 路径 /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe，sha256 必须为 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476。

待挑战结论：
1. Card A 称四处 0x7e3a2c 写站点在当前函数内目的寄存器来源全部不可判（H3=4），最近 ret 粗定函数入口可能 misalign。
2. Card B 称六个 0x89e410 命中均为对全局槽的写入/清空，而非对对象 vptr 的写入，H1 否定、H2 部分成立、H3 保留。

一次取证纪律：写一个 Python 脚本一次运行，输出每项挑战与独立复算结果。核对：Card A 四个真实站点字节 c706/c700 + 2c3a7e00 是否成立；是否真的存在目的寄存器在 [entry,site) 内的定义被误排除；是否至少一处有可确定的 lea reg,[esp+X] 或 mov reg,imm 定义。核对：Card B 六处指令是否目标均为绝对地址 0x89e410（disp=9036816）且源为 imm0/reg；是否存在 mov [reg],0x89e410 形式的 vptr 写。使用 VA→raw 映射 VA-0x400000；全段扫描限 64KB 分块或 disasm_lite；命中地址再开 detail=True；严禁整段 .text detail 一次 disasm。

输出要求：逐项给 PASS/CHALLENGED，附最小可复算证据（VA、hex、字节、计数）；结论不得升格符号或函数语义。保留实际轮次与 OVERTIME 占位字段供主会话回填。
