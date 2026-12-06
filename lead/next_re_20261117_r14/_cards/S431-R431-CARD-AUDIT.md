# S431-R431-CARD-AUDIT 审计 251 调用点 ecx 分型与分配器链断言

任务编号：S431-R431-CARD-AUDIT。申请 65 轮。只读审计，不写任何业务/门禁/台账/四件套文件；仅允许写入 /home/t628/projects/ra2-campaign-forge/_r431/S431-R431-AUDIT/EVIDENCE.md。

审计对象：_r431/S431-R431-A/EVIDENCE.md、_r431/S431-R431-B/EVIDENCE.md、_r431/S431-R431-C/EVIDENCE.md。EXE 路径 /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe，sha256 必须为 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476。

待挑战结论：
1. Card B 称 0x431b80 的 251 个 E8 调用点中 229 个调用前 0x40 内 ecx 最后定义为 lea ecx,[esp+X]（LEA_STACK 229/NONE 18/MOV_REG 4），H1 强支持同一 this 族；请独立复算分类（注意 test/push 的 regs_write 误报须排除，对齐偏移须_multiple 起点投票）。
2. Card C 称 0x7c8e17 是 8 字节 thunk 转发至 0x7c9442，后者有 cmp [esp+4],-0x20 与分配路径；2832 个调用点中 176 处前 6 条含 push 8、6 处返回值紧接 mov esi,eax 或 mov [reg+disp],eax；请独立复算这些计数并核验 0x7c8e17 起始字节。
3. Card A 称四个写站点 ecx 向前 0x200 内 H3=4；请独立检查其中是否存在被遗漏的明确 ecx 定义（mov/lea/pop/callret），以及 0x47ae10 的 E8 计数是否确为 7。

一次取证纪律：写一个 Python 脚本一次运行，输出每项挑战与独立复算结果，附最小可复算证据（VA、hex、计数）。VA→raw 映射 VA-0x400000；全段扫描限 64KB 分块或 disasm_lite；命中地址再开 detail=True；严禁整段 .text detail 一次 disasm。结论不得升格符号或函数语义。保留实际轮次与 OVERTIME 占位字段供主会话回填。
