# 卡 R293AI-AUDIT · 跨家族只读审计（audit，不执行写入）

## 角色
审计员（audit）。只读复核，不得修改 _r293/ 下任何既有文件、不得写仓库文件；允许在 /tmp 写临时脚本并用后删除。用一条 python3 here-doc 一次性复算全部结论，禁止逐条命令磨轮次。请申请 50 轮。必须一次到位给出 C1..C10 全部判定，不要逐条分命令。

## 复核对象
两张执行卡产物：
- _r293/r293ai/cardA/report.txt 与 summary.json（任务 1268）
- _r293/r293ai/cardB/report.txt 与 summary.json（任务 1269）
权威输入：gamemd.exe（sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476）、_r281_lead/insn.tsv（sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，1392706 行，ImageBase 0x400000）。主会话独立复算：_r293/r293ai/lead_recalc.py 与 lead_recalc.json（100 PASS/0 FAIL）。

## 复核项（每条给 CONFIRMED / REFUTED / PARTIAL 及实测数字）
C1 两卡是否越界：未启动 EXE、未动态采样、未整段 detail 反汇编、只写各自目录、无孤儿进程声明；summary.json 与 report.txt 是否都 DONE。
C2 0x7e195c 本体：独立从 EXE raw 0x3e195c 读 128 字节，解 32 个 dword，给出 32 项地址/段分类；首 dword 必须是 0x6d1770（不是卡面初版的 0x7fa9b8）、slot1 必须 0x7fab38 落 .rdata，其余 31 项落 .text。核对 slot2..slot17 是否等于 0x7e1964 的 16 项（0x4f4240/0x40d230/.../0x4f4480）。
C3 imm32 引用：5c197e00 与 64197e00 各 4 处，逐条独立复算地址与 dest；确认 0x40d1bc 写 [0x884d00]、0x40d1b2 写 [0x87f7e8]、距离 0xa，另三处为 this+0x5518 / this 首字段。
C4 0x884d00 引用：独立复算操作数字面引用是否仅 1 处（0x40d1bc 写入）；是否有 mov reg,[0x884d00] 装载；判断卡B“load_count=0 / indirect_call_hits=0”是否可复算。
C5 [reg+0x5518] 引用：独立复算操作数引用是否 8 处（3 处写 0x7e195c + 0x7e1fbc/0x7edfac/0x7f108c + 2 处 lea），是否与 0x84 同字段（必须不是）；核对卡B算术订正 0x5518 / 0x84 = 商 0xa5 余 0x4，不是 0x64 余 0x58。
C6 候选目标双路核对：至少抽 5 个 .text 槽目标（含 0x6d1770、0x4f4240、0x6d0a20、0x577920、0x654490），独立从 TSV 取首指令、从 EXE raw 读 8 字节，验证 TSV 首字节是 raw 前缀。
C7 卡A task4 语义线索：独立抽查至少 3 个候选函数的 ret/call/mov [reg+disp] 计数，判断报告是否把粗估函数边界标注为 ROUGH ONLY，未把启发式定名当事实。
C8 卡A 17 正/4 负与卡B 10 正/4 负、lead_recalc 100/0：判断是否所有控制都通过；独立复算至少 10 个锚点字节（含 0x40d1b2、0x40d1bc、0x40d295、0x40d29b、0x5bda4a、0x5bda68、0x5be0ad、0x5be0b4、0x42d204、0x7e195c raw 前 8 字节）。
C9 未决项边界：报告是否只把运行期对象类型/字段名/虚调用触发路径留给 win-main，没有臆造 [obj+0x5518] 字段名或把 0x7e195c 说成 RTTI。
C10 结论一致性：cardA/cardB/lead_recalc 对“0x7e195c 是 32 项表、与 0x7e1964 共享 slot2..17 的前 16 个函数、扩展 14 个 .text 槽、slot1 非代码”的结论是否一致；若发现矛盾，给出正确数字与哪份文档需订正。

## 输出
写 _r293/r293ai/audit/report.txt 与 report.json，每条 C1..C10 给判定与实测数字，最后一行 DONE。禁止预估数字，禁止照抄卡面；所有结论由原始数据复算。
