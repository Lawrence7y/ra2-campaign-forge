R293AC-B 静态二进制取证执行卡。工作目录 /home/t628/projects/ra2-campaign-forge。禁止修改任何被审计文件，禁止启动 gamemd.exe 或任何动态采样，禁止逐条命令磨预算。请申请 80 轮，用一条 Python 命令一次输出全部证据，并落盘报告与 JSON。所有文本禁止反引号。

防 OOM 硬红线：严禁整段 .text detail=True 一次性 disasm。全段扫描只能用 disasm_lite 或不超过 64KB 分块流式迭代，仅命中地址单独 detail=True；后台命令带 timeout，收口确认无孤儿。

背景：全局 dim 地址 0x89c2dc 唯一写入在 0x42ac60，dim = [this+0xc] + [this+8] + 1。0x42ac00 的 this 由 ecx 传入，两个直接调用者 0x5671a5 与 0x6851a7 前分别有 lea ecx,[esi+0xec] 与 push 0x87f8d4。R293AB 结论称两调用者参数对象源链一处静态未决、一处含全局 0xa8b230，本轮要用独立证据检验这些字段读写链能否静态闭合到具体对象。

目标问题：调用者 1 的 lea ecx,[esi+0xec] 与调用者 2 的 push 0x87f8d4 是否分别是 0x42ac00 所需 this 对象或第一个栈参数？区分观察：0x42ac00 序言只用 ecx 作为 this、只从栈第一个参数 [esp+0xc] 取另一个对象；如果 0x56719f push ecx 的 ecx 是 esi+0xec，那么它对应栈参数对象而不是 this；如果 0x685197 push 0x87f8d4 是立即数地址，那么它对应栈参数对象，this 仍来自 ecx 常量 0x87e8b8。必须依据栈深度重放和而不仅仅是文本相邻性判断。

任务 B（一次命令完成）：
B1 用 python3-pefile 复核 EXE sha256 与节表；用 hashlib 复核 TSV sha256 与行数；读取 TSV 全量一次，建立按地址索引。
B2 全 TSV 搜索直接调用 0x42ac00 的 E8 rel32 指令，输出所有命中地址、字节、E8 rel32 回算目标、所在函数入口（向前找最近 ret 后第一条 push 作为入口候选）。验证直接调用者恰好两个且地址为 0x5671a5/0x6851a7。
B3 对 0x567110..0x5671a5 与 0x685120..0x6851a7 两段做独立数据流检查：列出所有 push 指令及其压栈序号；列出 call 0x42ac00 前 esp 相对函数入口的偏移与第一个栈参数地址；列出所有对 ecx 的 mov/lea 赋值及最近一次定义；列出所有对 [esi+0xec] 与 [esi+0xf4]/[esi+0xf8] 的读写；检查 0x87f8d4 与 0x87e8b8 在 .rdata/.data 的节归属（按节表 RVA 范围判定，不读运行期值）。
B4 检查 0x42ac00 函数体 0x42ac00..0x42acea 内是否有对 [esi+8]/[esi+0xc] 的写指令，特别验证 0x42ac56/0x42ac59 是读，写出计数；检查调用者函数区间内是否有对 [esi+0xec]/[esi+0x8]/[esi+0xc] 的写指令。
B5 独立复核 dim 网格引用：在 0x580000..0x590000 的 TSV 行中统计操作数含 89c2dc 的条数与按助记符分类；用 capstone disasm_lite 对同区间分块（每块不超过 64KB）重新解码并统计操作数含 89c2dc 的条数；两者必须都是 66 或列出全部差集地址。此项作为与卡 A 不同的独立证据线。
B6 正负控：正控 0x5a0fff 处 TSV 是点开头伪指令 0f，capstone 单点 detail=True 精解为 imul eax,[0x89c2dc]；负控 VA 0x89c2dd 裸字节 dc c2 89 01 在 TSV 操作数与地面真操作数均零命中。所有数字先实测再填。

输出：把全部证据、命令、正反控结果写入 _r293/r293ac/cardB/report.txt（纯文本无反引号）；机器可读结论写入 _r293/r293ac/cardB/summary.json（UTF-8 无反引号），字段至少包括 direct_callers、caller1_first_push、caller2_first_push、ecx_last_def_caller1、ecx_last_def_caller2、writes_to_obj8_c12_in_callee、writes_in_callers、dim_refs_tsv、dim_refs_gt、pos_control、neg_control、self_test_pass、self_test_fail。禁止预估数字。