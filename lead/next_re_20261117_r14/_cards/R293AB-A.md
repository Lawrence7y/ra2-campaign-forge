工作目录 /home/t628/projects/ra2-campaign-forge。你是静态二进制取证执行员，禁止修改任何被审计文件，禁止启动 gamemd.exe 或任何动态采样，禁止逐条命令磨预算。所有文本无反引号。请申请 80 轮，用一条 Python 命令一次输出全部证据，并落盘报告与 JSON。

防 OOM 硬红线：严禁对整段 .text 开 capstone detail=True 一次性 disasm。全段线性扫描只能用 disasm_lite 或小于等于 64KB 分块流式迭代并及时释放；仅对命中地址单独开 detail=True。后台命令带 timeout，收口确认无孤儿。

背景：gamemd.exe 是 ra2bench/gamemd.exe，sha 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，ImageBase 0x400000，VA 减 0x400000 等于文件偏移（.text 线性映射，可用 python3-pefile 核对节表）。已有全量反汇编 TSV _r281_lead/insn.tsv，1392706 行，四列 地址 TAB 字节hex TAB 助记符 TAB 操作数，地址无 0x 前缀。R293AA 跨家族审计发现 TSV 在 VA 0x5a0fff 解码失步：一条 0faf05dcc28900 imul eax,[0x89c2dc] 被错分成 0f / af scasd / 05dcc28900 add eax,0x89c2dc 三行伪指令；TSV 共 138 行点开头伪指令。本轮要量化 0x58xxxx dim 网格相关地址簇里的同类失步。

任务 A（chunked Capstone 地面真值扫描与 TSV 交叉核验）：
A1 用 python3-capstone（CS_ARCH_X86, CS_MODE_32）对 VA 0x580000..0x590000 做分块流式扫描，每块不超过 64KB（建议 0x1000 或 0x4000 字节），用 disasm_lite 收集全部指令地址、字节 hex、助记符、操作数文本。注意块边界可能造成跨块指令误解码：块起点要从上一个块的最后 15 字节内某个可衔接位置开始，或显式记录边界地址并只在块内部完全落在块内的指令计入主统计，边界前后 15 字节单独标记。输出总指令数、每块起止地址与指令数。
A2 对同一 VA 区间，从 insn.tsv 读取地址在此区间的所有行，统计行数、点开头伪指令行数（助记符以点开头或字节字段非 hex），按地址逐条与 A1 的地面真指令地址集合比对：TSV 独有地址列表（前 20）、Capstone 独有地址（前 20）、共有地址数。把所有 TSV 伪指令行地址列全（预计不超过几十条），对每个伪指令地址用 capstone detail=True 单独精解该地址起 16 字节，给出真实指令文本与 TSV 错分文本。
A3 对全局 0x89c2dc 的裸字节 dc c2 89 00，在 A1 的 0x580000..0x590000 地面真指令里逐条查操作数是否引用 VA 0x89c2dc（不要仅靠字节子串），给出该区间内真实引用条数、地址前 20、按助记符分类计数；再对 TSV 同区间做同样计数（操作数含 89c2dc），给出差值并列出 TSV 幻影或漏记地址。
A4 正负控：正控已知 0x5a0fff 处地面真单条 imul 必须出现、TSV 该地址必须是伪指令 0f；负控 VA 0x89c2dd 的裸字节 dc c2 89 01 在地面真指令操作数与 TSV 操作数均零命中。所有计数先实测再填。

输出：把全部证据、命令、正反控自测结果写入 _r293/r293ab/cardA/report.txt（纯文本无反引号）；机器可读结论写入 _r293/r293ab/cardA/summary.json（无反引号 UTF-8），至少字段 range_start、range_end、chunk_size、ground_truth_insn_count、tsv_insn_count、tsv_pseudo_count、tsv_only_count、gt_only_count、pseudo_addresses、pseudo_truth_map、ref_gt_count、ref_tsv_count、ref_delta、pos_control、neg_control、self_test_pass、self_test_fail。禁止预估数字。