工作目录 /home/t628/projects/ra2-campaign-forge。你是只读跨家族审计员，禁止修改任何被审计文件，禁止启动 gamemd.exe，禁止逐条命令磨预算。请申请 50 轮，用尽量少的命令一次完成全部命题核对，结论写入 _r293/r293ab/audit/audit_report.md 与 verdict.json（无反引号 UTF-8）。

审计对象：_r293/r293ab/cardA/report.txt 与 summary.json、_r293/r293ab/cardB/report.txt 与 summary.json。权威数据：ra2bench/gamemd.exe（sha 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476）、_r281_lead/insn.tsv（sha 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e）。禁止相信卡片自报数字，逐项独立复算。

命题 P1：cardA 在 0x580000..0x590000 的分块 Capstone 地面真值扫描得到 ground_truth_insn_count 22427、tsv_insn_count 22420、tsv_pseudo_count 3、ref_gt_count 66、ref_tsv_count 66、ref_delta 0。请用不超过 64KB 的分块 disasm_lite 独立复算指令数（边界允许 15 字节重叠并去边界歧义），统计 TSV 同区间行数与点开头伪指令行数，统计操作数引用 VA 0x89c2dc 的条数。判定计数是否一致；若你的口径与卡片不同，明确口径差异。

命题 P2：cardA 伪指令地址 0x580ffd 与 0x580ffe 的真实指令分别为 movsx edx,word ptr [esp+eax*4+0x90]（字节 0fbf948490000000）与 mov edi,0x908494（字节 bf94849000 后跟 0000）。请用单地址 detail=True 精解复算；另查 0x5a0fff 正控地面真 imul 与 TSV 伪 0f 是否成立；0x89c2dd 负控零命中是否成立。

命题 P3：cardB 两个调用者 0x5671a5 与 0x6851a7 的 E8 rel32 字节分别 e8563aecff 与 e8545adaff，目标均 0x42ac00；0x42ac75 字节 57 push edi 不是 call。请独立解码复算并查 TSV 对应行。

命题 P4：cardB 称 caller1 入口 0x567110、caller2 入口 0x685120，参数对象来源分别为静态未决与全局指针链（含 0xb054c8 / 0xa8b230 等）；函数体内 +8/+0xc 写入为 0；全局写计数分别为 4721/2719。请用 Capstone 小区间（每段不超过 1KB）与 TSV 独立复核入口、调用点上下文与写计数；注意 TSV 在窗口边界可能失步，报告口径差异，不要求重扫全段。

命题 P5：cardB self_test_fail 有两项（段1与段2 capstone/TSV 地址字节全一致失败），主会话复算认为它是窗口边界错位造成的假失败（公共重叠地址 0 字节不符，TSV-only 为 0x567001/0x567007 等边界失步点）。请独立判断该解释是否成立，并给出公共重叠地址的字节不符数与失步地址示例。

输出格式：verdict.json 为对象，键 P1..P5，每个值含 verdict（CONFIRMED/PARTIAL/REFUTED）、key_numbers（对象）、notes（字符串）。audit_report.md 每条命题一段，含命令口径、实测数、与卡片差异。所有数字先实测再填，禁止预估。