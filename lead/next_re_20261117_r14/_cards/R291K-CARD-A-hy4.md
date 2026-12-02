# R291K 静态本体取证卡 A

轮次：R291K（第291轮第五次静态本体推进）
工作目录：/home/t628/projects/ra2-campaign-forge
产物目录：_r291/r291k/
数据基准：ra2bench/gamemd.exe sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，ImageBase=0x400000；_r281_lead/insn.tsv（addr hex / raw bytes hex / mnemonic / operands）；out/reverse/symbols.json。

全局纪律：
1. 一次取证纪律：用一条 Bash 命令调用你的脚本，一次输出全部证据（PE 字节、insn.tsv、JSON、sha256、行数、正反控自测），禁止拆成逐条单点命令。
2. 卡片与所有输出文件禁止出现反引号字符。脚本用 python3 + pefile + insn.tsv，禁止 md.detail=True 全段 disasm；本卡不需要 capstone 全量反汇编，直接消费 insn.tsv 文本与 PE 原始字节。
3. 所有数字先实测再填，禁止预估；脚本末尾必须输出 SUMMARY 与 PASS/FAIL 自测行；后台命令带 timeout。
4. 交付：_r291/r291k/cardA.py 与 _r291/r291k/cardA.txt（脚本 stdout 重定向到 txt）。文本必须含全部 52 槽逐行表。

任务号：1147
角色：exec（provider magpie-anthropic，model work/cn:hy4flash-free，申请 80 轮）

问题：R291J 审计发现定长窗口会把 slot1 0x5c0e30 的 ret 后 nop 及下一函数字节误算进函数体。那么以函数体终止符口径重扫 Megawealth 虚表 0x7ee5f4 的全部 52 槽，逐槽是否与 symbols.json 的 vfuncs[0..51] 完全一致？槽的静态形态（首指令、终止符、函数体指令数、是否 call 0x5d5d20）是什么？

代答判据：
H1：52 个虚表 dword 与 JSON vfuncs 逐字一致；每槽以 JSON 地址为起点，沿 insn.tsv 顺序到第一条 ret/retn/jmp/ud2/int3 终止，得到函数体指令数；slot0 0x5c9440 是唯一 call 0x5d5d20 的槽；slot1/slot2 各 2 条（xor al,al; ret / xor al,al; ret），slot3 0x5c0e50 为 mov al,1; ret 4；不存在定长窗口越界。
H0：任一虚表 dword 与 JSON 不一致，或同一地址反查不唯一，或按终止符截断后统计不自洽。

必须产出（一条命令一次完成）：
1. PE 头校验：EXE sha256、ImageBase、节表、0x7ee5f4 起 52 个 dword 的 hex 表（槽号、VA、字节、是否等于 JSON）。
2. 52 槽逐行形态表：槽号 / VA / 首指令地址+助记符+操作数 / 终止指令地址+助记符 / 函数体指令数 / 函数体原始字节总长 / body 内 call 0x5d5d20 计数 / body 内 ret 4 vs ret 计数。函数体终点必须是第一条 ret/retn/jmp/ud2/int3；若下一槽起点小于本槽终点则报 OVERLAP（用于发现口径错误）。
3. 统计：52 槽 PE/JSON 一致数、不一致数、唯一地址数、body_insn_count 分布、call_5d5d20 槽列表、ret4 槽列表、ret 槽列表、jmp 终止槽列表、OVERLAP 数。
4. 独立复算：从 symbols.json 全部 988 个类的 vfuncs 聚合出 VA 到类名/槽号的映射，检查 52 个 VA 是否各至少被 Megawealth 引用一次，并列出与至少另一个类共享的槽地址数（这只是静态共享计数，不推断运行时行为）。
5. 正反控：正控必须有 sha256_match=True、insn.tsv 升序=True、52 槽 PE/JSON 逐字相等、vfunc_count=52；反控必须包含错位虚表 0x7ee5f5 读取的 52 dword 与 JSON 全不等（或不等数量报告）、slot1 若用 0x30 定长窗口会跨入 0x5c0e40 而正确终止符口径不会（给出两个口径的指令数差）、slot0 body 内 call 0x5d5d20=1 且 slot1..slot51 该计数=0。
6. 结论 H1/H0/UNDETERMINED，并明确区分直接字节证据和静态推断。

交付文件：_r291/r291k/cardA.py、_r291/r291k/cardA.txt。脚本必须正反控自测，文本末行输出 SUMMARY 与 PASS/FAIL 计数。
