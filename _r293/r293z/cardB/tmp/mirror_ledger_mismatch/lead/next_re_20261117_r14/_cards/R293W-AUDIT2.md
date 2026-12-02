工作目录 /home/t628/projects/ra2-campaign-forge。纯静态只读审计，禁止启动 gamemd.exe，禁止修改四件套/FACT_INDEX/门禁文件。所有卡面文本无反引号。
数据：PE ra2bench/gamemd.exe（sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476）；指令表 _r281_lead/insn.tsv（1392706 行，格式 VA hexbytes mnemonic operands，按 VA 升序）；RTTI out/reverse/symbols.json（classes，vtable_va 为 8 位十六进制字符串，image_base 0x400000）。
任务：一次运行复算以下判据，输出 _r293/r293w/audit2/audit2.py 与 audit2.txt 和 summary.json。逐项给地址、原始字节、反汇编、统计与 PASS/FAIL，并明确总体判定。
A1 0x59d510 真实函数边界：上一 ret、0x59e533 ret、下一 ret 0x59e62f，说明 0x59e533 c21000 是否为尾部 ret 而非函数末条，给出跳转证据（例如 0x59e3c9 或 0x59e4c6 从体内跳向 0x59e538），不可预估。
A2 以边界 0x59d510..0x59e62f 为声明体，统计 [reg+0x38] 对象访存（排除 esp/ebp 栈帧）与 c7 立即数写命中 RTTI vptr 的条数；若与 audit A4/A5 报告不一致必须指出。
A3 0x59e2ea 的 grid 槽读与 0x59e2f2 的参数对象读属于两组不同基址，分别列出前后 4 条指令字节；0x59e2f5+0x59e2f9+0x59e307 构成 0/0xffff 哨兵检测与 [0xaa0e18] 替换。
A4 0x58bdc0 0x50 字节初始化器的写入偏移集合是否覆盖 0x00..0x4b 全部字节，列缺口；+0x38 清零与 +0x4a=1 的字节锚点与 RTTI vptr 缺失并行复核。
A5 PC 反证：在 0x58bdc0 与 0x59d510 体外的全局范围内找出至少三处 c7 [reg] 立即数写命中 RTTI vtable（地址、字节、类名、vtable），证明扫描器不是失效。
总体判定：给出本轮静态结论是否成立（0x58bdc0 为 0x50 槽清零器无 vptr；0x59d510 宿主类静态不可判；+0x38 哨兵替换；pointee 动态类型需 win-main）。若任一项失败，列出硬性字节证据。
