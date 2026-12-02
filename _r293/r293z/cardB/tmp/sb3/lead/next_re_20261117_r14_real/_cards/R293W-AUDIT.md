工作目录 /home/t628/projects/ra2-campaign-forge。纯静态取证，禁止启动 gamemd.exe，禁止修改四件套/FACT_INDEX/门禁文件。所有卡面文本无反引号。
数据：PE ra2bench/gamemd.exe（sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476）；指令表 _r281_lead/insn.tsv（1392706 行，格式 VA hexbytes mnemonic operands，按 VA 升序）；RTTI out/reverse/symbols.json（classes，vtable_va 为 8 位十六进制字符串，image_base 0x400000）；执行卡 _cards/R293W-A.md 与 R293W-B.md。
任务：只做只读跨解释审计，基于上述数据独立复算并回答以下 8 项，每项给地址、字节、反汇编与 PASS/FAIL；另给 3 正控 3 负控。一次运行输出全部证据，不逐条命令试探。输出仅限 _r293/r293w/audit/audit.py 与 audit.txt 和 summary.json。
审计项：
A1 0x58bdc0 函数体 0x58bdc0..0x58be15 共 24 条指令、ret 4 字节、无 c7 对象 vptr 写、无 E8 调用；+0x38 在 0x58bdef 是 894838 清零，+0x4a 在 0x58be0e 为 c6404a01。逐项独立判定。
A2 0x58bdc0 写的 0x00..0x4b 覆盖 0x50 字节对象布局但不写 +0x4c..0x4f；给出所写偏移集合与缺口。
A3 0x59d510 入口把 ecx 存到 [esp+0x3c]，把参数 [ebp+8] 读到 eax 并 cmp word [eax]/[eax+2]，所以不能仅凭 ecx 推断 this；独立验证 0x59d52e 和 0x59d524 字节。
A4 0x59d510 函数体 0x59d510..0x59e533 内不存在对 [reg] 的直接 c7 vptr 立即数写，因此 its this 静态类属不能从 this-vptr 落点定案；若发现反例列地址。
A5 0x59e2ea 与 0x59e2f2 语义分离：前者 [grid_base + (dim*y+x)*0x50 + 0x38] 读网格槽字段，后者 [eax+0x38] 读参数对象字段；给出二者字节与紧邻指令。
A6 0x59e2f9 比较 0xffff、0x59e301 读 [0xaa0e18]、0x59e307 写回 [eax+0x38]，说明这是小整数哨兵替换而非 vptr 安装；给出 RTTI vtable 值均不在 0..0xffff 的统计。
A7 三处 sibling 簇 0x578e7b..0x578eba、0x57a0f0..0x57a11c、0x5856d0..0x585921 中，0x58bdc0 构造器在 add 0x50 之前调用，[0xabed10] 最终存的是整个缓冲起点而非当前 cursor；逐簇给 call/add/store 地址与字节。
A8 静态边界结论：0x58bdc0 是 0x50 字节槽的清零初始化器（无 vptr，+0x38 清零，+0x4a=1），0x59d510 的 +0x38 做哨兵替换，pointee 动态类仍需 win-main；若任一被反证必须列出硬性字节证据。
