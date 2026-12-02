# R228 e1 · 0xb78564 懒初始化双候选 0x7d745b / 0x7d7491 定体 + 0x7c9b72 字符集扫描器

工作目录：/home/t628/projects/ra2-campaign-forge
目标二进制：ra2bench/gamemd.exe（PE32，ImageBase 0x400000，.text VA 0x401000 raw 0x1000 rawsz 0x3e0000，文件 4825360 B）。
参考库：_r228_r17/lib_r228.py。已封装：
- off_of(va) / bytes_at(va,n) / dword(va) / u16(va) / u8(va) / cstr(va)
- dis(va,n) / body(va,maxaddr) / one(va)（one 才开 detail，仅用于单条）
- fmt(insn) / build_endmap(lo,hi,chunk)（全段 disasm_lite 流式 + 坏字节右移重同步）
- cfg(entry)（CFG 可达指令列表，自动跟 jcc/jmp/call 顺序）、extent(entry) -> (start,end,insn_list)
- rets(ins) / calls(ins) / jccs(ins) / global_refs(ins)
禁止改库；如需自建辅助就写在 _r228_r17/e1/ 自己的脚本里。

## 任务（只读静态取证，禁止运行 gamemd.exe，禁止对整段 .text 开 detail=True）
1. 用 cfg/extent 给 0x7d745b 与 0x7d7491 定体：条数、字节跨度、(入口,结束) 区间、全部 ret 地址。
   R227 记录 0x7d6d2a 的 0x7d6d37 call 0x7d745b，成功取 [0x7e130c]（R227 判为 GetLocaleInfoA），
   失败填静态 0x7d7491。请实测：0x7e130c 指向的 IAT 槽其静态 dword 是 RVA 还是序号导入？
   按 R227 口径（IAT 静态 dword 是 hint/name 结构 RVA，须 Va=ImageBase+RVA 后读 2 字节 hint + 名字串），
   给出该槽的导入名（若为序号导入则写明）。
2. 0x7d745b 体内全部 call 目标（E8 直接目标 + FF15 间接槽）；每个间接槽给出槽地址、静态 dword、解析出的导入名。
   特别注意 0x7e1184 是什么导入（0x7d7475 call dword ptr [0x7e1184]，参数是 [ebp-0x94] 且先写 0x94）。
3. 0x7d745b 与 0x7d7491 的全局引用全表（0x87cxxx / 0xb78xxx / 0x7exxxx 的 IAT 槽）：指令地址、助记符、
   读还是写、宽度。逐一给 0xb78564 的读点与写点（若有）。
4. 0x7d7491 定体：它是否就是 0x7d745b 失败时写入 [0x7e130c] 的函数指针？请给出它自身的入口字节、
   两条 ret 出口 0x7d748c / 0x7d7490 之间差在哪（比较指令与返回值），以及体内 push 0x1a / pop edi 的循环语义。
5. 0x7c9b72 定体（R228 待办④）：CFG 条数、ret、call 目标、全部全局引用；它读 [0x87c79c]（MaxCharSize，
   R214 报告该槽由 GetCPInfo 写入）作为门槛，请给出该比较的确切形式与两侧路径，并说明入参 [esp+0x14] 的用途。
   体内是否有对 [0x87c59a]（静态 lead-byte 表）或 [0x87c590]（动态表）的读？
6. 断言级自测：写 _r228_r17/e1/m1.py，每条结论一行，合计至少 18 条断言（含正控与负控，
   如对 0x7d745b 条数/ret 数/IAT 槽解析结果的正控，以及对一个确定不存在的地址与一个坏的 0x7e 槽的负控），
   跑通打印 PASS/FAIL 计数，要求 0 FAIL。另跑一次 build_endmap(.text 全域) 记录总条数与重同步次数，
   R227 权威值为 1394120 条 / 66 个重同步点，请报告你的实测值与是否一致。

## 纪律
- 每个数字先实测再写，禁止预估；不确定写 UNKNOWN 并说明原因。
- 一次命令输出全部证据，禁止把一个事实拆成多次单点命令；大脚本用 nohup + timeout 后台跑再取输出。
- 不得对整段 .text 开 detail=True；命令全部带 timeout；收口前确认无孤儿进程（pgrep -a python3）。
- 卡面与产物中不要出现反引号字符。
- 产物落到 _r228_r17/e1/：脚本 + out.txt + VERDICT.md 汇总表。
