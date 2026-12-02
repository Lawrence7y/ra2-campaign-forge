# R237-B — 210 个单槽接口虚表的调用点核验：vtable+0 是否真被用、this 调整在哪一侧

## 背景与已闭合事实（直接用，不要重复取证）

本机 t628，纯静态取证，禁止动态/窗口/Ghidra。工作目录 /home/t628/projects/ra2-campaign-forge。

- 二进制 ra2bench/gamemd.exe，ImageBase 0x400000。共享库可直接 import：/home/t628/projects/ra2-campaign-forge/_r232_r17/lib.py（含 dword/bytes_at/sec_of/cstr/insn_at/endmap/stream 等）。
- 防 OOM 硬红线：严禁对整段 .text 开 detail=True 一次性 disasm。全段扫描只用 disasm_lite 或 <=64KB 分块流式迭代，命中地址再单点 lib.insn_at。后台命令必须带 timeout，收口确认无孤儿进程。
- R236 已实测（可抽验，不要重做）：
  - 全镜像 1214 个虚表：954 个是主虚表（符号表登记），260 个是 MI 次对象虚表，共 840 个次要虚表槽。
  - 260 个次要虚表按接口分区共 11 行（IRTTITypeInfo 78@+4 / INoticeSink 78@+8 / INoticeSource 78@+12 / ILocomotion 12@+4 / IPiggyback 6@+24 / ILinkStream 1@+4 / IHouse 1@+36 / IPublicHouse 1@+40 / IConnectionPointContainer 1@+44 / IFlyControl 1@+1728 / INoticeSink 3@+21784）。
  - 其中 210 个是单槽（runlen==1）接口虚表（159+2+... 需你实测确认，以实测为准，不要抄这个数）。
  - 101 个虚表的 slot0 是 this 调整 thunk：字节形态 83/81 6c 24 04 imm（sub dword ptr [esp+4], imm），imm 101/101 等于该虚表自身 COL 的 mdisp。
  - 虚表谓词：dword(vt-4)==COL 且 dword(vt) 在 .text。COL 布局 dword(p)=0 / +4 mdisp / +8 pcd / +0xc td / +0x10 chd。
  - 清单文件已有：_r236_r17/m/unreg_vt.tsv（表头 vt/col/mdisp/runlen/refs/first_of_td/class，260+1 行），可直接读，但数字须你用自己的谓词复现一遍并说是否一致。

## 你要产出的东西（本卡唯一目标）

回答一个具体问题：**这 210 个左右单槽接口虚表的唯一那个槽，其函数在代码里到底被怎么调用？调用点是走 vtable+偏移 的间接调用，还是别的形态？**

1. 先用自己的谓词把「次要虚表全集」重算一遍（不要抄 R236 数字），统计 runlen 分布，确认单槽虚表个数 N。
2. 对每个次要虚表 vt，收集它的全部「被取地址」引用点：即在 .text/.rdata/.data 中出现的 dword == vt 或 dword == vt 的 lea 形式（lea reg,[vt] 的 disp32 形式）。给出引用点数分布，并对 0 引用的虚表单独列出（若有）。
3. 对每个引用点，判定该引用落在什么上下文里：
   - (a) 是否在一条指令 8B/89/8D 系列的立即数位移中，且随后被用作 call dword ptr [reg + 偏移] 的基址；
   - (b) 是否作为 mov [对象+偏移], vt 的存储（构造惯用法）；
   - (c) 其它（记 OTHER 并给地址）。
   统计三类各多少条。
4. 对单槽虚表：既然槽数=1，理论上所有调用都应该是 call dword ptr [基址+0]。请实测：这些虚表的槽目标函数，有没有出现「被直接 call（E8 rel32）」的调用点？给出直接 call 的条数与前 10 个地址。这一条是关键反控——如果大量直接 call 存在，说明「虚表+0 的间接调用」并没有被证实，单槽接口的语义要重新表述。
5. 对 101 个 this 调整 thunk 的槽目标：thunk 的 imm 与 COL mdisp 相等这一条已经测过，你要多做一件事——**thunk 被调用的那一侧，调用方传的 this 是哪个基址**（即 call [reg+0] 里 reg 是怎么来的：是对象基址、还是对象+某偏移）。给出能确定基址来源的条数，以及典型实例（地址 + 指令序列 3~5 条）。

## 必须给的正反控

- 正控：随便抽 8 个次要虚表，把「引用点 + 调用形态」逐地址列出，断言你能手工在反汇编里看到同样的指令。
- 反控：把虚表谓词里的 dword(vt-4)==COL 换成 dword(vt-4)==0（任意非零），虚表数量必须崩坏（给崩坏的计数），证明谓词不是随意的。
- 反控：对 dword 引用扫描，做一次「用随机地址 0x401234 当被查值」的对照，必须 0 命中（或给出该地址真实命中数），证明扫描不是全命中。

## 输出

写到 /home/t628/projects/ra2-campaign-forge/_r237_r17/b/（自建）：
- sec_vt_refs.tsv：表头 vt	col	mdisp	runlen	interface_guess	nrefs	form_a	form_b	form_c	direct_calls
- REPORT.md：五节对应上面五点，每节给实测数字与复算命令；所有数字标明来源命令。
- 脚本放同目录，自带正反控自测。

## 纪律

- 数字先实测再填，禁止预估。任何"应该""大概"不进 REPORT。
- 只许写 _r237_r17/b/ 下的文件；不许改 R14_COMMON.md / LEAD_LOCK / STATUS_BOARD.md / coverage.tsv / _r236_r17/ 下任何东西。
- 一条命令尽量输出多组证据，不要一条命令查一个数。
- REPORT.md 末尾写一行 SELFCHECK: PASS 或 SELFCHECK: FAIL 并给理由。
