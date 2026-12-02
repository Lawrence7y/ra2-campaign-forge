# R237-A — gamemd.exe 260 个次要虚表接入特征偏移图（offset → 接口 → 槽数）并核跨度

## 背景与已闭合事实（可直接用，不要重复取证）

本机 t628，静态取证，禁止任何动态/窗口/Ghidra。工作目录 /home/t628/projects/ra2-campaign-forge。

- 二进制 ra2bench/gamemd.exe，ImageBase 0x400000，已有人写好共享库 /home/t628/projects/ra2-campaign-forge/_r232_r17/lib.py（可直接 import，含 dword/bytes_at/sec_of/cstr/insn_at/endmap 等；复制到 _r237_r17/lib.py 也行）。
- 防 OOM 硬红线：严禁对整段 .text 开 detail=True 一次 disasm。全段扫描只用 disasm_lite 或 <=64KB 分块，命中地址再单点 insn_at。后台命令必须带 timeout。
- R236 已实测闭合（你不需要重做，只可以抽验）：
  - 全镜像 COL 记录 1214 条，虚表 1214 个（谓词 dword(vt-4)==COL 且 dword(vt) 在 .text），其中 954 个是 symbols.json 登记的类主虚表，260 个是 MI 次对象虚表。
  - 260 个次要虚表按接口分区：IRTTITypeInfo 78@偏移4 / INoticeSink 78@偏移8 / INoticeSource 78@偏移12 / ILocomotion 12@偏移4 / IPiggyback 6@偏移24 / ILinkStream 1@偏移4 / IHouse 1@偏移36 / IPublicHouse 1@偏移40 / IConnectionPointContainer 1@偏移44 / IFlyControl 1@偏移1728 / INoticeSink 3@偏移21784。
  - 次要虚表槽总数 840（260 个虚表共 840 个槽指针，平均 runlen 3.23）。
  - symbols.json 在 /home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json，结构：顶层键 classes，每个类有 vtable_va、col_va 等字段（十六进制字符串）。COL 结构：dword(p)=签名0，dword(p+4)=mdisp，dword(p+8)=pcd，dword(p+0xc)=td，dword(p+0x10)=chd。
  - TypeDescriptor：td+0 是 vftable 指针，td+8 是名字（.?A 开头）。ClassHierarchyDescriptor：chd+8 = numBaseClasses，chd+0x0c = BaseClassArray，BaseClassArray 是 numBaseClasses 个 dword 指向 BaseClassDescriptor；BCD 布局：+0x00 td，+0x04 numContainedBases，+0x08 PMD（pdisp 在 +0x08，mdisp 在 +0x0c，vdisp 在 +0x10），+0x14 attributes，+0x18 CHD。
  - PMD 实测全为 (pdisp=0xffffffff, vdisp=0)，5302/5302，因此 where.mdisp 是绝对对象偏移，不需要谱系累加。

## 你要产出的东西（本卡唯一目标）

把 260 个次要虚表 + 954 个主虚表接成一张可复算的「特征偏移图」：对每个类（TD），列出它的全部接口子对象在对象内的字节偏移、接口名、该接口的槽数、以及该接口子对象的字节跨度（下一个接口偏移 − 本接口偏移，末项的跨度用主链 sizeof 上界或到对象 sizeof 的差值）。

具体要求：

1. 对每个 COL，用 BCD 谱系把它在自身对象里的偏移和接口名解出来（接口名 = 该 BCD 的 td 名字）。只对 260 个次要虚表做「接口身份」判定；对 954 个主虚表只做「偏移 0 的主链」，用来对齐。
2. 输出「同接口不同类」的偏移稳定性统计：例如 IRTTITypeInfo 在所有 78 个类里是否恒定在偏移 4；INoticeSink 是否恒定 8；INoticeSource 是否恒定 12。用计数给结论（例如 78/78），不要只给例子。
3. 对每个类，把「偏移 + 接口槽数」做整除/重叠检查：是否存在两个接口子对象跨度重叠、或跨度小于槽数 * 4 的情况（后者是结构矛盾）。给出反例清单（若为空也要说 0）。
4. 找出「接口子对象之间的空洞」：偏移 0 主链末成员结束位置与第一个次对象偏移之间的差值分布；以及各次对象之间的差值与各自槽数 * 4 的差值分布。这些空洞是否全部为 0（即接口子对象紧邻排布）？如果不是，给分布与实例地址。

## 必须给的正反控

- 正控：从 symbols.json 抽 12 个已知接口名（IRTTITypeInfo、INoticeSink、INoticeSource、ILocomotion、IPiggyback、IHouse、IPublicHouse、IConnectionPointContainer、IFlyControl、ILinkStream 等），断言你的解析器在这些类上解出的偏移与 R236 记录逐一相等。
- 反控：故意把 BCD 的 PMD mdisp 读成 pdisp（偏移对调）后重跑，偏移图必须崩坏（给出崩坏的具体计数），证明你的读数位置是对的。
- 反控：把 td+8 的名字偏移改成 td+0，接口名识别必须崩到接近 0。

## 输出

写到 /home/t628/projects/ra2-campaign-forge/_r237_r17/a/ 目录（自建）：
- offmap.tsv：表头 col	vt	mdisp	interface	nslots	span_bytes	gap_bytes	class
- REPORT.md：四节对应上面四点，每节给实测数字 + 复算命令 + 正反控结果；所有数字标明来自哪条命令。
- 脚本放同一目录，脚本自带正反控自测。

## 纪律

- 数字先实测再填，禁止预估。任何"应该""大概"一律不许进 REPORT。
- 不许修改除了 _r237_r17/a/ 以外的任何文件；不许写 R14_COMMON.md、LEAD_LOCK、STATUS_BOARD.md、coverage.tsv。
- 一轮一条命令输出尽量多的证据；不要用一个命令查一个数。
- 结束时在 REPORT.md 末尾写一行 SELFCHECK: PASS 或 SELFCHECK: FAIL 并给理由。
