# R248-E1 执行卡：168 条嵌入成员 vfptr 存点的"宿主对象"归属（一次取证）

工作目录：/home/t628/projects/ra2-campaign-forge

## 背景与唯一目标
R245 已产出 .text 全段 vfptr 存点表：_r245_r17/m/stores.json，格式 {"ninst":1150117,"stores":[[site_va, base_reg, disp, member_td, member_col_offset], ...]}，共 4709 条。
其中 207 条 disp 与所属 vtable 的 COL 偏移不一致，再分为：
  A 组 39 条：member_col_offset == 4 且 disp == 0（聚合基址写法，已被逐站点证明）；
  B 组 168 条：member_col_offset == 0 且 disp != 0（本轮目标：嵌入成员 vfptr 初始化）。
B 组的历史结论是"无静态判据可把 disp 归属到某个成员"。本轮只做一件事：用"同函数内同一基址寄存器上存在宿主 vfptr 存点"这一更强约束，尝试给 B 组逐站点找到宿主类，并机械检验 disp 是否落在该宿主类自己的 BCA 记录 mdisp 集合里。

## 可用既有模块（只读，不要改动）
- _r244_r17/m/m1_common.py：import 后可得 COLS（键=COL 虚拟地址，值含 td / mdisp / name / bca / num / chd）、VTS（COL -> [vtable VA] 列表）、P（键=类 TypeDescriptor VA，值含 td/name/chd/bca/num/recs，recs 每项含 i/ptd/ncont/mdisp/pdisp/attr）、rd32(va)、dd(v)、nm(td)、bcds(col)、pick(recs, off)、CLASS 集合。
- _r232_r17/lib.py：DATA（PE 原始字节）、TEXT_VA0（.text 虚拟地址起点）、TEXT[4]（.text 原始字节数）、off_of(va)、bytes_at(va,n)、dword(va)、insn_at(va)。
- _r245_r17/m/stores.json：见上。

## 必须完成的实测（全部在一个脚本里，一次输出）
S1 函数边界：对 .text 做一次流式反汇编（capstone，detail=False，只用 disasm_lite，块大小 <= 64KB，不保留整段指令列表），收集所有"直接 call / 直接 jmp 且目标在 .text 内"的目标地址，加上 .text 起点，排序得到边界集合。打印：指令总数、边界个数。禁止对整段 .text 调用 detail=True 的 md.disasm()。
S2 候选：从 stores.json 取 member_col_offset == 0 且 disp != 0 的条目，打印条数（应与 168 一致；不一致就如实打印实测值与 168 的差）。
S3 每个候选站点归入函数（该站点之前最近的边界），按函数去重，打印候选站点数、涉及函数数。
S4 对涉及的每个函数（每个只反汇编一次，函数长度上限 300KB，超出就跳过并计数），提取函数内所有 vfptr 存点与所有 lea，做归属：
   宿主判据 H：函数内存在另一条 vfptr 存点，其目的操作数是 [同一基址寄存器 + 0]，即 disp==0，且该 vtable 对应 COL 的 mdisp == 0；则该 vtable 的类 C 为该对象的宿主类。
   成员判据 M1：候选的 disp 是否等于 C 自己的 BCA（P[C] 的 recs）里任一条记录的 mdisp。
   成员判据 M2：更强，要求 M1 成立的同时该记录（mdisp 相同的那条）的 ptd 等于候选的 member_td。
   同时统计"宿主判据 H 不成立"的候选数（必须如实分成：函数内无任何 disp==0 存点 / 有但基址寄存器不同 / 有且寄存器相同但该 COL 的 mdisp != 0）。
   补充通道 L：若函数内存在 lea 把同一基址寄存器的值写进另一寄存器（形如 lea r32,[basereg+disp8/32]），记录该 k，并给出 disp 相对更外层对象的偏移 k+disp；此通道只作为附加信息打印，不作为主判据。
S5 反控三条（每条都要打印数字，不做结论性措辞）：
   C1 置换：把候选的 disp 值在候选集合内随机打乱 10000 次，统计 M1 命中率分布（min / median / max），与真实命中率对比；
   C2 随机宿主：对每个 H 成立的候选，随机换成另一个"记录数相同档"的类作宿主，统计 M1 命中率；
   C3 唯一性：统计真实命中里，disp 在 C 的 BCA 中恰好对应 1 条记录的占比（若对应多条，说明 mdisp 非唯一）。
S6 正反控自测（脚本内必须有的自检，不是统计）：
   P1 正向：取 A 组（member_col_offset==4 且 disp==0）的 39 条，按同一套 H 判据跑一遍，若脚本实现正确，至少应有 1 条 H 成立（若实测为 0，如实打印 0 并说明）。
   P2 反向：把候选的 disp 全部人为加 4 后再跑 M1，命中率必须变化（打印前后两个数）。
   两条都必须打印 PASS/FAIL 字样。

## 输出
- 把上面所有数字写成 _r248_r17/e1/embed.json（结构自定，但键名要能对上 S1-S6）。
- 每一条命令都要带 timeout（>= 120s 且 <= 600s），收口前确认没有残留 python 进程。
- 最终回答里必须逐条列出 S1-S6 的实测数字，并注明每步耗时与总回合数。任何没算出来的数写 NOT COMPUTED，禁止估计或从历史文档抄数。

## 硬性纪律
- 只读 _r244_r17/_r245_r17/_r232_r17/out/reverse 下的既有产物，不得修改任何 .md 四件套、不得动 lead/LEAD_LOCK、不得写 _r248_r17 以外的目录。
- 防 OOM：detail=False 流式，块 <= 64KB，及时 del；单脚本峰值内存别超过 600MB。
- 卡面上不要出现反引号，回答里也不要贴大段源码，只贴数字和必要的一两行片段。
