# R233 执行卡 e2（hy4 免费）· 260 个 MI 次对象 COL 的 +0x04/+0x08/+0x14 全量 dump 与 chained 统计

## 环境
- 工作目录 /home/t628/projects/ra2-campaign-forge，二进制 ra2bench/gamemd.exe（PE32，ImageBase 0x400000）。
- 共享库 /home/t628/projects/ra2-campaign-forge/_r232_r17/lib.py 可 import（sys.path.insert 该目录）。提供 bytes_at/dword/u16/u8/cstr/sec_of/insn_at/cfg/extent/fmt/e8_sites/stream_sites/EM_STARTS，另有 TEXT_VA0/TEXT_VA1。
- 防 OOM：不得 md.detail=True，不得整段 md.disasm()。

## 已知事实（直接使用，不要重测）
- MSVC RTTICompleteObjectLocator（COL）布局：+0x00 signature（本镜像 1214 个全部为 0）、+0x04 offset（mdisp，多继承时非 0）、+0x08 pcd（constructor displacement）、+0x0c pTypeDescriptor、+0x10 pClassDescriptor(CHD)、+0x14 pSelf。
- R232 实测：按判据「dword(V) 在 .text、dword(V-4) 在 .rdata、dword(dword(V-4)+0xc) 在 .rdata 或 .data、该地址 +8 起 3 字节等于 .?A」扫描 .rdata 得 1214 个虚表起点；954 个被 symbols.json 覆盖，260 个是多余项（MI 次对象 vtable）。R232 指出多余项里没有一个是其 type descriptor 组的主对象。
- 主会话本轮已实测：1214 个 COL 的 +0x00 全为 0；+0x04 取值分布（0 出现 954 次、4 出现 91 次、8 出现 78 次、12 出现 78 次、24 出现 6 次、36/40/44 各 1 次、21784 出现 3 次、1728 出现 1 次）；+0x14 等于自身 COL 的个数是 0。

## 任务（一条命令跑完，输出全部证据）
1. 自己独立重算 1214 集合（判据同上，区间用 .rdata 段真实边界：从 lib.SECS 里取名字为 .rdata 的段，起始 va 与 Misc_VirtualSize；不要硬编码数字，打印你实际用的区间）。
2. 对全部 1214 个 COL，dump 六字段并做统计：
   - +0x00 signature 的取值分布；
   - +0x04 mdisp 的取值分布（完整，不要 top N）、并按 mdisp==0 与 !=0 分组给个数；
   - +0x08 pcd 的取值分布（完整）；
   - +0x0c TD 是否落在 .rdata/.data、+8 起 3 字节是否 .?A；
   - +0x10 CHD 是否落在 .rdata、CHD+0x08（numBaseClasses）取值分布；
   - +0x14 pSelf 与自身 COL 的相等个数，以及 pSelf 落点段分布（.rdata/.data/其他/NULL）。
3. 逐条给出 260 个多余项（不在 symbols.json 的 954 集合内）的明细行：虚表 va、COL va、+0x04 mdisp、+0x08 pcd、+0x0c TD 的十六进制、TD 名（读 TD+8 的 C 字符串，最长 96 字节）、+0x10 CHD、CHD+0x08 numBase、+0x14 pSelf、该虚表的游程槽数（连续 readlink 为 .text 指针的 dword 个数）、首槽地址。写进 e2/mi260.tsv，制表符分隔，带表头。
4. chained COL 统计：定义 chained = (+0x14 != 0 且 +0x14 != 自身 COL)。给出 chained 的条数、它们在 954 与 260 两侧的分布、以及 chained 目标的段分布。若为 0，明确写出 0 并给出扫描口径（多少条 COL 参与）。
5. 按 TD 分组：对每个 TD 给出该 TD 下所有虚表起点，按游程槽数排序，标出最长的那一个是主对象（写 PRIMARY）、其余写 SECONDARY；统计「TD 组数」「组内成员数分布」「每组 PRIMARY 是否都在 954 集合内」（R232 说全在，你要独立复核并给反例）。输出 tsv：e2/td_groups.tsv（td_hex, td_name, n_members, vts 逗号分隔, primary_vt, primary_in954）。
6. 正反控：
   - 反控 A：把判据里的 "COL+0xc 指向 .rdata 或 .data" 改成 "指向 .text"，命中必须为 0。
   - 反控 B：把 ".?A" 判据改成 ".?Z"，命中必须为 0。
   - 正控：把 954 个 symbols 虚表当作参照，判据扫描结果必须把它们全部包含（漏一个就算 FAIL 并列出）。
7. 对 +0x04 mdisp 的三个异常大值（21784 出现 3 次、1728 出现 1 次）给宿主说明：列出这 4 个 COL 的完整 20 字节 hex、它们所属 TD 名、游程槽数、首槽地址，并说明「这些 COL 是不是真的属于多继承次对象」（可用 pcd、numBaseClasses、TD 名作判据），若不能判定写 UNKNOWN 并说明缺什么证据。

## 输出纪律
- 脚本写 /home/t628/projects/ra2-campaign-forge/_r233_r17/e2/run.py；stdout 摘要 + 两份 tsv 落 e2/ 目录；另存 e2/out.txt 为完整 stdout。
- 数字全部实测；不确定写 UNKNOWN。卡面与产出不使用反引号。不改 _r232_r17 下任何文件。
