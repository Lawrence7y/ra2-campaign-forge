# R237-D — 跨家族只读复核：对象模型偏移图与虚表写入链断言（14 条）

## 你的角色

只读复核员。不要改任何文件，不要重跑主会话的全量脚本。你的任务是对下面 14 条断言逐条独立复算，给出 PASS / FAIL / UNVERIFIABLE，并对 FAIL 给出你自己的实测数字。

本机 t628，纯静态。二进制 /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe，ImageBase 0x400000。
共享库可直接用：sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r232_r17'); import lib
（lib 提供 DATA/dword/bytes_at/sec_of/cstr/insn_at、ENDMAP/EM_STARTS 起始集、TEXT 段边界）。
防 OOM：严禁对整段 .text 一次 disasm(detail=True)。逐点用 lib.insn_at，或 endmap 起始集逐点解码。

## 已知结构定义（本卡的前提，可先自验再使用）

COL（CompleteObjectLocator）布局：+0x00 signature=0，+0x04 mdisp，+0x08 pcd，+0x0c td，+0x10 chd。
CHD：+0x08 numBaseClasses，+0x0c BaseClassArray。
BCD：+0x00 td，+0x04 numContainedBases，+0x08 mdisp，+0x0c pdisp，+0x10 vdisp，+0x14 attributes，+0x18 chd。
TypeDescriptor 名字在 td+8，形如 .?AVFoo@@。
虚表判定：dword(vt-4)==COL 且 dword(vt) 在 .text；runlen = 连续 .text 指针个数。

## 逐条断言（请逐条给裁决）

K1 COL 记录总数 = 1214，其中 954 是 symbols.json 登记的类主虚表、260 是 MI 次对象虚表。
   symbols.json = /home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json（键 classes，字段 vtable_va/col_va 为十六进制字符串）。
K2 260 个次虚表槽总数 = 840，runlen 分布 = {1:159, 5:2, 6:78, 8:6, 9:2, 10:11, 12:1, 15:1}。
K3 用「COL.mdisp 在自身谱系里按 where.mdisp 精确匹配、同偏移多条时取 numContainedBases 最大者」可把 1214/1214 个虚表唯一解到 (对象偏移, 接口名)。不做 numContainedBases 归一化则 799/1214 不唯一。
K4 接口偏移集合恰为 {0, 4, 8, 12, 24, 36, 40, 44, 1728, 21784}；IRTTITypeInfo 恒在 +4（78/78）、INoticeSink 恒在 +8（78/78）、INoticeSource 恒在 +12（78/78）、ILocomotion 恒在 +4（12/12）、IPiggyback 恒在 +24（6/6）。
K5 每类的接口偏移互不相同且 4 字节对齐；任意两相邻接口偏移距离 >= 4；每类偏移 0 恰出现一次。
K6 接口子对象之间「空洞」d = next_off - off - 4 的分布 = {0:249, 16:6, 20:1, 1712:1, 21780:3}；非零 11 行全可列出（MouseClass/TabClass/ScrollClass 到 +21784、AircraftClass 到 +1728、HouseClass 到 +36、6 个 Locomotion 到 +24）。
K7 每类接口数分布 = {1:860, 2:10, 3:6, 4:76, 5:1, 7:1}。
K8 对每个接口的虚表值 vt，其 4 字节小端在 .text 里作为 mov 立即数的出现点，能解出「含它的那条指令」。判定指令的规则是：候选起点 st ∈ [va-8, va]，要求 ins.size == (va-st)+4 且 mov 且 目的操作数是内存、源是 imm==vt。据此 1165/1214 个接口存在 disp == 预测偏移 的直接存储（A 类）。
K9 剩余 49 条分五类：B 经 lea 建立基址 4 条（Aircraft/Infantry/Terrain/UnitClass 的 IRTTITypeInfo，均为 lea reg,[obj+4] 后 mov [reg], vt@偏移0）；C 栈上临时对象 38 条（偏移0，基址为 esp/ebp）；F 全镜像只出现自身虚表槽 2 条；G 接口专属 COL 其存储全部落在宿主类的其他偏移 5 条；其余 0 条。
K10 HouseClass 有 3 个额外接口 +36 IHouse / +40 IPublicHouse / +44 IConnectionPointContainer，共 7 个接口；AircraftClass 有 +1728 IFlyControl，共 5 个接口 —— 这两条是 K7 中 7 与 5 的唯一来源。
K11 有 >=2 个接口的类共 94 个；其中 90 个类的各接口存储在构造函数里构成一段连续 store run（首末 store 相距 < 60 字节）；剩下 4 个是 Aircraft/Infantry/Terrain/UnitClass，它们的 IRTTITypeInfo 用 lea 形式（K9-B）。
K12 LayerClass 的虚表 0x7e6060 全镜像唯一存储点 0x4a8660 是 mov dword ptr [eax-8], 0x7e6060，且此前 0x4a8648 与 0x4a864f 也写 [eax-8]（0x7e192c 然后 0x7e4f64），即基址寄存器带 -8 偏置、同一槽被覆盖三次。
K13 反控：用 20 个 COL 地址或 20 个非虚表 .rdata 地址当被查值时，K8 的存储解出数必须为 0（若不为 0 说明 K8 的判定太松）。
K14 副作用检查：把 K3 的匹配改成读 pdisp（BCD+0x0c）当偏移，唯一解数必须崩为 0/1214。

## 输出

写到 /home/t628/projects/ra2-campaign-forge/_r237_r17/audit_ds/（自建）：
- VERDICT.md：逐条 K1..K14 给 PASS/FAIL/UNVERIFIABLE + 你的实测数字 + 复算命令（一条命令覆盖多条）。
- verdict.tsv：表头 id	verdict	measured	note
- 你自己的脚本放同目录。

## 纪律

- 只读：除 _r237_r17/audit_ds/ 外不许写任何文件；不许改 R14_COMMON.md / LEAD_LOCK / STATUS_BOARD.md / check_disc.py / symbols.json。
- 数字先实测再填。不许"应该""大概"。
- 一轮一条命令尽量覆盖多条断言；不要一条命令只查一个数。
- 严禁追查 harness/server.py/re_guardian.py/re-tool 源码、历史轮次取消原因、COMPACT_STATE 字节边界、st_mtime_ns、控制字符普查。这些一律出界。
- 断言若与你的实测不符，直接判 FAIL 并给数字；不要为迁就主会话而改判。
- 结尾写一行 SELFCHECK: PASS 或 SELFCHECK: FAIL 并给理由。
