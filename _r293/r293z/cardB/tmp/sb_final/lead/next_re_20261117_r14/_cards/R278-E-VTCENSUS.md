# 卡 R278-E-VTCENSUS（执行 / exec，轮次配额 80）

## 背景与目标
gamemd.exe 的 C++ 类元数据（RTTI）由三件套组成：TypeDescriptor（pTD，+0 处 dword 为魔数 0x7f9594，+8 起为 .?AV 类名字符串）、ClassHierarchyDescriptor（CHD，+8 = 基类个数 n，+0xc = BaseClassArray 指针）、BaseClassDescriptor（BCD，+0 = pTD，+4 = 类名长度，+0xc = mdisp，+0x10 = pdisp，+0x14 = vdisp）。

vtable 的定位规则（本轮主会话实测，你要独立复现）：一个 dword 序列 T 是某类的 vtable，当且仅当 u32(T-4) 等于一个 COL（CompleteObjectLocator，+0 = signature，+4 = offset，+0xc = pTD，+0x10 = pCHD）。

已知样本（主会话已实测，可作正控）：
- 0x7e2000 的 u32(T-4) = 0x7fb1d8 是 AbstractTypeClass 的 BaseClassArray 指针值，不是 COL；真正属于 0x7e2000 的 COL 是 0x7fb210（u32(0x7e1ffc) = 0x7fb210，offset 0）。
- 0x7e4a28 的 COL 是 0x7e4a24 处 dword 指向的 0x7fc90c 邻域，请自行实测并报出准确地址。

## 必须完成的取证（一次命令批量完成）
1. 全镜像扫描所有 COL：对每个 4 字节对齐地址 c，若 u32(c+0xc) 指向的 TypeDescriptor 的 u32 == 0x7f9594 且 u32(c+8..) 类名以 .?AV 或 .?AU 开头，且 u32(c+0x10) 指向的 CHD 满足 1 <= u32(chd+8) <= 60 且其 BaseClassArray 首项 pTD 也是合法 TypeDescriptor，则判定 c 是 COL。给出 COL 总数，以及按类名分组的每组 COL 个数与 offset 集合。
2. 对每个 COL，找出所有满足 u32(T-4) == COL 的 T（即在 .rdata/.data 内 dword 扫描），并测该 T 起连续落在 .text [0x401000,0x7e038d) 的 dword 个数 n。输出：类名 / COL / T / offset / n / 第 n 个 dword 的值（终止词）。
3. 单独回答三个问题：
   Q1 属于 .?AVAbstractTypeClass@@ 的 COL 一共有几个，各自 offset 是多少，各自对应哪张 vtable（T 地址）与 n？
   Q2 属于 .?AVAbstractClass@@ 的 COL 一共有几个，各自 offset 与 T 与 n？
   Q3 类名含 Notice 的 COL（.?AVINoticeSink@@ / .?AVINoticeSource@@）在镜像里各有几个，T 是多少，n 是多少？若某类根本没有 COL，明确写 0。
4. 正控三条：必须让 u32(0x7e1ffc) = 0x7fb210；必须让 0x7e1fdc 与 0x7e1fd4 的 T-4 分别命中 AbstractTypeClass 的 offset 4 与 offset 8 的 COL；必须让 TypeDescriptor 0x817808 的名字读成 .?AVAbstractTypeClass@@。
   反控三条：把魔数判据去掉后 COL 总数必须变大（说明魔数判据真的在起作用）；把 pTD 魔数改成别的值时同一地址必须不再判为 COL；确认 u32(0x7e1f20) 不是 COL（它不是 4 字节对齐合法 COL）。

## 工具与方法约束
- 解释器：python3；可用 capstone、pefile。/home/t628/projects/ra2-campaign-forge/_r279/n_util.py 里有 rd / u32 / sec_of / SECS / _data（_data 是整文件字节）。
- 只允许静态读。不许运行 gamemd.exe，不许动态注入。
- 严禁对整段 .text 一次开 detail=True 反汇编（会 OOM）。本卡不需要反汇编 .text，只要读 dword。
- 一次命令输出全部证据：检索、统计、正反控全部在一条命令里跑完，禁止把一个事实拆成多次单点命令。
- 卡面与产物中不要使用反引号字符。

## 交付
把脚本写到 /home/t628/projects/ra2-campaign-forge/_r278e/e1_colcensus.py，输出同时 tee 到 e1_colcensus.txt。最终消息里给：
- COL 总数与按类分组表（类名 / COL 地址 / offset / T / n）
- Q1 Q2 Q3 的直接答案
- 正控 3 条 + 反控 3 条的实测值
- 你认为主会话样本里最可能写错的一条
