# 卡 R279-A —— 独立重算 .text 间接调用位移谱，并判定它是否对上 RTTI 视图偏移集合

只读静态取证。项目根 /home/t628/projects/ra2-campaign-forge。目标 ra2bench/gamemd.exe
（sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，4825360 字节）。
环境 python3 + capstone 5.0.7 + pefile。禁 venv、禁 pip、禁改共享文件，写域仅 _r279/a_ 前缀。禁 git commit。
**最多 80 轮**。一个事实只允许一次脚本运行拿全（检索+统计+反控同一命令）。不要读主会话脚本，自己写。
卡面与产物禁反引号。

## 段表口径（必须照此，不得自行推导）
.text VA 0x401000 vsize 0x3df38d raw 0x1000 rawsz 0x3e0000。
.rdata VA 0x7e1000 vsize 0x30074 raw 0x3e1000。.data VA 0x812000 vsize 0x367be4 raw 0x412000 rawsz 0x6c000。
注意 .data 的 vsize 远大于 rawsz，落在虚拟尾部（无文件字节）的地址必须视为不可读，返回 None。
type_info 的 vftable 常量是 0x7f9594；类名是 type_descriptor 起点 +8 处的 .?AV 或 .?AU 前缀 C 串。

## 背景（已定案，作为判据输入，不要重新论证）
RTTI COL = (0 签名槽, mdisp, 0, td, CHD)，COL 的 +4 字段 mdisp 就是该视图在对象内的偏移。
实测 COL 1216 个、vtable 1214 张，mdisp=0 的 COL 954 个（主视图），非 0 的 262 个（次视图），
非零 mdisp 取值集合只有 {4,8,12,24,36,40,44,1728,21784} 加两个异常值（bad_cast/_com_error，基类数 0，可排除）。

## 要回答的问题
调用方在 call dword ptr [reg+disp] / jmp dword ptr [reg+disp] 里使用的 disp，
是不是就是上面这个 mdisp 视图偏移集合？候选解释互斥：
- H-A 是：mdisp 集合上的站点数显著高于同数量随机 displacement 桶的零分布（须做频次/桶数匹配的对照，不能只看绝对占比）；
- H-B 不是：mdisp 桶的站点数与随机抽同等数量桶的零分布无差异，占比高只是因为它们本身就是高频小位移（如 4/8/12 是普通结构体字段偏移）。
判别必须给出「mdisp 桶站点总数」与「同桶数随机抽样零分布的 min/median/max」，以及频次匹配版对照。

## 必须做的取证（一次命令内完成）
1. 从字节重建 census：.rdata 与 .data 的 raw-backed 区间内，4 字节对齐 c 若满足 dword[c]==0、
   dword[c+0xc] 指向一个 vftable 为 0x7f9594 且 +8 处是 .?AV/.?AU 名字的 type_descriptor，则 c 是 COL，
   取 dword[c+4] 作为 mdisp。vtable 判定：4 字节对齐 va 若 dword[va] 落在 .text 且 dword[va-4] 是已知 COL。
   报 COL 数 / vtable 数 / 不同类名数 / mdisp 直方图。与 1216 / 1214 / 954 逐个对照给 EQUAL 或 DIFF。
2. 满覆盖扫描 .text（64KB 分块、skipdata=True、detail=True、合成数据指令按 mnemonic 首字符是点号跳过），
   报指令总数与合成数据条数。统计所有 mnemonic 为 call 或 jmp 且第一操作数是内存操作数的站点，分三类：
   (a) 绝对地址基址（base==0，即 [0x...]）；(b) 基址寄存器 + disp，其中 index==0；
   (c) 含 index 的 SIB 形态。报三类站点数。再统计 (b) 类里 disp==0 的条数、disp!=0 的条数、
   负 disp 条数、不同 disp 桶数、是否所有桶都是 4 的倍数。
3. 把 (b) 类所有站点的 disp 收集成直方图，报站点数最多的前 20 个桶（十六进制 disp 与条数）。
4. 判定 H-A/H-B：算 mdisp 集合（只取 {0,4,8,12,24,36,40,44,1728,21784}）内各桶的站点数与合计，
   再抽 200 次同桶数的随机 displacement 桶集合，报其合计的 min/median/max。另做一次频次匹配对照：
   优先选与 mdisp 桶同频的桶组合，报其合计。给出结论。
5. 反控：把 mdisp 集合整体 +1（变成奇数集合）重算一次站点合计，报数值并与第 4 步比较。

## 交付
_r279/a_calldisp.txt：
- 节 0 结论段（先写）：H-A 还是 H-B 被支持，给出触发它的三个数字（observed / null median / null max）；
- 节 1 census 重建与 1216/1214/954 对照表；
- 节 2 三类站点表与 (b) 类细分；
- 节 3 前 20 桶直方图；
- 节 4 null 对照表；
- 节 5 反控结果；
- 节 6 无法判定与仍缺证据。

## 禁止
- 禁对整段 .text 开 detail=True 一次性 disasm 并保留全部指令对象（会 OOM）。64KB 分块，块内用完即弃。
- 禁在 skipdata=True 且 detail=True 时直接访问合成数据指令的 operands（会抛 capstone.CsError
  Information irrelevant for data instruction in SKIPDATA mode），必须先按 mnemonic 首字符跳过。
- 禁把卡面里的数字直接当结论，必须自己算。
- 禁改任何非 _r279/a_ 前缀文件；禁改四件套 / FACT_INDEX / 门禁脚本。
- 禁追查 harness / server.py / re_guardian.py / re-tool 源码，禁做元审计。
