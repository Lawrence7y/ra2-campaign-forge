# 卡 R279-B —— 用「调整 this 的 thunk 立即数」独立检验 RTTI 视图偏移集合

只读静态取证。项目根 /home/t628/projects/ra2-campaign-forge。目标 ra2bench/gamemd.exe
（sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，4825360 字节）。
环境 python3 + capstone 5.0.7 + pefile。禁 venv、禁 pip、禁改共享文件，写域仅 _r279/b_ 前缀。禁 git commit。
**最多 80 轮**。一个事实只允许一次脚本运行拿全（检索+统计+反控同一命令）。不要读主会话脚本，自己写。
卡面与产物禁反引号。

## 段表口径（必须照此）
.text VA 0x401000 vsize 0x3df38d raw 0x1000 rawsz 0x3e0000。
.rdata VA 0x7e1000 vsize 0x30074 raw 0x3e1000。.data VA 0x812000 vsize 0x367be4 raw 0x412000 rawsz 0x6c000。
.data 的 vsize 大于 rawsz，落虚拟尾部的地址不可读，必须返回 None。
type_info vftable 常量 0x7f9594。

## 背景（判据输入，不要重新论证）
MSVC 多重继承下，次视图（secondary view）占据的 vtable 槽里若不是真函数，就是**调整 this 的
thunk**：典型形态 sub ecx, imm（thiscall 下 ecx 是 this）或 sub dword ptr [esp+4], imm
（stdcall/其它约定下 this 在栈上）紧接 jmp 真函数。这个 imm 就是子对象在完整对象内的偏移，
与 RTTI COL 的 +4 字段（mdisp）语义相同。R276 已从**写侧**（构造器把次视图 vptr store 到
[obj+mdisp]）证出 mdisp 集合为 {4,8,12,24,36,40,44,1728,21784}（另有 bad_cast / _com_error
两个异常 COL，基类数为 0，须排除）。

## 要回答的问题
.text 里实际存在的调整 this thunk 的立即数集合，与上面这个 mdisp 集合是不是同一批数？
候选解释互斥：
- H-A 是：thunk 立即数逐个落在 mdisp 集合内（集合外站点数接近 0），且 thunk 的目标槽位与该视图 vtable 的槽内容对得上；
- H-B 不是：thunk 立即数是一个更宽/不同的偏移集合（例如普通的 this 指针位移、栈清理），mdisp 与 thunk 无关。
判别必须给出：thunk 立即数的直方图、集合内/集合外的站点数与占比、以及**可失败的反控**
（把 thunk 判据换成不含 sub-this 语义的等价长度模式，命中数应显著不同）。

## 必须做的取证（一次命令内完成）
1. 从字节重建 census（4 字节对齐 c：dword[c]==0、dword[c+0xc] 指向 vftable 为 0x7f9594 且 +8 处
   是 .?AV/.?AU 名串的 type_descriptor；vtable：4 字节对齐 va 满足 dword[va] 落 .text 且
   dword[va-4] 是已知 COL）。报 COL 数 / vtable 数 / mdisp 直方图，与 1216 / 1214 对照。
2. 满覆盖扫描 .text（64KB 分块、skipdata=True、detail=True、mnemonic 首字符是点号的合成数据跳过），
   报指令总数。枚举两类 thunk 起点：
   (a) sub ecx, imm8/imm32 后**紧跟** jmp 且 jmp 目标在 .text 内；
   (b) sub dword ptr [esp+imm8], imm8/imm32 后紧跟 jmp 且目标在 .text 内。
   报每类的站点数、不同 imm 值、以及 imm 直方图（降序前 20）。
3. 判定：imm 落在 mdisp 集合 {4,8,12,24,36,40,44,1728,21784} 的站点数、集合外站点数、占比。
   同时报 imm 集合中出现但不在 mdisp 集合的值（若有，逐个列出并各给 2 个站点地址与字节）。
4. 交叉核验（这是本卡的关键证据）：对每个 thunk 起点，取它的 jmp 目标 T；再判断 T 是否出现在
   某张次视图（mdisp!=0 的 COL 所配对的 vtable）的槽表里。报「thunk 目标落在次视图槽表内」的比例，
   并给至少 5 组具体三元组：(thunk 地址, imm, jmp 目标, 该目标所在的 vtable 地址与该 vtable 的 mdisp)。
5. 反控三条：
   (a) 把判据换成 sub ecx, imm 但后面不是 jmp 而是其它指令，报站点数（应为不同数量级）；
   (b) 把所有 imm 加 1 后重算集合内占比（应显著下降）；
   (c) 随机抽取同样数量的 .text 4 字节对齐地址当 thunk 起点，报满足判据的个数（应接近 0）。

## 交付
_r279/b_thunk.txt：
- 节 0 结论段（先写）：H-A 还是 H-B 被支持，给三个触发数字（集合内站点数 / 集合外站点数 / 反控值）；
- 节 1 census 重建与对照；
- 节 2 两类 thunk 站点表与 imm 直方图；
- 节 3 集合内/外明细；
- 节 4 交叉核验表（含 5 组具体三元组与字节）；
- 节 5 三条反控结果；
- 节 6 无法判定与仍缺证据。

## 禁止
- 禁对整段 .text 开 detail=True 一次性 disasm 并保留全部指令对象（会 OOM）。64KB 分块，块内用完即弃。
- 禁在 skipdata=True 且 detail=True 时直接访问合成数据指令的 operands（抛 capstone.CsError），
  必须先按 mnemonic 首字符跳过。
- 禁把卡面里的数字直接当结论，必须自己算。
- 禁改任何非 _r279/b_ 前缀文件；禁改四件套 / FACT_INDEX / 门禁脚本。
- 禁追查 harness / server.py / re_guardian.py / re-tool 源码，禁做元审计。
