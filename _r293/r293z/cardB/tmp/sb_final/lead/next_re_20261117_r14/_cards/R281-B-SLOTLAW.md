# R281-B 执行卡：同类多视图的槽数不等律与 thunk 槽位守恒边界

## 环境
工作目录 /home/t628/projects/ra2-campaign-forge
可用 python3（capstone、pefile 已装）、rg、i686-w64-mingw32-objdump。只用静态分析，绝不运行 gamemd.exe。
共享读取器：_r279/common.py 提供 B、sec_of(va)->(段名,文件偏移)、dw(va)->dword、raw_span(段名)。
禁止对整段 .text 开 detail=True；只用 disasm_lite 或 <=64KB 分块。所有后台命令带 timeout。

## 已确立的背景（直接采信，不要重复验证）
- COL 识别：在 .rdata 与 .data 原始字节范围内按 4 字节步进，dword[c]==0 且 dword[c+0xc] 解析出合法 RTTI 名（头 dword 0x7f9594，名字串从 +8 起），即为 COL。实测 1216 枚 COL / 1214 张 vtable / 954 个 CHD。
- COL 布局 +0 signature、+4 mdisp（视图偏移）、+0xc pTypeDescriptor、+0x10 pClassDescriptor。
- vtable 识别：v 满足 dw(v-4) 是已知 COL 且 dw(v) 落 .text，槽长 = 连续 .text dword 数。
- this 调整 thunk 头形态四种：81 6c 24 dd imm32 / 83 6c 24 dd imm8 / 81 e9 imm32 / 83 e9 imm8，后接 e9 rel32 跳转。
- 已实测：次级视图（mdisp 非 0）槽内 thunk 条目共 305 条，thunk 槽号直方图 {0:101, 1:101, 2:101, 3:1, 4:1}；次级视图非 thunk 槽与同类主视图同槽号指针相等率 0/1013。
- HouseClass 有两张视图：mdisp=4 的 0x7ea884 只有 6 槽，mdisp=40 的 0x7ea80c 有 9 槽，其中槽 3/4 是 imm=4 的 thunk。这是目前唯一的槽数不等样本。

## 待回答的问题
当同一类的两张视图槽数不等时，thunk 槽位是否仍然落在「两张视图共有的槽号区间」内？
判别性观察：若 thunk 只出现在索引小于两视图槽数较小者的位置，则视图之间是前缀对齐（槽 i 在两表都指同一虚函数），可用作跨视图槽号守恒的唯一判据；若出现 thunk 槽号大于等于较小槽数，则视图之间不是前缀对齐，槽号守恒律必须弱化为「按 thunk 目标视图反查」而不是按同槽号。

## 必须产出（全部数字实测，禁止预估）
1. 全镜像按 CHD 归组（同一 CHD 视为同一类），统计每类的视图数、以及每类视图槽数的多重集合。报告「视图槽数不全相同」的类有多少个、占多视图类的比例（给分子分母）。
2. 对每个「槽数不全相同」的类，列出：类名、每个视图的 (COL 地址, mdisp, vtable 地址, 槽数, 槽内 thunk 条目数, thunk 的槽号列表)。
3. 对每个 (类, 次视图, thunk 条目)：报告 thunk 槽号 i，以及该 thunk 的 jmp 目标是否为「同类中某张视图的槽 i 指针」；把结果分成三类计数：(a) 目标等于同类 mdisp==M-a 视图槽 i（已知成立），(b) 目标视图槽数 <= i（越界，不可能同槽），(c) 其他不匹配。
4. 关键统计：在槽数不等的类里，thunk 槽号 i 与「该 thunk 目标视图的槽数」比较，报告有多少条 i >= 目标视图槽数（即越界）。若为 0 请明确写 0/总数。
5. 前缀对齐检验：对每个多视图类，取两张视图的共有槽号区间 [0, min(n1,n2))，统计「两表该槽指针相等」的条数（分子分母），并单独统计其中 thunk 槽占比。用这个数说明前缀对齐是否成立。
6. 反控（必须做）：把 thunk 槽号整体 +1 后重跑第 3 步的分类，报告 (a) 类命中数从多少降到多少，用于证明该判据不是永远返回真。
7. 结论一句话：槽数不等时 thunk 槽位是否守恒，并给出支持数字。

## 交付
输出写 _r281/cardB.txt（UTF-8 纯文本，含地址），脚本写 _r281/cardB.py。
不得写入 _cards/ 以外的四件套、不得改 FACT_INDEX、不得碰 .bak 与 R17_LEAD_BASELINE。
最终回复里贴出关键行（不超过 40 行）和结论。
