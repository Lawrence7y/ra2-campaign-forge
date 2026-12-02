# R208 A1 · 只读跨家族审计：House 对象布局 / TypeList 容器 / SideClass 全局向量

你是审计员，只读。**禁止读 _r208/ 目录下任何 x1..x4 recon 产物**（那是提案方自己的输出）。
请直接从 ra2bench/gamemd.exe 独立复算下面 14 条断言，对每条给出 TRUE / FALSE / PARTIAL，
并给出你自己测到的关键数字（体条数、ret 立即数、地址）。凡判定 FALSE 的必须给出反例地址。

口径提醒：全 .text 线性扫描必须逐字节重同步（disasm_lite 遇坏字节会返回不前进，若按块长直接
前进会静默丢字节）；函数体用 count=1 递归可达（遇 ret 停）。禁止对整段 .text 开 detail=True。

## 断言
A1. 0x512dc0 递归体为 27 条、区间 [0x512dc0,0x512e1d)、唯一 ret 在 0x512e1a 且为 ret 8。
A2. 0x512dc0 体内先后把两个 .rdata 常量写入 [reg]（vfptr）：先 0x7eac28、后 0x7eac88；
   两者 RTTI 修饰名分别为 ?AV?$VectorClass@PBVInfantryTypeClass@@@@ 与
   ?AV?$DynamicVectorClass@PBVInfantryTypeClass@@@@（取 COL 在 vt-4、TD 在 COL+0xc、
   名字串在 TD+8）。
A3. 0x513190 与 0x513560 与 0x512dc0 结构同构（各 27 条、ret 8），安装的 vfptr 分别为
   (0x7eac48, 0x7eaca8) 与 (0x7eac68, 0x7eacc8)，RTTI 分别为 Unit / Aircraft 版本。
A4. 上述 6 张 vftable 各自从 vt 起连续落 .text 的槽数都是 7。
A5. 0x5113f0 递归体 147 条、区间 [0x5113f0,0x511648)、两个 ret 都落在 c20400（ret 4）。
A6. 0x5113f0 体内的直接 call 目标恰为 5 个静态目标 + 1 个间接调用：
   0x410800、0x5138f0、0x513940、0x513990、0x410230、call dword ptr [edx+8]。
A7. House 对象内存在 3 个容器，基址分别 0x14c、0x168、0x184，两两间距 0x1c；
   三者的 vfptr 在 0x5113f0 之后被改写为 0x7eac08 / 0x7eabe8 / 0x7eabc8，其 RTTI 修饰名
   分别为 ?$TypeList@PBVInfantryTypeClass@@@@ / Unit / Aircraft。
A8. 该 3 个容器在被改写 vfptr 时同时写入 +0x14 = 0x0a、+0x10 = 0，且在装载器里另有
   +0x18 的写入（值来自栈上临时容器）。
A9. 0x5113f0 对 [esi+0x1a4..0x1a8] 五个字节写入依次为 0x41 / 0 / 0 / 1 / 0，其中 0x41 与 1
   是立即数、其余来自寄存器 ebx（早已 xor 为 0）。
A10. 0x5113f0 把 7 个 double 槽 +0xc8..+0xf8（步长 8）全初始化为 IEEE754 的 1.0
   （低 dword 写 0、高 dword 写 0x3ff00000），把 19 个 float 槽 +0x100..+0x148（步长 4）
   全初始化为 0x3f800000（float 1.0）。
A11. 0x8b4120 处是一个 DynamicVectorClass 型全局对象，字段语义为：
   [0x8b4120]=vfptr、[0x8b4124]=Items、[0x8b4128]=Capacity、[0x8b4130]=ActiveCount、
   [0x8b4134]=GrowthStep、0x8b412c=IsAllocated(byte)、0x8b412d=IsFixed(byte)；
   该对象总长 0x18，0x8b4138 起是另一个全局对象（其引用与 0x8b4120 家族无关）。
A12. 0x6a46d0 是「按名字在 0x8b4124 数组里线性查下标」的静态函数：体 28 条、两个 ret 都是
   裸 c3，未命中返回 -1，命中返回 esi（下标）；名字取 [item+0x24]。
A13. 0x6a46d0 用的字符串比较是 0x7c8d20，该函数是大小写不敏感比较（体 0x7c8d20-0x7c8df0
   共 85 条、1 个 ret），不是 strcmp。
A14. 0x6a4550 是 SideClass 的构造器：体 50 条、唯一 ret 在 0x6a460d 且为 ret 4；
   它把 [esi]..[esi+0xc] 装上 4 个 vfptr（0x7f2ec0/0x7f2ea4/0x7f2e9c/0x7f2e94，RTTI 全为
   ?AVSideClass@@），把 [esi+0x98] 装 0x7e4dd8，然后把自己追加进 0x8b4120 那个全局向量。

## 输出纪律
- 一条命令跑完全部 14 条，输出 JSON 到 _r208/a1_audit.json 与标准输出摘要。
- 每条给 TRUE/FALSE/PARTIAL + 你的实测数字；FALSE 必须给反例地址。
- 最后一行写：断言 14 项 / TRUE n / FALSE m / PARTIAL k。
- 严禁反引号；严禁整段 detail=True；后台命令带 timeout，收口确认无孤儿进程。
