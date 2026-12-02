# 执行卡 B（R259）：8 对的 RTTI 基类链独立证 + 构造函数字节取证

你是执行员。工作目录 /home/t628/projects/ra2-campaign-forge。产物只许落在 _r259_r17/exec/ 下。

## 背景
R258 用「构造器内先 c7 06/c7 00 装宿主表常量、随后 c7 46/c7 86 装成员表常量」证明了 8 张成员子对象表的宿主身份。
这一步只用了一条判据（同寄存器 + 顺序 + 窗口）。本轮要问：**RTTI 三表（COL/CHD/BCD）这条完全独立的证据线，能不能给同一结论提供佐证或反例？**

8 对（宿主表 -> 成员表，位移）：
  0x7f0508 RadioClass -> 0x7e180c VectorClass<TechnoClass*>  disp=224
  0x7ea5f4 INIClass -> 0x7e1b04 GenericList              disp=12
  0x7ea6ac GraphicMenuShortcutItem -> 0x7e37ec VectorClass<unsigned int> disp=16
  0x7eea94 DynamicVectorClass<MapStage*> -> 0x7eea54 DynamicVectorClass<MSSfxEntry*> disp=68
  0x7efee4 DynamicVectorClass<PlanningMemberClass*> -> 0x7efec4 DynamicVectorClass<PlanningBranchClass*> disp=32
  0x7f4108 SwizzleManagerClass -> 0x7f4154 VectorClass<SwizzlePointerClass> disp=28
  0x7f6f3c Campaign@WorldDominationTour -> 0x7f6f7c VectorClass<rc_ptr<Conflict>> disp=24
  0x7f0954 ReferenceCounted -> 0x7f7144 DynamicVectorClass<AnimationPalette*> disp=188

## 要回答的 4 个问题（逐条给数字，不许只给结论）
Q1 完整解析 RTTI：对全部 1214 张表，从 vtable 前 4 字节取 COL 指针，按本镜像布局解 COL：
   [0]=signature(恒 0) [1]=offset [2]=cdOffset(恒 0) [3]=pTD [4]=pCHD。
   然后 CHD: [0]=signature [1]=attributes [2]=numBaseClasses [3]=pBaseClassArray(BCD* 数组)。
   BCD 定长 24 字节：pTD, numContainedBases, mdisp, pdisp, vdisp, attributes。
   输出每张表的：类名(TD+8 的 C 串)、numBaseClasses、各 BCD 的 (类名, mdisp, attributes)。
   注意：本镜像 COL 是 5 dword，vtable[-4] 就是 COL 指针本身（不是 COL+某个偏移）。
   必须先在已知的 3 张表上验证解析正确（见 Q4 的正控要求）再全量跑。
Q2 对上面 8 对，回答：成员表 V 的类名是否出现在宿主表 H 的 BCD 链里？H 的类名是否出现在 V 的 BCD 链里？
   若都不出现（预期如此），说明这些成员表的静态类型不是宿主类的基类，其身份只能靠代码侧判据确定 ——
   这本身是一条重要的负结果，要写清楚。
Q3 对 8 对，用 CHD.attributes bit0 判据（R204 已证：bit0==1 等价于该类存在 mdisp!=0 的 BCD，954/954 双向零例外）
   检查宿主表 H 的 attributes：是否 bit0==1？成员表 V 呢？给出 8 对各自的 (attrs_H, attrs_V)。
   若 H 全部 bit0==1，说明"宿主有非零基类位移"与"宿主内装了成员子对象"相容（一致性检查，不是独立证）。
Q4 正控与反控（必须做）
   正控 P1：0x7e195c（MouseClass 系列，md 里含 21784）解析出的 BCD 链里必须能读到 mdisp=21784 的那一项，且其类名是 INoticeSink 或 INoticeSource 之一。
   正控 P2：0x7e1f24 的 md=[0,0,0,0,4,4,8,12]，解析后 BCD 的 mdisp 集合应与之一致（顺序可不同）。
   正控 P3：任选 20 张表，CHD.pBaseClassArray 必须在 .rdata，numBaseClasses <= 200。
   反控 N1：把 vtable[-4] 手工改成 0（丢掉 COL），解析器必须报"无 COL"而非崩溃。
   反控 N2：把某张表的 pCHD 指向自身，必须被检测为环/非法而不是无限循环。
   反控 N3：随机取 100 个 .rdata 地址当"伪 vtable"，用同一流程解析，命中合法 RTTI 的比例应很低（报出百分比），
   用于说明"解析成功"本身有鉴别力。

## 字节取证（与上面独立的一条线）
Q5 对 8 对中的 3 对（建议 0x7f0954/0x7f7144、0x7f0508/0x7e180c、0x7f6f3c/0x7f6f7c），
   给出构造函数里那段指令的**十六进制字节**和**完整反汇编窗口**（前后各 8 条指令），
   并标注宿主存点地址、成员存点地址、两者之间的指令。
   核对：成员存点的 disp 是否恰好等于该构造函数第一个参数（this）下成员的真实布局位置 ——
   若无从判断，就如实说"无从判断"，不许编。

## 纪律
- 一次到位：少量命令测完全部数字。后台命令带 timeout，收口 ps 确认无残留。
- 防 OOM：不要对整段 .text 开 detail=True；只用小窗口反汇编（每处 <= 64 条指令）。
- 不要修改仓库既有文件；只在 _r259_r17/exec/ 下新建。产物中不要出现反引号字符。

## 交付
1. _r259_r17/exec/cardB_rtti.json：Q1 全量表解析摘要（表数、解析失败数及原因分布）、Q2/Q3 的 8 对明细、Q4 六个控的实测值。
2. _r259_r17/exec/EVIDENCE_B.md：布局说明、8 对明细表、三处字节窗口、控的实测值、命令行。
3. 最终回复：Q2 的 8 对命中数（H 在 V 链 / V 在 H 链 各几个）、Q3 的 attrs 分布、N3 伪 vtable 命中率、正控 3 条是否全过。
