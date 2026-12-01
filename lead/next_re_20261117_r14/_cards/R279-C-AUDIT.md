R279-C-AUDIT（跨家族只读审计卡 · t628 本机 · 50 轮配额 · 一次到位）

# 角色与范围
你是 deepseek 家族的只读审计员。只审下表 6 条主张，逐条给 CONFIRMED 或 REFUTED 并附你自己算出的数字。
不要重跑整轮普查，不要读仓库其他无关文件，不要追查 harness / re-tool / server.py 源码，不要元审计。

# 二进制
/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
sha256 = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，size = 4825360
段表：.text VA=0x401000 vsize=0x3df38d；.rdata VA=0x7e1000 vsize=0x30074 raw=0x31000
（.rdata 只有 raw 200704 字节可读，即 VA 0x7e1000 到 0x812000）
COL 布局：dword[0]=signature、dword[1]=mdisp、dword[2]=pTypeDescriptor、dword[3]=pClassDescriptor。
TypeDescriptor：+0 为 vftable ptr、+8 为修饰名（.?AV 开头）。
ClassDescriptor：+8 = numBase，+0xc = 基类数组地址（元素是 BaseClassDescriptor 的绝对 VA，不是 RVA）。

# 待审 6 条主张
P1. 0x6d04f0 作为 dword 在 .rdata 恰好出现 3 次，地址 0x7e1a3c、0x7ee08c、0x7f116c；
    三处的所属虚表基址分别是 0x7e1964、0x7edfb4、0x7f1094，零基槽号都是 54；
    三张表的 COL 分别是 0x7fab38 (.?AVMouseClass@@, numBase 12)、0x805ea0 (.?AVTabClass@@, numBase 10)、
    0x809060 (.?AVScrollClass@@, numBase 11)。.text 内该 dword 出现 0 次。
P2. 三张表所在类的 RTTI 基类链实际测出为（基类数组元素按绝对 VA 解）：
    MouseClass -> MouseClass, ScrollClass, TabClass, SidebarClass, PowerClass, RadarClass, DisplayClass,
    MapClass, GScreenClass, UIGameMap, UIUnknown, INoticeSink(共 12 项)；
    TabClass -> TabClass, SidebarClass, PowerClass, RadarClass, DisplayClass, MapClass, GScreenClass,
    UIGameMap, UIUnknown, INoticeSink(共 10 项)；
    ScrollClass -> ScrollClass, TabClass, SidebarClass, PowerClass, RadarClass, DisplayClass, MapClass,
    GScreenClass, UIGameMap, UIUnknown, INoticeSink(共 11 项)。
    即 SidebarClass 是 TabClass / ScrollClass / MouseClass 三者的共同基类。
P3. 沿该链往上，虚表长度依次为：GScreenClass 22、MapClass 30、DisplayClass 50、RadarClass 54、
    PowerClass 54、SidebarClass 55、TabClass 55、ScrollClass 55、MouseClass 55（均为 0 号主视图，
    mdisp=0）。槽 54 只在 SidebarClass 及以上存在；SidebarClass 的槽 54 = 0x6a7d70，
    TabClass / ScrollClass / MouseClass 的槽 54 = 0x6d04f0。
P4. 0x6d04f0 是 0x6a7d70 的唯一 E8 直接调用者，调用点在 0x6d04fc。
    且 0x6a7d70 只有两条 ret 4 出口，分别在 0x6a7fc0 与 0x6a807c。
P5. 0x6a7d70 读 [ecx+0x53a5] 与 [ecx+0x539c]，写 [ecx+0x53a5] 与 [ecx+0x53a6]，
    其返回的 al 语义为「状态是否发生变化」（setne），不是错误码也不是对象指针。
P6. 0x4e1a00（20 张 Gadget 派生 UI 控件虚表的 +0x5c 槽，20/20 全同）的收尾指令是 c3（plain ret），
    而 0x4e1570（+0x2c 槽）与 0x4e1920（+0x34 槽）的收尾都是 c2 04 00（ret 4）。
    因此「三个槽都是 ret 4」的表述对 0x4e1a00 不成立。

# 交付要求
写脚本 _r279/audit/auditC.py，输出 _r279/audit/auditC.txt。
每条主张至少两项独立实测数字（例如 P3 要求自己重建虚表长度与槽 54 取值，不要引用我给的数字）。
反控至少两条：例如把基类数组元素当 RVA 解（相对 CHD 或相对基类数组起点）应得 0 个合法类名，
用来证明绝对 VA 是对的；以及用 0x4f4240（三表槽 0）验证槽号提取器没有整体错位。
每个结论行以 PASS（CONFIRMED）或 FAIL（REFUTED）开头，末行 TOTAL CONFIRMED=n REFUTED=m。
卡面与输出文本禁止出现反引号字符。禁止整段 .text 一次性 detail 反汇编。
