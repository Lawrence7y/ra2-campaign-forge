R280-C-AUDIT（跨家族只读审计卡 · t628 本机 · 50 轮配额 · 一次到位）

# 角色与范围
你是 deepseek 家族的只读审计员。只审下面 7 条主张，逐条给 CONFIRMED 或 REFUTED 并附你自己算出的数字。
不要重跑整轮普查，不要读仓库其他无关文件，不要追查 harness / re-tool / server.py / re_guardian.py 源码，不要元审计。

# 二进制
/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
sha256 = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476  size = 4825360  ImageBase = 0x400000
段：.text VA=0x401000 vsize=0x3df38d raw=0x1000；.rdata VA=0x7e1000 vsize=0x30074 raw=0x31000；.data VA=0x812000 起。
防 OOM：禁止整段 .text 一次性 detail 反汇编；64KB 分块、用完 del；skipdata 伪指令无 operands，取 operands 前必须判 i.id!=0。

# 待审 7 条主张
P1. [reg+0x539c] 形态站点（mem.base 非零、index 为 0、disp 恰 0x539c）在 .text 共 45 处，
    分类为 9 处写内存（0x4f5992 0x50bf77 0x6a4eae 0x6a5070 0x6a6534 0x6a691c 0x6a74b6 0x6a7605 0x6a798c）、
    32 处读内存、1 处 lea（0x40d2a5）、3 处 x87（0x50bf0b fld、0x50c010 fmul、0x50c016 fstp）。

P2. 该索引用于两套并行记录数组：
    全局数组 0xb07c48 起、元素步长 0x60、上界 0xb07dc8（0x6a7ea7 mov edi,0xb07c48；0x6a7ec6 add edi,0x60；
    0x6a7ecf cmp edi,0xb07dc8），即 0xb07dc8-0xb07c48 = 0x180 = 4 x 0x60；
    对象内数组基址 this+0x1544、步长 0xf94（0x6a7ef4..0x6a7f01 的乘数链 (idx*32-idx)*8+idx 再 shl 2 得 idx*0xf94）。
    因此 0x1544 + 4 x 0xf94 = 0x5394，即对象内数组占 [this+0x1544, this+0x5394)，
    0x539c 是数组结束后第二个 dword 字段，不在数组内部。旁证：0x6a7d50 cmp esi,4 的循环计数器上限为 4。

P3. 0x6a7ee9 调用的 0x723ea0 函数体为 0x723ea0 起 87 条指令，末指令在 0x723f6a 且为 ret 0xc（不是 ret 4）。

P4. 全局 [0x887368] 指向 CCToolTip 对象：虚表基址 0x7f74c4，RTTI 修饰名 .?AVCCToolTip@@，numBase = 2，
    0 基槽数 = 6（槽 6 与槽 7 的 dword 均为 0）。
    构造在 0x77778d push 0x268 / 0x777792 call 0x7c8e17 / 0x7777a3 call 0x724000 / 0x7777a8 mov dword [esi+0x264],7 /
    0x7777b2 mov dword [esi],0x7f74c4 / 0x7777b8 mov [0x887368],esi。
    全镜像对 0x887368 的引用共 74 处，其中写 3 处（0x7777b8 0x7777c3 0x777803）。

P5. RTTI 的 COL 字段序实测是：TypeDescriptor 指针在 COL+0xc、ClassDescriptor 指针在 COL+0x10
    （不是 COL+8 与 COL+0xc）。双标定：COL 0x805ea0（TabClass）-> TD 0x816c58 名 .?AVTabClass@@、
    CHD 0x805e90 numBase 10；COL 0x7fffb8（ShapeButtonClass）-> TD 0x8202b8、CHD 0x7fffa8 numBase 5。
    若按「CHD 在 COL+8」解，0x805ea0+8 处是 0，numBase 取不到。

P6. 对象字段 [this+0x5544] 共 13 处站点 = 5 写（0x6cfe74 0x6d08c1 0x6d0947 0x6d1639 0x6d16eb）+ 8 读。
    进入例程 0x6d1610：0x6d161b jne 0x6d1655（已置位则直接返回）、置 1 前先 push 0xb0cc40 调 [vt+0x34]、
    push 0xf1 调 0x724730、置 1 后 call 0x6d1200 并置 [this+0x5545]=1、push 0 调 [vt+0x38]。
    退出例程 0x6d1660：0x6d166e je 0x6d1769（未置位则直接返回）、循环 25 个命令槽各调 [vt+0x34]、
    再 push 0xb0ccb0 调 [vt+0x34]、遍历 25 项映射表并逐项 push [槽+0x24] 调 0x724730、push 0xf0、
    清 0 后 push 0xb0cc40 调 [vt+0x30]。
    0x6cfe74 处初始化值为 1（同函数 0x6cfe6c mov al,1 后连续写 0x5544/0x5545/0x5546）。

P7. 两个面板全局对象 0xb0cc40 与 0xb0ccb0 都由元素构造器 0x69dcf0 构造：
    0x6cfc40 mov ecx,0xb0cc40 / 0x6cfc45 call 0x69dcf0；0x6cfc00 mov ecx,0xb0ccb0 / 0x6cfc05 call 0x69dcf0；
    两处随后都 push 一个 thunk（0x6cfc60 / 0x6cfc20）并 call 0x7c978a 注册析构。

# 交付要求
写脚本 /home/t628/projects/ra2-campaign-forge/_r280_lead/audit_c.py，输出 /home/t628/projects/ra2-campaign-forge/_r280_lead/audit_c.txt。
每条主张至少两项独立实测数字，不要引用我给的数字作为你自己算出的结果（要自己重算后比对）。
反控至少两条，建议：(a) disp 0x539d 与 0x539b 的站点数应为 0；(b) 用 vt 0x7edfb4 走同一套 RTTI 代码应得 .?AVTabClass@@ 与 numBase 10。
每个结论行以 PASS（CONFIRMED）或 FAIL（REFUTED）开头，末行 TOTAL CONFIRMED=n REFUTED=m。
卡面与输出文本禁止出现反引号字符。
