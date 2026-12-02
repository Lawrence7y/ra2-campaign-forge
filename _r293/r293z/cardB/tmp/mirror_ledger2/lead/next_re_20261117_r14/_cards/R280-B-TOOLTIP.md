R280-B-TOOLTIP（执行卡 · t628 本机 · 80 轮配额 · 一次取证到位）

# 任务
回答一个问题：全局指针 [0x887368] 指向的对象是什么类、由谁构造、它有哪几个虚函数，
以及 R279 待办②里「给出该类虚表槽 8 / 0x10 的实现者」这个前提是否成立。
结论必须全部由你自己实测的字节支撑。

# 二进制与工具
/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
sha256 = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476  size = 4825360
.text VA=0x401000 vsize=0x3df38d；.rdata VA=0x7e1000 vsize=0x30074 raw=0x31000。
RTTI 布局（已由 R279 定标，你须自证一次）：虚表基址 vt 的 dword[vt-4] = COL 地址；
COL: +0=signature、+4=mdisp、+8=ClassDescriptor 指针、+0xc=TypeDescriptor 指针（注意：TypeDescriptor 在 +0xc，
ClassDescriptor 在 +8）；CHD: +8=numBase、+0xc=基类数组指针；TD: +8=修饰名（.?AV 开头）。
定标样本：vt 0x7edfb4 -> COL 0x805ea0 -> 名 .?AVTabClass@@ numBase 10；vt 0x7e8088 -> COL 0x7fffb8 -> 名 .?AVShapeButtonClass@@ numBase 5。
防 OOM 同 R280-A：64KB 分块、用完 del、skipdata 伪指令无 operands，取值前判 i.id!=0。

# 待核主张（逐条 PASS/FAIL 并附自测数字）
C1. 0x887368 的对象虚表基址是 0x7f74c4，其 RTTI 类名是 .?AVCCToolTip@@，numBase = 2。
    请自行从 0x7f74c4 反推 COL/TD/CHD 三个地址并打印原始字节与修饰名，不要只报名字。
C2. 该类虚表长度（0 基槽数，以首个 0 dword 为界）是 6，槽 6 与槽 7 均为 0。
    因此「该类虚表槽 8 / 0x10」这一提法不成立，请给出 REFUTED 并说明 0x10 这个偏移在该表内不是槽。
    同时请列出槽 0..5 的目标地址与每槽前 2 条指令，判定哪一槽是构造/析构型。
C3. 构造点：0x77778d push 0x268 / call 0x7c8e17（分配器）/ 0x77779c cmp esi,ebx / 0x7777a3 call 0x724000（基类构造）/
    0x7777a8 mov dword [esi+0x264],7 / 0x7777b2 mov dword [esi],0x7f74c4 / 0x7777b8 mov [0x887368],esi。
    销毁路径 0x7777f3..0x777803：取 [0x887368]、若非空 call dword [eax]（槽 0）后写 0。
    请核实分配大小 0x268 与最大已知字段偏移 0x264 的一致性，并核实槽 0 目标是否等于 0x7784a0。
C4. 全镜像对 0x887368 的引用共 74 处，其中写内存 3 处（0x7777b8、0x7777c3、0x777803），其余为读。
    请自己分块扫描给出总数与写点数，并给出「读点里 mov ecx,[0x887368] 与 mov eax,[0x887368] 各多少」。
C5. 0x6d04f0 函数体内 0x6d057f / 0x6d05a0 / 0x6d0613 / 0x6d0629 / 0x6d0659 五处取 [0x887368] 到 ecx 后紧跟
    push 立即数（含 0xf0 与 0xf1）与 call dword ptr [reg+disp]。请对每处给出完整 4 条指令与所调槽号，
    判定这五次调用落在 0x7f74c4 的哪个槽，并为该槽给出语义假设（只允许基于指令形态的假设，标注为假设）。
C6. 反控两条：(a) 用 vt 0x7e8088 走同一套 RTTI 代码应得 .?AVShapeButtonClass@@ 与 numBase 5（证明代码没整体错位）；
    (b) 把 COL 的 +8 与 +0xc 对调后解，应得 numBase 异常大或名字非 .?AV 开头（证明字段序没被我给反）。

# 交付
工作目录 /home/t628/projects/ra2-campaign-forge/_r280_lead/，文件名前缀 cardB_（cardB.py 与 cardB.txt）。
单条命令输出全部证据，末尾打印 TOTAL PASS=n FAIL=m。
卡面与输出文本禁止出现反引号字符。不追查 harness / re-tool 源码，不做元审计。
