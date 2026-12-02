# R209-EXEC-T1 独立复算：TeamTypeClass INI 装载器 0x6f1090 与写回器 0x6f1550 的 33 键 <-> 对象偏移 双向对称表

## 环境与硬约束
- 工作目录 /home/t628/projects/ra2-campaign-forge。二进制 ra2bench/gamemd.exe。
- 只用 python3 + capstone（已装）+ /home/t628/projects/ra2-campaign-forge/_r185/pe185.py 做 VA 到文件的映射（P.RAW, P.r2o(va), P.cstr(va), P.where(va)）。
- 禁止一次性对整段 .text 开 md.detail=True 或 md.disasm() 全段；本任务只解码两个小函数区间，直接用 md.disasm(blob, va)，区间上限 0x1800 字节。
- 一次性取证：把全部检查写进单个 python 脚本，一次运行打印全部结论与断言计数，不要拆成多条命令。

## 背景（主会话已取得的结论，需要你独立复算，不要照抄）
- 0x7f47d0 是 .?AVTeamTypeClass@@ 主视图 vftable；slot[25]=0x6f1090（读 INI 写对象），slot[26]=0x6f1550（读对象写回 INI）。
- 0x6f1090 体 336 条 [0x6f1090,0x6f1542)，2 个 ret 4；0x6f1550 体 247 条 [0x6f1550,0x6f1861)，2 个 ret 4。
- 读入器：0x5295f0 = bool 读（ret 0xc）、0x5276d0 = int 读（ret 0x10）、0x528a10 = 字符串读、0x475540 = house 读（ret 0xc）。
- 写出器：0x529560 = bool 写（ret 0xc）、0x5275c0 = int 写（ret 0x10）、0x528660 = id 写、0x763610 = Waypoint 字母码编码器、0x475610 = house 写。
- 转换 helper：0x6e6310（Tag）、0x763690（Waypoint 解码）、0x691c00（Script）、0x6e85f0（TaskForce）。

## 必须独立复算并逐条打印 TRUE/FALSE 的断言（T1-T12）
- T1：0x6f1090 与 0x6f1550 的函数体边界（指令条数、区间、每个 ret 的字节与立即数）分别为 336/[0x6f1090,0x6f1542)/ret 4 与 247/[0x6f1550,0x6f1861)/ret 4。
- T2：0x6f1090 内 push 的 .data/.rdata 字符串（键名）去重后恰 33 个；0x6f1550 内同样恰 33 个；两集合完全相等（打印两个集合与差集）。
- T3：0x6f1090 中每个键 push 之后紧跟的那次读入器 call 的 5 条形参压栈顺序为 push 旧值 / push 键 / push 缓冲(edi=[esi+0x24]) / mov ecx,ebx / call，即"读改写"语义（打印其中 3 个实例的字节）。
- T4：0x6f1090 中对 [esi+off] 的写（mov byte/dword ptr [esi+off],reg）恰 33 条，且 off 集合与键一一对应、无两键共享同一 off（打印 off 排序表）。
- T5：0x6f1550 中对 [esi+off] 的写（目标操作数为 [esi+off] 的 mov）恰 0 条（写回器不修改对象），对 [esi+off] 的读恰 33 条。
- T6：0x6f1550 里每个写出器 call 的 3 条形参压栈顺序为 push 取值 / push 键 / push edi，且取值寄存器在 push 时刻的最近一次定义即 mov reg,[esi+off]（或经 call 0x763610 从 [esi+0xd4]/[esi+0xd8] 编码而来）。
- T7：33 个键在两侧的 off 完全一致（逐键打印 key 与 off，最后打印 33 一致 0 不一致）。
- T8：按"读入器/写出器 函数对"分类统计 33 键，必须自己数并如实报告四类各多少个、合计是否 33：bool 对（0x5295f0/0x529560）、int 对（0x5276d0/0x5275c0）、字符串对（0x528a10/0x528660）、house 对（0x475540/0x475610）。注意 Waypoint 与 TransportWaypoint 用的是字符串读入器 + 0x763690 解码 helper，不是 int 读入器——若你数出 int 为 6 而字符串为 5，请明确写出，这将推翻一份旧台账里"int 8"的分类。
- T9：+0xa0..+0xb8 区间的键与偏移：VeteranLevel +0xa0 int、MindControlDecision +0xc0 int、Loadable +0xa4、Full +0xa5、Annoyance +0xa6、GuardSlower +0xa7、Recruiter +0xa8、Autocreate +0xa9、Prebuild +0xaa、Reinforce +0xab、Whiner +0xac、Aggressive +0xad、LooseRecruit +0xae、Suicide +0xaf、Droppod +0xb0、UseTransportOrigin +0xb1、OnTransOnly +0xb3、Priority +0xb4、Max +0xb8、Group +0x9c、TechLevel +0xcc、House +0xc8、Waypoint +0xd4、TransportWaypoint +0xd8、Tag +0xd0、Script +0xe0、TaskForce +0xe4、AvoidThreats +0xf2、IonImmune +0xf3、TransportsReturnOnUnload +0xf4、AreTeamMembersRecruitable +0xf5、IsBaseDefense +0xf6、OnlyTargetHouseEnemy +0xf7。逐键 TRUE/FALSE。
- T10：+0xa2/+0xa3/+0xb2/+0xa1 四个偏移在两侧 33 键表中均无认领（反控）。
- T11：0x6f1090 对 [esi+0xc4] 与 [esi+0xc8] 的写共 4 条（0x6f10ee/0x6f10f4/0x6f110c/0x6f1112），这 4 条不是键写入（House 键的读入器 0x475540 在 0x6f10dc，其落点也是 +0xc8，需辨析：+0xc8 共几条写、分别在哪）。
- T12：0x6f1550 结尾 0x6f185a 分支（xor al,al 后 ret 4）对应 0x6f1559 call 0x410b90 返回 0 的早退；0x6f1857 ret 4 对应返回 al=1。

## 硬性要求
- 每条断言必须由脚本实测打印 PASS/FAIL，最后打印总断言数与 FAIL 数。
- 脚本落盘到 /home/t628/projects/ra2-campaign-forge/_r209/x1_exec_r209.py，运行输出落 _r209/x1_exec_r209.txt。
- 结论只用实测数字，禁止预估；不确定的写 UNKNOWN 并说明原因。
- 回复正文只需：断言总数、FAIL 数、与主会话结论不一致的条目清单（逐条给实测数字）。
