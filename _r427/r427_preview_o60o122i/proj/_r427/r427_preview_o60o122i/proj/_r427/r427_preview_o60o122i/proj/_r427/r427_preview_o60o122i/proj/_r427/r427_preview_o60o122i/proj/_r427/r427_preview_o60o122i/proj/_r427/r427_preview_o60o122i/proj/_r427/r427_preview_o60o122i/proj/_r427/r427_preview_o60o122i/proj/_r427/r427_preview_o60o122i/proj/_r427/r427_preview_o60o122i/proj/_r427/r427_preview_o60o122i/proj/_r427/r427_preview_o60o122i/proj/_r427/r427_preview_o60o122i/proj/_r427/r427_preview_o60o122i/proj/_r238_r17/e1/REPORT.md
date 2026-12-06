# R238-E1 独立复算报告

复算命令（全部结论均由同一条命令产出）：python3 _r238_r17/e1/e1.py
代码文件：_r238_r17/e1/e1.py
原始输出：_r238_r17/e1/RAW.txt
输入：ra2bench/gamemd.exe（PE32，ImageBase 00400000），out/reverse/symbols.json
工具：python3 + capstone + pefile，复用 _r237_r17/lib.py；全段仅 bytes.find / dword 流式取证，未对 .text 开 md.detail=True。

身份：symbols.json text_sha256 = c0368a179f6e1a0f85bf94ebeb3a3e62efc8b1a2000abe164e5e1c61714eb738，实测 .text 原始字节 sha256 = 同值，长度 4063232 字节。

 METHOD（代码路径）：
- occs(value)：lib.DATA.find 四字节小端字面量，按节表映射回 VA 与节名。
- runlen(vt)：从 vt 起连续统计指向 .text 的 dword 个数。
- cols_of_td(td)：遍历 td 字面落点 x，取 dword(x-12)==0 且 dword(x)==td 的 x-12 为该 TD 的 COL 记录。
- best_vt_of_col(c)：把 c 的所有字面落点 s 作为候选，vt=s+4，取 runlen 最大者；相等并列数实测为 0 个类。
- mdisp(col)=dword(col+4)。

## 任务 1
- classes 总数 988；同时有 vtable_va 与 col_va 的类 954；仅 vtable_va 非空 0；仅 col_va 非空 0；两者皆空 34。复算命令：python3 _r238_r17/e1/e1.py（task1 段）；代码路径：_r238_r17/e1/e1.py main/task1。
- vtable_va 为空但 col_va 非空的类列表：空集 []。
- vtable_va 非空但 col_va 为空的类列表：空集 []。
- 两者皆空的 34 个类：?$CComObjectRootEx@VCComMultiThreadModel@ATL@@@ATL, ?$DynamicVectorClass@W4DiskID@@, ?$Node@PAUINIEntry@INIClass@@, ?$Node@PAVMixFileClass@@, BounceClass, CComObjectRootBase@ATL, CDownloadEventSink, DiskSwap, FlasherClass, IApplication, IChatEvent@WOL, IClassFactory, IConnectionPoint, IConnectionPointContainer, IDownloadEvent@WOL, IEnumConnectionPoints, IEnumConnections, IFlyControl, IGameMap, IHouse, ILinkStream, ILocomotion, INetUtilEvent@WOL, IPersist, IPersistStream, IPiggyback, IPublicHouse, IRTTITypeInfo, ISequentialStream, IStream, ISwizzle, IUnknown, IWOLBrowserEvent, StageClass。

## 任务 2
- 最长 .text run 规则命中 954 / 954，不一致项 0，并列最长候选的类 0。复算命令：python3 _r238_r17/e1/e1.py（task2 段）；代码路径：_r238_r17/e1/e1.py main/task2 + best_vt_of_col + runlen + occs + cols_of_td。
- MISMATCH 列表：空。
- 954 条命中 vt 处 runlen 直方图前 12 个值（runlen:条数）：(7:412), (5:158), (3:82), (9:60), (1:40), (24:26), (2:14), (27:13), (50:13), (4:12), (122:10), (10:9)。

## 任务 3
- col_va == 该 TD 全部 COL 记录中最小地址，命中 954 / 954，不一致项 0。复算命令：python3 _r238_r17/e1/e1.py（task3 段）；代码路径：_r238_r17/e1/e1.py main/task3 + cols_of_td。
- MISMATCH 列表：空。

## 任务 4
- dword(vtable_va - 4) != col_va 的条数 88。复算命令：python3 _r238_r17/e1/e1.py（task4 段）；代码路径：_r238_r17/e1/e1.py main/task4 + mdisp。
- 这 88 条的 (mdisp(col_va), mdisp(dword(vt-4))) 组合直方图（组合:条数）：(4,0):1, (12,0):76, (24,4):6, (44,0):1, (1728,0):1, (21784,0):3；合计 88。
- 其中 dword(vt-4) 的 mdisp==0 为 82 条，mdisp==4 为 6 条。

## 任务 5
复算命令：python3 _r238_r17/e1/e1.py（task5 段）；代码路径：_r238_r17/e1/e1.py main/task5 + cols_of_td + best_vt_of_col。
名字以 LocomotionClass 结尾且不含 TClassFactory 模板的类共 12 个。表中 runlen 均为实测值；cols 列为 (COL地址,mdisp)。

| 类 | symbols vtable_va | runlen | mdisp==0 的 COL | 其虚表地址 | runlen | COL 条数与各自 mdisp | mdisp==4 的 COL | 其虚表地址 | runlen |
|---|---|---|---|---|---|---|---|---|---|
| DriveLocomotionClass | 0x7e7eb0 | 50 | 0x7ffeb0 | 0x7e7f7c | 10 | 3: (0x7ffdd0,24), (0x7ffde8,4), (0x7ffeb0,0) | 0x7ffde8 | 0x7e7eb0 | 50 |
| DropPodLocomotionClass | 0x7e8278 | 50 | 0x8000a8 | 0x7e8344 | 10 | 3: (0x800028,24), (0x800040,4), (0x8000a8,0) | 0x800040 | 0x7e8278 | 50 |
| FlyLocomotionClass | 0x7e89f4 | 50 | 0x8006b8 | 0x7e8ac0 | 10 | 2: (0x800658,4), (0x8006b8,0) | 0x800658 | 0x7e89f4 | 50 |
| HoverLocomotionClass | 0x7eacfc | 50 | 0x803288 | 0x7eadc8 | 10 | 2: (0x803228,4), (0x803288,0) | 0x803228 | 0x7eacfc | 50 |
| JumpjetLocomotionClass | 0x7ecd68 | 50 | 0x804cf0 | 0x7ece34 | 10 | 3: (0x804c70,24), (0x804c88,4), (0x804cf0,0) | 0x804c88 | 0x7ecd68 | 50 |
| LocomotionClass | 0x7eadf4 | 50 | 0x8032e8 | 0x7eaec0 | 10 | 2: (0x8032a0,4), (0x8032e8,0) | 0x8032a0 | 0x7eadf4 | 50 |
| MechLocomotionClass | 0x7edb6c | 50 | 0x805c88 | 0x7edc38 | 10 | 2: (0x805c28,4), (0x805c88,0) | 0x805c28 | 0x7edb6c | 50 |
| RocketLocomotionClass | 0x7f0b1c | 50 | 0x808968 | 0x7f0be8 | 10 | 2: (0x808908,4), (0x808968,0) | 0x808908 | 0x7f0b1c | 50 |
| ShipLocomotionClass | 0x7f2d8c | 50 | 0x809408 | 0x7f2e58 | 10 | 3: (0x809388,24), (0x8093a0,4), (0x809408,0) | 0x8093a0 | 0x7f2d8c | 50 |
| TeleportLocomotionClass | 0x7f5000 | 50 | 0x80c1e0 | 0x7f50cc | 12 | 3: (0x80c160,24), (0x80c178,4), (0x80c1e0,0) | 0x80c178 | 0x7f5000 | 50 |
| TunnelLocomotionClass | 0x7f5a24 | 50 | 0x80cb48 | 0x7f5af0 | 10 | 2: (0x80cae8,4), (0x80cb48,0) | 0x80cae8 | 0x7f5a24 | 50 |
| WalkLocomotionClass | 0x7f69f8 | 50 | 0x80d2a8 | 0x7f6ac4 | 10 | 3: (0x80d228,24), (0x80d240,4), (0x80d2a8,0) | 0x80d240 | 0x7f69f8 | 50 |

- 12 个主虚表（mdisp==0）slot-0 目标地址集合：0x4af720, 0x4b6470, 0x54dc60, 0x55a9b0, 0x69ee30, 0x719e30, 0x75c7f0；去重后 7 个。
- 12 个 ILocomotion 表（mdisp==4）slot-0 目标地址集合：0x4b4d90, 0x4b6740, 0x4d0510, 0x54dff0, 0x6a4300, 0x71a160, 0x75cc30；去重后 7 个。
- ILocomotion 表每个 slot-0 前 6 字节（十六进制）：

| 类 | 表地址 | slot-0 | 前 6 字节 |
|---|---|---|---|
| DriveLocomotionClass | 0x7e7eb0 | 0x4b4d90 | 904d4b00a04d |
| DropPodLocomotionClass | 0x7e8278 | 0x4b6740 | 40674b005067 |
| FlyLocomotionClass | 0x7e89f4 | 0x4d0510 | 10054d002005 |
| HoverLocomotionClass | 0x7eacfc | 0x4d0510 | 10054d002005 |
| JumpjetLocomotionClass | 0x7ecd68 | 0x54dff0 | f0df540000e0 |
| LocomotionClass | 0x7eadf4 | 0x4d0510 | 10054d002005 |
| MechLocomotionClass | 0x7edb6c | 0x4d0510 | 10054d002005 |
| RocketLocomotionClass | 0x7f0b1c | 0x4d0510 | 10054d002005 |
| ShipLocomotionClass | 0x7f2d8c | 0x6a4300 | 00436a001043 |
| TeleportLocomotionClass | 0x7f5000 | 0x71a160 | 60a1710070a1 |
| TunnelLocomotionClass | 0x7f5a24 | 0x4d0510 | 10054d002005 |
| WalkLocomotionClass | 0x7f69f8 | 0x75cc30 | 30cc750040cc |

## 任务 6
- 同一函数体内先写 [reg+0]=主虚表、再写 [reg+4]=ILocomotion 虚表的存储站点存在 12 / 12。复算命令：python3 _r238_r17/e1/e1.py（task6 段）；代码路径：_r238_r17/e1/e1.py main/task6。
- 搜索判据：对主虚表与 ILocomotion 虚表值各做 bytes.find 四字节字面量；落点 sec=='.text' 且主虚表落点前两字节为 c7 06（mov [esi],imm32），ILocomotion 落点前三字节为 c7 46 04 / c7 4x 04（mov [reg+4],imm32）；再取 imm_gap 在 (0,64] 的最小配对。imm 落点 +4 处 dword 即该虚表值，判定为 imm 存储。
- 下表中 P 指令地址 = 主虚表 imm 落点 - 2（c7 06 起点），I 指令地址 = ILocomotion imm 落点 - 3（c7 46 04 / c7 4x 04 起点）；P 8 字节与 I 8 字节均从指令起点读取，实测各 8 字节十六进制。12 个配对的 imm_gap 全部为 7。

| 类 | P 指令地址 | P 8 字节 | I 指令地址 | I 8 字节 | imm_gap |
|---|---|---|---|---|---|
| DriveLocomotionClass | 0x4af5c2 | c7067c7f7e00c746 | 0x4af5c8 | c74604b07e7e00c7 | 7 |
| DropPodLocomotionClass | 0x4b5add | c70644837e00c746 | 0x4b5ae3 | c7460478827e00c7 | 7 |
| FlyLocomotionClass | 0x4cca0c | c706c08a7e00c746 | 0x4cca12 | c74604f4897e008b | 7 |
| HoverLocomotionClass | 0x513c91 | c706c8ad7e00c746 | 0x513c97 | c74604fcac7e008b | 7 |
| JumpjetLocomotionClass | 0x54acc3 | c70634ce7e00c746 | 0x54acc9 | c7460468cd7e00c7 | 7 |
| LocomotionClass | 0x5170ce | c706c0ae7e00c746 | 0x5170d4 | c74604f4ad7e00e8 | 7 |
| MechLocomotionClass | 0x5b19b8 | c70638dc7e00c746 | 0x5b19be | c746046cdb7e005e | 7 |
| RocketLocomotionClass | 0x661f19 | c706e80b7f00c746 | 0x661f1f | c746041c0b7f008b | 7 |
| ShipLocomotionClass | 0x69ecd2 | c706582e7f00c746 | 0x69ecd8 | c746048c2d7f00c7 | 7 |
| TeleportLocomotionClass | 0x71805e | c706cc507f00c746 | 0x718064 | c7460400507f00c7 | 7 |
| TunnelLocomotionClass | 0x728a3c | c706f05a7f00c746 | 0x728a42 | c74604245a7f008b | 7 |
| WalkLocomotionClass | 0x75aadf | c706c46a7f00c746 | 0x75aae5 | c74604f8697f00c7 | 7 |

## 汇总
- 与调度卡背景数字逐项对照：988、954、954、954、954、88、82、6、12 全部一致；MISMATCH 0 项。
- 脚本自检：TOTAL 15 PASS 15 FAIL 0，OVERALL PASS。复算命令：python3 _r238_r17/e1/e1.py。
