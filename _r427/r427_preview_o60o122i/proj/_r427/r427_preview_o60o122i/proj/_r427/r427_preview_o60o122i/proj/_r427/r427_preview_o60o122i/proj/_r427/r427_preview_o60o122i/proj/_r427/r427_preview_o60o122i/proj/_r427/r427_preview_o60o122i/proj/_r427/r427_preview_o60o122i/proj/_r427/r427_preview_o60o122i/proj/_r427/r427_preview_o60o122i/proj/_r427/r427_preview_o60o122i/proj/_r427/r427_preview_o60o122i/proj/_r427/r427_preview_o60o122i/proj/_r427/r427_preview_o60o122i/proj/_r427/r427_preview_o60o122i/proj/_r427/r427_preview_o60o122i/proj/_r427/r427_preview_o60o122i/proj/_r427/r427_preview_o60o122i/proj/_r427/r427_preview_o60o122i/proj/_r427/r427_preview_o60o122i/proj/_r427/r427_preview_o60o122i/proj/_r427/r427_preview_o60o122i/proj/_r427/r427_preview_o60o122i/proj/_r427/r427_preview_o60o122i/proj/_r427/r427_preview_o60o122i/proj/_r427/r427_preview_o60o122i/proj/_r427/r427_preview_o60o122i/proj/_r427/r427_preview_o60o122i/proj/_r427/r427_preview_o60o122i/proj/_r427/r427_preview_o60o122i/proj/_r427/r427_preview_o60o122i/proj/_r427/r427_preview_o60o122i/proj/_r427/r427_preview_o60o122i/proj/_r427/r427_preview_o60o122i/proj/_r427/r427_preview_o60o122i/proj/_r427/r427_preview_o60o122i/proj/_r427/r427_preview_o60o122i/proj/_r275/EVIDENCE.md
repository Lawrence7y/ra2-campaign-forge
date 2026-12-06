# R275 EVIDENCE · 虚表总体从字节重建：1216 COL / 1214 虚表 / 954 类名，symbols.json 的 col_va 取「家族最小地址 COL」而非「vtable 相邻 COL」

样本 ra2bench/gamemd.exe，sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，4825360 字节，ImageBase 0x400000。

## 开局问题与判别观察

问题：out/reverse/symbols.json 里 954 条类的 vtable_va 与 col_va 是从哪里来的、可不可信？已知 954/954 的 vfuncs 与文件字节逐个相等，但 col_va 只有 866/954 满足 dword[vt-4]==col_va，另 88 条不等。三条候选解释：
- H1 那 88 条的 dword[vt-4] 是同一个类的第二个 COL（多重继承），symbols.json 只记了其中一个；
- H2 是别的类的 col_va（配对整体错位）；
- H3 dword[vt-4] 不是 COL（那 88 条的 vtable_va 本身不是对象首虚表）。

判别观察：H1 要求 88 条与 col_va 的 type_descriptor 相同；H2 要求 88 个 dword[vt-4] 与 954 个 col_va 集合有非空交集；H3 要求 88 条 dword[vt-4] 不满足 COL 自洽。

## 主结果 1（census 从字节重建，两条独立实现一致）

判据（全部只读文件字节）：COL = 4 字节对齐地址 c，满足 dword[c]==0 且 dword[c+0xc] 指向 td 且 dword[td]==0x7f9594（type_info 共享 vftable）且 td+8 起是 .?AV/.?AU 开头的可打印名；vtable = 4 字节对齐地址 V，满足 dword[V] 落在 .text 且 dword[V-4] 是上面某个 COL。

| 项 | 主会话实现（_r275/common.py + MAIN.py） | 审计员独立实现（_r275/c_census.py） |
|---|---|---|
| COL 数 | 1216 | 1216 |
| vtable 数 | 1214 | 1214 |
| 不同类名 | 954 | 954 |

每类 vtable 数直方图 **1:860, 2:10, 3:6, 4:76, 5:1, 7:1**（两边同值）。两个数不相等（1216 vs 1214）的原因是 2 个 COL 后面没有跟 code 指针（非虚表首）。

反控三条：NC1 把 type_info vftable 常量换成 0x7f9598 ⇒ 命中 **0**；NC2 去掉 dword[c]==0 的签名要求 ⇒ COL 涨到 2221（多出的 1005 个是偏移 c-? 处的别名），vtable 数不变 1214；NC3 去掉整个 COL/type_info 判据、只看「dword 落 .text」⇒ 候选 28032，census 保留 1214 = **4.33%**。

## 主结果 2（symbols.json 是 census 的真子集，一字不差）

954 个 vtable_va 全部在 1214 里（差集 0/954）。vfuncs 与 dword[vt+4*i] 逐项相等 **954/954**，反控「vt 平移 4 字节」命中 **0**。
反过来 census 比 symbols.json 多 260 个（次级虚表），这 260 个**全部**被 .text 里的 32 位立即数引用（260/260，合计 1113 处站点）。同口径反控：随机取 260 个 .rdata 非虚表地址、260 个 .data 地址、260 个 .text 地址，命中率均 **0/260** ⇒ 「被立即数引用」这条判据本身有区分力，且 260 个次级虚表不是统计副产品。

## 主结果 3（36 字节级决定：88 条不等是「记了 primary COL」，不是配对错）

- 88 条的 col_va 与 dword[vt-4] 的 type_descriptor **相同 88/88**，pClassDescriptor 也**相同 88/88**；
- 88 个 dword[vt-4] 与 954 个 col_va 的集合交集 **0/88** ⇒ H2 否证；
- 88/88 的 dword[vt-4] 都满足 COL 自洽（sig==0、td 名可读）⇒ H3 否证；
- 全部 954 条里，col_va **恒等于该类的地址最小 COL**（954/954，0 例外）；88 条的 col_va 偏移字段分布 {12:76, 24:6, 21784:3, 1728:1, 4:1, 44:1}，而它们的 dword[vt-4] 偏移字段分布 {0:82, 4:6}；
- 88 条所属家族的 vtable 数直方图 {2:4, 3:6, 4:76, 5:1, 7:1}，而 866 条匹配项 {1:860, 2:6} ⇒ 不等只发生在多 COL 家族里。

⇒ 结论：symbols.json 的 col_va 是**主视图 COL（家族里 mdisp 最大 / 地址最小那个）**，不是「与 vtable 相邻那个」。凡家族只有 1 个 COL（860 类）时两者重合；有 2 个以上（96 类）时只有 8 类重合。**用 col_va 去当「该 vtable 的 COL」会在这 88 个类上取错偏移**，这是本轮对既有读法的一条订正。

## 主结果 4（本轮主律：COL 的 +4 偏移字段 == 构造器装表位移）

字节实证三例（每条都是 c7 立即数存表）：

| 类 | 家族 (vt, COL, offset) | 构造器窗口逐条 |
|---|---|---|
| AbstractClass | 0x7e1f50/0x7fb118/0 ；0x7e1f34/0x7fb008/4 ；0x7e1f2c/0x7faff0/8 ；0x7e1f24/0x7fafd8/12 | 0x410198 `c7 00 50 1f 7e 00` [eax]←0x7e1f50 ；0x41019e `c7 40 04 34 1f 7e 00` [eax+4]←0x7e1f34 ；0x4101a5 `c7 40 08 2c 1f 7e 00` [eax+8]←0x7e1f2c ；0x4101ac `c7 40 0c 24 1f 7e 00` [eax+0xc]←0x7e1f24 |
| InfantryClass | 0x7eb058/0x8033b8/0 ；0x7eb03c/0x803330/4 ；0x7eb034/0x803318/8 ；0x7eb02c/0x803300/12 | 0x517acc `c7 06 58 b0 7e 00` [esi]←0x7eb058 ；0x517ad8 `c7 46 08 34 b0 7e 00` [esi+8]←0x7eb034 ；0x517adf `c7 46 0c 2c b0 7e 00` [esi+0xc]←0x7eb02c（0x517ad2 用 [eax] 写 0x7eb03c，eax 为 esi+4，见下条口径） |
| BuildingClass | 0x7e3ebc/0x7fc360/0 ；0x7e3ea0/0x7fc2e0/4 ；0x7e3e98/0x7fc2c8/8 ；0x7e3e90/0x7fc2b0/12 | 0x43b71f `c7 06 bc 3e 7e 00` [esi]←0x7e3ebc ；0x43b725 `c7 46 04 a0 3e 7e 00` [esi+4]←0x7e3ea0 ；0x43b72c `c7 46 08 98 3e 7e 00` [esi+8]←0x7e3e98 ；0x43b733 `c7 46 0c 90 3e 7e 00` [esi+0xc]←0x7e3e90 |

量化口径（一个判据、一套数字，不叠加）：
- 装表语句总量：全 .text 线性扫描 1 392 706 条指令（capstone disasm_lite，64KB 分块，skipdata），命中 `mov dword ptr [reg(+disp)], <census 虚表>` 共 **4951** 条（其中基址 esp 的 1112 条是栈上传参，域外）；
- 分组方式：按 (页号, 根基址寄存器, 类名) 归组，只取组内 ≥2 条装表且该家族 ≥2 个 vtable 的组（域内）；
- 域内组数 **254**，全部满足 `disp + 根基址增量 == COL 偏移字段`，**违例 0**（_r275/LAW_FINAL3.py）；
- 强口径：一组里**包含该家族全部成员 vtable** 的组 **6** 个，6/6 全成员位移等于各自 COL 偏移，违例 0。

反控与自抓错：①首版只按 (页号, 基址寄存器) 归组，得 726 组中 44 组「多 delta」，全部是多类共用同一页同一寄存器造成的伪违例；把类名并入组键后降到 44 里只剩单 COL 家族的「同一模板类作为成员内嵌在宿主对象不同偏移」一类，与律不冲突但属域外，故再收紧到多 COL 家族。②按 (页号,基址寄存器,类名) 但不解析寄存器别名时，88 类里的 6 个 Locomotion 家族与 Aircraft/Anim/Building 等 47 组被判违例——逐条读窗口后发现是 `lea edi,[esi+4]` / `mov eax,esi` 这类预先偏置，解析根基址与增量后违例归零（_r275/LAW_FINAL.py 得 186/189，_r275/LAW_FINAL3.py 得 254/254）。③WaveClass 一度被判违例：0x75ea3f/0x75ea45/0x75ea52 三条里 0x75ea45 是 `c7 07 d8 6b 7f 00`（[edi]←0x7f6bd8），而 0x75ea15 是 `lea edi,[esi+4]`，故 edi 的根是 esi、增量 4，位移 0+4 == COL 偏移 4，成立。

## 主结果 5（.detour 侧：记录头是 64 字节描述符，载荷是内嵌 MZ 存根，其内部指针以 .detour 自身 RVA 为基）

| 字段 | 值 | 实读依据 |
|---|---|---|
| [rec+0x00] | 0x40 | 描述符长度（= .detour 头 64 字节） |
| [rec+0x04] | 0x727444 | "Dtr\0"，全镜像仅 1 处，fileoff 0x497004，.text 内 0 处 |
| [rec+0x08] / [rec+0x0c] | 0x25c0 / 0x25c0 | 记录列表起止（跨度 0，与 R274 一致，本轮独立复测） |
| [rec+0x10] / [rec+0x14] | 0x40f0e0 / 0x140 | 宿主 .text 内一个区间；0x40f0e0 作为 dword 全镜像仅出现 1 次（就是这里） |
| [rec+0x20] / [rec+0x24] | 0x3e1000 / 0x608 | 0x3e1000 = .rdata 的 PointerToRawData，0x608 为长度 |
| [rec+0x28] / [rec+0x2c] | 0x793000 / 0x108 | 0x793000 = .detour 自身 RVA；0x108 = 载荷内 e_lfanew |
| 载荷首 4 字节 | 4d 5a 90 00 | fileoff 0x497040 |
| 载荷 e_lfanew 处 | 01 00 00 80 | 非 PE\0\0，故不是可执行 PE，而是存根数据 |
| 载荷内指向 [0x793000,0x793000+0x2718) 的 dword | **372** 个 | 即载荷内部指针以 .detour 自身 RVA 为基，属自相对 |
| 载荷 ASCII 串 | 358 条 | 含 `xyr.dll`（fileoff 0x497d68）、KERNEL32.dll、VirtualProtect、CreateProcessA、OpenMutexA、VirtualQuery 等 30+ API 名 |

⇒ 补 R273/R274：.detour 不只是一张导入表，前面 64 字节是**带宿主区间指针的描述符**，其后是**以内嵌 DOS 头起始的自相对存根**（MZ 是存根自身的头，不是可执行镜像）。生成侧仍无证据（0x727444 写入点 0 处），不改判 H2。

## 未取得

(a) .detour 描述符 [rec+0x10]/[rec+0x14]（宿主 0x40f0e0 起 0x140 字节）与 [rec+0x20]/[rec+0x24]（.rdata 0x608 字节）两块宿主区间的语义未定——只在描述符里出现过一次，宿主侧无反向引用；
(b) 载荷存根的 372 个自相对 dword 是否构成一张完整重定位/描述表未证（本轮只证基数与计数）；
(c) 生成侧谁写 .detour：全镜像 0x727444 写点 0 处，静态不可证；
(d) 254 组装表满足的律在**单 COL 家族**不成立（域外 537 组里 402 组满足），本轮未给单 COL 家族的位移语义；
(e) 88 条 col_va 是主视图 COL 这条订正只覆盖 symbols.json 的读法，未改任何台账正文；
(f) 审计员 #921（deepseek/audit/50 轮）在 17.87 分时以 error_max_turns 结束、未交付报告，本轮**无跨家族审计结论可采纳**；主会话对 A1/A4/A6/A7 四条的独立第二实现（_r275/c_census.py、c_pair.py、c_law3.py）读数与主结果 1/3/4 一致，仅作交叉实现核对，不计为审计。

## 跨家族审计的实际状态（如实登记）

- #921 deepseek/audit 50 轮：17.87 分以 error_max_turns 结束，**未交付 c_AUDIT.txt**，无审计结论。
- #922 deepseek/audit 25 轮：3.5 分以 error_max_turns 结束，**未交付 d_AUDIT.txt**，无审计结论。
- 两卡的脚本残留在 _r275/c_*.py 与 _r275/d_*.py。主会话逐个复跑（不是采纳结论，是自测这些脚本的读数）：
  - d_a12.py：COL 1216 / VT 1214 / 类名 954，magic 换 0x7f9598 ⇒ 0/0；vt-4==col_va 866、不等 88；88 条 col_va 偏移字段 {12:76,1728:1,4:1,24:6,44:1,21784:3}、vt-4 偏移字段 {0:82,4:6}。**与主结果 1 与 3 完全一致**。
  - d_a3final.py：AbstractClass / BuildingClass 全 OK；InfantryClass 0x517ad2 一行判 MISMATCH（disp 0 vs COL+4=4），该脚本**不做寄存器别名解析**（eax 是 esi+4），属其口径不足，非律反例；随后该脚本在 0x83 行因 `int(ops.rsplit('+ 0x',1)[1],16)` 解析 "c]" 抛异常中止，未产出聚合数。
  - d_a4.py：描述符 16 dword 全列一致；0x727444 全镜像 1 处（fileoff 0x497004）；MZ 0x497040、e_lfanew 0x108、该处 01000080。**与主结果 5 完全一致**。
  - d_a2rev.py 报「col_va == 家族最小 COL : 466/954」，与主会话 954/954 冲突。主会话复算其成因并定案：该脚本把同一个 `norm()` 同时套到 COL 名与 symbols key 上，而两者编码不同层——COL 名是 `.?AV?$Foo@X@@@@`（模板名以四个 @ 结尾），symbols key 是 `?$Foo@X@@`（两个 @）。`norm()` 只剥一层 `@@`，于是 COL 侧得 `?$Foo@X@@`、symbols 侧得 `?$Foo@X`，**两侧不对称**。实测：按该口径失配 488 条，其中 27 条是 `@@@@` 类、461 条是 `?$` 模板类（symbols 里 630/954 是模板键）；改用「COL 名剥一层 @ + symbols key 保持原样」的正确配对后 **954/954、违例 0**（_r275/diff_norm6.py）。⇒ 466/954 是归一化 artefact，不是配对律反例。

⇒ 本轮**没有可采纳的跨家族审计结论**；上述四条为「审计脚本读数与主结果一致 / 一条冲突已定位为口径 artefact」，按规则 D 全部由主会话复算，不构成审计背书。
