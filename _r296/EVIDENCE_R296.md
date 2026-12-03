# R296 静态本体证据 — +0x28 非栈写类型归属与 GameMode 五宿主语义名

## 0 开局问题与判据

承接 R295：MultiplayerGameMode 元素 +0x28 读侧闭合，静态可证写站点 0，367 条非栈基址 +0x28 写是类型未定上界；五 GameMode 字面量宿主已证不同源但未定名。本轮两问：

1. 367 条非栈 +0x28 写中，有没有任一条可静态归到元素构造/工厂路径？H1 有；H2 无。判据：写站点所在函数直接 call 0x5d5f30/0x5d5e10 或引用 0xabfda0 容器头/0xa8b23c 单例指针，且目的基址可回溯元素指针。
2. 五宿主中是否有可证语义名？H1 至少三个；H2 无。判据：函数体内 >=3 个主题字符串常量，且 >=5 个静态调用者 ecx 固定 0xa8b238，或至少一个直接 callee 属已知类的 vfuncs。

## 1 子代理交付

- #1100 hy4flash-free/exec，卡 r296-a-nonstack-x28，申请 80 轮，实跑 16 轮（9.42 分，[OVERTIME]），交付 _r296/cardA.py（360 行，sha 372fefbe27e1e392）与 _r296/cardA.txt（848 行，sha f38be582b0db37e8）。裁决 H2。
- #1101 hy4flash-free/exec，卡 r296-b-host-names，申请 80 轮，实跑 11 轮（2.68 分），交付 _r296/cardB.py（386 行，sha 66fc6f56b45c44fb，反引号 2，均为脚本内替换为单引号的过滤代码）与 _r296/cardB.txt（516 行，sha 98de91ab39fa1753，反引号 0）。裁决 H1，3/5 严格命中，反控 0/5。
- #1102 deepseek/audit，卡 r296-c-audit，50 轮上限，实跑 27 轮（15.18 分，[OVERTIME]），交付 P1..P8 逐条复核，未写文件；审计结论已由主会话逐条复算后采纳订正。

## 2 主会话独立复算（全部实测，不采信卡报告原文）

语料 sha256 3677ef4c1fca8792（1392706 行），gamemd.exe sha256 73201cc021497c95，symbols.json sha256 4446f4f6917a33d。

A 卡计数：写类 2385，非栈 367，栈 2018，读源 3628，cmp 97，lea 1203；367 条助记符 mov 366 / inc 1。按主会话宽松基址口径非栈基址 esi 234 / eax 40 / ebx 32 / ecx 30 / edi 26 / edx 5；A 卡脚本口径 esi 218 / eax 48 / ecx 31 / ebx 32 / edi 26 / edx 12。两组差异根因经审计 #1102 与主会话复算确认：16 条带缩放变址的写（如 0x404938 [esi+edx*4+0x28]、0x5d46d1 [esi+eax*2+0x28]）被 A 卡固定优先级 base_reg 把变址寄存器误当基址（edx×7 + ecx×1 + eax×8 = 16）；主会话首个非缩放寄存器口径正确，差值恰为 esi+16/eax−8/edx−7/ecx−1。这 16 条的 +0x28 是数组元素偏移而非基对象字段，A 卡把 367 条整体称作字段写不严谨；367 总数不变。

T2 函数边界敏感性：用 A 卡 func_start_fast/func_end_fast 原样复算，301 个宿主中直接 call 0x5d5f30 / 0x5d5e10 均为 0。审计 #1102 澄清 6 与 35 单位不同而非矛盾：6 是含 0xa8b238 引用的宿主函数个数（0x552b10/0x598960/0x599650/0x5d3cf3/0x6a5310/0x7aa870），35 是这 6 个体内引用的指令条数；主会话此前把 35 标成宿主数属单位错标，已订正。用 entry+0x2000 宽松窗口复算，则 call 0x5d5f30=1、call 0x5d5e10=1，0xa8b238=152、0xa8b23c=16、0xabfda0=29、0xabfda4=22、0xabfdb0=29、0xabfdb4=18、0xa8b250=6。审计 #1102 逐点复核确认宽松窗口的 1+1 call 是假阳性：0x6ada90 call 0x5d5f30 的真实函数起点为 0x6ada21，0x6ad346 call 0x5d5e10 的真实起点即 0x6ad346，二者都不在 301 宿主集合内，只是落进了宿主 0x6ac7c0 的 +0x2000 窗；其余窗口数字测的是宿主起点相邻 8KB 内的指令而非宿主属性。A 卡 ret 块口径自洽（301 宿主起点 162 个 ret / 63 个 ret 4 / 36 个 ret 8 等），仅 0x5d3cf3 一处 stdcall ret 0x1c 多切一刀，去掉后宿主数 6→5 且不产生 anchor call，H2 不变。

B 卡函数边界复核：按 insn.tsv 文件顺序从入口到首个 ret，五宿主函数体分别为 134 / 102 / 248 / 296 / 420 条，与 B 卡一致。0x6994f0 与 0x69a3b0 的直接 callee 中确有 0x473b10/0x473ba0/0x473c00/0x473c50/0x473d10/0x473ce0；从 PE 原始字节读 CCFileClass vtable 0x7e16b0 的 17 槽，原始值包含上述六地址，且 symbols.json classes.CCFileClass.vfuncs 含它们。因此「CCFileClass 虚方法槽归属」成立；但六个十六进制串在 symbols.json 文本中以 0x 前缀出现次数均为 0，没有逐槽函数名。报告中的「named callee」应订正为「按 vfuncs 归属到 CCFileClass 的类方法槽」，不得写成已取得函数名。

PE 原始字节复核（无整段 detail）：0x5d5ec7..0x5d5ecf = a1a4fdab005b8b00c3；0x5d5fe6 = 394828；0x697f24 = e8e7def3ff call 0x5d5e10；0x697f29 = 8b4028；0x6991a0 = 8b4604、0x6991a9 = 8b4828、0x6991bb = b9c0708800、0x6991c0 = e8fbe3e8ff。字面量 0x83efd0 引用 6 处（0x697f31/0x698413/0x698fa6/0x6991b1/0x699822/0x69a62b），0x83efcf/0x83efd1 各 0；call 0x5d5f30=16、0x5d5e10=15。0x697f10 函数体含 call 0x5d5e10 但 0x697f29 是对 +0x28 的读，不是写；它不属于 367 条之一。

## 3 净结论

- A：H2 成立，限定语义为「367 条非栈写仍无类型归属，静态无可证 MultiplayerGameMode 元素写站点」，不是「必无写」。禁止把 367 条直接称作写站点。
- B：H1 成立但需降级表述。0x6990a0 的 MultiPlayer INI 配置加载归属有 40 个 NETWORK_INI 主题字符串与固定 ecx=0xa8b238 调用者支持；0x6994f0 / 0x69a3b0 归属到 MPR 场景文件处理链，有 CCFileClass vfuncs 槽调用与主题字符串支持，但没有逐槽符号名。0x697f10 / 0x698f90 无唯一 RTTI 或虚表名，只可称 game-option read helper 的统计描述，不上升为正式类名。
- 未取得：+0x28 静态可证写站点仍为 0；367 条非栈写的具体类型归属；五个宿主正式语义类名；CCFileClass 六槽的逐槽函数名。

## 4 纪律

全程只读 insn.tsv 与 PE 小窗口，未对 .text 开 detail=True 全段反汇编；两次超时后台扫描已 kill 并确认无孤儿；审计 #1102 27 轮 [OVERTIME] 交付，结论经主会话复算采纳（6/35 单位订正、16 条缩放变址订正、1+1 假阳性订正）。
