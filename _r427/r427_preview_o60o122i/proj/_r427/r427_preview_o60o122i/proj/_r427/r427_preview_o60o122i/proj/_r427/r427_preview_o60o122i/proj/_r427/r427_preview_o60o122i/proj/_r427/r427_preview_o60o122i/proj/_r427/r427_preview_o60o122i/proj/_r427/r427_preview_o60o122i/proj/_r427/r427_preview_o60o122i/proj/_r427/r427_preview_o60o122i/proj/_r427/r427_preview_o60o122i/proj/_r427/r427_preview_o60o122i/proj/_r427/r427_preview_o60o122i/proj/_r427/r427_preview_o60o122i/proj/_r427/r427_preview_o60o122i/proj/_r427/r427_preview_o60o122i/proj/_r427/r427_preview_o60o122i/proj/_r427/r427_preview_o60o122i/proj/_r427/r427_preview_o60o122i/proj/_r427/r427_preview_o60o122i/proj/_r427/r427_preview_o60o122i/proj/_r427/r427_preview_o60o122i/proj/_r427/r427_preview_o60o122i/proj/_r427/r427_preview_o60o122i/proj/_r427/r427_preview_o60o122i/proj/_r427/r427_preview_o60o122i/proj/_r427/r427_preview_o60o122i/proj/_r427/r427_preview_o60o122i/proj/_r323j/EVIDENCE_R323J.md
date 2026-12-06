# R323J 静态本体证据：两个 nearby-anchor 类的精确虚表安装与 vfunc 体语义

## 待回答问题与区分判据

Q1（卡 A，任务 1956）：MapSeedClass 与 MultiplayerBattleTeam 的四个 nearby 锚点是否会被误作 vfunc，且是否能从精确虚表或 vfunc 地址找到具体安装或分派点？区分观察是 symbols.json 精确虚表与 vfunc 地址、TSV 精确 decoded 操作数命中、raw LE32 命中、E8/E9 目标，以及 PE 虚表槽原始字节；nearby 锚点单列，不升级为函数入口。

Q2（卡 B，任务 1957）：四个精确 vfunc 入口体是否有可区分的字段级语义或 vptr 安装？区分观察是严格 ret 界体范围与字节数、体内 vptr 命中、间接 call/jmp 数、精确入边直接转移和 PE 字节核验。

## 语料与产物

三份语料 hash 与卡面一致：TSV 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e（1392706 行），PE 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，symbols 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688。产物：_r323j/cardA/evidence.py、result.txt、stdout.txt、SUMMARY_A.md；_r323j/cardB/evidence.py、result.txt、SUMMARY_B.md。全部产物 CR=0、反引号=0。主会话规则 D 复算 85/85 PASS，见 _r323j/lead/verify.txt。未启动 gamemd.exe，未整段 detail 反汇编，未做动态工作，未改门禁、FACT_INDEX 或历史轮目录。

## Q1 判词 H1

- symbols.json 的 MapSeedClass 精确虚表为 0x7ed8e4，vfunc 为 0x5ac270、0x597a30、0x597760、0x597d50、0x597d60、0x597f80、0x597fa0、0x597fc0、0x597fe0；MultiplayerBattleTeam 精确虚表为 0x7ee258，vfunc 为 0x5c10d0、0x5c1090、0x5c10b0。PE 槽字节与所有 vfunc 逐项一致。
- 全 TSV 精确虚表 decoded 命中 3 处，raw LE32 命中也是同一 3 处：0x5956cb 字节 c706e4d87e00 写 [esi]=0x7ed8e4；0x5c1024 与 0x5c1067 字节 c70658e27e00 写 [esi]=0x7ee258。三处 PE 原始 6 字节与 TSV 完全一致。
- 精确 vfunc decoded 引用 0、raw LE32 引用 0，指向精确 vfunc 入口的 E8/E9 转移 0；所有分派仍是虚表间接完成，不能把安装点冒充直接调用点。
- 四个 nearby 锚点 0x597a2b、0x597755、0x597d5a、0x5c13ca 的 TSV 字节分别为 c20400、c20400、c20400、c3，全部是 ret；它们的 decoded 引用、raw 命中与精确传输均为 0，只标 NEARBY_ONLY。
- 卡 A 控制 4/5 PASS。NEG_B 中 0x5c13cb 并非假地址：0x5c138a 是 jne 0x5c13cb，且 0x5c13cb 起为 push esi 的真实分支目标。主会话复算确认该负控失败并把假地址订正为 0x5c13cd，其 decoded 引用为 0。H1 判词不受影响，因为区分证据来自三处精确虚表写。

## Q2 判词 H2

- 四个精确入口的严格 ret 界体：0x597760 至 0x5979f4，185 行 663 字节；0x597a30 至 0x597cf1，185 行 708 字节；0x597d60 至 0x597f31，120 行 468 字节；0x5c10d0 至 0x5c10eb，11 行 30 字节。PE 字节核验 cited 12、matched 12、mismatched 0。
- 四体对 0x7ed8e4、0x7ee258、0x7ed8e0、0x7ee254 的 decoded 与 raw LE32 命中均为 0；间接 call 与间接 jmp 均为 0；精确入口的 E8/E9 入边均为 0；伪全局 0x87cb90 decoded 引用为 0；fake start 0x597756 未继承任何体归属。
- 因此这四个体在静态字节层面只表现通用参数处理和直接 helper 调用，未发现某个体独有的稳定字段级签名，不能据此区分具体语义，也不能从 nearby 锚点提升类名。

## 产物轮次与收口

- 免费执行卡 1956（magpie-anthropic / work/cn:hy4flash-free，申请 80 轮）：wait 报告 18 轮、6.7 分钟、[OVERTIME: 实测 6.7 分对 1.0 分等待预算]；交付 H1 与 3 处精确虚表安装点。
- 免费执行卡 1957（同模型，申请 80 轮）：wait 报告 27 轮、7.1 分钟、[OVERTIME: 实测 7.1 分对 1.0 分等待预算]；交付 H2 与四体范围、控制 4/4 PASS。
- 主会话规则 D 一次复算 85/85 PASS，订正卡 A NEG_B 假地址选择；保留 H1/H2 判词。未提升任何 nearby anchor，未改门禁或 FACT_INDEX。
