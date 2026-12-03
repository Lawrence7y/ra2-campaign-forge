## 第 296 轮 · R296LEAD Initializer slot1 工厂差异 + MPModesMD.ini 注册器
- 开局问题：六 Initializer 子类 slot1 是否各自字段写入；共享 0x5d7590 是否按传入对象 vptr 分派。判据：函数体写入/tail-jmp、间接 call 前 vptr 来源、全局引用与静态入边。
- A 卡 #1380 hy4flash-free/exec 5/80 轮：六 slot1 各 22 指令、零 mov 写、零 jmp、零重叠；差异为分配 0x40×5/0x344×1 与六个互异构造函数；卡面 H2 系空集机械标签，tail-jmp 机制证伪。
- B 卡 #1381 hy4flash-free/exec 17/80 轮：0x5d7590 472 指令、27 直接 call 目标、3 间接 call、6 入边；全局操作数引用 50=28 存储+1 RMW+18 读+3 比较；0x7ea5f4 INIClass vt、0x830a18 MPModesMD.ini、0x7eed20 DynamicVectorClass of MultiplayerGameMode ⇒ INI 解析 + 全局列表注册，非按传参对象 vptr 分派。
- 审计 #1382 deepseek/audit 无交付结果并在 10 分钟等待上限超时；主会话 audit_recalc_lead 41/41 PASS 逐项覆盖 A1-A5/B1-B5，卡面 H2/H1 措辞均按原始 TSV 订正。lead_followup 20/20、factory_ctor_followup 6/6。gamemd 73201cc0、insn 3677ef4c、symbols 4446f4f6。
- 门禁 exit 1、2 FAIL（C16 348/350、C16b 22 结构性递增），C19/C20 绿、FACT_INDEX V657 三路一致未回退；看板 255 行无需归档。证据 _r296/r296lead/EVIDENCE_R296.md。
- 下轮待办：静态本体继续——① 沿六个 mode 对象主 vtable 0x7ee184/0x7ee50c/0x7ee6fc/0x7ee814/0x7ee424 与 MPCooperative 大构造继续追字段语义；② 追 0x7c8e17 分配器与 0x7c8b3d 释放器界面对照；③ 次优先门禁 C16 两节自然真实行、C11 十二永不 FAIL id 现态复测；④ 台账 F24/F29 正文精度跨家族审计、F23/F35 grade 裁定。运行期对象身份/容器值留 win-main；禁止元审计待办。



## R295LEAD（2026-12-03）· mode 构造体 vptr 异质性 + 分配/释放器宿主交集

- 静态本体主攻：Q1 H2，五 mode 薄壳构造 20 指令/1 写/1 类 vptr vs MPCooperative 0x5c1470 159/26/15；[esi] 四嵌入 DynamicVectorClass vt + [edi] MPCooperative vt 0x7ee27c，PE 12/12 PASS，+0x28 栈槽写不是元素写。Q2 H1 弱式，0x7c8e17/0x7c8b3d 宿主交集 584（466 alloc 先/118 反向），通用接口非严格配对。
- 子代理：#1384（27 轮/315 秒，H2）无 OVERTIME；#1385 首版 T1=0 口径错、自查修补中；#1386 audit 回收中，结论复算后采纳。
- 四件套：R14 2.439、台账 §1490、LEAD_LOCK VV、看板 R295LEAD；CR 1081/337/137/0/2952 全绿，wx 备份加 sha/CR 断言，看板开轮归档 2 段保持 <=300 行。check_disc exit 1、2 FAIL（C16 348/350、C16b 23），C19/C20 绿、V657 未回退。
- 未取得：运行期对象身份、嵌入成员偏移映射、+0x28 元素写站点留 win-main；F23/F35/F24/F29 次优先禁止预估。证据 _r297/r297lead/EVIDENCE_R297LEAD.md。

## R295LEAD（2026-12-03）· MPCooperative 五成员 this 偏移 + 通用堆 API 内核

- 静态本体主攻：0x5c1470 edi=this，五条 lea esi,[edi+disp] 定址 +0x58/+0xc4/+0x1a4/+0x264/+0x324，vt 写 0x7ee370/0x7e4e78/0x7e4e78/0x7ee350，本体 +0x0/0x7ee27c；两组 8 元素数组步长 0xc/0x18，末元素订正 0x118/0x24c/0x30c。0x7c9442/0x7c93e8 下层直接 IAT call KERNEL32.HeapAlloc/HeapFree，两入口零字段写。
- 子代理：free 卡 #1388 69 轮 OVERTIME、#1389 33 轮无 OVERTIME；deepseek 审计 #1390 21 轮 OVERTIME 输出截断于 P3；主会话 audit_recalc 19/19 PASS；审计发现三处硬写错字面量与两处截断由主会话复算订正。
- 门禁：exit 1，2 FAIL（C16 348/350；C16b 24 unpinned）；C19/C20 绿，V657 未回退；开轮已归档看板最老 2 段。
- 四件套 2.440/§1490/WW/R295LEAD；CR 1081/337/137/0/2952 全绿；备份 wx 独占 + 旧 sha/CR 断言 + 回读全过。证据 _r295/r295lead/EVIDENCE_R295.md。

## 第 295 轮 · R295C 静态本体两族初始化器 + 0x344 边界

- 静态本体主攻：0x5c5a30/0x477be0/0x5c5a80 三体各 18 指令写内部 vt 并读栈参数（H1），0x53ecb0 13 指令纯 0xff 填充（H3）；构造体四处外部 vt 覆盖 0x7ee370/0x7e4e78x2/0x7ee350，本体 vt 0x7ee27c。工厂 0x5d82b0 20 指令、分配 0x344、call 0x5c1470；+0x324 单向量最高字节 0x340，卡 B 的 160 字节越界主张 REFUTED。free #1392 20轮/#1393 12轮、audit #1394 16轮均无 OVERTIME，主会话复算 lead_recalc.py 24 行。
- 门禁现态：check_disc exit 1，2 FAIL（C16 348/350、C16b 25 unpinned）；C11 12 个 claims-none id，F23/F35 禁止预估，V657 未回退。
- 四件套：R14 2.441、台账 §1491、LEAD_LOCK XX、看板 R295C；开轮归档最老 2 段至 BOARD_ARCHIVE。CR 1081/337/137/0/2952 全绿，wx 备份加旧 sha/CR 断言加回读全过。证据 _r295c/EVIDENCE_R295C.md。未取得：工厂上层注册与运行期值留 win-main。
## R295D（2026-12-03）· 初始化体双 ret 分支与工厂静态注册链

- Q1 闭合 H1：0x5c5a30/0x477be0/0x5c5a80 三体各 27 指令、归一化差异 0；首 ret 条件 [esp+4]!=0 且 [esp+0xc]!=0，第二 ret 两路径由第二条 je 与五条分配链区分，尺寸 4*[esp+4]；PE 27/27 ×3。
- Q2 闭合 H2 侧：工厂 0x5d82b0 20 指令、唯一 push 0x344、call 0x7c8e17/0x5c1470，无绝对全局写；注册器窗 456 指令/15 全局，0xabfdxx 为 .data BSS 虚拟区（无文件字节），与工厂返回值无静态写链。
- 子代理：free #1396（26 轮/238 秒）/#1397（16 轮/212 秒）无 OVERTIME；deepseek 审计 #1398（30 轮/603 秒）标注 OVERTIME，P6 REFUTED。主会话 lead_recalc.py 68/68 PASS，独立确认 P6 订正。
- 门禁：check_disc exit 1、2 FAIL（C16 348/350、C16b 26 unpinned），C11 12 claims-none，C19/C20 绿、V657 未回退。
- 四件套：R14 2.442、台账 §1492、LEAD_LOCK YY、看板 R295D；开轮归档最老 2 段至 BOARD_ARCHIVE。CR 1081/337/137/0/2952 全绿；wx 备份加旧 sha/CR 断言加回读全过。证据 _r295d/EVIDENCE_R295D.md。未取得：工厂上层注册与运行期值留 win-main。
## R295E（2026-12-03）· 初始化调用实参来源与全局容器四槽画像

- Q1 静态调用者实参：0x5c14a0 -> 0x5c5a30 与 0x69bd77 -> 0x5c5a30 均由 xor reg,reg 后两次 push 同寄存器证明传入 (0,0)；0x5c152b -> 0x5c5a80 在 30 条静态窗内 push ebx 无定义写，判 UNKNOWN，不冒充已证零。三处均非 (n,0)/(0,n) 静态证据。PE 字节核验窗口 5/5，正反控 3/3。
- Q2 四全局槽：98 条引用覆盖 0xabfda0/0xabfda4/0xabfdb0/0xabfdb4（29/22/29/18）；0xabfda0 的 vt 立即数写 9 次、0xabfdb4 的 0xa 写 8 次，20 行内配对 14 次，H1 单一容器头（vptr/count/capacity/reserve）受支持，H2 偶然并列被拒；四址为 .data BSS，无文件字节，不推断运行期值。0x5d7ce0 直调 1、0x5d82b0 直调 0，两窗对四槽零写。
- 子代理：free #1400（29 轮/481 秒）有 0.02 分钟 OVERTIME 标记、#1401（30 轮/441 秒）无 OVERTIME；deepseek #1402（18 轮/375 秒）无 OVERTIME，P4/P8 为审计陈述失准而卡片正确，P10 cardB.py 两个反引号已由主会话清除。主会话 lead_recalc.py 11/11 项（清洗后）PASS。
- 门禁：check_disc exit 1、2 FAIL（C16 348/350、C16b 27 unpinned），C11 12 claims-none，C19/C20 绿、V657 未回退。
- 四件套：R14 2.443、台账 §1493、LEAD_LOCK ZZ、看板 R295E；开轮归档最老 2 段至 BOARD_ARCHIVE。CR 1081/337/137/0/2952 全绿，wx 备份加旧 sha/CR 断言加回读全过。证据 _r295e/EVIDENCE_R295E.md。未取得：0x5c152b 的 ebx 跨函数定义与容器运行期值，留后续静态或 win-main。
## R295G（2026-12-03）· 静态本体：0x5c152b 完整窗支配清零与分配写回消费边界

- Q1 H1：0x5c1470 入口至 0x5c152b 63 条，0x5c147e 33db xor ebx,ebx 支配两连 push ebx，实参 (0,0)，覆盖 R295E 的 30 条窗 UNKNOWN。
- Q2 H2：三体 0x5c5a30/0x477be0/0x5c5a80 各 27 条、call 0x7c8e17 后 894604 mov [esi+4],eax 三处齐全；同函数与一层 callee 读取 0，只证写回不证消费。
- free #1404 14轮273秒、#1405 55轮500秒（0.33 分钟 OVERTIME），deepseek #1406 13轮237秒；主会话 P1-P8 8/8 PASS。证据 _r295g/EVIDENCE_R295G.md。门禁 exit 1、2 FAIL（C16/C16b）不回填。

## R296H（2026-12-03）· 静态本体：+4 析构配对与四全局容器真入口簇
- Q1：0x5c5990 入口 0x5c5990 到首 ret 0x5c59d6 共 24 条，0x5c5993 读 [esi+4] 后经 push eax 于 0x5c59a8 call 0x7c8b3d，0x5c59b0 清零；第二 0x5c59cb 调用参数为 this；零直接入边，字段级配对成立但对象同一性未证。
- Q2：四全局引用 29/22/29/18 = 98；真入口簇 0x5d5ac0/0x5d5e10/0x5d5ed0，伪入口 0x5d5e73/0x5d6000 剔除；注册器 2 引用、工厂 0 引用，唯一注册 E8 0x52caf6。
- 子代理：free #1408 15轮303秒无 OVERTIME、#1409 40轮634秒 OVERTIME 2.57 分；deepseek #1410 42轮627秒 OVERTIME 2.45 分、15/15 PASS 并指出两处措辞缺陷；主会话 17/17 PASS。
- 四件套：R14 2.445、台账 §1495、LEAD_LOCK ABB、看板 R296H；开轮未达归档阈值（237 行）。CR 1081/337/137/0/2952 全绿，wx 备份 + 旧 sha/CR 断言 + 回读全过。证据 _r296h/EVIDENCE_R296H.md。门禁 exit 1、2 FAIL（C16/C16b）现态不回填；V657 未回退。
## R298（2026-12-03）· 静态本体：0x5c5990 虚表槽 0x7ee350 与容器初始化参数口径
- Q1：0x005c5990 在 PE 中仅 1 处（.rdata 0x7ee350，slot0）；0x7ee3b0 96B 无此指针，slot0=0x5c5940；H1 否证、跨虚表 H2 成立；E8/E9 入边 0。
- Q2：0x5d5f30/0x5d6130 真入口（16/1 入边）；计入 0x5d89f0 写 0xabfda4 后四写顺序与三已证入口一致；0x5d86d0 栈参 arg1 元素数、arg2 已有缓冲，分配需 arg1 非零且 arg2 零。
- 子代理：free #1412 18轮189秒、#1413 32轮227秒无 OVERTIME；deepseek #1414 35轮532秒 OVERTIME 0.87 分，7 PASS/1 REFUTED（B3）；主会话 25/25 PASS 加 B3/B1 复算。
- 四件套：R14 2.446、台账 §1496、LEAD_LOCK ABC、看板 R298；看板 246 行未达归档阈值。CR 1081/337/137/0/2952 全绿，wx 备份 + 旧 sha/CR 断言 + 回读全过。证据 _r298/EVIDENCE_R298.md。门禁 exit 1、2 FAIL（C16/C16b）不回填；V657 未回退。
## R295（2026-12-03）· 静态本体：0x7ee350 sibling 虚表与 0x5d7e50/0x5d7590 容器族扩展
- 开局问题：0x7ee350 是否 0x7ee3b0 别名视图？0x5d7e50/0x5d7590 是否真容器入口？0x5d5b20 是函数还是数据？判据为槽向量/写点集、四全局写簇+直接入边+ret、.text 入口+push 注册。
- Q1 H2：0x7ee350 slot0 0x5c5990，2/24 共享槽（+0x04/+0x18），写回点 1（0x5c1530）vs 0x7ee3b0 的 4 处，PE 0x005c5990 字面仅 0x7ee350 一处；H1 否证。
- Q2 H2：0x5d7e50 窗 62 指令/簇 4/4/E8 1（0x6be0eb）/E9 0；0x5d7590 窗 479 指令/簇 4/4/E8 6/E9 0；0x5d5b20 .text 入口、首条 a1a4fdab00、+0x5 push ebx、16 条到 ret 0x5d5b5a、E8/E9 入边 0、.rdata dword 0，注册于 0x5d7d0d push→0x5d7d12 call 0x7c978a。
- 子代理：free #1416 24轮229秒、#1417 10轮300秒无 OVERTIME；审计 #1418 deepseek/audit 51轮751秒 error_max_turns（OVERTIME 4.52 分，任务标 failed），但产物 audit.py/audit.txt 9/9 PASS、自测 0 失败，主会话已复算全部 9 项底层数字一致。 主会话 A 17/17、B 25/25 PASS。证据 _r295/new295/EVIDENCE_R295_NEW.md。
- 四件套：R14 2.447、台账 §1497、LEAD_LOCK ABD、看板 R295；看板 247 行未达归档阈值。CR 1081/337/137/0/2952 全绿，wx 备份 + 旧 sha/CR 断言 + 回读全过。门禁 exit 1、2 FAIL（C16/C16b）不回填；V657 未回退。
- 下轮待办：静态本体沿 0x7ee350 其余槽查间接 call [reg+off] 落点与对象初始化；容器族扩展到 0x5d7e50/0x5d7590 的调用者上层语义与 0x7c978a 回调注册参数；次优先门禁 C16 348/350、C16b 30 unpinned 带证重钉、C11 十二 claims-none id 现态复测、C7 三死分支自然真实行；台账 F24/F29 精度审计、F23/F35 裁定，coverage.tsv/function_atlas.tsv 不可读禁止预估。禁止元审计待办；运行期身份/容器值留 win-main。

## R295-second（2026-12-03）· 静态本体：虚表槽分发与容器回调消费
- 开局问题：0x7ee350 槽是否有静态间接分发并与写回绑定？0x5d7e50/0x5d7590 上层调用与 0x5d5b20 是否经四全局派发？判据为槽偏移 call/jmp 计数与写回位移、直接入边与全局间接操作数。
- Q1：10998 call/26 jmp 覆盖 24/24 槽偏移；写回 0x5c1530 目标 [esi]+0x0；817 offset-0 calls 中 1 处 esi 在 0x7ac571，对象身份未证；条件性 H2，H1 位移层否证。
- Q2：直接入边 1/6 不对称；四全局间接派发 0；005d5b20 字面 0 行、205b5d00 17 行全 push；H2 否证、H1 消费子句成立但单 caller 子句仅 1/2，80 mov 行标签已订正。
- 子代理：free #1420 23轮209秒/#1421 13轮150秒无 OVERTIME；deepseek #1422 32轮403秒无 OVERTIME，10/10 复现且 B5 标签缺陷；主会话 lead_recalc 9 组全 PASS。
- 四件套：R14 2.448、台账 §1498、LEAD_LOCK ABE、看板 R295-second。证据 _r295/round2/EVIDENCE_R295_ROUND2.md。门禁 exit 1、2 FAIL（C16/C16b）现态不回填；V657 未回退；未启动游戏，无孤儿。
## R295-third（2026-12-03）· 静态本体：0x7ee350 写点非连通与 0x5d7590 六 caller 展开簇

- Q1 H2：0x7ee350 唯一立即写 0x5c1530 c70650e37e00；0x7ac571 ff16 的 esi 由 0x7ac563 从 [edi+0x80] 重载，80 行窗内 0 个 0x7ee350 字面、0 个 E8 到 0x5c1470；71538 条 E8/E9 中入 0x5c1470 仅 1（0x5d82e1）、入 0x7ac4f1 为 0、公共调用者 0，静态路径不连通。
- Q2 H1：0x5d7590 六 E8 caller 0x5d7d5a/86/db2/dde/e0a/e36，步长恒 44，簇 1；ret 0x5d7cd6 后 0x5d7cd7..0x5d7cdf 为 nop，语义序言 0x5d7ce0，不是六个独立语义调用点。
- free #1424 35轮/#1425 13轮/#1426 28轮均无 OVERTIME，审计 8/8 PASS，主会话 35/35 PASS。看板归档最早两段后 254 行；门禁 exit 1、2 FAIL（C16 348/350、C16b 33 unpinned）现态不回填，V657 保持。证据 _r295/round3/EVIDENCE_R295_ROUND3.md。

## R295-fourth（2026-12-03）· 静态本体：六组 helper 三元组标签与虚表对应
- 待答问题：0x5d7ce0 展开体的六组 0x7b4630/0x5d7590/0x7b46f0 是否六个干净同构注册？区分观察为 push 字面量与所含串、vt 存偏移/立即数、lea edx 源偏移。
- 实测（lead recalc 27/27 PASS）：六个 caller 0x5d7d5a/86/db2/dde/e0a/e36，步长 0x2c；六个标签 Battle→Cooperative 字面量严格递减（delta c/8/8/c/c），六个 vt 0x7eeebc..0x7eee80 严格递减（delta 全 c），slot0/slot1 各六互异。0x830bf0 是 Siege 尾字符非 push 字面量。T1 vt 存 [esp+0x10] 但 edx 源 [esp+0xc]，T2..T6 对齐；卡 A H2、卡 B H1 针对不同假说，数字无冲突。
- free #1428 35轮308秒/#1429 21轮142秒、audit #1430 28轮324秒均无 OVERTIME；审计 B3 REFUTED 经主会话复算确认（cardA.txt 零 DONE，仅格式缺陷）。门禁 exit 1、2 FAIL（C16 348/350、C16b 34 unpinned）现态不回填，FACT_INDEX 不动。证据 _r295/round4/EVIDENCE_R295_ROUND4.md。

## R295-round5（2026-12-03）· 静态本体：helper 字符串槽与 0x5d7590 非 vptr 消费

- 待答问题：0x7b4630 是否把标签串写进后来接 vt 立即数的同一栈槽，0x5d7590 是否把传入 edx 当 vptr 解引用。区分观察为每组 helper ecx/vt/edx 槽位、helper 写集与 ret、函数内全部间接 call 操作数。
- lead 23/23 PASS：helper 0x7b4630..0x7b468b 41 指令、c20400 ret 4、5 处内存写；六 caller 步长 0x2c；T1 三元组槽位 0xc/0x10/0xc 与 T2..T6 的 0x8/0x10..0x20/0x10..0x20。卡 A H2 成立：T1 vt 槽 0x10 而 edx 源 0xc；T2..T6 vt 槽等于 edx 槽，helper ecx 槽 0x8 继承自前一 cleanup 调用。静态上 T2..T6 的 vt 覆盖同一字符串指针槽，未推断运行期身份。
- 卡 B H2：0x5d7590 体 472 指令，edx 存 [esp+0x6c] 后作不透明实参压栈；3 处 FF /2 间接调用 0x5d79d0/0x5d7b16/0x5d7bcc 均非来自 saved-edx，六 vt 在体零引用；0x830a18 为 MPModesMD.ini。
- free #1432 26轮342秒/#1433 15轮238秒无 OVERTIME；deepseek 审计 #1434 最终 8 项 7 PASS、13/13 自测 PASS，仅 B1 REFUTED 经主会话复算确认为操作数措辞精度缺陷，底层数字与 lead 一致。门禁 2 FAIL（C16/C16b）现态不回填，FACT_INDEX 不动。证据 _r295/round5/EVIDENCE_R295_ROUND5.md。

## R295-round6（2026-12-03）· 静态本体：saved-edx 来源否证与两 callee 角色分离

- 待答问题：0x5d7590 的 saved-edx 是否经 0x5d7655 同时送 0x526d90 与 0x528c00。区分观察为 ESP 相对绝对槽位、0x5d7655 控制流入边、E8 rel32 与两 callee 首 ret 体。
- lead 15/15 PASS：0x5d759a 写绝对槽 -0xb0（edx），0x5d75aa 写 -0xb8（ecx 派生 esi），两槽不同；0x5d7653 为 eb04 跳过 0x5d7655，全程序唯一入边是 0x5d7c7a 的 jl，saved-edx 直接来源链否证。寄存器传输保留：0x5d7655..0x5d76b2 仅 0x5d7655/0x5d76b2 写 esi，push esi 在 0x5d7662/0x5d76a1，两者间零写。E8 字节 e820f7f4ff→0x526d90、e85215f5ff→0x528c00；两体 84/6/ret 0xc 与 146/11/ret 0x10，caller 3/67。
- free #1436 14轮140秒、#1437 12轮106秒（hy4flash-free，无 OVERTIME）；deepseek 审计 #1438 21轮400秒无 OVERTIME，全部数字 PASS，edx 来源与 fallthrough 两项 REFUTED 经主会话复算确认。语义名 INI 枚举/串检索未晋升 FACT_INDEX，运行期身份留 win-main。
- 证据 _r295/round6/EVIDENCE_R295_ROUND6.md；门禁 2 FAIL（C16/C16b）现态不回填，FACT_INDEX 不动，未启动游戏、无孤儿。



## R295-round7（2026-12-03）· 静态本体：回边读槽别名与 shared esi 消费

- 待答问题：0x5d7655 从 0x5d7c7a 回边进入时读哪个绝对栈槽；shared esi 在 0x526d90/0x528c00 中是裸串指针还是对象指针。区分观察为正向下 ESP depth 加首 ret 补偿的槽位计算、唯一入边、两 callee 对 0x7b5440 的调用与 [ecx] 读取。
- lead 24/24 PASS：saved-edx 槽 -0xb0，esi 写槽 -0xb8，0x5d7655 读槽 -0xb8，别名 esi 而非 edx；0x5d7653 eb04 跳过 4 字节读指令，唯一入边 0x5d7c7a jl。E8 rel32 仍指向 0x526d90（84/6/ret 0xc，3 caller）与 0x528c00（146/11/ret 0x10，67 caller）；两体把 shared esi 送 0x7b5440，[ecx] 为串指针，NULL 回落 0x889f64，类型名未证。
- free #1440 36轮 OVERTIME 10.08 分、#1441 31轮无 OVERTIME，audit #1442 25轮无 OVERTIME；审计 P1..P7 12/12 PASS，主会话复算脚本与 lead 24/24 一致。门禁 2 FAIL 现态不回填，FACT_INDEX 不动；未启动游戏、无孤儿。证据 _r295/round7/EVIDENCE_R295_ROUND7.md。


## R295-round8（2026-12-03）· 静态本体：0x889f64 零填充与 0x528c00 第二调用点

- 待答问题：0x7b5440 的 NULL 回落 0x889f64 是否为节内串指针；0x5d76a9 是否为唯一可追 arg1 来源的 0x528c00 调用点。区分观察为 raw-size 边界与加载期零填充、完整 E8 rel32 caller 列表与各 caller 最后写源窗口。
- lead 8/8 PASS：0x889f64 在 .data 虚拟范围但超 raw end 48996 字节，朴素偏移落 .rsrc；有效 dword 0x00000000（BSS 零填充），非节内 VA、非串指针。语料引用 695 = 631 push + 46 立即数送寄存器 + 18 方括号；对齐 dword 出现 205 处。
- 0x528c00 有 67 个直接 E8 caller，0x526d90 有 3 个。0x5d76a9（e85215f5ff，0x5d76a1 push esi）非唯一：0x4f1fe1 亦 push esi，但 esi 最后写 [esp+0x24] 对 [esp+0x6c]，共 32 组来源。ret 0x10 帧模拟确认 0x528c13/0x528c23/0x528c35 三次 0x7b5440 分别吃 arg3/arg2/arg1，round7 arg1 结论保留；卡 B 摘要措辞精度缺陷经主会话复算订正。
- free #1444 22轮262秒/#1445 25轮326秒无 OVERTIME；audit #1446 21轮466秒 OVERTIME 0.77 分、P1..P8 8/8 PASS，主会话脚本复算字节一致、独立复算 8/8 PASS。门禁 2 FAIL 现态不回填，FACT_INDEX 不动；未启动游戏、无孤儿。证据 _r295/round8/EVIDENCE_R295_ROUND8.md。


## R295-round9（2026-12-03）· 静态本体：vt 写族分化与消费映射方法证伪

- 待答问题：0x528c00 的 10 个写 0x7eeb54/0x7eeb34/0x7eeb14/0x7eea54 的 caller 是否与 0x5c1470 初始化器同族；0x7b5440 三次消费映射能否用 push 计数独立复现。
- 主会话复算：67 个 E8 caller；九个封闭函数 0x5cf8e0（0x5cf94e/0x5cf967/0x5cf987）加一个 0x76c393（0x76c3c1 写 0x7eea54 到 [ebp]）。0x5c1470/0x5d5b60/0x5c5a30 均不写四值，FAMILY_VERDICT=H2；四处 vt 写字节精确，伪值 0x7eeb00 零命中。
- esi 末写 0x5d7655 8b74246c [esp+0x6c] 与 0x4f1fcf 8b742424 [esp+0x24]，操作数不同但同为内存位移类，组级 H2 不推进。0x528c00 有三处 0x7b5440 调用 0x528c13/23/35、末 ret c21000 @0x528dbd。push 计数法漏算 sub esp,0x418 与 0x528c12 push edi，映射错；ESP 增量模拟 arg3/arg2/arg1 保持。S1071 卡面负控前提为假：0x526da0 e89be62800 确有 call 0x7b5440，卡 B 正确抑制判定。
- free #1448 16轮194秒/#1449 18轮149秒无 OVERTIME；audit #1450 25轮460秒无 OVERTIME PARTIAL P1..P6 PASS P7..P8 FAIL，主会话审计脚本复算字节一致（sha cd0782357...）。门禁与 FACT_INDEX 不动；未启动游戏、无孤儿。证据 _r295/round9/EVIDENCE_R295_ROUND9.md。


## R295-round10（2026-12-03）· 静态本体：vt 表槽与 RTTI 链闭合

- 待答问题：0x7eeb54/0x7eeb34/0x7eeb14/0x7eea54 是否各自起始一张七函数槽表并具 RTTI COL 链；伪值 0x7eeb00 是否结构失败。区分观察为八 dword 原始窗、vt-4 COL、TD 名与 28 槽直接调用画像。
- 主会话复算：slot0 为 0x5d1710/0x5d17b0/0x5d1850/0x5d1a30，28 槽值全异且 E8/E9 全零。COL 为 0x806a88/0x806b58/0x806af0/0x806990，RTTI 名为 DynamicVectorClass<Point2D/MSTextEntry/MapSelection/MSSfxEntry>；伪值 vt-4 0x5d14a0 在 .text，6/7 个 .text 槽。扩展 23 表、16 共享槽、8 个触及四目标，表身份改用 slot0 加 COL 前导判据。
- free #1452 21轮217秒/#1453 19轮142秒无 OVERTIME；audit #1454 50轮375秒达到上限但产物完整，AUDIT_VERDICT=PASS Q_A/Q_B H2，主会话复跑审计脚本字节一致 sha 225195c48be90c90。lead 29/0、family 5/0。先归档最早两段至 BOARD_ARCHIVE，现看板 252 行。门禁与 FACT_INDEX 不动；无游戏启动、无孤儿。证据 _r295/round10/EVIDENCE_R295_ROUND10.md。


## R295-round11（2026-12-03）· 静态本体：共享槽函数体与兄弟 vt 初始化家族

- 待答问题：八个共享槽函数是否形成按槽位与 RTTI 区分的两个语义家族；三个 VectorClass 兄弟 vt 是否与 round10 四目标同属 canonical 构造函数家族。
- 主会话复算：首 ret 计数 10/4/4/4/35/26/26/26，slot 6 四个 FIELD_ACCESSOR、slot 1 四个 COMPARISON_HELPER，每函数恰入 23 表家族中的两表；E8/E9 直接调用者全零。兄弟 vt 为 VectorClass nbase 1，四目标为 DynamicVectorClass nbase 2；兄弟写 9/3/3 处，canonical 窗口 0x5cf8d7..0x5cf98e 内为 0，但 0x6ac8d0 是同时写两类 vt 的次级家族。
- free #1456 31轮183秒/#1457 34轮342秒无 OVERTIME；audit #1458 33轮406秒无 OVERTIME AUDIT_VERDICT=PASS，D1/D2/D3 精度注记由主会话复算确认（0x652c61/0x658801 为立即数字段，真实指令 0x652c5b/0x6587fb；0x5d0070 与 0x5cf7d2 窗口重叠；0x7eeaf4 为第四兄弟）。主会话 66 PASS 0 FAIL。先看板 259 行未达归档阈值，四件套写入后实测 266 行。门禁/FACT_INDEX 不动；无游戏启动、无孤儿。证据 _r295/round11/EVIDENCE_R295_ROUND11.md。
## R295-round12（2026-12-03）· 静态本体：共享槽函数体无内部共享调用

- 待答问题：八个共享槽函数是否有真实指令边界 E8/E9 调用与共享 helper；判据为完整函数体解码与窗口原始字节的对照。
- 主会话复算：八函数体内零 E8/E9 字节、零边界调用，HELPER_VERDICT 与 CALLGRAPH_VERDICT 均 H1；字段偏移可读但不是共享调用图。审计订正四个最终 ret 与完整体指令数 41/31/31/31，533 口径不可复现，SUMMARY_B 自哈希过期；lead 41/1 与 28/0。
- free #1460 41轮333秒/#1461 53轮468秒无 OVERTIME；audit #1462 31轮829秒带 OVERTIME 注记。先归档最早两段至 BOARD_ARCHIVE，四件套写入后行数不超过 300。门禁/FACT_INDEX 不动；无游戏启动、无孤儿。证据 _r295/round12/EVIDENCE_R295_ROUND12.md。
## R295-round13（2026-12-03）· 静态本体：COL 表构造器写站点与调用链

- 待答问题：23 张 COL 前导七槽表是否由单一 canonical 构造器初始化，构造器样体是否共享 helper 或直呼 round11 共享槽函数。
- 主会话复算：严格 raw 加 RTTI 得 23 表；89 条写、55 体、4 个构造器样体、覆盖 12/23；canonical 窗三写，CONSTRUCTOR_VERDICT=H2。跨体共享 callee 均无三表写、round11 直呼零，CALLGRAPH_VERDICT=H2；审计 C1 体起点精度缺陷复算确认但计数不变；lead 22/0。
- free #1464 30轮269秒无 OVERTIME、#1465 33轮560秒带 OVERTIME 注记；audit #1466 27轮310秒 PASS 无 OVERTIME。先归档最早两段至 BOARD_ARCHIVE，四件套写入后行数不超过 300。门禁/FACT_INDEX 不动；无游戏启动、无孤儿。证据 _r295/round13/EVIDENCE_R295_ROUND13.md。
## R295-round14（2026-12-03）· 静态本体：COL 虚表槽原位写扫描

- 待答问题：23 张严格 COL 七槽表的 table+0..24 槽目标是否被解码立即数指令原位改写；round13 的 89 条表地址写是否其实是槽写。
- 主会话复算：23 表、161 槽目标；全语料 889 条绝对立即数写内存指令中槽命中为零、text 立即数入槽为零；89 条 round13 写全为寄存器间接目的地；SLOT_REWRITE_VERDICT=H2、SLOT_CONTEXT_VERDICT=H2。正控 0x87e848/0x5cbd8d/0x5d0626 有效，负控 0x7eeb00 失败，c7 05 与 a3 编码旁证为零；审计四项矛盾复算确认不阻断；lead 18/0 与 12/0。
- free #1468 15轮225秒无 OVERTIME、#1469 48轮343秒无 OVERTIME；audit #1470 22轮725秒带 OVERTIME 注记 PASS。当前看板 249 行无需归档。门禁/FACT_INDEX 不动；无游戏启动、无整段 detail 反汇编、无孤儿。证据 _r295/round14/EVIDENCE_R295_ROUND14.md。
## R295-round15（2026-12-03）· 静态本体：vt 写调用链与槽原位变异扫描

- 待答问题：89 条 out-of-line vt 写是否由共享 allocator 路径到达，以及是否存在寄存器间接基址带表 provenance 的槽原位改写。
- 主会话复算：23 表 161 槽，89 存储 55 体；41/48 caller 分布、37 caller body、最大覆盖 7、零 body 达 45、直方图 7:2/6:2/4:1/3:4/2:16/1:12，四具名 callee 零覆盖，CALLER_VERDICT=H2。89 候选全值存储、零 provenance 载入、零变异、与 round13 重叠零，MUTATE_VERDICT=H2。正控 0x5d0626/0x5cbd8d 有效，负控 0x7eeb00 失败。审计三条不阻断注记复算 3/0（第 24 结构 0x7eebd4 slot3 在 .rdata，放宽 91 存储 max_cover 9；ret 31082 对 31965 含 int3；负向残余路径为强度边界）；lead 17/0。
- free #1472 1轮741秒带 OVERTIME 注记、#1473 19轮308秒无 OVERTIME；audit #1474 24轮264秒无 OVERTIME PASS。当前看板 254 行无需归档。门禁/FACT_INDEX 不动；无游戏启动、无整段 detail 反汇编、无孤儿。证据 _r295/round15/EVIDENCE_R295_ROUND15.md。
## R295-round16（2026-12-03）· 静态本体：callerless vt 写可达性与指针 provenance

- 待答问题：48 条无直接 caller 的 vt 写是否作为虚表槽值函数入口出现，37 个 caller body 是否跨 RTTI 类型，以及指针内存持有表地址的残余路径是否存在。
- 主会话复算：23 表 161 槽值 121 distinct；89 存储 55 body，48 callerless 分布 32 body，其中 22 个语义入口是槽值且全为 offset 0，CALLERLESS_VERDICT=H1；17 个 caller body 跨 RTTI 类型最大 7 名，0x4f1cdb 6 写 5 表 5 名，CROSS_TYPE_VERDICT=H1；.data/.rdata 指针站点 0、.text 89 次 LE 全 immediate、加载与链 0，PTR_PROVENANCE_VERDICT=H2。审计 O1 两套 161 集合交集 0、O2 七槽列无区分力、O3 ret 31082 对 31965、O4 精确扫描不含运行期计算指针，均复算 PASS。
- free #1476 16轮159秒/#1477 19轮242秒无 OVERTIME；audit #1478 30轮229秒无 OVERTIME PASS 35/35。主会话首轮复算 30/33 修正三处实现问题后 38/0。当前看板 259 行无需归档。门禁/FACT_INDEX 不动；无游戏启动、无整段 detail 反汇编、无孤儿。证据 _r295/round16/EVIDENCE_R295_ROUND16.md。
## R295-round17（2026-12-03）· 静态本体：callerless 首槽派发链与跨类型共享构造器
- 待答问题：22 个 callerless 首槽入口是否有同函数静态栈槽 provenance 派发链；17 个跨类型 caller body 是否为同 this 共享构造器。判据分别是三段指令链与同 store body 同 this 偏移双 RTTI 写。
- A 卡 #1480 hy4flash-free 31/80 轮 405 秒无 OVERTIME：DISPATCH_VERDICT=H2；4307 个 disp0..24 间接调用仅 disp0 命中首槽入口，完整三段链 0；正控 0x5cbd8d 与合成链通过，负控 0x7eeb00 失败；18/0，字节自检 17997/17997。
- B 卡 #1481 hy4flash-free 40/80 轮 690 秒带 OVERTIME 11.5 分：SHARED_CTOR_VERDICT=H1；17 个跨类型 body 中 same-this 10、different-this 7、indeterminate 0；0x5cc760 与 0x5ce632 给出同源于 mov esi,ecx 的双 [esi] 写；17/0，字节一致 58/58。
- 审计 #1482 与同卡重试 #1483 deepseek/audit 均 51 轮 error_max_turns，分别 17.58 分和 9.57 分带 OVERTIME，无 AUDIT.md，不采信其结论。主会话规则 D 基础复算 31/0，新判据复算 24/0，修正三处 lead 脚本实现问题后全通过。
- 证据 _r295/round17/EVIDENCE_R295_ROUND17.md；四件套 2.463/§1513/ZZA/本条；开局看板 264 行先归档最早两段。门禁/FACT_INDEX 不动，无游戏启动，无整段 detail 反汇编，无孤儿。
- 下轮待办：静态继续沿首槽入口外推到完整 161 槽值的同函数栈槽 provenance 派发链并对 10 个 same-this body 逐项产出 store 地址、字节与 this 源；次优先门禁 C16/C16b 自然真实行、C10 GATE_VER 现态、C11 十二永不 FAIL id；台账 F24/F29 正文精度审计与 F23/F35 grade 裁定，coverage.tsv/function_atlas.tsv 不可读禁止预估回填；运行期对象身份留 win-main。

## R295-round18（2026-12-03）· 全槽值栈槽派发链订正 + C16 重钉模拟

- 待答问题：121 个严格 COL 槽值是否有同函数三段栈槽 provenance 派发链；C16/C16b 两组 FAIL 能否用实测字节重钉机械消除。
- free #1485 hy4flash-free 报 H1 一处链 0x5d001c；audit #1487 指出 ebp 是 this+0x54 而非栈帧，主会话复算确认 80 条表基址写中 esp=0、ebp=2 且帧建立 0，订正 CHAIN_VERDICT=H2、合格链 0；窗口起点落在 ret 4 内部。
- free #1486 hy4flash-free 实测基线 exit 1 两组 FAIL（348/350、C16b 48 节），按实测字节重钉新 floor sha256 855db998d42e03ac，模拟 exit 0、FAIL 0、仅两条 C16 NOTE 变化，FREEZE/GATE_VER 不变；正控恢复旧 floor 得 exit 1，负控复现基线。审计确认机械结论，指出缩水源于删换行转义且两处改字节级 claim，待裁定。
- audit #1487 46轮851秒带 OVERTIME 14.18 分，写 AUDIT.md PARTIAL；主会话复算 24/0 后追加帧指针订正；无实时门禁/不变量/FACT_INDEX 改动，无游戏启动、无整段 detail、无孤儿。证据 _r295/round18/EVIDENCE_R295_ROUND18.md。
- 下轮待办：静态沿已排除的栈槽派发转向寄存器 provenance 与跨函数数据流候选；门禁裁定 348/350 两处字节级 claim 改动是否接受并正式重钉 C16_FLOORS（含 48 节），C10 GATE_VER 现态、C11 十二永不 FAIL id；台账 F24/F29 精度审计与 F23/F35 grade 裁定，coverage.tsv/function_atlas.tsv 不可读禁止预估；运行期值留 win-main，禁止元审计待办。
## R295-round19（2026-12-03）· 表基址写入归属与 C16 字节 claim 裁定

- 待答问题：80 条严格 COL 表基址寄存器相对写归属哪个对象；两处非帧 ebp 写是否同一构造器；348/350 被删的 LF 转义是否让文档偏离二进制。
- free #1489 hy4flash-free：23 表、121 槽值、80 写，直方图 esi70 edi5 ecx2 ebp2 ebx1；0x5cf987 写 0x7eeb14 MapSelection 的 this+0x54，0x76c3c1 写 0x7eea54 MSSfxEntry 的 esi+0x494，OWNER_VERDICT DISTINCT_OBJECTS；20轮260秒无 OVERTIME。
- free #1490 hy4flash-free：AUDIT_VERDICT MISQUOTED_BINARY，0x81c320 与 0x840bdc 两串在二进制中尾部均 0a 00，旧带 LF 引用正确；348 -2、350 -12 等于 1 对与 6 对转义删除；建议恢复转义而非重钉 floor。18轮143秒无 OVERTIME。
- DeepSeek 审计 #1491 21轮115秒无 OVERTIME，V1 至 V12 全 PASS，AUDIT_FINAL MISQUOTED_BINARY；主会话复算 25/0，记录审计 74 与严格分类 4 的口径差异、66/70 esi 建立链。无实时门禁、不变量、FACT_INDEX 改动，无游戏启动、无整段 detail、无孤儿。证据 _r295/round19/EVIDENCE_R295_ROUND19.md。
- 下轮待办：静态继续 80 条写中 66 条 mov esi,ecx 建立链的 this 对象身份与跨函数构造器归属；门禁恢复 348 行 19909 与 350 行 19983/19985/19987/19995 的 LF 转义以自然回到已钉 floor，另处理 C16b 48 节 416..463、C10 GATE_VER 现态与 C11 十二永不 FAIL id；台账 F24/F29 精度审计与 F23/F35 grade 裁定，coverage.tsv/function_atlas.tsv 不可读禁止预估；运行期值留 win-main，禁止元审计待办。
## R295 round20 · 0x7c8e17 薄壳与派生 vptr 固定覆盖
- 主问：0x7c8e17 是否 vptr 无关，0xabfda0 的 vptr 是否分支选择。0x7c8e17 六指令薄壳尾调 0x7c9442；真实体 0x7c8e25 至 0x7c8eaf 两处 ebp+0x18 回调间接调用、零对象 vptr 读，HELPER_VERDICT COMMON_PROTOCOL_CALLBACK_DEPENDENT。
- 0x5d86eb c70640ed7e00 写 0x7eed40、0x5d8713 c70620ed7e00 写 0x7eed20 到 esi；三分支汇合派生写，VPTR_VERDICT FIXED_OVERRIDE_WITH_ZERO_CAPACITY_BRANCH。slot2 0x5d8730 与 0x5d8590 不同。
- 主会话 17/17 PASS、审计规则 D 复算 13/13 PASS；free 1493 61轮12.23分带 OVERTIME 失败无产物，free 1494 14轮3.52分交付 FIXED_OVERRIDE 并订正 c706 写 esi，audit 1495 17轮3.72分 AUDIT_FINAL PARTIAL。门禁 exit 1 两组 FAIL、FACT_INDEX 未改；看板开局 262 行已归档两段到 253 行，本条后 256 行。证据 _r295/round20/EVIDENCE_R295_ROUND20.md。

## R296 第二轮 · 0x7c8e17 调用面普查与回调归属订正
- 开局问题：setter 是否给 0x7c8e25 传固定回调；全程序是否只有两个调用者。判据为实参建立指令、精确 E8/E9 目标、PE 原字节回读。
- free #1497 21 轮与 #1498 25 轮均无 OVERTIME：薄壳 0x7c8e17 六指令；桥 0x7c9442 16 指令且不调 0x7c8e25；2832 个直接调用，伪目标零；setter 压入 4 倍栈参。
- DeepSeek 审计 #1499 31 轮 740 秒带 OVERTIME，AUDIT_FINAL PARTIAL，11 PASS/5 FAIL；主会话规则 D 复算 20/20、9/9、6/6。订正：首次 ret 前仅一次 [ebp+0x18] 调用；0x5d8704 属 0x5d86d0；171 为源表达式数（数值 133/137）；6 条全局表达式覆盖 5 地址。
- 0x7c8e25 的两个静态调用者 0x4015d2/0x734e93 均 push 0x7c8d20，该入口无名；与 0x7c8e17 容量实参属不同数据流，不主张运行期身份。
- 门禁 exit/FACT_INDEX 未改；无 gamemd 启动、无整段 detail、无孤儿。看板开局 258 行无需归档；证据 _r296/EVIDENCE_R296_FINAL.md。
- 下轮待办：静态继续追 0x7c8d20 的函数体与调用协议、0x7c8e17 与 0x7c8b3d 释放器配对，以及 171 源表达式中 5 个全局地址的语义；次优先处理 C16/C16b 自然真实行、C11 十二永不 FAIL id、F24/F29 精度审计与 F23/F35 grade 裁定；运行期值留 win-main，禁止元审计待办。


## R297 · 静态本体：0x7c8d20 回调语义与分配释放配对
- 开局两问：0x7c8d20 是否真实函数；0x7c8e17 与 0x7c8b3d 是否同一容器字段的分配释放配对。判据为 ret 界内字节、回调参数消费、[esi+4]/[esi+0xd] 字段共现。
- 复算结论：0x7c8d20 85 指令大小写不敏感字串比较函数，527 直接 E8 调用者；0x4015d2/0x734e93 push 0x7c8d20 后调 0x7c8e25。0x7c8e17 薄壳与 0x7c8b3d 释放器在两 setter 与析构中围绕 [esi+4] 成对出现；直接调用者集合不相交但字段级配对成立。
- 子代理：free 卡 #1501 39轮/412秒 BODY_VERDICT REAL_FUNCTION、#1502 35轮/340秒 PAIR_VERDICT INDEPENDENT_UTILITIES，均无 OVERTIME；deepseek 审计 #1503 规则 D 复算 10/10 PASS、457 cited 地址零失配。raw LE 四处订正：0x4013b2/0x4015c4/0x7348d3/0x734e8a。
- 控制：lead/followup 复算 150+193 cited 地址 PE 零失配，正负控全过；无 gamemd 启动、无整段 detail、无孤儿。开局看板 266 行已归档最早两段到 252 行。门禁 exit 1、2 FAIL（C16 348/350、C16b 53 unpinned），FACT_INDEX 不动。证据 _r297/EVIDENCE_R297_STATIC.md。

## R298 · 静态本体：0x7c93e8 释放体与 0x7c8e17 调用面订正
- 开局两问：0x7c93e8 是否游戏自有释放例程；0x7c8e17 的 2832 调用者是否共享可绑定类族或 0x7c8d20 回调的模式。判据为 ret 界内体、单一指针参数、临界区/堆表/HeapFree，以及精确 E8 调用者窗口分类。
- free #1505 20轮290秒、#1506 24轮227秒均无 OVERTIME；deepseek 审计 #1507 44轮831秒带 OVERTIME，AUDIT_FINAL PARTIAL，V5/V7/V8 REFUTED。
- 0x7c93e8 20 指令 47 字节，唯一指针实参，临界区 #9，游戏堆表 0xb78b94/0xb78b98、全局堆句柄 0xb78b9c、IAT HeapFree；172 直接调用者含 0x7c8b41。
- 0x7c8e17 2832 调用者严格窗口直方图 1681/1039/22/2/9/26/53/0，136 立即数，唯一全局 0xabed14 频次 2；0 个窗口 push 0x7c8d20，0x7c8e25 两调用者 0x4015d2/0x734e93 不重叠。订正桥 0x7c9442 为 16 指令、卡 B 朴素窗跨函数错误。
- 主会话 lead/followup/audit-boundary 复算 3062+281 地址 PE 零失配；无 gamemd 启动、无整段 detail、无孤儿。门禁 exit 未改、FACT_INDEX 不动。证据 _r298/EVIDENCE_R298_STATIC.md。

## R299 · 静态本体：游戏堆描述符表与分配大小表达式归属
- 开局两问：0xb78b94/0xb78b98 是否字节级描述符表；0x7c8e17 的 1681 个精确立即数是否静态映射到容器类。判据是 0x14 步长/字段偏移/Win32 堆 API 链，以及严格窗口 top-12 值与 vtable/构造器字段写的比对。
- free #1509 26轮218秒、#1510 48轮476秒均无 OVERTIME；audit #1511 40轮686秒带 OVERTIME，AUDIT_FINAL PARTIAL。
- 0x7cf6b1 HeapCreate 到 0xb78b9c；0x7cf77f HeapAlloc 0x140 到 0xb78b98，清零 0xb78b90/0xb78b94、设 0xb78b84=0x10；0x7cf7bd 14 指令 43 字节，count*0x14、+0xc 句柄、0x100000 上界；0x7cf7e8 +0xc/+0x10 与位图/链字段。HEAP_TABLE_VERDICT STRIDE_DESCRIPTOR_ARRAY。
- 严格窗口基线 2832、1681/1039/22/2/9/26/53/0、136 立即数、0xabed14×2、窗口内 push 0x7c8d20 为零；top-12 值零 vtable 相等、零构造器 vptr 写，ALLOC_SIZE_PROVENANCE UNMAPPED。
- 审计订正 0x7cf7ac 存 eax 得 0 而非 1、0x7cf7bd 为 14 指令；主会话 lead 46/46 PASS、433 地址 PE 零失配，无 gamemd 启动、无整段 detail、无孤儿。开局看板 265 行已归档最早两段到 251 行，本条后 257 行。门禁 exit 与 FACT_INDEX 未改。证据 _r299/EVIDENCE_R299_STATIC.md。
- 下轮待办：静态追 0x7cf6ed 清理体与 0x7cf7e8 释放链的 16 描述符生命周期、0x87c584 阈值读写点，以及 0xb78b8c/0xb78b90 两全局的消费者；次优先门禁 C16/C16b 自然真实行、C11 十二永不 FAIL id 与 C20 realpath/inode，台账 F24/F29 精度审计与 F23/F35 裁定，coverage.tsv/function_atlas.tsv 不可读禁止预估；运行期身份留 win-main，禁止元审计待办。

## R300 · 静态本体：表生命周期游标与共享描述符 walk
- 开局两问：0xb78b8c/0xb78b90/0x87c584 是否属同一表生命周期；0x7cf6ed 与 0x7cf7e8 是否共享 0x14 walk。判据为读写同函数边界、0x87c584 界值数据流、两体 0x14 步长与 +0xc/+0x10 字段。
- 结论：b78b8c/90 属表生命周期游标（0x7cf77f init、0x7cf7e8 free，ret 0x7cfb12），87c584 为独立 0x3f8 界值索引；0x7cf6ed 全表清理与 0x7cf7e8 单释放共享 0x14 walk 与 HeapFree，SHARED_DESCRIPTOR_WALK。
- free #1513 29轮806秒 OVERTIME、#1514 24轮246秒无 OVERTIME；audit #1515 51轮 OVERTIME error_max_turns，主会话 63/63 PASS。lead 35/35 PASS，cited PE 零失配。无 gamemd 启动、无整段 detail、无孤儿；门禁/FACT_INDEX 未改。证据 _r300/EVIDENCE_R300_STATIC.md。

## R301 · 静态本体：0x7cfb13 有界索引调用面与双游标字段流
- 静态主攻闭合三调用者 0x7c9484/0x7d0fb6/0x7d33ab，cmp [0x87c584] 紧邻入栈索引，全部 PROVEN_BOUNDED；伪目标 0x7cfb14 零命中。
- 0x7cfb13 first ret 0x7cfe1b；0xb78b8c 在 0x7cfb63 读、0x7cfc08 写回，0xb78b90 在 0x7cfdf5 比较、0x7cfe08 清零；双游标 H1 成立，H2 被反驳。容量 16*0x14=0x140。
- free #1517/#1518 申请80轮、wait 超时未回收轮次；audit #1519 37轮274秒10/10 PASS；lead 33/33 PASS（含 A 卡 stale 哈希刷新）。门禁/FACT_INDEX 未动，无 gamemd 启动、无整段 detail、无孤儿。证据 _r301/EVIDENCE_R301.md。

## R302 · 静态本体：0x87c584 写入面订正与 dispatcher 尾部分支

- 两问：0x87c584 两处写入点是否共享 0x3f8 受限 setter；0x7cfdf5 尾分支是回环或提前退出、0x7cfe1c 是否构造新描述符。H2/H1 分别成立。
- 0x7cf76c 3df8030000 / 0x7cf771 7603 / 0x7cf778 a384c58700 是唯一受限写入链；0x7d0f45 与 0x7cf768 是函数入口，0x7d0f9a 3b3584c58700 / 0x7d0fa0 7742 属另一函数比较分支。0x7cfdfb 7512 目标 0x7cfe0f，越过 0x7cfe08 清零至 0x7cfe1b ret；0x7cfe1c 读 count/base、写 +0xc/+0/+4、自增 count，NEW_DESCRIPTOR_BUILD。
- free #1521/#1522 与 audit #1523 已派，轮次待回收；lead 25/25 PASS；无 gamemd 启动、无整段 detail、无取证孤儿，门禁/FACT_INDEX 未改。开局看板 269 行，先归档最早两段，追加后不超过 300 行。证据 _r302/EVIDENCE_R302.md。
- 审计 #1523 收口：AUDIT_FINAL PARTIAL 9 PASS / 2 FAIL / 1 UNSUPPORTED；规则 D 主会话 11/11 PASS。B4 为报告自报占位哈希，B5 为 0x7cfe7e 应为 0x7cfe80 的结构地址笔误，核心 H2/H1 判词不变。
- 轮次回收：free #1521 25轮290秒、#1522 9轮139秒（均80申请，无 OVERTIME）；audit #1523 28轮410秒（50上限，无 OVERTIME）。审计最终产物 sha ff1e9bc1/1132340c，结论与规则 D 复算不变。
## R303 · 静态本体：setter 真实边界订正、描述符写而不读与审计超限

- 两问：0x7cf768 setter 与 0x7d0f45 比较器是否共享调用者；0x7cfe1c 描述符是否在同函数消费字段 0/4/0xc。H2/H2 成立。
- 0x7cf775 c3 是 jbe 跳过的提前退出 ret，setter 真实结尾 0x7cf77e；订正后 0 条直接 call 指向 setter，3 条指向比较器（0x7c9745/0x7daaba/0x7daae2），shared 0。
- 描述符窗口 53 条指令，字段 0x0/0x4/0xc 各 1 写 0 次写后读；0x7cfec8 mov eax,esi 交出。全局 0xb78b94=16、0xb78b98=13，窗口外再入 call 在 0x7cfbdf。
- free #1525 24轮271秒、#1526 31轮221秒（申请80，无 OVERTIME）；audit #1527 56/50轮536秒 [OVERTIME] truncated，AUDIT_FINAL PARTIAL 14/15，A2-range 标签 FAIL 由主会话 PE 复算订正。
- lead 22/22 PASS；规则 D 复算 34/34 PASS；无 gamemd 启动、无整段 detail、无取证孤儿；门禁/FACT_INDEX 未改。开局 265 行，归档最早两段，追加后 266 行。证据 _r303/EVIDENCE_R303.md。
## R304 · 静态本体：setter/getter 分离、比较器 guard 独立与唯一构造器入口

- 待答：0x7cf768 如何进入、0x7d0f45 三调用者是否共享 0x3f8 guard；0x7cfbdf 再入 0x7cfe1c 的条件。H2/H2。
- A：0x7cf762/0x7cf767 是 getter（c3 ret），0x7cf768 是 ret 后的独立 setter 入口，0x7cf77f 是另一分配函数，R303 fall-through 解释被证伪；0 条直接 call 指向 setter，3 条指向比较器且三调用者无 0x3f8/[0x87c584] guard。审计回退 cardA false fall-through 行。
- B：0x7cfbdf 是 0x7cfe1c 唯一直接 call，由 cmp ebx,eax + jne 0x7cfbed gate，eax 源自 0xb78b8c 游标；不推断运行期值。
- free #1529 16轮/#1530 9轮、audit #1531 19轮 15/15 PASS；lead 24/24、规则 D 25/25 PASS。无动态取证、无整段 detail、无孤儿，门禁/FACT_INDEX 未改。证据 _r304/EVIDENCE_R304.md。
## 第 305 轮 · R305 静态本体：setter 间接进入普查 + 描述符 gate 数据流
- 待答：0x7cf768 是否经间接调用从描述符表进入；0x7cfbdb 的 ebx 来源与 0x7cfbb4/0x7cfbd0 的 [ebx+8] 含义。H2/H1。
- A：全 TSV 含 0x7cf768 立即数装入/存储 0 行、同体间接分派 0 关联、回调表存储 0；精确立即数路径整类排除，算术地址留待。
- B：ebx 由 0xb78b98 经 edx（0x7cfb8f/0x7cfbc7）与 0xb78b8c 经 eax（0x7cfb63/68）派生，0x14 步长；两处 cmp [ebx+8],0 过滤同一描述符 +8 字段，非零才进入 gate 与 0x7cfbdf 唯一 call。
- PE 锚点 0x7cf767=c3、0x7cf768=8b442404、0x7cfbdb=3bd8、0x7cfbdd=750e、0x7cfbdf=e838020000；call census 0x7cf768=0、0x7d0f45=3、0x7cfe1c=1。
- free #1533/#1534（申请80）、audit #1535（申请50）已派，实际轮次待 wait 回收；主会话 20/20 PASS。无动态取证、无整段 detail、无孤儿；门禁/FACT_INDEX 未改。开局看板 260 行，归档最早两段，追加后行数 <=300。证据 _r305/EVIDENCE_R305.md。
- 元数据订正：free #1533 10轮363秒、#1534 25轮229秒（申请80，无 OVERTIME）；audit #1535 申请50未回收最终状态，产物 9 PASS/A4 INF/B4 FAIL，B4 由主会话全 ebx 切片复算反驳，rule-D 13/13 PASS。

R305 审计终版订正：#1535 自订正 B4 由 FAIL 为 PASS/H1，global_terminators 0x7cfb1e:edx,[0xb78b98]，与主会话 rule-D 13/13 PASS 一致，B4 不再作为 finding。
## 第 306 轮 · R306 静态本体：0x87c584 访问普查 + 0xb78b8c/0xb78b90 游标配对
- 待答：0x87c584 是否单写单读？0xb78b8c/0xb78b90 是否在 0x7cfb13 函数内配对？H2/H1（限定口径）。
- A：全 TSV 五处精确引用，一写 0x7cf778、四读 0x7c9473/0x7cf762/0x7d0f9a/0x7d339b，getter/setter 零直接 E8 调用；额外三读者为 cmp 比较链。
- B：0xb78b8c 四引用、0xb78b90 二十一引用；(0x7cfb12,0x7cfe1b] 内 0x7cfb63 读起点、0x7cfdf5 比较边界，0x7cfb03 参数写在上一函数。
- PE 锚点 0x7cf762=a184c58700、0x7cf778=a384c58700、0x7cfb03=a3908bb700、0x7cfb63=a18c8bb700、0x7cfdf5=3b1d908bb700；负控 0x87c585/0xb78b8d 零命中。
- free #1537 19轮253秒、#1538 1轮778秒（OVERTIME），audit #1539 51轮 error_max_turns（OVERTIME）；主会话 14/14、规则 D 25/25 PASS。无动态取证、无整段 detail、无孤儿；门禁/FACT_INDEX 未改。开局看板 256 行无需归档，追加后 <=300。证据 _r306/EVIDENCE_R306.md。
