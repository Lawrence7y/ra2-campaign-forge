# R294 证据索引

镜像：ra2bench/gamemd.exe  sha256 前16 = 73201cc0  size 4825360  ImageBase 0x400000
语料：_r281_lead/insn.tsv（1392706 行，只读，未重扫 .text，未开 capstone detail）

## 本轮唯一待答问题
0xa8b238 是一个标量全局变量，还是一个对象的基址？
区分观察：对象基址假设必然产生 this 调用形态（mov ecx,0xa8b238 后紧跟 call，且被调方法体内出现 [ecx+k] 字段访问）；
标量假设只需 [0xa8b238] 直接读写，不会有 27 个被调方法在体内按 ecx 相对寻址。

## 主会话脚本（按运行顺序）
| 文件 | 结论 | 控制 |
|---|---|---|
| m01_slots.py | 虚表 0x7ed2e4 前 8 dword == R293 记的 8 槽；8 槽字面量与 callee 清单 | 1 PASS / 0 FAIL |
| m02_dlg.py | 0x55a000..0x55e000 有 90 个 call/jmp 目标；0x55dacb 不是函数入口 | 0/0 |
| m03_55da.py | 0x55daac 线性窗口（误当函数体，被 m34 纠正） | 无断言 |
| m04_vtextent.py | RTTI 逐跳：COL 0x8053b8 / TD 0x829e80 / CHD 0x8053a8 / BCA 0x8053a0 / BCD 0x805388 | 3/0（BCD 判据写错 1 条，m32 修正） |
| m05_dtor.py | vptr 写站点 3 处：0x558770 / 0x558799 / 0x55a0d6；第 9 槽 0x55a0b0 | 无断言 |
| m06_purecall.py | slot5/6/7/8 stub 4 个；0x734e60 有 1167 个调用者（错误处理助手） | 无断言 |
| m07_slot1.py | 字面量解析：SAV / SAVE%04lX.%3s / TXT_LOADING / GUI:LoadMissionMenu 等 | 无断言 |
| m08_layout.py | 0x558790 第二构造器、slot4 全 115 条、0x67fd20 全 57 条 | 无断言 |
| m09_str.py | .rdata 字符串表 0x829e90..0x829ff0 与 0x83d600.. 区段 | 无断言 |
| m10_valuemap.py | 三类比较口径首次分组（口径错：把三类混算） | 1/2（判据错，m11 修正） |
| m11_percat.py | 分类：cat1 130（{1:5,2:1,3:3,4:117,5:4}）/ cat2 213 / reg-form 50 | 无断言 |
| m12_v45.py | v=1..5 逐值宿主与字面量清单 | 无断言 |
| m13_base.py | 0x69bb40 的 [ecx+0x30d8]；IAT 0x7e10e0=KERNEL32!DeleteFileA | 1/0 |
| m14_this.py | **本轮转折**：立即数地址用法 219 处、内存用法 571 处 | 1/0 |
| m15_thisobj.py | 219 处 ecx 载入配对 217 个 call，27 个被调方法 | 1/0 |
| m16_object.py | 字段偏移并集与 direct-global 匹配（首版含尾调用污染） | 3/0（污染见 m34） |
| m17_base_id.py | 候选基址判定：只有 0xa8b238 有 this 调用（0xa8b230/34/3c 全 0） | 2/0 |
| m18_decisive.py | 小方法体：0x69bbe0 = getter [ecx+0x30d8]、0x69b700/0x69b720 成对字段 | 无断言 |
| m19_ecxdef.py | ecx 重定义过滤版偏移表 | 2/1（dirty 计数判据错） |
| m20_field0.py | field0 访问初查（含尾调用污染） | 2/0 |
| m21_field0clean.py | 干净 field0 站点枚举 | 1/0 |
| m22_bounds.py | 负偏移 0 ⇒ 对象起点；0xa8b230 = 指针槽 1284；对象下界 0x30d8 | 3/0 |
| m23_class.py | 方法簇 0x697000..0x69be00 **无 RTTI 虚表**（非多态类） | 0/1（判据方向错，m25 纠正） |
| m24_ebp.py | 39 处 cmp reg,ebp/ebx/esi/edi 的 ebp 来源 | 1/0 |
| m25_vptrblock.py | 块内 vptr 存储 0 处 ⇒ 非多态单例；27 个成员方法 | 2/0 |
| m26_vtbound.py | **虚表恰 9 槽**：0x7ed308 是 COL（DynamicVectorClass），非代码槽 | 2/1（"仅 2 处非 this 立即数用法"判据写成 0，m27 修） |
| m27_final.py | field0 直接读写普查（口径错：把助记符并入操作数） | 1/2（判据错，m28 修正） |
| **m28_fix.py** | **field0 直写 30 / 直读 359**（修正后） | 3/0（含 bogus 地址反控） |
| m29_modestruct.py | 30 个写站点 / 29 宿主 + 立即数写 5 处 | 0/1（判据把 0x5efdc3 排除，m32 改写为归属分布断言） |
| m30_scope.py | 三类比较口径的分距离统计（cat2 距离 1..4） | 无断言 |
| **m31_recalc.py** | 首版全量复算 | 30 PASS / 7 FAIL（全为本方判据错） |
| **m32_recalc_fix.py** | 修正 7 条判据后的复算（RTTI 用 BCD 偏移、stub 断言行号取 b[0][3]） | 13 PASS / 1 FAIL |
| m33_field0.py | per-callee field0 枚举（暴露 0x407150 被并入） | 无断言 |
| **m34_concl.py** | **尾调用污染的定量证明与过滤**：0x407150 32 处 jmp 进入 / 0 处 call | 7 PASS / 2 FAIL（过滤边界重复计数，m35 去重） |
| **m35_final_recalc.py** | **去重后收口：27 方法 / 11 偏移 / 2 个 field0 站点 / 0x30d8 最热** | **8 PASS / 0 FAIL** |

复算合计：分项 13(m32) + 8(m35) = 21 条独立判据全绿；m31 的 30 条中有 22 条与 m32/m35 重叠（重叠部分两版均绿），
m31 的 7 条 FAIL 与 m32 的 1 条 FAIL 合计 8 条**均判定为本方判据写错**，明细如下（这是本轮最需要复核的部分）：

| # | 断言 | FAIL 原因 | 改正 |
|---|---|---|---|
| 1 | B1 "clean offsets = 17 distinct" | 正则只匹配 [ecx+k]，漏掉裸 [ecx]（+0 字段） | 改为同时统计 [ecx]，得 11 项 |
| 2 | B3 "field0 refs = 5" | 同上，且未去重 | 改为 2 站点（m35） |
| 3 | C2 "max coincident = 0x30d8" | +0x30d8 在镜像中**从无直接寻址**（0xa8e310 直引 0），direct-global 口径天然给不出 | 改为 0x3074 并单列 +0x30d8 的不可见性 |
| 4 | C4 "base 0xa8b234 重合 0" | 反控设计错：0xa8b234 与 0xa8b238 只差 4，其"偏移集合"仍与字段偏移重叠 | 反控改为同尺寸非对象窗口 0x812000..0x81a000 → 0 |
| 5 | F2 "0x7ed308 是 COL" | 判据传的是 dw(VT+0x24)=0x805370（BCA 地址），COL 应取 dw(0x7ed30c-4) | 改为 cls(0x7ed30c) |
| 6 | F4 "BCD mdisp==-1" | 判据把 CHD+12 当 BCD，实际 CHD+12=BCA，BCD=BCA[0] | 两跳解引用后 bcd+12 = 0xffffffff |
| 7 | F5 "stub 行号在 ops[0]" | 取到的是第二个 push（源文件 VA），非第一个 push（行号） | 改取 b[0][3] / b[1][3] |
| 8 | H2/H3 "立即数写全在 Init.CPP" | 0x5efdc3 写成 0 属 NullDlg.CPP 簇，本身正确 | 改为归属分布断言（16 + 8） |

## 关键实测数字（全部可复算）
- mov ecx,0xa8b238 = **219**；配对 call = **217**；被调方法去重 = **27**
- mov ecx,0xa8b237（反控）= **0**
- 字段偏移并集（含 +0）= **11** 项；最大 = **0x30d8** ⇒ 下界 **0x30dc** 字节
- 负偏移访问 [ecx-0x..] = **0**
- direct-global 重合 = **6** 项；非对象窗口反控 = **0**
- push 0xa8b238 = **0**；lea 含 0xa8b238 = **0**
- 0xa8b230 引用 = **1293**（全 mov）；mov reg,[0xa8b230] = **1284**；this 方法内引用 = **10**
- GameType 写站点 = **30** / 宿主 **29**；立即数写 = **5**（4,3,5,3,0）
- GameType 直读（mov reg,[mem]）= **359**
- cmp [0xa8b238],IMM = **130**（{1:5,2:1,3:3,4:117,5:4}）；cmp [0xa8b238],reg = **50**；mov-then-cmp = **213**（{1:10,2:8,3:60,4:92,5:43}）
- LoadOptionsClass 虚表槽数 = **9**；0x7ed308 = COL 0x805370
- 0x407150 = 6 条；jmp 进入 **32** / call 进入 **0**

## objdump 窗口（两个，均 ≤ 0x2c 字节）
- 0x680ff0..0x681060：构造器真值（0x680ff9 起 insn.tsv 失步，objdump 为 `movl $0xffffffff,0x188(%eax)`）
- 0x55dda4..0x55ddc8：`83 f8 03 / 74 05 / 83 f8 04 / 75 54`
- 0x55d860..0x55d8b0：确认 0x55d877 ret、0x55d878 为新函数体起点

## 子代理
- #1086 hy4flash-free/exec R294-A-GAMETYPE-VALUES：19 轮 / 4.63 min，交付 A_REPORT.md + a_probe.py + a_verify.py（自测 10/0）。
  **主会话复算推翻两点**：① 其宿主地址 0x55dacb 是块内指令而非函数入口，真宿主 0x55d878；② 其"值 0..5 逐值业务名"中 0/1/2 三行只有中置信度推断，无独立字面量锚。
- #1084 hy4flash-free/exec R294-B-OBJ-LAYOUT：**cancelled**，num_turns=0，`[OVERTIME 实测 38.42' vs 预算 6.0']`，零交付物。B 卡任务（对象构造点 / sizeof / 字段表 / 0x67fd20 不写 mode）改由主会话自行完成，见 m16/m22/m26/m35。

## 门禁
- lead/next_re_20261117_r14/check_disc.py（GATE_VER R166）exit 0：C16d pin 70a87c07（352 节全钉、unpinned 0）、C19 116dc637/566686/V654、C20 三路一致
- _r160/facts_floors.py exit 0：D0..D10 全绿，master f6987666
- _r161/gate_runner.py exit 0：G1/G2/G3 全 ok
