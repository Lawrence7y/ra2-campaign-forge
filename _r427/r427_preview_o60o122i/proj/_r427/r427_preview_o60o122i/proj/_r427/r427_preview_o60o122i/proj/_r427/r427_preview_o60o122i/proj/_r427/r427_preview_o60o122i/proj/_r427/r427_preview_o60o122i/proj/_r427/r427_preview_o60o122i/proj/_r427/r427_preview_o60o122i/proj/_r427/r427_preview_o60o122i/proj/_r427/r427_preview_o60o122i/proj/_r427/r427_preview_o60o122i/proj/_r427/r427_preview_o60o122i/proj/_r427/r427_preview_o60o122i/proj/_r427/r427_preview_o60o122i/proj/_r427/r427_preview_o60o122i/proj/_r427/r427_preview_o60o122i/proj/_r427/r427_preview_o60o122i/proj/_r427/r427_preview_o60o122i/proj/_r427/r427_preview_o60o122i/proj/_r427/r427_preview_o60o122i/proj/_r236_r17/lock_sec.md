
## QZAY · R236 收口（对象模型定体轮）

**已闭合（本轮实测，数字均为复算值）.** ① 全镜像 COL 记录 **1214**，两两间隔 ≥0x18，与 `dword(vt-4)==COL && dword(vt)∈.text` 的虚表 **1214 双射**，指向 **954** TD；名字读点反控（`td+0`）⇒ 0 条。② `symbols.json` 的 `col_va` **954/954** 为 TD 内最低 COL；`88 = 94 − 6` 逐位复算成立；`dword(vt-4)` 为 82/88 最高（6 例外全在 Locomotion，注册虚表为中间 mdisp=4 那条）。③ 未登记虚表槽 **260**（1214−954），平均 runlen 3.23 vs 13.84，260/260 有字面量引用，840/840 目标为真实指令起点，88 个是最低 COL 槽。④ BCD PMD 全为 `(pdisp=-1, vdisp=0)`（5302/5302）⇒ 无虚基类 ⇒ `where.mdisp` 绝对；1214/1214 COL mdisp 可解；mdisp=0 的 954 条 offset-0 最派生项即自身（954/954）；(COL,offset) 最派生唯一 0 例外；offset-0 链深 `{1:256,2:455,3:122,4:17,5:50,6:28,7:12,8:6,9:3,10:4,11:1}`。⑤ 260 个次要虚表按接口分区合计 260（IRTTITypeInfo 78@+4 / INoticeSink 78@+8 / INoticeSource 78@+12 / ILocomotion 12@+4 / IPiggyback 6@+24 / ILinkStream 1@+4 / IHouse 1@+36 / IPublicHouse 1@+40 / IConnectionPointContainer 1@+44 / IFlyControl 1@+1728 / INoticeSink 3@+21784）。⑥ **101** 个虚表 slot-0 目标为 `83/81 6c 24 04 imm`，imm 101/101 == 自身 COL mdisp；主虚表 0/954；兄弟 COL 重合 0。⑦ `0x4d82b0` 真入口（E8 3 处 `0x417782/0x51cbb1/0x738983`；dword 表 11 项不含它；`0x4d7de0 = ff248d44824d00` 唯一引用）；`0x4155f0` UNKNOWN 偏真（E8 0、全镜像 dword 1 次 @ `0x7e2510`、前置 `90909090`）。⑧ C 桶 1456 中 **1184（81.3%）为栈基址**（esp 1176 + ebp 8），寄存器基址仅 272（MOV_REG 66 / MOV_IMM 3 / ADDSUB 1 / BOUNDARY 114 / LIMIT 88）。

**判据作废并订正（本轮自设断言）.**
- `m9` F5/G2：在**虚表自身地址**测 thunk 形态（0/260）属定义错误，正确测点是 `dword(vt)`（`m19` 101/101）。跨家族审计 #779 的 A7 判 FAIL 即同一歧义，非事实冲突。
- `m14` M1c / `m15` P2 的「谱系链式累加」读法作废：`pdisp==-1` 已使 `where.mdisp` 成为绝对量；`m16` D1 的 AbstractClass 谱系（i=5 `IUnknown` 的 `where.mdisp=4` 与 i=4 `IRTTITypeInfo` 共享偏移 4）是直接反证。
- `m13` L2/L3 的期望方向写反（`pdisp` 是 `0xffffffff` 不是 0；`ncont` 含自身），已由 `m14` M0/M0b/M0c 按 `i+ncont+1==len` 重钉。
- `0x88` 的 `dword(vt-4)` 排名断言（`m6` Y1）写「88 个全为最高」，实测 **82/88**，已按 6 例外订正。

**未闭合 / 下轮.** ① 260 个次要虚表的**偏移图接入**（`offset → 接口 → 槽数`）与主链末尾成员 sizeof 的对齐核验；② 用 `ncont==0` 接口反推接口子对象拼接顺序；③ 12 个 Locomotion 双接口偏移序与 Aeq 46 对齐；④ 210 个单槽接口虚表（`ret 4` / `xor al,al;ret 8`）的调用点是否只用 vtable+0；⑤ e1 的「极大 90-run 14925」不可复现（实测 27048），其派生比例作废，订正为「873 个恰好-4 run 中 834 个前驱为 ret/jmp」；⑥ 次优先门禁 C11 十二个永不 FAIL id 来历；⑦ 次优先台账 F23/F35 grade。

**纪律.** 全轮 `detail=False` 单遍（1394161 条指令流），逐点 `lib.insn_at`，全段 `.text` 字面量检索走 `bytes.find`；后台带 `timeout`，`pgrep -f _r236_r17` 收口 0 残留；子代理并发峰值 2 ≤ MAX_SUBAGENTS(3)。
