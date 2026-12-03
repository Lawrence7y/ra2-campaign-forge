# R293CI 证据汇总（静态本体两问 + 门禁现态复测）

轮次：R293（第 293 轮，lock 段 SR）。工作目录 /home/t628/projects/ra2-campaign-forge。全部静态，未启动 gamemd.exe，无孤儿进程，未对整段 .text 开 md.detail=True。

## 本轮问题与判据

- Q1：0x5d7590 内 saved EDX 经 0x5d79d0 call [edx+4] 的 slot1 目标能否由函数内六个 Initializer 子类 vptr 常量静态锁定？判据是函数窗内是否存在支配调用点的 vptr 常量写入。H1=有（静态可锁）；H2=无（运行期分派）。
- Q2：0x5d7b16 / 0x5d7bcc 两处 call [reg+8] 的全局 0xabfda0/0xabfda8 元素类型与 +8 slot 语义能否静态定名？判据是 PE 字节中的 vptr 写入、symbols.json 类名、slot 原值与写站点数据流。H1=可静态定名；H2=只能运行期判定。
- 次问 C：check_disc.py 现态与 C11 十二个永不 FAIL id 来历（R137「5 FAIL」描述是否过期）。

## 实测交付

### Q1 → H2（运行期分派，静态不可锁定）

- 主会话与 free 1344 卡 A 独立复算：0x5d759a 8954246c、0x5d79b5 8b4c2478、0x5d79be 8b11、0x5d79d0 ff5204 四地址字节精确命中（image base 0x400000）。
- 六个 vptr 常量 0x7eeebc/0x7eeeb0/0x7eeea4/0x7eee98/0x7eee8c/0x7eee80 在 0x5d7590..0x5d7cc8 窗内裸字节出现 0 次（六个命中全在窗外 0x5d7d49/70/9c/c8/f4/0x5d7e20，即调用者 stub），函数内无 c7 立即数写这六值，也无进入 0x5d7d3c..0x5d7e4a 安装区的 E8 调用。
- 六表 slot1 原字节值 0x5d8170/0x5d81b0/0x5d81f0/0x5d8230/0x5d8270/0x5d82b0 与 symbols.json vfuncs[1] 逐项相等，E8 直接入边全为 0（纯字节 rel32 与 capstone 两法一致）⇒ 符合间接虚分派，但静态无法锁定调用瞬间的具体子类。
- 正控：0x5d7d45 c7442410bcee7e00 与 0x5d7582 c70074ee7e00 被扫描器检出；负控 0x7eee78/0x7fffffff 窗内写 0。

### Q2 → H1（静态可定名到 DynamicVectorClass 与 slot2）

- 0x5d5af1 起 10 字节 c705a0fdab0020ed7e00 写 [0xabfda0]=0x7eed20，同形在 .text 共 8 处；0x5d79f5 bf20ed7e00 mov edi,0x7eed20 → 0x5d7a05 893da0fdab00 mov [0xabfda0],edi，在两间接调用前重装该 vptr。
- 0x7eed20 在 symbols.json 为 ?$DynamicVectorClass@PAVMultiplayerGameMode@@（TD 0x8307f0，COL 0x806f28，7 槽），slot0..3 = 0x5d8900/0x5d8550/0x5d8730/0x5d8110，vfuncs 逐项相等；slot2(+8)=0x5d8730 即两处 ff5008/ff5208 的目标函数。0x7eed40 为基类 ?$VectorClass@PAVMultiplayerGameMode@@，slot2=0x5d8590。
- **订正**：到 0x5d8730 的直接 E8 调用边实测为 0，不得声称存在直接边；H1 依赖的是全局 vptr 装载 + 间接虚调用，不依赖直接边。运行期仍需 win-main 判定调用瞬间 0xabfda0 装载的是 0x7eed20 还是 0x7eed40（落点 0x5d8730 或 0x5d8590）。
- 负控 0xabfdfc 的 c7 05 imm32 写 0、symbols 匹配 0；0xabfda0 原始 4 字节引用 29 处、0xabfda8 13 处。

### 次问 C（门禁现态）

- check_disc.py（90s timeout）exit 1，2 FAIL：C16 节 2.348（当前 13706 / pin 13708，缺 2）、2.350（当前 12664 / pin 12676，缺 12）；C16b 未钉节 13 > 2，id 为 416..428（即本轮次已落盘的 2.416..2.428）。
- C11 现态 ok=0 fail=0 frozen-unverifiable=12 claims-none=19；R137「5 FAIL」描述已过期。12 个永不 FAIL id 为 [3,4,11,12,13,14,15,17,22,26,27,28]，12 个冻结 id 另列。
- C16 两节的「自然真实行」UNDETERMINED：当前正文无悬空行或残缺表行可补；缺的是空心化前版本或权威快照/diff。禁止为清 FAIL 编造行，也禁止未留证就同改 C16_FLOORS 与 SHA 钉；本轮不重钉，留下一轮带证裁定。

## 子代理轮次

- free 1344 卡 A：15 轮 / 2.32 分，H2，无 OVERTIME。
- free 1345 卡 B：45 轮 / 5.60 分，H1，无 OVERTIME；附带的「slot8 有直接 E8 边」说法经审计与主会话订正为边数 0。
- free 1346 卡 C：13 轮 / 2.58 分，2 FAIL/C11 现态/13 unpinned id 全交付，无 OVERTIME；产物路径误写 lead/next_re_20261117_r14/_r293/r293ci/cardC，主会话已移至 _r293/r293ci/cardC 并清理空目录。
- audit 1347 deepseek：13 轮 / 4.50 分，8/8 PASS，CONFIRMED，无 OVERTIME；指出 B1 直接边为 0 与 cardC 路径错两处，主会话均复算确认。

## 规则 D 主会话复算

一次脚本复算 10 项：A1_window_writes/A1_bytes/A2_slots/A2_edges/B1_slot8/B2_write/B2_regs/C1_gate/C2_sizes/D1_pos/D1_neg/D2_sha 全 PASS（初跑两项 FAIL 系主会话扫描窗与节界算法写错，按 gate 原算法订正后全绿）。详见 _r293/r293ci/lead_ruleD_corrected.txt 与 _r293/r293ci/lead_ruleD.txt。

## 文件哈希

- gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688
- 五项 CR：R14_COMMON 1081 / LEAD_LOCK 137 / LEDGER 337 / STATUS_BOARD 0 / BOARD_ARCHIVE 2952。
