# Card C · R407 · C16/C16b 现态 2 FAIL 自然成因审计（只读）

## 一、指纹与常量（全部实测）

- check_disc.py: bytes=78648, split_lines=1570, sha256=5bec8916326bc873dec3afdbec02ccc769294ba1585a137691964ca8ff62e153
- R14_COMMON.md: bytes=3659768, LF=21856, CR=1081, CRLF=1081, sha256=fbaa9c5c3faae75a12ffa9ba9f6d1c2c7fb7cc1d7507e778f9790d740bbd928b
- C16_FLOORS: entries=403, id范围=7..415; C16_UNPINNED_MAX=2, C16_NEW_MIN=0, GATE_VER=R166
- **floor 语义（关键）**：源码 L659 明示“= 建表时实测字节的一半”。故 floor 13708 对应 R119 实测约 27416 B；floor 12676 对应约 25252 B。当前 13706/12664 B 是**跌破半值阈值 2/12 B**，不是“只比原文少 2/12 B”。
- C16_FLOORS_SHA256 注册=73e67ae6616d9bb864081268b8227342316a7a84f1da7ce9cfb50fca6291b56d
  作者规范化算法重算=73e67ae6616d9bb864081268b8227342316a7a84f1da7ce9cfb50fca6291b56d → OK
- 反控（内存把 348 floor +1）：sha=fc206f39ee969f53cda568fa8b83092f895358cc218f58efedd136dbd924c23b，≠钉值=True

## 二、348/350 正文边界与完整性

- §2.348: 起止行 19882..19952（共71行，含标题；rc.split("\n") 计数），实测 13706 B，钉值 13708 B，delta=-2 B，为建表实测的 0.4999。
  head5=["## 2.348 · R280（harness 轮次 279 接续）gamemd.exe MIX 落点全局读者普查收口（12 全局 · 无外部读者 4 个）+ 0x531680 四 CD-MIX 非空守卫 + 0x4791f0 = .?AVCD@@ slot2 热重装（7 释放 / 8 重建 / 3 失败出口）+ 关机", "", "**A · 开局问题与判据.** R279 的未取得项①是\"8 个 MIX 落点全局的读者\"。本轮问题：这些全局的读者是谁，读不到 MIX 时是硬失败还是降级，是否存在\"装载前先读\"的错序？判据三条：① 全指令表按地址字面量检索，命中按所在函数分窗（装载器 / 热重装 / 关机 / 守卫 / 其它），其它为空才可写\"无", "", "**B · 12 个 MIX 落点全局的读者分布（实测）.** 窗口定义：装载器 [0x530460,0x5312a0)、热重装 [0x4791f0,0x4796d6)、关机 [0x6be5c0,0x6be9f0)、守卫 [0x531680,0x5318c0)。"]
  tail8(带行号)=[[19945, "**H · 0x4a1d50 / 0x4a1ca0 / 0x4a1db0 语义订正为 CRC32（撤回 R279 \"写流\"表述）.** R279 把三者记为\"写字符串流 / 写 4 字节 / bit 打包\"。本轮实测其共同下游 0x4a1de0 的全部 21 条 store 目标只有 [esi]/[esi+4]/[esi+8]/[esi+0xc] 与栈，**无任何对外缓冲写出**；0x4a1de0"], [19946, ""], [19947, "**I · 复算与控制.** _r280/m01_verify.py 45 项 PASS / 0 FAIL（读者普查 + 守卫 + 热重装 + 关机 + 向量 + slot7/13/24）；_r280/m02_exits.py 27 项 PASS / 0 FAIL（装载器 7 ret / 6 失败出口 / 11 开关 / CD 热重装 8 站点 / 四向量同构）；_r280/m03_audit_r"], [19948, ""], [19949, "**J · 跨家族审计与自抓缺陷.** 审计 #1030（deepseek，12 轮 / 563 s，OVERTIME 9.38' vs 8.0'）P1/P3/P4/P5/P6/P7 CONFIRMED，P2 结构 CONFIRMED 末句 REFUTED。三条收窄经复算采纳：① 0x4791f0 失败出口 3 处非 2 处（补 MULTI.MIX 0x4794f9）；② 0x6be5c0 之后释"], [19950, ""], [19951, "**K · 未取得.** ① 0x884dc0（第三个登记向量）无任何释放点，其生命周期未定；② 0x884ddc（MULTI）与 0x884e34（MAIN）在装载器内不写，只在 0x4791f0 写，其初装路径未定；③ 0x87e738 的\"其它\"两条（0x406da0/0x406db0）属哪个上级函数未定界；④ ATC slot9（纯 ret）与 slot10（ret 8 空体）的实参语义与"], [19952, ""]]
  末非空行 L19951: **K · 未取得.** ① 0x884dc0（第三个登记向量）无任何释放点，其生命周期未定；② 0x884ddc（MULTI）与 0x884e34（MAIN）在装载器内不写，只在 0x4791f0 写，其初装路径未定；③ 0x87e738 的"其它"两条（0x406da0/0x406db0）属哪个上级函数未定界；④ ATC slot9（纯 ret）与 slot10（ret 8 空体）的实参语义与消费者；⑤ slot7 返回的 size+4 的用途（推测分配头，缺分配点交叉证据）；⑥ 0x531680 守卫失败后 0x52c972 起的析构序列对 0x530460 已建对象是否全清（本轮回溯到
  括号计数差={"(": -4, "[": 4, "{": 0, "（": 0, "【": 0, "《": 0, "「": 0, "『": 0, "“": 0, "‘": 0}（全平衡=False）；反引号=0（偶=True）；正文内嵌标题=False；含“未取得/未定”结论标记=True
- §2.350: 起止行 19979..20004（共26行，含标题；rc.split("\n") 计数），实测 12664 B，钉值 12676 B，delta=-12 B，为建表实测的 0.4995。
  head5=["## 2.350 · R282（harness 轮次 281 接续）Init Game 真实体 0x52ba60..0x52cb4c 1166 条 / 9 ret（R281 在 0x52c9c3 截断，漏 101 条尾段：Init Rules → Init Commands → Game Init Completed）", "", "**A · 开局问题与判据.** R281 未取得②④指向\"0x406d40 完整语义\"与\"0x699980 的 PKT 格式及 +0x1a4 vtable 0x7f1294 类名\"。本轮问题：0x406d40 到底释放哪些对象、这些对象由谁创建，以及 0x699980 的 0x1bc 元素是否是多态对象。判据：① 若", "", "**B · Init Game 真实边界（R281 上界截断订正）.** 0x52ba60 前一条 0x52ba5a..0x52ba5f 为 6 个 0x90（真正入口），首条 b8 30 2f 00 00 mov eax,0x2f30 后 e8 call 0x7ca650 栈探测，随即 push 0x826180 \""]
  tail8(带行号)=[[19997, "**I · 复算与控制.** _r282/m01_verify.py 30 项 PASS / 0 FAIL（exit 0，落 _r282/m01_verify.txt）、_r282/m02_final.py 27 项 PASS / 0 FAIL（落 _r282/m02_final.txt）。正控：Init Game 体 1166 条 / 9 ret、0x4068e0 与 0x4a4ac0 首字节 "], [19998, ""], [19999, "**J · 子代理与审计.** #1036 hy4flash-free/exec R282-A-PKTDESC（卡片显示 elapsed 206 s，交付 _r282/A_pktdesc.py + .txt，含 PKT 元素布局与 0x7f1294 判定、4 项正反控 PASS）、#1037 hy4flash-free/exec R282-B-VECPOD（elapsed 521 s，交付 _r2"], [20000, ""], [20001, "**K · 自抓缺陷 4 条.** ① R281 与本轮初版把 Init Game 上界定在 0x52c9c3（8 ret），漏 0x52c9c4..0x52cb4c 101 条尾段与第 9 个 ret，审计 P1 报 REFUTED，订正为 1166 条 / 9 ret；② 初版把 0x6be041 / 0x6be0c6 归入\"函数 0x6bbe56\"，实为 0x6bb9a0 体系内的一条正向跳"], [20002, ""], [20003, "**L · 未取得.** ① 0x52cd70（Init Rules 的实际入口）与 0x532150（Init Commands 实现）体内语义未展开；② 0x406d40 收尾 jmp 0x402990 的 60 条体（0x87de2c / 0x815e98 两条全局驱动）未展开；③ 0x69a120 起第 4 条 0x1bc 构造路径（非 0x69a3b0）未定界；④ 元素 +0x188 T"], [20004, ""]]
  末非空行 L20003: **L · 未取得.** ① 0x52cd70（Init Rules 的实际入口）与 0x532150（Init Commands 实现）体内语义未展开；② 0x406d40 收尾 jmp 0x402990 的 60 条体（0x87de2c / 0x815e98 两条全局驱动）未展开；③ 0x69a120 起第 4 条 0x1bc 构造路径（非 0x69a3b0）未定界；④ 元素 +0x188 TypeList<DiskID> 的 DiskID 枚举语义与 MISSIONS.YRO 记录字段的映射未取得；⑤ R280 遗留"slot7 返回 size+4 的用途"与"0x4a1ca0 bit 
  括号计数差={"(": 0, "[": 0, "{": 0, "（": 0, "【": 0, "《": 0, "「": 0, "『": 0, "“": 0, "‘": 0}（全平衡=True）；反引号=0（偶=True）；正文内嵌标题=False；含“未取得/未定”结论标记=True
- 低于钉值的节仅：[[348, 13706, 13708], [350, 12664, 12676]]；缺节=[]。
- 解释（按调度卡判据逐条核对）：两节末非空行均为**未闭合的待查枚举句**——§348 L19951 “…是否全清（本轮回溯到”、§350 L20003 “…bit …”，句子在枚举中途截断，没有句号/收尾；§348 圆括号净 -4、方括号净 +4，说明存在跨行/跨列表的括号错配。这精确命中 H1 的观察项“段落未闭合/旧段号缺失/尾部被截断”，因此**首选取 H1（异常收缩需恢复正文）**，H2 仅在“确认截断是有意删减”时才成立。两节均无内嵌后续标题、无空壳，排除“整节丢失”。

## 三、277 个未钉节分布

- unique 未钉 id=277，范围=416..693，钉表最大=415，全部 id>钉表上界=True，含老节=[]
- 累计字节=347823，单节最小=384 B，最大=2742 B，空壳节=[]
- 连续段：[{"start": 416, "end": 581, "count": 166, "bytes": 216993}, {"start": 583, "end": 693, "count": 111, "bytes": 130830}]（注意 582 是**整节缺号**，既不在钉表也不在文档，不属于“未钉节”）。
- 每50号直方图：{"400": 34, "450": 50, "500": 50, "550": 49, "600": 50, "650": 44}
- 首20 id=[416, 417, 418, 419, 420, 421, 422, 423, 424, 425, 426, 427, 428, 429, 430, 431, 432, 433, 434, 435]，末20 id=[674, 675, 676, 677, 678, 679, 680, 681, 682, 683, 684, 685, 686, 687, 688, 689, 690, 691, 692, 693]
- 结构核算：occurrences=681，unique ids=680，pinned seen=403，unpinned=277，重复 id={"474": {"count": 2, "occurrences": [[1301, 20955, 20957], [1302, 21097, 21100]]}}（sections_measured - unique = 1 (duplicates)），缺号=[582]。

## 四、现态门禁复现（正控）

- 退出码=1；总 FAIL 行=2；C16 FAIL 行=2（恰为2=True）；C16d pin OK=True
  FAIL:   FAIL  C16 section(s) hollowed out (body below per-section floor): [(348, 13706, 13708), (350, 12664, 12676)] (a section must not lose more than half its pinned body; if a section legitimately shrank, re-pin C16_FLOORS deliberately)
  FAIL:   FAIL  C16b unpinned sections 277 > 2 (ids [416, 417, 418, 419, 420, 421, 422, 423]): new sections must be pinned into C16_FLOORS deliberately, otherwise each new section silently acquires a permanent no-check ticket (same shape as claims-none)
  NOTE:   NOTE  C16d floor-table pin: 73e67ae6616d9bb8 (OK)
  NOTE:   NOTE  C16 per-section floors: 681 sections measured (pinned 403), hollow/deficient 2, missing 0, unpinned 277, min margin -12

## 五、重钉模拟（内存，不写盘）

- A_current_value: new_sha=ce4b000f05efa0e7c22772539bb7f585709953f1865e683b035af89b6feb26aa；不更新 PIN → C16d FAIL (TAMPERED)；同步更新 → OK；C16b 未钉=0；C16 body=PASS；缺节=0；表行新增约 4053 B（会改变 check_disc.py 自身字节数 → C10 需同步登记）。
- B_half_value: new_sha=b53d2e40cace0be18a446f791b6e7e33109dac97eba6bc00f23ab00896d4328c；不更新 PIN → C16d FAIL (TAMPERED)；同步更新 → OK；C16b 未钉=0；C16 body=PASS；缺节=0；表行新增约 3904 B（会改变 check_disc.py 自身字节数 → C10 需同步登记）。
- C10 自登记命中行：[{"line": 21, "text": "20\t§2.27\t⇒ **纪律 20 · 不可见字符会跨轮传染。** 我在 R37 往 `FACT_INDEX` 里误打过 U+200B，当时的生成脚本加了禁用断言，\t生成脚本禁不可见字符断言\tlead\\next_re_20261117_r14\\check_disc.py\tgrep=(?m)^GATE_VER = 'R166'\t有（后续轮回跑）"}]

## 六、结论建议（待主会话决策）

- **348/350 → H1（异常收缩需恢复正文）**：末非空行在未闭合的待查枚举句中截断（§348 L19951、§350 L20003），§348 括号净 -4/+4 不平衡；delta -2/-12 B 只是“比半值门禁线低 2/12 B”，不能据此判为合法收敛。按调度卡判据 H1 优先于 H2；H2 仅作为“若确认截断为有意删减”的备选。排除 H3（证据足以区分）。
- **277 未钉节 → H4（正常新增待钉）**：全部 id>415（钉表上界），无老节、无空壳，体量 347823 B；416..581 与 583..693 两段连续，582 整节缺号需单独说明但不构成 H5。排除 H5/H6。
- **必改**：C16_FLOORS 348→13706、350→12664；追加 416..581、583..693 共 277 节（582 不存在，勿凭空补）；同步把 C16_FLOORS_SHA256 改为 A 方案 ce4b000f05efa0e7c22772539bb7f585709953f1865e683b035af89b6feb26aa（若采用当前值重钉）或 B 方案 b53d2e40cace0be18a446f791b6e7e33109dac97eba6bc00f23ab00896d4328c（若采用半值重钉），否则 C16d=TAMPERED；同步更新 DISC_RECHECK.tsv 中 check_disc.py 自身字节数，否则 C10 FAIL。
- **不应改**：C16_UNPINNED_MAX（保持2，钉完自然为0）、C16_NEW_MIN（保持0）、R14_COMMON.md 正文、C15_* 常量。
- **仍缺证据**：静态只读不能证明 277 节是“本轮/近期”逐轮追加（只能证明 id 连续且大于原表上界），也不能从文本本身证明 348/350 收缩的编辑意图；582 缺号原因未知。若需时间维度须查 git/台账，本卡禁止元审计，故如实列为未决。
