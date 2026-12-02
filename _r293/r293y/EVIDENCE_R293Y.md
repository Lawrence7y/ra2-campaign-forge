# R293Y 证据记录（2026-12-03）

## 本轮追问与区分判据

- 问题一（卡 A）：0x58bdc0 的 0x50 槽对象缺口 +0x04..0x07 与 +0x4c..0x4f 在除 0x585d4e 外的三个调用簇（0x578ea7/0x57a109/0x5856ff）是否补齐；对象来自哪里。
- 判据一：调用点后同一对象是否出现缺口偏移立即数写或 memcpy；若只有 +0x38/+0x4a 写或直接虚调用/释放，则未补齐。重点防 0x58c2c0 网格槽返回值误归为构造对象。
- 问题二（卡 B）：缺口两段字段类型能否静态确定；窗口 0x59e533..0x59e62f 后段字段访问是否跨对象复用。
- 判据二：全 TSV 扫描 disp4/0x4c 写并追溯 [0xabed10]+idx*0x50 基址；若全部无归因写则静态不可判，记录已排除写模式。
- 问题三（门禁卡）：C11 十二永不 FAIL id 现态与 check_disc 当前 FAIL。
- 判据三：直接运行门禁脚本读 exit code/FAIL 行，静态核对 C11 分支与 12 id 第 7 列。

## 子代理交付

- task 1226 hy4flash-free/exec 申请 80 轮实跑 28 轮，无 OVERTIME；产物 _r293/r293y/cardA/；自检 16 PASS/0 FAIL。三簇缺口写均为 0；对象全部来自 0x7c8e17 堆分配，0x58c2c0 网格槽调用均在调用点之后、返回值写 +0x4a/+0x40 等网格槽字段，与构造对象无关。
- task 1227 hy4flash-free/exec 申请 80 轮实跑 25 轮，无 OVERTIME；产物 _r293/r293y/cardB/；自检 5 PASS/0 FAIL。disp4 共 6858 条、disp4c 共 923 条，归因网格槽对象写均为 0；缺口类型静态不可判；vptr 写 0；窗口字段访问 29 条，网格槽仅 +0x38/+0x4b、弹出对象 +0x24/+0x38/+0x11a/+0x11b，无别名。
- task 1228 hy4flash-free/exec 申请 80 轮实跑 13 轮，无 OVERTIME；产物 _r293/r293y/gate/；自检 7 PASS/1 FAIL（唯一 FAIL 即 C16b）。check_disc exit 1，唯一 FAIL C16b（unpinned 8>2，ids 391..398）；C11 机器检查 ok=0 fail=0 frozen=12 claims-none=19；R137『5 FAIL』相对现态过期。
- task 1229 deepseek/audit 申请 50 轮实跑 23 轮，[OVERTIME] 16.9' vs 8'；产物 _r293/r293y/audit/；6 PASS/0 FAIL/0 PARTIAL/0 REFUTED，A1/A2/B1/B2/C1/C2 全 CONFIRMED，另报 D1-D5 五条非阻断精度缺陷。报告 sha256 09a3cd5dc76f6f6647fe1a796e639aef5f858f6d34d5f389cbd3cb5a55aa5d76。

## 主会话权威复算

### lead_recalc（_r293/r293y/lead_recalc.py）28 PASS / 0 FAIL

- exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476；TSV 1392706 行；.text base 0x401000。
- 四个 E8 直达调用者 0x578ea7/0x57a109/0x5856ff/0x585d4e，rel32 小端解析全部命中 0x58bdc0。
- 字节锚点 PE raw == TSV：0x58bdef 894838、0x58be0e c6404a01、0x59e2ea 8b4c1138、0x5f1966 8b4e38（负控）、0x59e2f2 8b4838。
- 三簇函数内 disp4/0x4c 写计数均为 0；前置 0x7c8e17 分配调用实测存在。
- 0x58bdc0 函数体 28 条，唯一 c7 类立即数写为 0x58bdf5 c74040ffffffff（[eax+0x40]=-1 哨兵），无 vptr。
- 门禁独立运行 exit 1，唯一 FAIL 行 C16b；C11 12 个 id 第 7 列全部以「无」开头。

### audit_recalc（_r293/r293y/audit_recalc.py）27 PASS / 0 FAIL

- D4：卡 A closed 区间口径 137/183/198 复现，half-open 少 1，属口径未声明而非错误。
- D2：窗口 0x59e533..0x59e62f 共 70 条指令；内存操作数 29 条（= 卡 B 字段访问口径）、非栈基 24 条、ECX/EAX 基 16 条；审计的 27/22/18 为另一口径，主会话逐口径复算确认。
- D3：Loop A（0x59e556..0x59e59e）19 条、Loop B（0x59e5d1..0x59e613）18 条，核心 18 条助记符同构。
- D1：disp4/0x4c 索引形式 211 条、非栈寄存器基 16722 条；朴素 upstream-20 启发式会标记 36 个候选，需逐条数据流核实，卡 B 与审计逐条归因均得 0；核心结论不变。
- D5：『5 FAIL』出处不在 R137 卡面，实际见 R237-C-GATE.md 与 R94-T3-AUDIT3.md；COMPACT_STATE.md 旧 exit 0 记录过期。

## 结论

- 0x58bdc0 的 8 字节缺口在四个 E8 调用簇内均未见补齐；对象来自 0x7c8e17 堆分配，缺口依赖堆初值，类型静态不可判。
- 0x58bdc0 无 vptr；+0x38 清零与 +0x4a=1 是仅有的已知语义字段初始化。
- 网格槽与 0x578290 弹出对象在后段窗口分别只触 +0x38/+0x4b 与 +0x24/+0x38/+0x11a/+0x11b，+0x38 同为零写但不同对象，无别名。
- 门禁现态 exit 1 且仅 C16b；R137『5 FAIL』及 COMPACT_STATE 旧 exit 0 均过期；C11 12 id 属 claims-none/曾失活，非结构性全不可 FAIL（R128/R129 仍可失败）。

## 未取得

- 缺口字节运行期值、0x578290 返回对象动态类型、[0xaa0e18]/[0xabed10] 运行期别名须 win-main 动态取证，t628 静态不自称。
- F23/F35 与 F24/F29 正文精度仍次优先；coverage.tsv/function_atlas.tsv 不可读，禁止预估回填。
