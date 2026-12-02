# R293AC 静态本体取证证据

轮次：R293 压缩接力第 AC 段
工作目录：/home/t628/projects/ra2-campaign-forge

## 目标问题与区分观察

问题一：0x42ac00 两个直接调用者传给该函数的 this 与第一个栈参数，静态上能否闭合到具体来源？
区分观察：以 TSV 为权威重放 ecx 最近定义与调用点前 push 栈深度；若 call 前 ecx 定值且最后压栈有明确来源，则源链可静态闭合；否则仅记录未决环节。

问题二：0x580000..0x590000 的 0x89c2dc 引用计数 64 与 66 的差异来自何处？
区分观察：capstone skipdata 线性扫描与普通线性扫描对照，并单点精解差集地址；若 skipdata 得 66 且差集地址都是真实引用，则 66 为静态可信口径，差异不是业务数据。

## 权威输入

- gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- _r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，1392706 行
- ImageBase 0x400000，.text VA 0x1000/RawPtr 0x1000 线性映射，python3-pefile 复核
- capstone 5.0.7，detail 仅用于小区间与单点；无整段 .text detail 展开；无孤儿进程

## 一、调用链与参数对象源链闭合

- 全 TSV 直接 call 0x42ac00 仅两条：0x5671a5 字节 e8563aecff，rel32 -1295786，回算 0x42ac00；0x6851a7 字节 e8545adaff，rel32 -2467244，回算 0x42ac00。入口候选分别 0x567110（前一 ret 0x56710b）与 0x685120（前一 ret 0x685116）。
- 0x42ac00 序言：0x42ac00 push esi、0x42ac01 mov esi,ecx、0x42ac03 push edi。0x42ac52 mov eax,[esp+0xc]。以调用者 call 指令时 esp 为 S，callee 入口 esp 为 S-4，序言两次 push 后为 S-12，[esp+0xc] = S+0，正是调用者 call 前最后一次压栈的参数。注意上一轮记录中的 caller esp+4 仅以 callee 入口 esp 为锚点时成立，正确统一锚点是 caller esp+0。
- 调用者 1：0x567196 lea ecx,[esi+0xec]（esi 来自入口 0x567113 mov esi,ecx），0x56719f push ecx 为第一个栈参数；随后 0x5671a0 mov ecx,0x87e8b8 为 call 前 last ecx 定义，所以 this 是 .data 地址 0x87e8b8。call 前 esp 相对入口 -20。
- 调用者 2：0x685197 push 0x87f8d4 为第一个栈参数；0x68519c mov ecx,0x87e8b8 为 call 前 last ecx 定义，所以 this 同为 .data 地址 0x87e8b8。call 前 esp 相对入口 -8。
- 0x42ac56 mov ecx,[eax+0xc] 与 0x42ac59 mov edx,[eax+8] 都是读，对象指针在 eax 而非上一轮简写的 esi；0x42ac00..0x42acea 内对 +8/+0xc 写 0；两调用者函数区间内对 [esi+0xec]/[esi+8]/[esi+0xc] 写 0。
- 0x87e8b8 与 0x87f8d4 都落在 .data 虚拟范围但超出 raw data 末尾，属于零填充区；静态只能确认地址值，无法附着类型或字段名。运行期对象身份、字段名、字段值须 win-main。

## 二、0x89c2dc 引用计数 64 与 66 的订正

- TSV 在 0x580000..0x590000 操作数口径 66 条，mov 30 / imul 36。
- 普通 capstone disasm_lite 分块线性扫描得 64 条（mov 28 / imul 36），TSV-only 差集 0x58be20 与 0x58bead，GT-only 空。
- 两个差集地址单点 detail=True 解码均为 a1dcc28900 mov eax,dword ptr [0x89c2dc]，确为真实引用。
- 差异成因不是普通页边界：0x58bda3 处 ret 后紧跟 5 项跳转表，表首在 0x58bda4，字节 8c；普通非 skipdata 线性扫描遇非法段寄存器编码停止，跳过后 206 条 TSV 行不可达，两个地址都在其中。
- capstone skipdata=True 同区间得 66 条，mov 30 / imul 36，与 TSV 集合完全相等。这是独立的地面真值证据，固化 0x89c2dc 在 0x58xxxx 区间引用 66。
- 跳转表 5 项回算 0x58bd8c、0x58bd95、0x58bd9e、0x58bd95、0x58bd95，全部落在 case 块内，进一步确认 0x58bda4 是数据不是代码。

## 三、正反控与复算

- 正控：0x42ac52 字节 8b44240c = mov eax,[esp+0xc]；两 E8 rel32 回算命中 0x42ac00；0x5a0fff TSV 是点开头伪指令 0f，真实 0faf05dcc28900 imul eax,[0x89c2dc]；skipdata=True 区间引用 66。
- 负控：0x42ac75 字节 57 = push edi 非 call；0x89c2dd 操作数在 TSV 与地面真均零命中。
- 主会话 lead_recalc.json：19 PASS / 0 FAIL。
- 主会话 audit_recalc.json（两卡一致性）：14 PASS / 0 FAIL。
- 主会话 audit_recalc2.json（审计纠正点复算）：13 PASS / 0 FAIL。
- 跨家族审计 1246：C1/C2/C4/C6 CONFIRMED，C3/C5 PARTIAL 是卡面表述不精确；两项纠正已由主会话复算确认并写回本报告。

## 四、子代理交付与轮次

- 免费执行卡 A，任务 1244，申请 80 轮，实跑 10 轮，无 OVERTIME；产物 _r293/r293ac/cardA/report.txt 与 summary.json，16/16 自检 PASS。交付：调用者栈深度、last push、ecx last def、callee 字段读写计数与两窗口 Capstone/TSV 零失配。
- 免费执行卡 B，任务 1245，申请 80 轮，实跑 28 轮，[OVERTIME: 11.03' vs 8.0']；产物 _r293/r293ac/cardB/report.txt 与 summary.json，核心 15 PASS、2 FAIL 为地面真 64 与 TSV 66 差异。交付：直接调用者全表扫描、参数对象链独立核验、dim 引用差集地址。
- 跨家族审计卡，任务 1246，申请 50 轮，实跑 16 轮，[OVERTIME: 9.75' vs 8.0']；产物 _r293/r293ac/audit/report.txt 与 report.json，43 PASS / 0 FAIL。交付：C1..C6 判定与 C3/C5 两处纠正，已由主会话 audit_recalc2 复算确认。
- 门禁现态：check_disc.py exit 1，唯一 FAIL C16b，unpinned ids 391..398；C11b claims-none 12 个 id 3 4 11 12 13 14 15 17 22 26 27 28。

## 五、未取得项

- 0x87e8b8 与 0x87f8d4 对应运行期对象类型、[obj+8]/[obj+0xc] 字段名、字段值：静态不可判，须 win-main。
- 调用者 1 的 esi 来源虽静态来自入口 ecx，但其上层构造者未追；本轮只闭合到 [esi+0xec] 地址表达式，不声称运行期对象已识别。
- C16b 重钉 391..398、F23/F35/F24/F29 台账裁定：次优先，禁止预估回填。
