# R295A — MPCooperative 成员容器静态宿主定位（hy4flash-free/exec，80 轮）

工作目录：/home/t628/projects/ra2-campaign-forge
只读来源：_r281_lead/insn.tsv、ra2bench/gamemd.exe、out/reverse/symbols.json；产物放 _r295/r295a/（自建目录）。
本卡无反引号。所有数字必须实测，禁止预估。

## 背景
R295LEAD 已证 0x5c1470（MPCooperative 构造体）中四条 mov [esi+0],imm 分别写入 vt：
0x5c14a5 c70670e37e00 -> 0x7ee370 DynamicVectorClass<NodeNameType>
0x5c14e1 c706784e7e00 -> 0x7e4e78 DynamicVectorClass<H>
0x5c150b c706784e7e00 -> 0x7e4e78 DynamicVectorClass<H>
0x5c1530 c70650e37e00 -> 0x7ee350 DynamicVectorClass<CoopCampaignClass>
0x5c1540 c7077ce27e00 -> 0x7ee27c MPCooperative 本体，写 [edi]。
四个 [esi] 写都是 disp=0，说明 esi 四次指向不同对象的基址（嵌入成员对象的 this），而非同一对象的四个字段偏移。

## 本卡问题与判据
Q：能否在静态字节中找到这 four 嵌入 DynamicVectorClass 对象的分配/初始化来源，以及 esi 的获取链（相对于 edi/this 的对象布局）？
判据分三档：
H1 强证：找到某个地址把 [edi+disp] 或 [ebp+disp] 的字段地址 lea 给 esi，且该 disp 落在 0x5c1470 中随后被写为成员 vt 的位置；或找到紧邻 0x5c1470 调用点的 push/lea/mov 把 this+disp 作为 0x5c1470 的 ecx 参数（调用者侧证据）。
H2 弱证：找到 0x5c1470 内 esi 的赋值来源于另一个寄存器或 [stack]，能定位到具体指令地址但无法唯一证明对应 edi 对象偏移。
H3 排除：四条 vt 写实际是同一个 esi 对象的重复写（后写覆盖前写），或来自栈临时对象而非嵌入成员。
务必报告实际裁决并给出排除其他假设的字节证据。

## 交付（一次命令输出全部证据，可复算）
写一个自包含脚本 _r295/r295a/cardA.py，运行时一条命令打印 _r295/r295a/cardA.txt，内容含：
T1. 0x5c1470 首个 ret 之前每一条写 esi 的指令（mov esi,imm / mov esi,reg / lea esi,[...] / pop esi 等），逐条列 addr、bytes、insn，并给出 esi 赋值链快照（在每个 vt 写之前最近的 esi 赋值）。
T2. 四条 vt 写（0x5c14a5 等）前后 40 条指令窗口的逐地址 ATP 文本，重点标出 esi、edi 的来源与 call 参数准备（push/lea/mov ecx）。
T3. 0x5c1470 的所有直接 E8 call 目标（已有列表：0x477be0,0x49b610,0x49b720,0x49caf0,0x49e4f0,0x53ecb0,0x5c5a30,0x5c5a80,0x5d5b60,0x7c8b3d,0x7c8e17），对每个调用点前 6 条指令查 ecx 装载，判定哪个调用可能是子对象构造函数（ecx 来自 esi 或寄存器派生）而非全局静态函数。
T4. 全 insn.tsv 扫描直接 call 0x5c1470 的调用点，列地址、宿主、前 10 条指令里 ecx/esi/edi 的设置；若 0 命中，明确说无直接 E8 调用者，改查 0x5d82b0 工厂薄壳内是否 call 0x5c1470。
T5. PE 原始字节窗口核对：对 T1/T2/T4 报出的每条关键地址，按 ImageBase 0x400000 与实际节表 RVA 从 gamemd.exe 读原始字节（pefile 或手动解析），逐条给出 hex 串与 insn.tsv 第二列一致性。
T6. 正反控自测：正控至少 3 条已知写（0x5c14a5/0x5c14e1/0x5c1540）判定为写；反控至少 3 条 mov reg,[mem]（如 0x5d5ec7）判定为非写；T3 调用目标解析必须在样本 E8 上通过；脚本末尾输出 SELFTEST PASS/N FAIL，若 FAIL 不许交付结论。

## 纪律
- 不运行游戏、不做动态取证。
- 严禁对整段 .text 开 md.detail=True 一次性 disasm；只读 insn.tsv 文本与普通小窗口 PE 读取。
- 不追查 harness/server.py/re_guardian.py/re-tool 源码、历史轮次取消原因、COMPACT_STATE 槽窗口、st_mtime_ns、控制字符普查。
- 不声称运行期对象身份；静态相邻不等于运行期成对对象。
- 报告与卡面禁止反引号，产物全 LF，CR=0。
