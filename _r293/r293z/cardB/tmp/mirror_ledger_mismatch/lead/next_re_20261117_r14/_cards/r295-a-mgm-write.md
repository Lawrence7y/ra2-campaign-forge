# R295-A-MGM-WRITE — MultiplayerGameMode 元素 +0x28 写站点与 GameMode 初始化链穷举

## 身份与任务

你是 gamemd.exe 静态逆向执行员。只输出实测字节与地址，禁止预估。工作目录 /home/t628/projects/ra2-campaign-forge。工具：python3 + pefile + capstone。二进制：ra2bench/gamemd.exe，ImageBase 0x400000，.text = [0x401000, 0x7e038d)。

已有一条全 .text 指令转储，直接读它，严禁自己重扫全段：_r281_lead/insn.tsv，4 列制表符分隔 p[0]=地址 p[1]=字节 p[2]=助记符 p[3]=操作数，共 1392706 行。防 OOM 硬红线：不得对整段 .text 开 detail=True；需要 detail 仅对命中地址开小窗口。段布局：.data VA 0x812000..0xb7a000，原始数据只到 0x87e000，之后 BSS 零填充。

## 开局问题与判据

问题：R291 已证 0xa8b238 单例 +0x04 是由 INI GameMode 整数经 0x5d5f30 查表得到的 MultiplayerGameMode 元素指针，元素 +0x28 是 game-mode 数值字段读侧，但 INI 到 +0x28 的写桥未取得。本卡要回答：元素 +0x28 在静态语料里究竟有没有写站点，由谁写？

候选 H1：+0x28 由容器填充/元素构造路径静态写入（mov/cmp 之外存在真实写）；H2：静态语料中不存在 +0x28 写，值来自运行期或外部数据。可否证观察：若存在任意指令以 [reg+0x28]/[reg+off]（reg 可证为 MultiplayerGameMode 元素指针）为目的地写，H1 成立；若全语料写站点 0 且反控字段 +0x2c/+0x30 在同函数有写，则 H2 得到支持。

## 上游锚点（定位用，不要重复验证）

- 0x5d5f30 内 cmp [eax+0x28],ecx；0x697f10 内 call 0x5d5e10 后 mov eax,[eax+0x28] 再 push 0x83efd0(GameMode)。
- 0x5d5f30 直接调用者 16 处、0x5d5e10 15 处；宿主分布 5e2xxx/5e4xxx/5e6xxx/5edxxx/679xxx/698xxx/6adxxx/789xxx/791xxx/792xxx/7a6xxx。
- vtable 0x7eed20 七槽 = [0x5d8900,0x5d8550,0x5d8730,0x5d8110,0x5d87e0,0x5d8140,0x5d8160]，-1 槽 0x7eed1c = COL 0x806f28（+0xc TD 0x8307f0 / +0x10 CHD 0x806f18），RTTI 名 DynamicVectorClass<MultiplayerGameMode>。

## 需要你实测并一次输出的事项

T1. 在 insn.tsv 全语料扫描所有形如 dest 为 [reg+0x28] 的写指令（mov/and/or/add/sub/xor/inc/dec/shl 等写类），以及所有 [abs+0x28] 写，输出总数与前 40 条地址+字节+助记符+操作数；再单独输出所有含 0x28 位移的读/比较站点总数。按「所在函数地址」分组计数。禁止只输出总数不给明细。

T2. 对 0x5d5f30 与 0x5d5e10 的完整函数体（用 ret 边界定界，给出入口/所有 ret 地址/字节/尾地址），逐条列出对 +0x28 及其它字段（+0x0,+0x4,+0x8,+0xc,+0x10,+0x14,+0x18,+0x1c,+0x20,+0x24,+0x2c,+0x30）的所有访问（读/写分开），给地址+字节+操作数。确认这两个函数是否写 +0x28，明确回答。

T3. 0x5d5e10 函数体内若有容器 Items 指针访问（如 mov eax,[eax+某偏移]），回溯该容器的 Items/Capacity/Count 字段偏移，列出所有以该容器对象指针为基址的写站点（插入/清除/扩容/构造）——给地址+字节+操作数，判断 +0x28 是否在元素构造路径中被写。

T4. 对 5d5f30 的 16 个直接调用者逐一给出：调用点地址、所在函数起点（判据字节）、调用前 ecx 来源（来自 [0xa8b23c] 还是其它对象）、调用后对返回指针 +0x28 的访问（读/写/无），输出表格。

T5. 正反控：正控确认 0x697f10 的 +0x28 读与 0x5d5f30 的 +0x28 cmp 各 1 条能被你的扫描捕获；反控给出 6 个非元素对象的 +0x28 写站点（须说明为何不是 MultiplayerGameMode），以及字段 +0x2c/+0x30 在 T2 函数体内的写站点数（可能为 0）。最后给出 H1/H2 裁决及剩余不确定性。

## 纪律

- 每条结论给地址与字节序列，禁止只给函数名；数字先实测再填。
- 用一条命令或一组脚本一次算出全部证据，禁止拆成多次单点命令试探。脚本写 _r295/cardA.py，输出写 _r295/cardA.txt。
- 禁止对整段 .text 开 detail=True；小窗口 objdump 总量 <=200 字节。
- 不碰门禁脚本；不读 harness / server.py / re_guardian.py / re-tool 源码；不做动态取证。
- 卡面与报告中不要使用反引号字符。
