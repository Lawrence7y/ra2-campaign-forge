# R214 执行卡 S2：0x7da0f1 / 0x7daf28 / 0x7dc5dc 三函数定体与全局槽归属（静态取证）

## 环境（严格）
- 工作目录 /home/t628/projects/ra2-campaign-forge
- 目标 ra2bench/gamemd.exe（sha256 前缀 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，4825360 字节；先自验，不一致立即停）
- 复用助手：sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
  X.RAW 全文件字节；X.r2o(va) 文件偏移；X.md_d detail=True；X.md_l detail=False + skipdata=True；X.iatn(va) IAT 名；X.B['.text'] 段表；X.cstr_at(va,n)。
- 硬红线：禁止整段 .text 一次开 detail=True；全段扫描只用 X.md_l.disasm_lite 按 <= 64KB 分块；只对命中地址开 detail。脚本 timeout 300 运行，不留后台进程。
- 输出目录 _r214/s2_exec/：run.py + stdout.txt + report.txt。脚本必须带正控与反控断言并打印 PASS/FAIL 计数。

## 任务
T1 定体（三函数各自有界 CFG）：工作队列遍历，访问集上限 8000、指令预算 6000，超限抛错退出（严禁死循环）。对 0x7da0f1、0x7daf28、0x7dc5dc 分别给出：可达指令数、指令字节和、最远可达末地址、跨度、ret 指令地址列表、E8 直接调用站点（地址与目标）、call dword ptr [IAT] 站点（地址与 IAT 名）、体内出现的绝对地址立即数（0x8xxxxx 去重列表）。

T2 全局槽读/写普查（关键）：对下列每个地址，用 md_l 分块线性扫描全 .text，分类统计读点与写点（判据：指令目标操作数为该地址本身且助记符属 mov/and/or/xor/add/sub/inc/dec 即记为写，其余访问记为读），并逐个列出 地址 助记符 操作数：
  0xb78570、0xb78574、0xb78568、0xb782cc、0xb782b0、0xb782a0、0xb78518、0xb7851c、0x87c590、0x87c594、0x87c79c。
对每个槽给出结论：只读 / 只写 / 读写，以及写点是否全部落在上述三个函数体内（列出函数体外的写点）。

T3 探针模式比对：0x7da0f1 头部（前 40 条）与 0x7d9729 头部（前 40 条）逐指令对照，判定两者是否为同一模板的不同实例（同构判定标准：都以 push ebp / mov ebp,esp / push -1 / push 0x7fa2xx / push 0x7cc1d4 / fs:[0] SEH 链 / 读一个全局三态槽 / 用 0x7f98e8 与 0x7f98e4 两个串做 API 可用性探针）。给出相同指令位置与不同指令位置的清单。

T4 字符串确认：X.cstr_at 读出 0x7f98e4、0x7f98e8、0x7f98f0、0x7fa2e0、0x7fa2f0、0x87c370、0x87c374、0x87c3f8、0x87c4c8 的内容（十六进制 repr + 可打印形式），并统计每个串指针在整个文件中的 4 字节小端出现次数与出现位置（换算成 VA 一并给出）。

T5 0x7dc5dc 入参语义：列出 0x7dc5dc 体内对 [ebp+8] / [ebp+0xc] / [ebp+0x10] / [ebp+0x14] / [ebp+0x18] 的每一次读/写（地址 + 指令文本），判定每个参数只读/只写/读写；并给出 0x7daf28 调用 0x7dc5dc 的两处站点（给出站点地址）各自压栈的实参序列（push 顺序与操作数）。

T6 反控：① 对 0x7da0f3（0x7da0f1 体内非入口地址）做 E8 站点统计，断言为 0；② 对 0x7dc5de 同样断言为 0；③ 对 0xb78570 与 0xb78568 两个相邻槽，断言写点集合不相等（若相等则报 FALSE 并说明）。

## 交付
- 一次命令跑完，全部证据写 _r214/s2_exec/stdout.txt；结论摘要写 report.txt（纯文本、单行 <= 200 字符、禁止反引号）。
- 数字全部实测，禁止预估或照抄本卡数字。
- 如与本卡前提不符，在 report.txt 末尾单列「与卡面不一致」逐条写实测值。
