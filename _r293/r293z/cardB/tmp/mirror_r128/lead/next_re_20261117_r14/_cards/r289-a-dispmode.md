# R289-A-DISPMODE — 0xa8eb7c / 0xa8ed6b 全形式读写普查与间接写否证

## 身份与任务

你是 gamemd.exe 静态逆向执行员。只输出实测字节与地址，禁止预估。工作目录 /home/t628/projects/ra2-campaign-forge。工具：python3 + pefile + capstone。二进制：ra2bench/gamemd.exe，ImageBase 0x400000。

指令转储：_r281_lead/insn.tsv，4 列制表符分隔 p[0]=地址 p[1]=字节 p[2]=助记符 p[3]=操作数，共 1392706 行，覆盖 .text 全段。严禁自己重扫全段（防 OOM 硬红线：不得对整段 .text 开 detail=True）。

段布局（主会话已实测，可直接用）：.text VA 0x401000 vsize 0x3df38d raw 0x1000；.rdata VA 0x7e1000 vsize 0x30074 raw 0x3e1000；.data VA 0x812000 vsize 0x367be4 raw 0x412000 size 0x6c000（即 .data 原始数据只到 VA 0x87e000，之后为运行期 BSS 零填充）；.rsrc VA 0xb7a000；.detour VA 0xb93000 vsize 0x2718。

## 需要你回答的问题

主会话的候选解释是：0xa8eb7c 在本模块内**没有任何写站点**，因此恒为 BSS 零值；而 0xa8ed6b 是某个循环的**重入/抑制守卫**（进入置 1、退出还原）。请用独立证据检验这两条解释，两条都可被否证。

## 上游锚点（作为定位，不要重复验证）

- 0xa8eb7c 的 17 处直接引用全部是读形：0x478bba a0、0x478db6 3805、0x478e3a 8a1d、0x4f4875、0x653865、0x653a39、0x65432d、0x6a513d、0x6a71ca、0x6a72b0、0x6a731b、0x6a73f3、0x6a7433、0x6abdb5、0x72ad32、0x72ad97、0x7b9102。
- 0xa8ed6b 的写形有 3 处：0x52f63e mov byte ptr [0xa8ed6b], bl（bl=0，见 0x52f639 xor ebx,ebx）、0x5a922f mov byte ptr [0xa8ed6b], 1、0x5a95a1 mov byte ptr [0xa8ed6b], al（al 为 0x5a922a 保存的旧值）。
- 0x72ad90 函数体 0x72ad90..0x72add7：bl=[0xa8eb7c]，若 bl!=0 跳 0x72adbe；否则 bl=[0xa8ed6b]，若 bl!=0 也跳 0x72adbe；两条都不跳才 mov ecx,0xa8。edx=[0xa8eb84]-0xa8 存 ret[8]，esi=[0xa8eb88]-0x20 存 ret[0xc]，ret[4] 恒 0。

## 需要你实测并给出的四件事

T1. 直接引用全普查（两个字节各一份）：用 _r281_lead/insn.tsv 一次扫描输出 0xa8eb7c 与 0xa8ed6b 的**全部**引用（任何助记符、任何操作数位置），逐条给 地址 + 字节 + 助记符 + 操作数，并给分类计数表（读/写/其他）。再补一条独立口径：在整份 PE 文件的所有段原始字节里统计 dword 小端等于 0xa8eb7c 与 0xa8ed6b 的出现次数与所在段（若是 .data 或 .rdata 命中，说明存在指针表，必须逐条列出地址）。最后给出这两个 VA 是否落在 .data 原始数据覆盖区间之外（BSS 判据），并给出该区间端点。

T2. 间接写否证（本卡核心，必须给计数与清单）：
  (a) 收集指令转储里所有「把 0xa8eb40 / 0xa8eb44 / 0xa8eb60 作为立即数装入寄存器」的站点（形如 mov ecx,0xa8eb60 / mov edx,0xa8eb40 / lea / push 三类都算），逐站点给出地址与助记符，并给出其后第一条 call 的目标（静态目标写地址，间接写 call dword ptr [reg+off]）。
  (b) 对 (a) 得到的每个静态目标函数，检查该函数体内是否存在以「传入寄存器 + 位移 0x1c / 0x1d / 0x1e / 0x1f / 0x20」为目的地的写指令（即可能覆盖 0xa8eb7c 的字段写）。给出命中清单（函数地址 + 写站点地址 + 字节 + 操作数），若无命中明确写 0 条。
  (c) 检查是否存在把 0xa8eb40..0xa8eba0 任一段作为 memcpy/memset/rep stos 目的地的批量写（检索这些立即数出现在 push 位置或 mov 到寄存器后立即作为调用首参的站点），给清单或 0 条。
  (d) 结论必须限定作用域：分别给出「直接写站点数」「间接字段写站点数」「批量写站点数」三个数字，不要合并成一个断言。

T3. 0xa8ed6b 的写入函数归属：对 0x52f63e / 0x5a922f / 0x5a95a1 三个写站点，各给出所在函数起始地址（向前找最近的 push ebp/mov ebp,esp 或 ret 边界，须给判据字节）、该函数的静态调用者清单（call 目标等于该函数起点的站点地址）、以及写点前后的 6 条上下文指令（地址+字节+助记符+操作数）。再给出 0x5a922a 读旧值到 0x5a95a1 还原之间的循环边界指令（含 0x5a923f/0x5a9245/0x5a9595/0x5a9597 的实测字节），据此判定 0xa8ed6b 是否为「循环期间置 1、退出还原」的守卫。

T4. 正反控：
  正控：0xa8eb84 的写站点数应为 8（已知含 0x52fa5c、0x6bd98a、0x6bd99c、0x55ff2d、0x6bc11c、0x6bdbe0、0x789a1f、0x7afc32），实测并列出；0xa8eb88 同法给出写站点数与清单。
  反控：0xa8eb7d、0xa8eb7e、0xa8ed6c、0xa8ed6a 四个地址的直接引用数（预期 0xa8eb7e 有读 0x6dbe74 与写 0x4e1f3b，其余应为 0 或极小），逐个给实测数字与命中地址。

## 纪律

- 每条结论给地址（0x 前缀）+ 字节序列，禁止只给函数名或只给助记符。
- 一次命令输出全部证据：脚本写 _r289/cardA.py，运行结果写 _r289/cardA.txt，报告末尾给 TOTAL/PASS/FAIL 三个计数。
- 禁止对整段 .text 开 detail=True；命中地址单独小窗口才可开 detail。
- 不碰门禁脚本；不读 harness / server.py / re_guardian.py / re-tool 源码；不追查历史轮次取消原因。
- 卡面与报告中不要出现反引号字符。
