# R213 执行卡 A（hy4 执行员）：CRT 退出期终止器三兄弟 + mbcp_init 语义闭合

工作目录：/home/t628/projects/ra2-campaign-forge
二进制：ra2bench/gamemd.exe（sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476）
助手：/home/t628/projects/ra2-campaign-forge/_r211/s0/pe_x.py（提供 RAW / r2o / sec_of / B / SECS / IAT / iatn / md_d / md_l / cstr_at）
产物目录：/home/t628/projects/ra2-campaign-forge/_r213/exec_a/（新建，脚本 run.py + 全量输出 report.txt）

## 硬约束
1. 一次性取证：全部证据写进同一个 run.py，一条命令跑完，stdout 全量重定向到 exec_a/report.txt；禁止逐条命令试探。
2. 禁止对整段 .text 开 detail=True 一次性 disasm（>1.5GB 会 OOM）；全段线性扫描只用 md_l.disasm_lite 且按 64KB 分块；只有定体时用小块 detail。
3. 所有数字必须实测，不得预估；每个结论要能指到 report.txt 的地址行。
4. 卡面与产物里禁止出现反引号字符。
5. 禁止修改 _r212 及更早轮次的任何文件；只能写 _r213/exec_a/。

## 定体方法（务必统一，避免 R212 那种跨度误报）
CFG 定体：从入口做工作表 DFS，遇 ret 或 int3 停，遇 jmp 目标若在 .text 内加入工作表、否则停；遇条件跳转加入目标并继续。
同时输出三个不同口径，全部要打印：
  - span = 最后一个可达指令末地址 - 入口（这是跨度，不等于体大小）
  - insns = 可达指令条数
  - bytes_sum = 可达指令字节和 - 未被覆盖空洞（若可达区间不连续必须打印空洞明细）

## 取证清单
T1 mbcp_init 0x7d36d5
  1) 打印 span / insns / rets / bytes_sum。
  2) 打印 [0x7e12d4] 的 IAT 名字；说明 0x7d36e3 的调用参数与 CPINFO 结构（写 GCP_MAXCHARS 常量 2？实测：GetCPInfo 第二参写 [ebp-0x14]，随后 [ebp-0xe] 被当保留区首字节读，请按实测偏移逐个说明各字段含义：MaxCharSize=[ebp-0x14]? DefaultChar 起始？LeadByte 表项成对 (lo,hi) 以 0 结尾）。
  3) 三条 LCMapStringW（0x7e12a8）调用在 0x7d9729 与 0x7d10c2 内部：打印这两函数 span/insns/rets/bytes_sum、全部直接 call 目标、以及 0x7d10c2 首个参数的用途（其调用站点 0x7d376f/0x7d3793/0x7d37bb 的栈参数逐个打印）。
  4) 打印 0x100 项分类循环（0x7d37c3..0x7d380c）判据：0x7d37ce test dl,1 → 0x10 位；0x7d37e9 test dl,2 → 0x20 位；两者写入的表基址分别是什么（实测打印 imm 值）；并打印 0x7d37e9 的 dl 来源（[ebp+eax-0x214] 与 [ebp+eax-0x314] 分别是第几次 LCMapString 的输出缓冲）。
  5) 反控：证明 0x7d3750/0x7d3776/0x7d379a 三个缓冲区基址两两相差 0x100（打印减法），且 0x7d37c5 的 [ebp-0x514] 是第三个（CPINFO 风格，word 步长 2）。

T2 退出期终止器三兄弟（来自指针表 [0x815dc0,0x815dd0)）
  对 0x7cb3e5 / 0x7d5791 / 0x7de12f 每个都打印：span / insns / rets / bytes_sum（三口径），以及：
  - 0x7cb3e5 体内 0x7cb3f3 的 jmp 0x7d3401 之后的可达体直到 0x7d3481 ret；说明 0x7cb3ea 读 [0xb781fc] 是什么标志（去 0x7cb3e5..0x7d3481 全范围内确认它是「退出进行中」）并给出该字节的两处写入点。
  - 0x7cb3e5 体内对 [0xb79be0] / [0xb78bc4] 的读写：说明这是「关闭全部 FILE 流」还是「销毁临界区」；打印 0x7d3431 调用的 0x7ca75b 与 0x7d344e 调用的 IAT 名字（[0x7e11e4]）、0x7d345c 调用的 0x7c93e8。
  - 0x7d5791 体内 0x7cb428 / 0x7cb47a / 0x7ca78c 三调用的语义线索（打印各自体 span/insns/rets 与首个 store 表地址）。
  - 0x7de12f 体内 [0x87dd84] / [0x87dd80] 两个句柄的赋值点（全文件搜 dword 立即数引用 + 线性扫描寄存器间接写，把赋值点地址全部列出），并打印这两个全局的所在段与初值。
  - 结论：三者先后顺序由 0x7cbe1c 里 0x7cbe8b（[0x815dc0..0x815dd0)）与 0x7cbe9c（[0x815dd4,0x815ddc)）两次 call 0x7cbed3 决定，请把 call 0x7cbed3 的实现体打印出来（它是 (ptr, loop 到 endptr，非零就 call eax) 的遍历器吗）。

T3 SEH 安装/复位对
  打印 0x7d9fac 与 0x7d9fbd 的完整指令表（各 4 条与 3 条），并说明：
  - 0x7d9fac 是「安装 0x7d9f66 为 UEH filter 并把旧值存 0xb7856c」；
  - 0x7d9fbd 是「把 0xb7856c 存回去（复位）」；
  - 两者在 .text 内的 E8 调用站点数（应为 0）与 dword 立即数引用唯一位置（应为 0x815db8 / 0x815dd8），并核实这不构成「只经指针表进入」的反例。

T4 交叉核对
  - [0x815db8] 与 [0x815dd8] 的 dword 值。
  - 全 .text 线性解码总条数（须与 1394300 一致，报数时声明 skipdata=True）。
  - 0x7d36d5 与 0x7cb3e5 的 E8 入口站点地址列表（对齐校验：用逆向对齐法确认每个命中站点确实是指令首字节）。

## 交付
- exec_a/run.py + exec_a/report.txt（全量）。
- 末尾不超过 40 行中文总结：逐条给结论 + 支撑地址；任何与上面提示不一致的，直接写出来并说明你的实测数字（不要为了对齐改数字）。
