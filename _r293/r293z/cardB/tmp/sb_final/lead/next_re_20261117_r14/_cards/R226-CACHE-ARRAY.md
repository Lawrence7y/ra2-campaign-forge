# R226-B · 缓存指示数组 0x87d5f0 结构面与 LC_MONETARY/LC_NUMERIC 的 9 目标对应

## 背景（主会话已实测的起点，你需要独立复核并扩展）

- 二进制：/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe，SHA256 必须等于 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476（先自校验，不等就立即报告并停止）
- 现成 lib：/home/t628/projects/ra2-campaign-forge/_r220_r17/lib_r220.py（bytes_at/dword/u16/u8/cstr/sec_of/off_of/_insn/cfg/stats/find_e8_calls_all_text/refs_dword/TLO/THI）。用法：sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17'); import lib_r220 as L
- 主会话已实测：0x87d5e8 = 0x2e（小数点 '.'，file-backed，sec_of 返回 None 表示越界需再核）；0x87d5ec = 0；0x87d5f0 = 0x87d5e8（file-backed，.data）；0x87d5f4..0x87d614 共 9 个 dword **全为 0xb78594**（.data 段内，但 0xb78594 已越出文件镜像 VA 上界 0x87e000，属 BSS）。
- 主会话已实测：0x87d620 在 .text 有 21 处 dword 引用：0x7d66c2/0x7d66d6/0x7d66e3/0x7d66f4/0x7d6700/0x7d670e/0x7d671c/0x7d6770/0x7d677a/0x7d679c/0x7d67a7/0x7d67c2/0x7d67ca/0x7d67dc（LC_NUMERIC 0x7d6624 体内）+ 0x7d686c/0x7d6875/0x7d6880/0x7d6892/0x7d68b1/0x7d68d6（LC_MONETARY 0x7d6830 体内）+ 0x7db061（0x7daf28 体内）。0x87d5f0 有 2 处引用 0x7d68bf/0x7d68da。0x87d5e8 有 1 处引用 0x7d66c9。

## 你要做的两件事

### 一、结构面取证：0x87d5e8..0x87d620 这 15 个 dword 到底是什么

1. 打印 0x87d5e0..0x87d630 全部字节（每 dword 一行），标注每个值的 sec_of，并对每个值分别判断：是否落在文件镜像内（用 off_of(v) 与文件长度 0x49a110 比较）、是否落在 .text、是否落在 .data、是否越界为 BSS。
2. 反汇编三条引用链的最近邻上下文（每条给 12 条指令，含完整字节）：
   - 0x7d66c2 之前的 0x7d66a0..0x7d66d0（LC_NUMERIC 0x7d6624 体内）：判断 [0x87d620] 的取值被装入哪个寄存器、随后是否又做了二级解引用（即 [0x87d620] 是不是"指针的指针"）。
   - 0x7d686c..0x7d68da（LC_MONETARY 0x7d6830 体内）：同上，并给出 0x87d5f0 与 0x87d620 两次访问是否落在同一语句链。
   - 0x7db061（0x7daf28 体内）：给出该点前后 10 条指令字节，判断它属于哪个分支臂（主会话已判定 0x7daf28 的 arg1!=1 臂为 0x7dafee..0x7db05b，arg1==1 臂为 0x7daf28..0x7dafed；0x7db061 在 ret 0x7dafd4 之后还是之前？请实测并明确）。
3. 裁定 0x87d5f0 这 10 个 dword（0x87d5f0 与 0x87d5f4..0x87d614）**是不是一个数组**：给出 stride（4）、元素个数（10 或 9，按是否包含 0x87d5f0 自身计）、以及数组起始边界（是否有前导元素 0x87d5e8/0x87d5ec 参与同一数组，还是 0x87d5e8 是独立全局）。
4. 逐一说明这 9 个 0xb78594 是不是"同一个地址重复 9 次"（是/否，给字节依据），并判断其语义可能性：这 9 个槽是 9 个不同缓存区，还是 9 个指向同一 BSS 区的别名。若无法静态判定，明确写"静态不可判定"，并给出判定所需的运行期证据长什么样。

### 二、站点对应：0x7d6624 与 0x7d6830 体内到底往哪写

1. 在 0x7d6624（125 条 / 469 B / 唯一 ret 0x7d67f8）体内，枚举全部"写 .data 或 BSS 全局"的指令（mov [abs],reg 形式 0xa2/0xa3/0x89 05 与 mov [reg+disp],reg），逐个给站点地址、目标地址、宽度（byte/word/dword）。重点核：主会话已声明该函数写 0xb78508/0xb7850c/0xb78510 三个独立全局各 1 次，请实测确认并补全是否还有别的写目标。
2. 在 0x7d6830（63 条 / 203 B / 2 ret 0x7d684f 与 0x7d68fa）体内做同样的写站点枚举。R225 已声明该函数是 LC_MONETARY 初始化，写 7 个 dword 槽（0xc..0x24）+ 8 个 byte 槽（0x28..0x2f）到一个结构体（基址来自 call 0x7c9430 的返回值或某个全局）。请实测：该结构体基址寄存器是谁、结构体基址本身是否存放在某个 .data 全局里、以及 0x87d620 的 6 处引用与"结构体基址"是同一件事还是两件事。
3. 明确给出结论句，逐条：
   - "0x87d620 = 指向 0x87d5f0 的静态指针（不是数组首地址）" 是 / 否；
   - "0x87d5f0 是 10 元素 dword 数组、元素 1..9 全为 0xb78594" 是 / 否；
   - "0x87d5e8 是数组第 0 元素" 是 / 否；
   - "0x7d6624 与 0x7d6830 访问 0x87d620 是取缓存基址（二级间接），与 0x87d5f0 数组本身无关" 是 / 否。

## 输出

- 写到目录 /home/t628/projects/ra2-campaign-forge/_r226_r17/e2/
- REPORT.md：上面两节，逐条给地址与字节
- dwords.tsv：表头 addr	value	sec	in_file	semantics_guess，覆盖 0x87d5e0..0x87d630
- writes.tsv：表头 fn	site	target	width,覆盖 0x7d6624 与 0x7d6830 两个函数的全部写全局站点
- ctx.txt：三段上下文反汇编原文（0x7d66a0 起、0x7d6850 起、0x7db050 起）

## 纪律

- 只写 _r226_r17/e2/ 目录，不改任何其他文件。
- 严禁对整段 .text 开 detail=True 一次性 disasm；逐地址 _insn 或 disasm_lite 分块。
- 所有命令带 timeout（建议 timeout 300），一条命令尽量输出多项证据。
- 每个结论附你自己反汇编出的地址；引用主会话数字标注"引自任务卡，未独立复核"。
- 关键坑：本镜像 .data 的文件镜像在 VA 0x87e000 结束（vsize 3570660 但 rawsize 442368），0xb78xxx 全部越界为 BSS，loader 清零。凡"某全局静态值 = X"的断言必须先断言 off_of(addr)+4 小于等于文件长度 0x49a110，否则是空断言。请在自己的脚本里显式做这个断言并打印。
- 结论用 是/否，不许"基本成立"。报告用中文，不含反引号。
