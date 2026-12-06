# R300Q 静态本体证据 — 0xb78bc4/0xb78a80 表语义与 vptr 字面量写者协议

## 0 问题与判据

问题 A：在 R300 已闭合的同一对象数组两阶段模型之上，`0xb78bc4` 与 `0xb78a80` 两个全局分别是什么。H1 表示 `0xb78bc4` 是可变对象地址表指针，`0xb78a80` 是独立索引行表；H2 表示二者别名同一数组；H3 表示静态证据不足。判据：全部解码引用、两全局写入指令、PE 段映射与字节、Loop A/B 索引算术。不推断运行期值。

问题 B：`vt==[esi]` 模型中 0x800000..0x8fffff 范围的 vptr 字面量写者，是否属于 `0x87c2a8` 锁助手表协议。H1 表示至少一个写者所在 strict body 引用 `0x87c2a8`；H2 表示互不共享；H3 表示无法界定。判据：C7 写者指令字节、strict ret 体、全部 `0x87c2a8` 引用、PE 字节锚点。

语料：PE `ra2bench/gamemd.exe` sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`；TSV `_r281_lead/insn.tsv` sha256 `3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e`，1392706 行。未启动 gamemd.exe；无整段 detail 反汇编；无孤儿进程。

## 1 任务与轮次

| 卡 | 任务号 | 模型 | harness 轮数 | 交付物 | 判词 |
| --- | --- | --- | --- | --- | --- |
| A 旧 | 1826 | work/cn:hy4flash-free | 9 | _r300q/cardA/result.txt（被 1828 覆盖） | H1 |
| A 修正 | 1828 | work/cn:hy4flash-free | 10 | _r300q/cardA/result.txt、SUMMARY_A.md | H1 |
| B | 1827 | work/cn:hy4flash-free | 6 | _r300q/cardB/result.txt、SUMMARY_B.md | H2 |
| 审计 | 1829 | work/cn:hy4flash-free | 25，8.4 分钟，OVERTIME 8.0 分钟预算 | _r300q/audit/AUDIT.txt、AUDIT_SUMMARY.md | AUDIT_FINAL PASS，A=H1/B=H2 |

全部卡请求 80 轮。旧卡 A（1826）与 B（1827）都独立指出调度卡给出的 PE 偏移公式 `VA-0x400000+0x40000` 对部分地址越界；主会话据此在派 1828 前修正卡 A 映射说明，1828 与审计按标准段映射重算。审计卡 1829 出现 `[OVERTIME: 实测 8.4' vs 预算 8.0']`，如实记录；审计自报曾 OOM 一次后改流式，最终 11/11 判据 PASS。

## 2 问题 A：可变表指针与独立行表，H1

引用计数（主会话独立复算，与 1828/审计一致）：
- `0xb78bc4` 19 处：17 load、2 store、0 lea、0 immediate。两个 store 在 `0x7cb365` 与 `0x7cb37e`，字节均 `a3c48bb700`，写 `eax`，strict body `0x7cb33d..0x7cb3e4`，写入值来自 `call 0x7d3374` 返回值，不是 vptr 字面量。
- `0xb78a80` 38 处：27 load、1 store（`0x7d3186`）、8 lea、2 immediate（`0x7d3323`、`0x7d93bc`）。
- 两个全局静态地址相差 `0xb78bc4 - 0xb78a80 = 0x144` 字节，不可能是同一数组。

PE 段映射：`0xb78bc4`、`0xb78a80`、`0xb78bc0` 的 RVA 分别为 `0x778bc4`、`0x778a80`、`0x778bc0`，落在 `.data` 虚拟区（RVA `0x412000`，virtual size `0x367be4`）但超出 raw size `0x6c000` 与文件长度 `0x49a110`，属 BSS，无 PE 文件字节。因此不能从静态 PE 断言它们的初值，只能断言“加载器零填充且运行期写入”。正控 `0x87c2a8` 有 raw 字节，前 8 字节 `000000003882b700`。

Loop A：`0x7cb390 xor ecx,ecx`；`0x7cb392 mov eax,0x87bf50`；`0x7cb397 mov edx,[0xb78bc4]`；`0x7cb39d mov [ecx+edx],eax`；`0x7cb3a0 add eax,0x20`；`0x7cb3a3 add ecx,4`；`0x7cb3a6 cmp eax,0x87c1d0`；`0x7cb3ab jl`。`ecx` 每次加 4 是 dword 表项字节位移，`eax` 每次加 0x20 是对象基址间隔，单位不同；edx 是从 `0xb78bc4` 取出的表指针。

Loop B：`0x7cb3af mov edx,0x87bf60`；`0x7cb3b8 sar esi,5`；`0x7cb3be mov esi,[esi*4+0xb78a80]`；`0x7cb3d4 or [edx],0xffffffff`；`0x7cb3d7 add edx,0x20`；`0x7cb3db cmp edx,0x87bfc0`；`0x7cb3e1 jl`。`ecx=0,1,2` 时 `esi=ecx>>5=0`，三次读都来自 `dword [0xb78a80]`；`0x7cb3be` 的字节 `8b34b5808ab700` 已复算。

结论：`0xb78bc4` 是保存对象地址数组基址的可变全局指针，`0xb78a80` 是独立的行表全局；无静态字节可证其运行期内容，但解码引用与写入协议足以分开两角色，H1 成立，H2/H3 否证。

## 3 问题 B：vptr 字面量写者与锁助手协议独立，H2

全 TSV 扫描：mnemonic `mov`、字节以 `c7` 开头、目的为 dword 内存、立即立即数在 `0x800000..0x8fffff` 的写者共 192 条。目的绝对地址落在 `0x87bf50..0x87c1d0` 的子集 0 条；立即值落在该范围的子集 0 条。负控 `0x87c2a9` 引用 0、writer 立即数 0。

`0x87c2a8` 恰好 4 处引用：`0x7cd991 mov esi,0x87c2a8`；`0x7cd9fc cmp [eax*4+0x87c2a8],0`；`0x7cda04 lea esi,[eax*4+0x87c2a8]`；`0x7cda5c push [eax*4+0x87c2a8]`。它们只在 `0x7cd9f5` 与 `0x7cda56` 附近的锁助手 strict body 内。

五个正控写者及其 strict body 均无 `0x87c2a8` 引用：

| writer | bytes | imm | body 区间 | 共享 0x87c2a8 |
| --- | --- | --- | --- | --- |
| 0x40570e | c78198000000b8e18700 | 0x87e1b8 | 0x405638..0x405781 | 否 |
| 0x405be2 | c7410c94e28700 | 0x87e294 | 0x405bd2..0x405bf1 | 否 |
| 0x406b2e | c7053ce78700c0e28700 | 0x87e2c0 | 0x406b09..0x406d31 | 否 |
| 0x4293b2 | c702e8f78700 | 0x87f7e8 | 0x429373..0x4293b9 | 否 |
| 0x4e4f50 | c705303f8b00c42b8200 | 0x822bc4 | 0x4e4f46..0x4e4fbf | 否 |

结论：没有 vptr 字面量写者落在 `0x87c2a8` 锁助手协议体内，H2 成立，H1/H3 否证。

## 4 主会话复算与边界

- `_r300q/lead/lead_recompute.py`：12/12 PASS（哈希、行数、BSS 映射、引用计数、字节锚点）。
- `_r300q/lead/ruleD_recompute.py`：43/43 PASS（两卡全部关键数字、Loop A/B 行、引用分类、192 写者、5 样本 body、摘要 LF/判词）。期间修正复算脚本自身 3 类 bug（store 分类、Loop A 列对齐、`0x7cb39d` 操作数），修正后全过；执行器数据未被改动。
- `_r300q/audit/AUDIT.txt` 与 `AUDIT_SUMMARY.md`：主会话复算 13/13 PASS（LF/无反引号、AUDIT_FINAL、C1..C11 PASS、19/38/4/192、5 样本字节、BSS 与 `0x87c2a8` 字节）。

未改门禁与 FACT_INDEX；未启动 gamemd.exe；未整段 detail；未触动态项；无孤儿进程。四件套追加见本轮收口记录。
