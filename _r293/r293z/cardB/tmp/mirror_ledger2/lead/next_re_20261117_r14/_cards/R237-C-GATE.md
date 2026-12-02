# R237-C — 门禁实测：C11 十二个「永不 FAIL」id 的来历 + 当前 C16/C16b 两条 FAIL 的成因

## 背景（先读，不要重复调研）

本机 t628，纯静态/文本分析，禁止动态、禁止 Ghidra、禁止改门禁脚本本身。

门禁脚本：/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/check_disc.py
实测当前输出（我刚跑过，exit 1，只有 2 条 FAIL）：

  FAIL  C16 section(s) hollowed out: [(267, 10695, 10696)]
  FAIL  C16b unpinned sections 13 > 2 (ids [257, 259, 268, 269, 270, 271, 272, 273])

以及三条关键 NOTE：

  C11b loadable-registry: declared=12 rows, gap(claims-none, can never FAIL)=12 ids=[3, 4, 11, 12, 13, 14, 15, 17, 22, 26, 27, 28]
  C11 frozen-class registry loaded: 12 ids [1, 2, 5, 6, 7, 8, 9, 10, 18, 20, 24, 25]
  C11 col7 machine-check: ok=0 fail=0 frozen-unverifiable=12 claims-none=19

历史描述（R137，已过期，不得直接引用）：曾写「5 FAIL，C11 id 3, 4, 22, 27, 28 窗口表问题」。现状已不是 5 FAIL。

## 任务一（主）：C11 的「永远不可能 FAIL」12 个 id 的来历

check_disc.py 里有 31 条 discipline 定义（DISC_RECHECK rows 31），每条有 id。
实测这 12 个 id [3,4,11,12,13,14,15,17,22,26,27,28] 的检查列 7（col7）永远得不出 FAIL，因为它们的「期望值」来自 claims-none 形态（即该行声称的内容在数据里根本不存在，检查器无从比对）。

要你产出：

1. 从 check_disc.py 里把这些行的**原始定义**读出来：每行的 id、文本（截前 80 字）、它的检查形态（grep / grepcount / bytes / exists / none）、以及 col7 的判定代码路径。给出行号（check_disc.py:行号）以便跳转。
2. 对每个 id，判定它「永不可能 FAIL」的**结构性原因**属于下面哪一类，并给代码依据行号：
   - (A) 该行期望值被硬编码为 0 / 空集，任何输入都通过；
   - (B) 该行的匹配目标在 .text/.data 里确实 0 命中，检查器对 0 命中直接放行；
   - (C) 该行在 claims-none 名单里，检查器在遍历时直接 skip；
   - (D) 其它（必须具体说明）。
   统计 A/B/C/D 各几条，并列出每个 id 的归类。
3. 逐 id 说明：这个「永不 FAIL」是**可接受的结构性空集**（该 discipline 在 R17 范围内天然无数据），还是**门禁漏洞**（应该有数据但被判成空）？判据必须可复算：对该 id 的匹配模式，在 gamemd.exe 全镜像（用 /home/t628/projects/ra2-campaign-forge/_r232_r17/lib.py 的 bytes_at/DATA 做 bytes.find 全镜像检索）实测命中数。命中 0 = 结构性空集；命中 >0 但检查器判 0 = 漏洞。给出逐 id 的实测命中数。
4. 12 个 id 与 R137 写的 [3,4,22,27,28] 的差集：[11,12,13,14,15,17,26] 这 7 个是新增的。给出它们各自「从哪一轮开始进入 claims-none 名单」的**文本证据**——在 /home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/R14_COMMON.md 里 rg 该 id 的 discipline 定义段，给出行号与段落标题。禁止猜测，找不到就写 NOT_FOUND 并给检索命令。

## 任务二（次）：C16 / C16b 两条 FAIL 的成因与可修方案（只出诊断，不改脚本）

1. C16：section 267 的实测 body 10695 vs pinned 10696，差 1。请定位 R14_COMMON.md 里第 267 个 2.x 节的标题与起止行（全文件 17924 行、270 个 2.x 节），给出该节当前的实际字节数与 pinned 值来源（在 check_disc.py 的 C16_FLOORS 表里的哪一行）。差 1 字节是不是该节被本轮/上轮追加时少了一个换行？给出行级证据。
2. C16b：13 个未 pin 的节 id [257,259,268,269,270,271,272,273,...]（补齐完整 13 个）。请给出每个 id 对应的 section 标题与字节数，并说明它们为什么没被 pin（是新增节未登记，还是登记表遗漏）。只做诊断。
3. 给出「修 C16/C16b 需要改动的精确位置」：check_disc.py 里 C16_FLOORS 表的行号范围、需要新增/修正的条目形态（不用你改，给出建议 diff 形态即可）。

## 正反控

- 正控：C11 的 12 个 id 必须能从 check_disc.py 里按 id 字面量检索到（12/12 命中），给检索命令与命中行号。
- 反控：随便挑一个不在 claims-none 12 名单里的 id（任一，自己选并说明为什么选它），验证它的 col7 判定路径确实能产出 FAIL（读代码给出判定分支行号），证明「永不可能 FAIL」不是所有 31 行的通性。
- 反控：全镜像 bytes.find 检索时，用一个必然存在的短字节串（如 b'MZ' 在文件头）做对照，命中数必须 >=1，证明检索函数没坏。

## 输出

写到 /home/t628/projects/ra2-campaign-forge/_r237_r17/c/（自建）：
- c11_ids.tsv：表头 id	form	reason_class	image_hits	verdict	struct_or_hole	evidence_line
- c16.tsv：表头 sec_id	title	bytes	pinned	source_line	why_unpinned
- REPORT.md：两节 + 正反控，全部数字标明来源命令；不许出现"应该""大概"。
- 脚本放同目录，自带正反控。

## 纪律

- 严禁修改 check_disc.py / R14_COMMON.md / LEAD_LOCK / STATUS_BOARD.md / coverage.tsv；只读，只写 _r237_r17/c/。
- 严禁追查 harness/server.py/re_guardian.py/re-tool 源码、历史轮次取消原因、COMPACT_STATE 槽窗口字节边界、st_mtime_ns 时间戳、控制字符普查。这些一律出界。
- 一条命令尽量输出多组证据。
- REPORT.md 末尾写一行 SELFCHECK: PASS 或 SELFCHECK: FAIL 并给理由。
